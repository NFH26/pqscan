"""The collector reads the server's certificate chain on every supported Python.

It did not. The chain was read through a call Python added in 3.13, so on 3.11 and 3.12 no
certificate was collected for any TLS endpoint: nothing about the certificate was reported,
its validity was never checked, and there was no authentication score. Every unit test
passed, because none of them ran a handshake.

These tests run one, against a real TLS server on 127.0.0.1 that sends a leaf and an
intermediate. CI runs them on every Python the package supports, so the bug cannot come back
unseen on any of them.
"""
import asyncio
import datetime
import hashlib
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from local_tls import against

from pqc_scan import collectors
from pqc_scan.collectors import NativeTLSCollector
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.scoring import Scorer


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject: str, key, issuer: str, issuer_key, *, ca: bool) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject)).issuer_name(_name(issuer)).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA384())
    )


@pytest.fixture(scope="module")
def chain(tmp_path_factory) -> dict:
    """A root, an intermediate and a leaf. The server sends the leaf and the intermediate,
    as a real one does, and keeps the root to itself."""
    root_key, intermediate_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = _certificate("Test Root", root_key, "Test Root", root_key, ca=True)
    intermediate = _certificate("Test Intermediate", intermediate_key, "Test Root", root_key, ca=True)
    leaf = _certificate("127.0.0.1", leaf_key, "Test Intermediate", intermediate_key, ca=False)
    folder = tmp_path_factory.mktemp("chain")
    pem = serialization.Encoding.PEM
    (folder / "chain.pem").write_bytes(leaf.public_bytes(pem) + intermediate.public_bytes(pem))
    (folder / "key.pem").write_bytes(leaf_key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    der = serialization.Encoding.DER
    return {
        "files": (str(folder / "chain.pem"), str(folder / "key.pem")),
        "sent": [hashlib.sha256(item.public_bytes(der)).hexdigest() for item in (leaf, intermediate)],
        "root": hashlib.sha256(root.public_bytes(der)).hexdigest(),
    }


def _server(chain: dict, version: ssl.TLSVersion) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = version
    context.maximum_version = version
    context.load_cert_chain(*chain["files"])
    return context


def _fingerprints(pems: list[str]) -> list[str]:
    return [
        hashlib.sha256(x509.load_pem_x509_certificate(pem.encode("ascii")).public_bytes(serialization.Encoding.DER)).hexdigest()
        for pem in pems
    ]


VERSIONS = [(ssl.TLSVersion.TLSv1_3, "TLSv1.3"), (ssl.TLSVersion.TLSv1_2, "TLSv1.2")]


@pytest.mark.parametrize(("version", "name"), VERSIONS)
def test_the_collector_reads_the_whole_chain_the_server_sends(chain, version, name):
    async def collect(port: int):
        return await NativeTLSCollector(timeout=5.0).collect_tls(Target(hostname="127.0.0.1", port=port, protocol="tls"))

    observation = against(_server(chain, version), collect)
    assert observation.tls_version == name
    # Leaf first, then the intermediate: the certificates the server sent, and only those.
    assert _fingerprints(observation.pems) == chain["sent"]
    assert chain["root"] not in _fingerprints(observation.pems)
    assert collectors.LEAF_ONLY_NOTE not in observation.errors


@pytest.mark.parametrize(("version", "name"), VERSIONS)
def test_the_chain_is_then_validated_and_scored(chain, version, name):
    """With no certificate collected, validation was skipped and authentication had no score.
    This root is not trusted, so a chain that was really checked must say so."""
    engine = RuleEngine()

    async def scan(port: int):
        context = ProbeContext(engine=engine, timeout=5.0)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)
        Scorer(engine).calculate_scores(finding, context.certificates, engine)
        return finding, context.certificates

    finding, certificates = against(_server(chain, version), scan)
    assert finding.tls_version == name
    assert finding.certificate_fingerprints == chain["sent"]
    assert set(chain["sent"]) <= set(certificates)
    assert finding.validation_failures, "the chain was not validated"
    assert finding.authentication_score is not None
    assert "No certificates collected" not in (finding.authentication_explanation or "")
    leaf = certificates[chain["sent"][0]]
    assert (leaf.pub_key_algo, leaf.pub_key_curve, leaf.sig_hash) == ("ECDSA", "secp256r1", "sha384")


def test_this_python_has_a_call_that_returns_the_chain(chain):
    """One of the two calls the collector uses must exist on the Python running the tests,
    and must give the chain as DER. A Python that drops both fails here."""
    async def handshake(port: int):
        client = ssl.create_default_context()
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        _, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client, server_hostname="127.0.0.1")
        try:
            return collectors._peer_chain(writer.get_extra_info("ssl_object"))
        finally:
            writer.close()

    ders, note = against(_server(chain, ssl.TLSVersion.TLSv1_3), handshake)
    assert note is None
    assert [hashlib.sha256(der).hexdigest() for der in ders] == chain["sent"]
    assert all(isinstance(der, bytes) for der in ders)
