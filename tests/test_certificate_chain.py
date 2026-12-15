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


# --------------------------------------------------------------------------------------
# The connection that validates the certificate gives no answer
# --------------------------------------------------------------------------------------

async def _reset():
    raise ConnectionResetError("connection lost")


async def _hang():
    await asyncio.sleep(30)


def _second_connection_fails(monkeypatch, failure) -> None:
    """Let the collector's first connection through, the one that reads the certificate, and
    make every later one fail. The next one is the connection that validates it."""
    real = asyncio.open_connection
    calls = {"count": 0}

    async def flaky(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return await real(*args, **kwargs)
        return await failure()

    monkeypatch.setattr(collectors.asyncio, "open_connection", flaky)


@pytest.mark.parametrize(("failure", "why", "error"), [
    (_reset, "failed", "strict_verify_error:connection lost"),
    (_hang, "timed_out", "during strict certificate verification"),
])
def test_a_validating_connection_that_fails_is_recorded_as_no_answer(chain, monkeypatch, failure, why, error):
    _second_connection_fails(monkeypatch, failure)

    async def collect(port: int):
        collector = NativeTLSCollector(timeout=2.0, no_pq_probe=True)
        return await collector.collect_tls(Target(hostname="127.0.0.1", port=port, protocol="tls"))

    observation = against(_server(chain, ssl.TLSVersion.TLSv1_3), collect)
    # The certificate was read, and nothing was said about its validity either way.
    assert _fingerprints(observation.pems) == chain["sent"]
    assert observation.validation_failures == []
    assert observation.validation_not_observed == why
    assert any(error in item for item in observation.errors)


def test_a_validated_chain_carries_no_such_mark(chain):
    async def collect(port: int):
        collector = NativeTLSCollector(timeout=5.0, no_pq_probe=True)
        return await collector.collect_tls(Target(hostname="127.0.0.1", port=port, protocol="tls"))

    observation = against(_server(chain, ssl.TLSVersion.TLSv1_3), collect)
    assert observation.validation_not_observed is None
    assert observation.validation_failures, "this root is not trusted, so validation must say so"


def test_a_row_whose_certificate_was_not_validated_says_so(chain, monkeypatch):
    """The defect: the same server gave no validation finding and a better authentication
    score when the validating connection was reset, and nothing on the row said why."""
    engine = RuleEngine()

    async def scan(port: int):
        context = ProbeContext(engine=engine, timeout=2.0, no_pq_probe=True)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        return finding

    validated = against(_server(chain, ssl.TLSVersion.TLSv1_3), scan)
    _second_connection_fails(monkeypatch, _reset)
    unchecked = against(_server(chain, ssl.TLSVersion.TLSv1_3), scan)

    note = "certificate_validation (not observed: the connection that checks the certificate failed)"
    line = "certificate validation not observed (the connection that checks the certificate failed): this score leaves validation out"
    assert note in unchecked.rule_findings and note not in validated.rule_findings
    assert line in unchecked.authentication_explanation
    assert unchecked.observations["certificate_validation_not_observed"] == "failed"
    assert "certificate_validation_not_observed" not in validated.observations
    # The certificate was read both times, and the handshake gives the same band.
    assert unchecked.certificate_fingerprints == validated.certificate_fingerprints == chain["sent"]
    assert unchecked.readiness_band == validated.readiness_band
    # No new points: the line carries none, and the score is the validated one less what the
    # validation finding added there.
    assert not any(part.startswith("certificate validation not observed") and "(+" in part
                   for part in (item.strip() for item in unchecked.authentication_explanation.splitlines()))
    assert validated.validation_failures and unchecked.validation_failures == []
    assert unchecked.authentication_score < validated.authentication_score


# --------------------------------------------------------------------------------------
# A verdict on the certificate itself is a finding, never "not observed"
# --------------------------------------------------------------------------------------

def _issued(subject: str, key, issuer: str, issuer_key, *, ca: bool, dns: str | None = None,
            valid_from: int = -1, valid_for: int = 30) -> x509.Certificate:
    """Like _certificate, with a DNS name and a validity window counted in days from now."""
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject)).issuer_name(_name(issuer)).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=valid_from))
        .not_valid_after(now + datetime.timedelta(days=valid_for))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        # Python 3.13 validates in OpenSSL's strict mode, which wants the key identifiers and
        # a key usage. Without them every chain here fails for that reason and no other.
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=not ca, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
            encipher_only=False, decipher_only=False,
        ), critical=True)
    )
    if dns:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA384())


@pytest.fixture(scope="module")
def verdicts(tmp_path_factory) -> dict:
    """Three servers for `localhost`, each wrong in one way that is about the certificate.

    untrusted_root     a sound chain that ends in a root this machine does not trust
    hostname_mismatch  a chain under a root the test trusts, for another name
    expired            a chain under a root the test trusts, whose leaf ran out yesterday
    """
    folder = tmp_path_factory.mktemp("verdicts")
    pem = serialization.Encoding.PEM
    root_key, intermediate_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_cert = _issued("Verdict Root", root_key, "Verdict Root", root_key, ca=True)
    intermediate = _issued("Verdict Intermediate", intermediate_key, "Verdict Root", root_key, ca=True)
    (folder / "root.pem").write_bytes(root_cert.public_bytes(pem))

    def server(name: str, *, send_root: bool, **leaf_options) -> tuple[str, str]:
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = _issued("localhost", key, "Verdict Intermediate", intermediate_key, ca=False, **leaf_options)
        chain = leaf.public_bytes(pem) + intermediate.public_bytes(pem) + (root_cert.public_bytes(pem) if send_root else b"")
        (folder / f"{name}.pem").write_bytes(chain)
        (folder / f"{name}.key").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return str(folder / f"{name}.pem"), str(folder / f"{name}.key")

    return {
        "root": str(folder / "root.pem"),
        "untrusted_root": {"files": server("untrusted", send_root=True, dns="localhost"), "trusted": False},
        "hostname_mismatch": {"files": server("wrong-host", send_root=False, dns="other.example"), "trusted": True},
        "expired": {"files": server("expired", send_root=False, dns="localhost", valid_from=-10, valid_for=-1), "trusted": True},
    }


@pytest.mark.parametrize("verdict", ["untrusted_root", "hostname_mismatch", "expired"])
def test_a_verdict_on_the_certificate_is_its_finding_and_never_not_observed(verdicts, monkeypatch, verdict):
    """The validating connection fails here too, with a TLS error. That error IS the answer:
    it is about the certificate, so the row carries the finding, as it always did."""
    import types

    setup = verdicts[verdict]
    if setup["trusted"]:
        # The collector adds the machine's CA file to the validating context. Hand it the
        # test root there, so the chain is trusted and the next thing to judge is the leaf.
        monkeypatch.setattr(collectors.ssl, "get_default_verify_paths", lambda: types.SimpleNamespace(cafile=verdicts["root"]))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(*setup["files"])
    engine = RuleEngine()

    async def scan(port: int):
        context = ProbeContext(engine=engine, timeout=5.0, no_pq_probe=True)
        finding = await run_probe(Target(hostname="localhost", port=port, protocol="tls"), context)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.list_validation_failures(finding)
        return finding

    finding = against(server, scan)
    assert finding.validation_failures == [verdict]
    assert verdict in finding.rule_findings
    assert "certificate_validation_not_observed" not in finding.observations
    assert not any(item.startswith("certificate_validation") for item in finding.rule_findings)
    assert "validation not observed" not in finding.authentication_explanation
    assert not any("strict" in item for item in finding.handshake_errors)
    assert f"validation failures ['{verdict}']" in finding.authentication_explanation
