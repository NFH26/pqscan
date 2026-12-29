from pathlib import Path

import pytest

from pqc_scan.verify import (
    CommandResult,
    _normalized_date,
    _normalized_key,
    compare_host,
    independent_scores,
    normalize_group,
    parse_group,
    parse_verify_failures,
    parse_version,
)


def test_verify_parses_openssl_version_and_group():
    output = "Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n"

    assert parse_version(output) == "TLSv1.3"
    assert normalize_group(parse_group(output)) == "x25519mlkem768"


def test_s_client_command_keeps_certificate_output(monkeypatch):
    captured = []

    def fake_run(command, timeout, stdin=b""):
        captured.append(command)
        return CommandResult("", 0, False)

    monkeypatch.setattr("pqc_scan.verify.run_command", fake_run)
    from pqc_scan.verify import s_client

    s_client("example.test", 443, "tls", 1.0)

    assert "-showcerts" in captured[0]
    assert "-brief" not in captured[0]


def test_verify_normalizes_equivalent_key_and_date_formats():
    assert _normalized_key("id-ecPublicKey 256") == _normalized_key("ECDSA 256")
    assert _normalized_date("2026-12-04T23:29:33+00:00") == _normalized_date("Dec 4 23:29:33 2026 GMT")


def test_verify_comparison_reports_deliberately_wrong_scan(monkeypatch):
    pem = "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----"

    def fake_client(host, port, protocol, timeout, extra=()):
        return CommandResult(
            "Protocol version: TLSv1.2\nNegotiated TLS1.3 group: X25519\n"
            + pem
            + "\nVerify return code: 0 (ok)\n",
            0,
            False,
        )

    monkeypatch.setattr("pqc_scan.verify.s_client", fake_client)
    monkeypatch.setattr(
        "pqc_scan.verify.certificate_facts",
        lambda value, timeout: {"sig": "sha256WithRSAEncryption", "key": "rsaEncryption", "bits": "2048", "not_after": "Jan 1 00:00:00 2030 GMT"},
    )
    finding = {
        "target": {"hostname": "example.test", "port": 443},
        "tls_version": "TLSv1.2",
        "negotiated_group": "X25519",
        "certificate_fingerprints": ["leaf"],
        "validation_failures": [],
    }
    certificates = {"leaf": {"sig_algo": "ecdsa-with-SHA256", "pub_key_algo": "EC", "pub_key_size": 256, "not_after": "2030"}}

    result = compare_host({"hostname": "example.test", "port": "443", "protocol": "tls"}, (finding, certificates), 1.0)

    assert result.status == "DIFF"
    assert "leaf_signature" in result.fields


def test_verify_maps_openssl_validation_code():
    assert parse_verify_failures("Verify return code: 10 (certificate has expired)") == {"expired"}


def test_one_sided_connection_is_diff(monkeypatch):
    monkeypatch.setattr("pqc_scan.verify.s_client", lambda *args, **kwargs: CommandResult("", 1, False))
    finding = {"target": {"hostname": "example.test", "port": 443}, "not_testable_reason": None}

    result = compare_host({"hostname": "example.test", "port": "443", "protocol": "tls"}, (finding, {}), 1.0)

    assert result.status == "DIFF"


def test_independent_score_check_uses_profile_weights():
    confidentiality, authentication = independent_scores(
        {
            "group": "X25519MLKEM768",
            "pq_groups": ["X25519MLKEM768"],
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "leaf_signature": "sha256WithRSAEncryption",
            "leaf_hash": "sha256",
            "leaf_key": "rsaEncryption 2048",
            "intermediate_signatures": [],
            "validation_failures": [],
            "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
        },
        {"criticality": "medium", "data_lifetime_years": 0},
    )

    # 20 for a transitional key exchange, 5 for the ISM-1995 note on ML-KEM-768.
    assert confidentiality == 25
    assert authentication == 65


def test_verify_and_the_scanner_agree_on_aes_128():
    # pqc verify re-scores from OpenSSL's facts. If only one side learned that TLS 1.3 writes
    # AES_128, every TLS 1.3 AES-128 host would show as a DIFF.
    from pqc_scan.checks import _scored

    facts = {
        "group": "X25519MLKEM768", "pq_groups": ["X25519MLKEM768"], "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_128_GCM_SHA256", "leaf_signature": "sha256WithRSAEncryption",
        "leaf_hash": "sha256", "leaf_key": "rsaEncryption 2048", "intermediate_signatures": [],
        "validation_failures": [], "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
    }
    confidentiality, _ = independent_scores(facts, {"criticality": "medium", "data_lifetime_years": 0})
    scanner = _scored(negotiated_group="X25519MLKEM768", tls_version="TLSv1.3",
                      cipher_suite="TLS_AES_128_GCM_SHA256", pq_status="supported")
    assert confidentiality == scanner.confidentiality_score == 35


def test_verify_and_the_scanner_agree_on_a_subtotal_of_90_at_low_criticality():
    from pqc_scan.checks import _scored

    facts = {
        "group": "x25519", "pq_groups": ["X25519MLKEM768"], "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_128_GCM_SHA256", "leaf_signature": "sha256WithRSAEncryption",
        "leaf_hash": "sha256", "leaf_key": "rsaEncryption 2048", "intermediate_signatures": [],
        "validation_failures": [], "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
    }
    confidentiality, _ = independent_scores(facts, {"criticality": "low", "data_lifetime_years": 0})
    scanner = _scored(criticality="low", negotiated_group="x25519",
                      tls_version="TLSv1.3", cipher_suite="TLS_AES_128_GCM_SHA256", pq_status="supported")
    assert confidentiality == scanner.confidentiality_score == 63


def test_a_handshake_signature_openssl_is_not_asked_about_is_no_difference(monkeypatch):
    pem = "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----"
    monkeypatch.setattr("pqc_scan.verify.s_client", lambda *_: CommandResult(
        f"Protocol version: TLSv1.2\n{pem}\nVerify return code: 0 (ok)\n", 0, False))
    monkeypatch.setattr("pqc_scan.verify.certificate_facts", lambda *_: {
        "sig": "ED25519", "key": "ED25519", "bits": "256", "not_after": "Jan 1 00:00:00 2030 GMT"})
    monkeypatch.setattr("pqc_scan.verify.certificate_details", lambda *_: {})

    def differs(*failures):
        finding = {"target": {"hostname": "x.example", "port": 443}, "tls_version": "TLSv1.2",
                   "certificate_fingerprints": ["a"], "validation_failures": list(failures)}
        return "validation_failures" in compare_host({"hostname": "x.example"}, (finding, {}), 1.0).fields

    assert not differs("tls_signature_not_accepted")
    assert differs("tls_signature_not_accepted", "expired")


def _compared(monkeypatch, tmp_path, *failures, scheme=None):
    """`pqc verify --scores` of one TLS 1.2 host whose scan has these failures and this signature."""
    import json

    from typer.testing import CliRunner

    from pqc_scan import cli, probes
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.parsers import RuleEngine
    from pqc_scan.scoring import Scorer

    golden = Path(__file__).parent / "golden" / "certs" / "ecdsa-p384-chain.pem"
    end = "-----END CERTIFICATE-----"
    pems = [part.strip() + "\n" + end for part in golden.read_text(encoding="ascii").split(end) if part.strip()]
    engine = RuleEngine("nca_ncs2")
    certificates = {}
    for pem in pems:
        certificate = probes.parse_certificate_pem(pem, engine)
        certificates[certificate.fingerprint_sha256] = certificate
    row = HostFinding(
        target=Target(hostname="x.example", port=443, protocol="tls", criticality="low"), service="tls",
        tls_version="TLSv1.2", cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
        pq_status="not_supported", certificate_fingerprints=list(certificates), validation_failures=list(failures),
        observations={"tls_signature_scheme": scheme} if scheme else {},
    )
    Scorer(engine).calculate_scores(row, certificates, engine)
    (tmp_path / "scan.json").write_text(json.dumps({
        "profile": "nca_ncs2", "findings": [json.loads(row.model_dump_json())],
        "certs": {key: json.loads(value.model_dump_json()) for key, value in certificates.items()},
    }), encoding="utf-8")
    (tmp_path / "hosts.csv").write_text("hostname,port\nx.example,443\n", encoding="utf-8")
    monkeypatch.setattr("pqc_scan.verify.s_client", lambda *_: CommandResult(
        "Protocol version: TLSv1.2\nCipher is ECDHE-ECDSA-AES256-GCM-SHA384\nServer Temp Key: ECDH, secp384r1, 384 bits\n"
        + "\n".join(pems) + "\nVerify return code: 0 (ok)\n", 0, False))
    out = CliRunner().invoke(cli.app, [
        "verify", "--input", str(tmp_path / "hosts.csv"), "--scan", str(tmp_path / "scan.json"), "--scores"])
    return out, row


@pytest.mark.parametrize("scheme, points", [("rsa_pkcs1_sha256", 20), ("ed25519", 0), (None, 20)])
def test_verify_scores_count_a_handshake_signature_that_is_not_accepted(monkeypatch, tmp_path, scheme, points):
    """verify --scores left its points out, and called every such host a difference."""
    clean, before = _compared(monkeypatch, tmp_path)
    assert clean.exit_code == 0, clean.output
    out, row = _compared(monkeypatch, tmp_path, "tls_signature_not_accepted", scheme=scheme)
    assert out.exit_code == 0 and "MATCH" in out.output, out.output
    assert row.authentication_score == before.authentication_score + points * 7 // 10


@pytest.mark.parametrize("scheme", ["rsa_pkcs1_sha256", "ed25519"])
def test_the_points_of_a_signature_share_the_cap_as_in_the_scanner(scheme):
    """Three failures already reach the cap. One the profile gives points of its own is outside it."""
    from pqc_scan.parsers import RuleEngine

    weights = RuleEngine("nca_ncs2").scoring["authentication"]
    facts = {"leaf_signature": "ecdsa-with-SHA384", "leaf_hash": "sha384", "validation_failures": ["expired"] * 3}
    target = {"criticality": "medium"}
    def score(**more):
        return independent_scores({**facts, **more}, target, "nca_ncs2")[1]
    assert weights["validation_failure_cap"] == 60
    assert score(signature_not_accepted=scheme) == score()
    facts["validation_failures"] = []
    assert score(signature_not_accepted=scheme) - score() == (0 if scheme == "ed25519" else 20)
