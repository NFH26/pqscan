"""The self-test's own logic, checked without touching the network."""

import pytest

from pqc_scan.models import HostFinding, Target
from pqc_scan.selftest import FAIL, PASS, UNREACHABLE, check, load_cases


def finding(**kwargs) -> HostFinding:
    base = {"target": Target(hostname="x.example", port=443)}
    base.update(kwargs)
    return HostFinding(**base)


def case(**expect) -> dict:
    return {"name": "case", "host": "x.example", "port": 443, "expect": expect}


def test_a_matching_finding_passes():
    result = check(
        case(service="tls", readiness="hybrid_transitional", measured=True, group_contains="MLKEM"),
        finding(service="tls", pq_readiness="hybrid_transitional",
                negotiated_group="X25519MLKEM768", confidentiality_score=20),
    )
    assert result.status == PASS


def test_an_unreachable_endpoint_is_not_a_failure():
    # Outbound UDP 500 and port 21 are commonly filtered. Calling that a scanner defect
    # would train the operator to ignore the output, which defeats the whole command.
    for reason in ("timeout", "dns_failure", "no_ike_response", "service_unavailable"):
        result = check(case(service="tls", measured=True), finding(not_testable_reason=reason))
        assert result.status == UNREACHABLE, reason


def test_an_unmeasured_endpoint_fails():
    # The failure this tool exists to avoid: going quiet on the hosts that matter most.
    result = check(case(measured=True), finding(service="tls", confidentiality_score=None))
    assert result.status == FAIL
    assert "not measured" in result.detail


def test_wrong_readiness_fails_with_both_values_named():
    result = check(
        case(readiness="hybrid_transitional"),
        finding(service="tls", pq_readiness="classical_only", confidentiality_score=10),
    )
    assert result.status == FAIL
    assert "classical_only" in result.detail and "hybrid_transitional" in result.detail


def test_a_required_finding_that_is_missing_fails():
    result = check(case(findings=["expired"]), finding(service="tls", confidentiality_score=10))
    assert result.status == FAIL
    assert "missing finding" in result.detail


def test_a_forbidden_finding_that_appears_fails():
    result = check(
        case(absent=["strict_verify_error"]),
        finding(service="tls", confidentiality_score=10,
                handshake_errors=[], validation_failures=["strict_verify_error:boom"]),
    )
    assert result.status == FAIL
    assert "unexpected finding" in result.detail


def test_band_bounds_are_enforced_in_both_directions():
    assert check(case(max_band=0), finding(service="tls", confidentiality_score=100, readiness_band=2)).status == FAIL
    assert check(case(min_band=3), finding(service="tls", confidentiality_score=10, readiness_band=1)).status == FAIL
    assert check(case(min_band=3), finding(service="tls", confidentiality_score=10, readiness_band=3)).status == PASS


def test_a_missing_band_does_not_silently_satisfy_a_bound():
    # pqcmm_level of None must not compare as "within range".
    assert check(case(max_band=0), finding(service="tls", confidentiality_score=100, readiness_band=None)).status == FAIL


def test_every_protocol_the_scanner_supports_has_a_case():

    services = {(c.get("expect") or {}).get("service") for c in load_cases()}
    # ikev2 is an alias for the ipsec probe, so the service names are what must be covered.
    assert {"tls", "ssh", "ipsec", "domain"} <= services


def test_shipped_cases_are_well_formed():
    for entry in load_cases():
        assert entry.get("name") and entry.get("host") is not None
        assert isinstance(entry.get("expect"), dict) and entry["expect"], entry["name"]


# --------------------------------------------------------------------------------------
# Each profile brings its own expectations, on the same hosts
# --------------------------------------------------------------------------------------

@pytest.fixture
def rules_copy(tmp_path, monkeypatch):
    import shutil

    from pqc_scan import profile

    target = tmp_path / "rules"
    shutil.copytree(profile.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(profile, "RULES_DIR", target)
    profile.common.cache_clear()
    yield target
    profile.common.cache_clear()


def _second_profile(rules_copy, selftest_text: str | None) -> None:
    """A profile `second` beside the ISM, with its own self-test file or none."""
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    text = text.replace('name: "asd_ism"', 'name: "second"').replace('aliases: ["ism", "asd"]', "aliases: []")
    if selftest_text is None:
        text = text.replace('    selftest: "selftest.yaml"\n', "")
    else:
        text = text.replace('selftest: "selftest.yaml"', 'selftest: "second.selftest.yaml"')
        (rules_copy / "second.selftest.yaml").write_text(selftest_text, encoding="utf-8")
    (rules_copy / "second.yaml").write_text(text, encoding="utf-8")


_ONE_CASE = """version: 1
cases:
  - name: "TLS hybrid"
    host: "{host}"
    port: 443
    protocol: "tls"
    level: "{level}"
    expect:
      service: "tls"
      readiness: "{readiness}"
"""


def test_the_ism_cases_are_the_file_the_ism_names():
    cases = load_cases("asd_ism")
    assert len(cases) == 23
    assert load_cases() == cases
    # A case that leaves the protocol to the scanner gives none; it is never a YAML null.
    assert sum("protocol" not in case for case in cases) == 2


def test_a_profile_reads_its_own_cases_and_another_profile_is_untouched(rules_copy):
    _second_profile(rules_copy, _ONE_CASE.format(host="cloudflare.com", level="TS", readiness="hybrid_transitional"))
    assert [case["name"] for case in load_cases("second")] == ["TLS hybrid"]
    assert len(load_cases("asd_ism")) == 23


def test_a_profile_that_names_no_file_has_no_live_cases(rules_copy):
    from pqc_scan import checks

    _second_profile(rules_copy, None)
    assert load_cases("second") == []
    result = checks.check_selftest_cases("second")
    assert result.ok and result.detail == "the profile names no live cases"


@pytest.mark.parametrize(("host", "level", "readiness", "expected"), [
    ("scanme.example.org", "TS", "hybrid_transitional", "scanme.example.org:443 is not in selftest.yaml"),
    ("cloudflare.com", "TS", "pq_compliant", "readiness 'pq_compliant' is not a state of this profile"),
    ("cloudflare.com", "advanced", "hybrid_transitional", "level 'advanced' is not a level of this profile"),
])
def test_the_offline_check_catches_a_case_that_could_never_be_right(rules_copy, host, level, readiness, expected):
    from pqc_scan import checks

    _second_profile(rules_copy, _ONE_CASE.format(host=host, level=level, readiness=readiness))
    result = checks.check_selftest_cases("second")
    assert not result.ok and expected in result.detail


def test_a_case_outside_the_shared_host_list_is_never_scanned(rules_copy, monkeypatch):
    """rules/selftest.yaml is the full list of hosts PQScan contacts on its own. A new
    profile may ask new questions of those hosts. It may not add one."""
    import asyncio

    from pqc_scan import profile, selftest
    from pqc_scan.parsers import RuleEngine

    _second_profile(rules_copy, _ONE_CASE.format(host="scanme.example.org", level="TS", readiness="hybrid_transitional"))
    probed = []

    async def probe(target, context):
        probed.append(target.hostname)
        raise AssertionError("nothing may be sent")

    monkeypatch.setattr(selftest, "run_probe", probe)
    with pytest.raises(profile.ProfileError, match=r"not in selftest\.yaml: scanme\.example\.org:443"):
        asyncio.run(selftest.run_cases_with_findings(load_cases("second"), engine=RuleEngine("second")))
    assert probed == []


def test_a_case_is_judged_under_its_profile_and_at_its_level(rules_copy, monkeypatch):
    import asyncio

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine

    _second_profile(rules_copy, _ONE_CASE.format(host="cloudflare.com", level="TS", readiness="hybrid_transitional"))
    seen = {}

    async def probe(target, context):
        seen["level"], seen["profile"] = target.classification, context.engine.profile_name
        return HostFinding(
            target=target, service="tls", tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group="X25519MLKEM768", pq_status="supported",
        )

    monkeypatch.setattr(selftest, "run_probe", probe)
    results, findings, _ = asyncio.run(
        selftest.run_cases_with_findings(load_cases("second"), engine=RuleEngine("second"))
    )
    assert seen == {"level": "TS", "profile": "second"}
    assert [item.status for item in results] == [PASS]
    assert findings[0].target.classification == "TS"


def test_a_null_where_a_name_belongs_is_refused_in_a_self_test_file_too(rules_copy):
    from pqc_scan import profile

    path = rules_copy / "selftest.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count('    protocol: "ssh"\n') >= 1
    path.write_text(text.replace('    protocol: "ssh"\n', "    protocol: null\n", 1), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match="expected a string, found a null"):
        load_cases("asd_ism")


# --------------------------------------------------------------------------------------
# A connection the far end cut is not a wrong answer
# --------------------------------------------------------------------------------------

def test_a_connection_reset_is_unreachable_not_a_failure():
    """3des.badssl.com reset one run in three during the baseline. The self-test called that
    a failed check, which says the scanner is wrong when the server was only busy."""
    result = check(
        case(service="tls", readiness="classical_only", measured=True, max_band=0),
        finding(service="tls", pq_readiness="unknown", not_testable_reason="connection_reset",
                handshake_errors=["ConnectionResetError: TLS connection failed"]),
    )
    assert result.status == UNREACHABLE
    assert "connection_reset" in result.detail


@pytest.mark.parametrize(("errors", "reason"), [
    (["ConnectionResetError: TLS connection failed"], "connection_reset"),
    (["ConnectionResetError: [Errno 104] Connection reset by peer"], "connection_reset"),
    # An earlier, more specific reason is kept.
    (["timed out after 10.0s during TCP connect", "ConnectionResetError: x"], "tcp_connect_timeout"),
    (["gaierror: [Errno -2] Name or service not known"], "dns_failure"),
    # A refusal the server explained is a measurement of that server, not a network reason.
    (["SSLError: [SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] handshake failure"], None),
    (["native_group_probe:connection:[Errno 104] Connection reset by peer"], None),
    ([], None),
])
def test_the_reason_a_tls_endpoint_could_not_be_tested(errors, reason):
    from pqc_scan.probes import _not_testable

    assert _not_testable(errors, no_pq_probe=False) == reason


def test_a_reset_endpoint_that_was_expected_to_be_measured_still_fails_without_the_reason():
    """Only the named reason excuses a case. An endpoint that simply has no score fails."""
    result = check(case(measured=True), finding(service="tls", confidentiality_score=None))
    assert result.status == FAIL
