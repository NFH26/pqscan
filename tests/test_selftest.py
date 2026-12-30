"""The self-test's own logic, checked without touching the network."""

import pytest

from pqc_scan.models import HostFinding, Target
from pqc_scan.selftest import FAIL, PASS, UNREACHABLE, check, load_cases


def finding(**kwargs) -> HostFinding:
    base = {"target": Target(hostname="x.example", port=443)}
    base.update(kwargs)
    return HostFinding(**base)


def _on_a_public_site(entry: dict) -> dict:
    """A case the self-test answers itself, as it is judged where a network is in between."""
    return {key: value for key, value in entry.items() if key != "local"} | {"host": "cloudflare.com", "port": 443}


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
    assert len(cases) == 26
    assert load_cases() == cases
    # A case that leaves the protocol to the scanner gives none; it is never a YAML null.
    assert sum("protocol" not in case for case in cases) == 2


def test_a_profile_reads_its_own_cases_and_another_profile_is_untouched(rules_copy):
    _second_profile(rules_copy, _ONE_CASE.format(host="cloudflare.com", level="TS", readiness="hybrid_transitional"))
    assert [case["name"] for case in load_cases("second")] == ["TLS hybrid"]
    assert len(load_cases("asd_ism")) == 26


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
    (["ConnectionAbortedError: [WinError 10053] An established connection was aborted"], "connection_reset"),
    (["timed out after 10.0s during TCP connect", "ConnectionAbortedError: x"], "tcp_connect_timeout"),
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


NOT_VALIDATED = {"certificate_validation_not_observed": "failed"}


def test_a_case_about_validation_is_not_reached_when_nobody_validated_the_certificate():
    from pqc_scan.selftest import UNREACHABLE

    row = {"service": "tls", "confidentiality_score": 10, "observations": dict(NOT_VALIDATED)}
    # A finding the case expects is missing: not the scanner's fault.
    missing = check(case(findings=["hostname_mismatch"]), finding(**row))
    # A finding the case forbids is absent: not a pass either.
    clean = check(case(absent=["expired", "self_signed"]), finding(**row))
    for result in (missing, clean):
        assert result.status == UNREACHABLE
        assert result.detail == "not reachable from here (certificate validation not observed)"
        assert result.try_again
    # With the certificate validated the same two cases are judged as always.
    judged = {"service": "tls", "confidentiality_score": 10}
    assert check(case(findings=["hostname_mismatch"]), finding(**judged)).status == FAIL
    assert check(case(absent=["expired", "self_signed"]), finding(**judged)).status == PASS


def test_a_case_whose_certificate_was_not_validated_is_tried_once_more(monkeypatch):
    import asyncio

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine
    from pqc_scan.selftest import UNREACHABLE

    async def no_sleep(seconds):
        return None

    def rows(*observations):
        seen = iter(observations)

        async def probe(target, context):
            return HostFinding(
                target=target, service="tls", tls_version="TLSv1.3", negotiated_group="x25519",
                cipher_suite="TLS_AES_256_GCM_SHA384", pq_status="not_supported",
                validation_failures=["hostname_mismatch"], observations=dict(next(seen)),
            )
        return probe

    one_case = [_on_a_public_site(c) for c in selftest.load_cases("asd_ism") if c["name"] == "Hostname mismatch is detected"]
    assert len(one_case) == 1
    monkeypatch.setattr(selftest.asyncio, "sleep", no_sleep)

    # The first try was not validated and the second was: the case is judged on the second.
    monkeypatch.setattr(selftest, "run_probe", rows(NOT_VALIDATED, {}))
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(one_case, engine=RuleEngine("asd_ism")))
    assert results[0].status == PASS and "passed on retry" in results[0].detail

    # Not validated both times: not reached, and never wrong.
    monkeypatch.setattr(selftest, "run_probe", rows(NOT_VALIDATED, NOT_VALIDATED))
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(one_case, engine=RuleEngine("asd_ism")))
    assert results[0].status == UNREACHABLE
    assert results[0].detail == "not reachable from here (certificate validation not observed)"


def test_a_case_about_the_first_connection_is_still_judged_when_validation_was_not_observed():
    from pqc_scan.selftest import UNREACHABLE

    row = {
        "service": "tls", "pq_readiness": "hybrid_transitional", "negotiated_group": "X25519MLKEM768",
        "confidentiality_score": 20, "readiness_band": 4, "observations": dict(NOT_VALIDATED),
    }
    first_connection = {"service": "tls", "readiness": "hybrid_transitional", "measured": True,
                        "group_contains": "MLKEM", "min_band": 3}
    # Key exchange, readiness and band come from the connection that answered: judged, right.
    assert check(case(**first_connection), finding(**row)).status == PASS
    # And judged wrong when they are wrong: the missing validation excuses nothing here.
    wrong = check(case(**{**first_connection, "readiness": "pure_pq_approved"}), finding(**row))
    assert wrong.status == FAIL and not wrong.try_again
    # A finding that is not about validation is judged too.
    assert check(case(findings=["tls_version_not_approved"]), finding(**row)).status == FAIL
    assert check(case(absent=["obsolete", "weak_dh_parameters"]), finding(**row)).status == PASS
    # A case that asks both is about validation: not reached.
    both = check(case(**first_connection, absent=["expired"]), finding(**row))
    assert both.status == UNREACHABLE


def test_the_cases_that_depend_on_validation_are_the_ones_that_name_a_validation_finding():
    from pqc_scan.collectors import VALIDATION_FINDINGS
    from pqc_scan.selftest import _depends_on_validation, load_cases

    for name in (*VALIDATION_FINDINGS, "strict_verify_error"):
        assert _depends_on_validation({"findings": [name]}) and _depends_on_validation({"absent": [name]})
    assert not _depends_on_validation({"service": "tls", "measured": True, "min_band": 3, "group_contains": "MLKEM"})
    assert not _depends_on_validation({"findings": ["tls_version_not_approved", "no_forward_secrecy"], "absent": ["obsolete"]})
    # In the shipped ISM cases: the certificate cases depend on it, the key exchange cases do not.
    by_name = {item["name"]: item.get("expect", {}) for item in load_cases("asd_ism")}
    assert _depends_on_validation(by_name["Hostname mismatch is detected"])
    assert _depends_on_validation(by_name["Expired certificate is detected"])
    assert not _depends_on_validation(by_name["TLS hybrid post-quantum"])
    assert not _depends_on_validation(by_name["TLS capability exceeds negotiation"])


# --------------------------------------------------------------------------------------
# The probe that reads the key exchange got no answer
# --------------------------------------------------------------------------------------

KEY_EXCHANGE_UNSEEN = {"key_exchange_not_observed": "timed_out"}
# The row CI saw for self-signed.badssl.com on 0.7.1: the handshake answered, the
# certificate verdict was read, and the group probe timed out.
UNSEEN_ROW = {
    "service": "tls", "tls_version": "TLSv1.2", "negotiated_group": "unknown", "pq_readiness": "unknown",
    "confidentiality_score": None, "readiness_band": None, "observations": dict(KEY_EXCHANGE_UNSEEN),
}


def test_the_self_signed_case_of_ci_on_0_7_1_is_not_reached_and_not_wrong():
    the_case = next(c for c in load_cases("asd_ism") if c["name"] == "Self-signed certificate is detected")
    result = check(the_case, finding(**UNSEEN_ROW, validation_failures=["self_signed"]))
    assert result.status == UNREACHABLE and result.try_again
    assert result.detail == "not reachable from here (key exchange not observed)"
    # Without the reason it is wrong, as it was.
    plain = {key: value for key, value in UNSEEN_ROW.items() if key != "observations"}
    assert check(the_case, finding(**plain, validation_failures=["self_signed"])).status == FAIL


def test_a_certificate_verdict_on_that_row_is_still_judged():
    # The verdict does not come from the key exchange. A wrong one is still wrong.
    missing = check(case(measured=True, findings=["self_signed"]), finding(**UNSEEN_ROW))
    assert missing.status == FAIL and missing.detail == "missing finding 'self_signed'"
    extra = check(case(measured=True, absent=["expired"]), finding(**UNSEEN_ROW, validation_failures=["expired"]))
    assert extra.status == FAIL and extra.detail == "unexpected finding 'expired'"
    # A case about the verdict alone is judged as always, and passes.
    assert check(case(findings=["self_signed"]), finding(**UNSEEN_ROW, validation_failures=["self_signed"])).status == PASS


@pytest.mark.parametrize("expect", [
    {"measured": True}, {"readiness": "classical_only"}, {"group_contains": "secp"},
    {"min_band": 2}, {"max_band": 1}, {"min_confidentiality": 50},
    {"findings": ["key_exchange_not_approved"]}, {"absent": ["key_exchange_transitional"]},
    {"findings": ["capability_exceeds_default_negotiation"]}, {"absent": ["weak_dh_parameters"]},
])
def test_what_the_group_decides_is_not_reached_on_that_row(expect):
    result = check(case(**expect), finding(**UNSEEN_ROW))
    assert result.status == UNREACHABLE and result.try_again
    assert result.detail == "not reachable from here (key exchange not observed)"


def test_a_wrong_tls_version_finding_on_that_row_is_still_wrong():
    """The handshake read the version. Only what the group decides is excused."""
    # The row is TLS 1.2 and carries no version finding: a case that expects one fails.
    missing = check(case(measured=True, findings=["tls_version_not_approved"]), finding(**UNSEEN_ROW))
    assert missing.status == FAIL and missing.detail == "missing finding 'tls_version_not_approved'"
    # And the other way: the row carries it and the case says it must not.
    present = finding(**UNSEEN_ROW, rule_findings=["tls_version_not_approved (ISM-1139)"])
    unexpected = check(case(measured=True, absent=["tls_version_not_approved"]), present)
    assert unexpected.status == FAIL and unexpected.detail == "unexpected finding 'tls_version_not_approved'"
    # Right, it passes that part, and the band and score it also expects are not reached.
    right = check(case(measured=True, max_band=1, findings=["tls_version_not_approved"]), present)
    assert right.status == UNREACHABLE


@pytest.mark.parametrize(("expect", "on_the_row"), [
    ({"findings": ["no_forward_secrecy"]}, []),
    ({"findings": ["cipher_not_aes_gcm"]}, []),
    ({"service": "ssh"}, []),
    ({"absent": ["symmetric_not_approved"]}, ["symmetric_not_approved"]),
])
def test_what_the_handshake_read_is_judged_on_that_row(expect, on_the_row):
    result = check(case(**expect), finding(**UNSEEN_ROW, rule_findings=on_the_row))
    assert result.status == FAIL


def test_the_list_of_what_is_excused_is_read_from_common_yaml(rules_copy):
    text = (rules_copy / "common.yaml").read_text(encoding="utf-8")
    narrower = text.replace(
        '    findings: ["key_exchange_*", "weak_dh_parameters", "capability_exceeds_default_negotiation"]\n',
        '    findings: ["key_exchange_*"]\n',
    )
    assert narrower != text
    (rules_copy / "common.yaml").write_text(narrower, encoding="utf-8")
    from pqc_scan import profile

    profile.common.cache_clear()
    # weak_dh_parameters is no longer excused, so a missing one is judged, and wrong.
    assert check(case(findings=["weak_dh_parameters"]), finding(**UNSEEN_ROW)).status == FAIL
    assert check(case(findings=["key_exchange_not_approved"]), finding(**UNSEEN_ROW)).status == UNREACHABLE


def test_an_expectation_common_yaml_names_that_no_case_can_have_stops_the_run(rules_copy):
    from pqc_scan import profile

    text = (rules_copy / "common.yaml").read_text(encoding="utf-8")
    (rules_copy / "common.yaml").write_text(text.replace('"min_band", "max_band"', '"min_band", "max_bnad"'), encoding="utf-8")
    profile.common.cache_clear()
    with pytest.raises(profile.ProfileError, match="max_bnad is not an expectation a self-test case can have"):
        check(case(max_band=1), finding(**UNSEEN_ROW))


def test_a_row_with_the_key_exchange_read_is_judged_as_always():
    row = {**UNSEEN_ROW, "observations": {}}
    assert check(case(measured=True), finding(**row)).status == FAIL
    assert check(case(readiness="classical_only"), finding(**row)).status == FAIL


def test_a_case_whose_key_exchange_was_not_heard_is_tried_once_more(monkeypatch):
    import asyncio

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine

    async def no_sleep(seconds):
        return None

    def rows(*heard):
        seen = iter(heard)

        async def probe(target, context):
            group = next(seen)
            return HostFinding(
                target=target, service="tls", tls_version="TLSv1.2", negotiated_group=group or "unknown",
                cipher_suite="ECDHE-RSA-AES128-GCM-SHA256", pq_status="not_supported",
                validation_failures=["self_signed"],
                observations={} if group else dict(KEY_EXCHANGE_UNSEEN),
            )
        return probe

    one_case = [_on_a_public_site(c) for c in selftest.load_cases("asd_ism") if c["name"] == "Self-signed certificate is detected"]
    monkeypatch.setattr(selftest.asyncio, "sleep", no_sleep)

    # Not heard, then heard: judged on the second try.
    monkeypatch.setattr(selftest, "run_probe", rows(None, "secp256r1"))
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(one_case, engine=RuleEngine("asd_ism")))
    assert results[0].status == PASS and "passed on retry" in results[0].detail

    # Not heard both times: not reached, and never wrong.
    monkeypatch.setattr(selftest, "run_probe", rows(None, None))
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(one_case, engine=RuleEngine("asd_ism")))
    assert results[0].status == UNREACHABLE
    assert results[0].detail == "not reachable from here (key exchange not observed)"


# --------------------------------------------------------------------------------------
# A case that needs records the resolver does not return (0.8.0)
# --------------------------------------------------------------------------------------

def _dnssec_case(name="Unsigned zone", host="ato.gov.au"):
    return {"name": name, "host": host, "port": 0, "protocol": "domain", "needs": ["dnssec_records"],
            "expect": {"service": "domain", "findings": ["dnssec_not_signed"]}}


def _run(monkeypatch, cases, resolver_says, resolver=None):
    """Run cases with the resolver check answering `resolver_says`, and count the probes."""
    import asyncio

    from pqc_scan import domain_probe, selftest
    from pqc_scan.parsers import RuleEngine

    asked, probed = [], []

    async def check(name, server, timeout):
        asked.append((name, server))
        return resolver_says

    async def probe(target, context):
        probed.append(target.hostname)
        return HostFinding(target=target, service="domain", pq_readiness="not_applicable",
                           rule_findings=["dnssec_not_signed (ISM-2231)"], validation_failures=["dnssec_not_signed (ISM-2231)"])

    async def no_sleep(seconds):
        return None

    monkeypatch.setattr(domain_probe, "resolver_check", check)
    monkeypatch.setattr(selftest, "run_probe", probe)
    monkeypatch.setattr(selftest.asyncio, "sleep", no_sleep)
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(cases, engine=RuleEngine("asd_ism"), resolver=resolver))
    return results, asked, probed


def test_a_case_the_resolver_cannot_serve_is_left_out_and_not_run(monkeypatch):
    from pqc_scan.selftest import LEFT_OUT, left_out_line

    results, asked, probed = _run(monkeypatch, [_dnssec_case()], False, resolver="192.0.2.53")
    assert [(r.status, r.detail) for r in results] == [
        (LEFT_OUT, "resolver doesn't return DNSSEC records; DNSSEC cases left out (resolver 192.0.2.53)")
    ]
    assert probed == []
    assert asked == [("dnssec_records", "192.0.2.53")]
    assert left_out_line(results) == (
        "1 case(s) not run. resolver doesn't return DNSSEC records; DNSSEC cases left out (resolver "
        "192.0.2.53). They count neither as reached nor as unreachable; --resolver IP asks another resolver."
    )


def test_a_resolver_that_does_not_answer_makes_the_case_unreachable(monkeypatch):
    results, _, probed = _run(monkeypatch, [_dnssec_case()], None, resolver="192.0.2.53")
    assert [(r.status, r.detail) for r in results] == [
        (UNREACHABLE, "not reachable from here (resolver 192.0.2.53 did not answer)")
    ]
    assert probed == []


def test_a_resolver_that_returns_the_records_runs_the_case(monkeypatch):
    results, asked, probed = _run(monkeypatch, [_dnssec_case(), _dnssec_case("Second", "crypto.cloudflare.com")], True)
    assert [r.status for r in results] == [PASS, PASS]
    assert sorted(probed) == ["ato.gov.au", "crypto.cloudflare.com"]
    assert len(asked) == 1          # asked once, before the cases


def test_a_case_with_no_needs_does_not_ask_the_resolver(monkeypatch):
    plain = {**_dnssec_case(), "needs": []}
    results, asked, _ = _run(monkeypatch, [plain], False)
    assert results[0].status == PASS and asked == []


def test_the_offline_check_refuses_a_need_nobody_checks(rules_copy):
    from pqc_scan.checks import check_selftest_cases

    path = rules_copy / "selftest.yaml"
    text = path.read_text(encoding="utf-8")
    old = '    needs: ["dnssec_records"]\n'
    assert text.count(old) == 2
    path.write_text(text.replace(old, '    needs: ["dnssec_record"]\n', 1), encoding="utf-8")
    result = check_selftest_cases("asd_ism")
    assert not result.ok and "'dnssec_record', which is not in common.yaml resolver_checks" in result.detail


@pytest.mark.parametrize(("profile", "host", "finding", "read"), [
    ("asd_ism", "ato.gov.au", "dnssec_not_signed (ISM-2231)", "dnssec_ds_digests"),
    ("nca_ncs2", "ato.gov.au", "dnssec_not_signed (NCS2-4-4, informational)", "dnssec_algorithms"),
])
def test_each_profile_has_an_unsigned_and_a_signed_zone_case_that_need_the_records(profile, host, finding, read):
    cases = [c for c in load_cases(profile) if "dnssec_records" in (c.get("needs") or [])]
    assert [(c["host"], c["port"], c["needs"]) for c in cases] == [
        (host, 0, ["dnssec_records"]), ("one.one.one.one", 0, ["dnssec_records"])
    ]
    unsigned, signed = cases
    assert unsigned["expect"]["findings"] == [finding]
    assert signed["expect"]["observed"] == [read] and "dnssec_not_linked" in signed["expect"]["absent"]


def test_an_observation_that_must_be_read_fails_the_case_when_empty():
    case_ = {"name": "case", "host": "x.example", "port": 0, "expect": {"observed": ["dnssec_algorithms"]}}
    assert check(case_, finding(service="domain", observations={"dnssec_algorithms": ["ED448"]})).status == PASS
    for empty in ({}, {"dnssec_algorithms": []}):
        result = check(case_, finding(service="domain", observations=empty))
        assert result.status == FAIL and result.detail == "dnssec_algorithms not observed"



def test_with_no_resolver_at_all_a_case_that_needs_one_is_unreachable_and_says_why(monkeypatch):
    import asyncio

    from pqc_scan import dns_client, selftest
    from pqc_scan.parsers import RuleEngine

    probed = []

    async def probe(target, context):
        probed.append(target.hostname)
        raise AssertionError("not probed")

    monkeypatch.setattr(dns_client, "system_resolver", lambda: None)
    monkeypatch.setattr(selftest, "run_probe", probe)
    results, _, _ = asyncio.run(selftest.run_cases_with_findings([_dnssec_case()], engine=RuleEngine("asd_ism")))
    assert [(r.status, r.detail) for r in results] == [
        (UNREACHABLE, "not reachable from here (no system resolver found; use --resolver)")
    ]
    assert probed == []


def test_a_domain_row_with_no_resolver_is_not_reached_not_wrong():
    row = finding(service="domain", not_testable_reason="no_resolver")
    result = check({"name": "case", "host": "x.example", "port": 0, "expect": {"service": "domain"}}, row)
    assert result.status == UNREACHABLE and "no_resolver" in result.detail


# --------------------------------------------------------------------------------------
# One more try for a case that was not reached (0.11.0)
# --------------------------------------------------------------------------------------

def _ssh_case(profile="asd_ism"):
    return next(c for c in load_cases(profile) if c["host"] == "ssh.github.com")


RIGHT = {"service": "ssh", "pq_readiness": "hybrid_transitional", "confidentiality_score": 10}
SILENT = {"service": "tls", "not_testable_reason": "protocol_undetermined"}
WRONG = {"service": "tls", "pq_readiness": "classical_only", "confidentiality_score": 10}


class NoScores:
    def __init__(self, engine): pass
    def calculate_scores(self, *_): pass
    def assign_readiness_band(self, _): pass
    def list_validation_failures(self, _): pass


def _tries(monkeypatch, *rows, cases=1, timeout=10.0, hang=False, case=None):
    """Run the ssh.github.com case, or `case`, each try answered by the next of `rows`. The results,
    the findings reported, and how many tries there were."""
    import asyncio

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine

    tries = []

    async def probe(target, context):
        tries.append(context.timeout)
        if hang and len(tries) > cases:
            await asyncio.get_running_loop().create_future()
        return HostFinding(target=target, **rows[min(len(tries), len(rows)) - 1])

    real = asyncio.sleep
    monkeypatch.setattr(selftest, "run_probe", probe)
    monkeypatch.setattr(selftest, "Scorer", NoScores)
    # A hang is timed, so it keeps a pause longer than a tick of the Windows clock (16 ms). With none, what
    # was left of the last tick started every try that remained.
    monkeypatch.setattr(selftest.asyncio, "sleep", lambda _: real(0.05 if hang else 0))
    results, found, _ = asyncio.run(selftest.run_cases_with_findings(
        [case or _ssh_case()] * cases, timeout=timeout, engine=RuleEngine("asd_ism")))
    return results, found, tries


def test_a_case_not_reached_is_tried_once_more_and_passes(monkeypatch):
    [result], _, tries = _tries(monkeypatch, SILENT, RIGHT)
    assert result.status == PASS and "passed on retry" in result.detail and tries == [10.0, 25.0]


def test_a_case_not_reached_twice_is_unreachable_and_not_tried_again(monkeypatch):
    [result], _, tries = _tries(monkeypatch, SILENT)
    assert result.status == UNREACHABLE and len(tries) == 2


def test_a_wrong_answer_on_the_second_try_is_wrong(monkeypatch):
    [result], [row], tries = _tries(monkeypatch, SILENT, WRONG)
    assert result.status == FAIL and len(tries) == 2 and row.pq_readiness == "classical_only"


@pytest.mark.parametrize("next_answer", [RIGHT, SILENT], ids=["right", "silent"])
def test_a_wrong_answer_is_final(monkeypatch, next_answer):
    """A second try that was right made it a pass, and one not reached made it an allowed one."""
    [result], _, tries = _tries(monkeypatch, WRONG, next_answer)
    assert result.status == FAIL and len(tries) == 1


def test_a_second_try_that_hangs_is_cut_and_the_first_result_stands(monkeypatch):
    import time

    started = time.perf_counter()
    results, [row], tries = _tries(monkeypatch, SILENT, cases=8, timeout=0.1, hang=True)
    assert time.perf_counter() - started < 5
    assert [r.status for r in results] == [UNREACHABLE] * 8
    # 4 timeouts for a case and 12 for the run, so three or four of the eight were started.
    ran = len(tries) - 8
    assert 3 <= ran <= 4
    # A try that ran and was cut is not called one there was no time for.
    said = [r.detail.removeprefix("not reachable from here (protocol_undetermined); ") for r in results]
    assert said == ["the second try ran out of time"] * ran + ["no time left for a second try"] * (8 - ran)
    assert row.not_testable_reason == "protocol_undetermined"


def test_a_resolver_that_did_not_answer_is_asked_once_more_for_every_case(monkeypatch):
    import asyncio

    from pqc_scan import domain_probe, selftest
    from pqc_scan.parsers import RuleEngine

    answers, probed = [None, True], []

    async def ask(name, server, timeout):
        return answers.pop(0)

    async def probe(target, context):
        probed.append(target.hostname)
        return HostFinding(target=target, service="domain", rule_findings=["dnssec_not_signed (ISM-2231)"])

    real = asyncio.sleep
    monkeypatch.setattr(domain_probe, "resolver_check", ask)
    monkeypatch.setattr(selftest, "run_probe", probe)
    monkeypatch.setattr(selftest.asyncio, "sleep", lambda _: real(0))
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(
        [_dnssec_case(), _dnssec_case("Second")], engine=RuleEngine("asd_ism"), resolver="192.0.2.53"))
    assert [r.status for r in results] == [PASS, PASS] and answers == [] and len(probed) == 2


def test_the_command_names_each_case_not_reached(monkeypatch):
    from typer.testing import CliRunner

    from pqc_scan import cli
    from pqc_scan.selftest import CaseResult

    async def run(cases, **kwargs):
        return [CaseResult("SSH on a TLS port is detected, not failed", "ssh.github.com:443", UNREACHABLE,
                           "not reachable from here (protocol_undetermined)"),
                CaseResult("Reached", "github.com:22", PASS)], [], {}

    monkeypatch.setattr(cli, "run_cases_with_findings", run)
    out = CliRunner().invoke(cli.app, ["selftest", "--report", ""])
    assert ("SSH on a TLS port is detected, not failed (ssh.github.com:443): not reachable from here "
            "(protocol_undetermined)") in out.output, out.output
    assert "Reached (github.com:22)" not in out.output and out.exit_code == 0


# A connection that was refused or cut before anything was read (0.11.0 review).
REFUSED = {
    **{reason: {"service": "ssh", "not_testable_reason": reason}
       for reason in ("connection_failed", "unparsable_response", "truncated_response")},
    "tls, no reason": {"service": "tls", "handshake_errors": ["ConnectionRefusedError: [Errno 61] refused"]},
}


@pytest.mark.parametrize("row", REFUSED.values(), ids=REFUSED)
def test_a_connection_refused_once_is_tried_once_more(monkeypatch, row):
    [result], _, tries = _tries(monkeypatch, row, RIGHT)
    assert result.status == PASS and "passed on retry" in result.detail and len(tries) == 2


@pytest.mark.parametrize("row", REFUSED.values(), ids=REFUSED)
def test_a_connection_refused_twice_is_a_fail_and_not_tried_again(monkeypatch, row):
    [result], _, tries = _tries(monkeypatch, row)
    assert result.status == FAIL and len(tries) == 2


@pytest.mark.parametrize("row", REFUSED.values(), ids=REFUSED)
def test_a_wrong_answer_after_a_refused_connection_is_wrong(monkeypatch, row):
    [result], [found], tries = _tries(monkeypatch, row, WRONG)
    assert result.status == FAIL and len(tries) == 2 and found.pq_readiness == "classical_only"


@pytest.mark.parametrize("rows", [(SILENT, REFUSED["connection_failed"]), (REFUSED["connection_failed"], SILENT)])
def test_a_fail_with_nothing_read_takes_two_refused_connections(monkeypatch, rows):
    """One refused and one not reached: nothing was read, and nothing was refused twice."""
    [result], _, tries = _tries(monkeypatch, *rows)
    assert result.status == UNREACHABLE and "protocol_undetermined" in result.detail and len(tries) == 2


@pytest.mark.parametrize("read", [
    {"validation_failures": ["ssh_version_not_approved"]},
    {"service": "tls", "not_testable_reason": None, "tls_version": "TLSv1.2"},
    {"service": "tls", "not_testable_reason": None, "max_supported_tls": "TLSv1"},
    {"service": "tls", "not_testable_reason": None, "cipher_suite": "RC4-SHA"},
    {"service": "tls", "not_testable_reason": None, "certificate_fingerprints": ["ab"]},
    {"service": "tls", "not_testable_reason": None, "validation_failures": ["no_tls_offered"]},
    {"service": "domain", "not_testable_reason": None},
], ids=lambda read: next(reversed(read)))
def test_a_row_with_something_read_is_final(monkeypatch, read):
    [result], _, tries = _tries(monkeypatch, {**REFUSED["truncated_response"], **read}, RIGHT)
    assert result.status == FAIL and len(tries) == 1


def test_the_cases_that_would_fail_are_tried_before_those_not_reached(monkeypatch):
    """A network that drops everything else in silence must not use up the time for the one case
    whose second try decides between a fail and a pass."""
    import asyncio

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine

    order = []

    async def probe(target, context):
        order.append(target.system_name)
        if target.system_name == "refused":
            return HostFinding(target=target, **(RIGHT if order.count("refused") == 2 else REFUSED["connection_failed"]))
        if order.count(target.system_name) == 2:
            await asyncio.get_running_loop().create_future()
        return HostFinding(target=target, **SILENT)

    real = asyncio.sleep
    monkeypatch.setattr(selftest, "run_probe", probe)
    monkeypatch.setattr(selftest, "Scorer", NoScores)
    monkeypatch.setattr(selftest.asyncio, "sleep", lambda _: real(0))
    cases = [{**_ssh_case(), "name": name} for name in ("a", "b", "c", "d", "refused")]
    results, _, _ = asyncio.run(selftest.run_cases_with_findings(cases, timeout=0.05, engine=RuleEngine("asd_ism")))
    assert order[5] == "refused" and (results[4].name, results[4].status) == ("refused", PASS)
    assert [r.status for r in results[:4]] == [UNREACHABLE] * 4


@pytest.mark.parametrize("row", [SILENT, REFUSED["tls, no reason"]], ids=["silent", "refused"])
def test_a_local_server_that_gave_no_answer_is_a_fail_and_not_tried_again(monkeypatch, row):
    local = next(c for c in load_cases("asd_ism") if c.get("local"))
    [result], _, tries = _tries(monkeypatch, row, RIGHT, case=local)
    assert result.status == FAIL and len(tries) == 1


def _against_ssh(monkeypatch, *answers):
    """The ssh.github.com case against a real socket: each connection gets the next of `answers`,
    and the last one repeats. The result and how many connections there were."""
    import asyncio

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine

    seen = []

    async def serve(reader, writer):
        seen.append(1)
        writer.write(answers[min(len(seen), len(answers)) - 1])
        writer.close()

    async def go():
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        real = selftest.run_probe

        async def probe(target, context):
            return await real(target.model_copy(update={"hostname": "127.0.0.1", "port": port, "protocol": "ssh"}), context)

        monkeypatch.setattr(selftest, "run_probe", probe)
        try:
            results, _, _ = await asyncio.wait_for(selftest.run_cases_with_findings(
                [_ssh_case()], timeout=2.0, engine=RuleEngine("asd_ism")), 30)
        finally:
            server.close()
        return results[0]

    return asyncio.run(go()), len(seen)


@pytest.mark.parametrize("answer", [
    b"", b"SSH-2.0-x\r\n", b"SSH-2.0-x\r\n\x00\x00", b"SSH-2.0-x\r\n" + b"\xff" * 64,
    b"\x00" * 200_000, b"spam\r\n" * 50_000,
], ids=["close", "banner", "cut", "length", "no line", "preamble"])
def test_a_hostile_server_gets_two_connections_and_is_a_fail(monkeypatch, answer):
    result, connections = _against_ssh(monkeypatch, answer)
    assert result.status == FAIL and connections == 2, result


def test_what_was_read_is_judged_when_validation_was_not_observed():
    """A wrong answer beside a certificate nobody validated was lost: the row read "not reached"."""
    row = {"service": "tls", "pq_readiness": "classical_only", "confidentiality_score": 10, "readiness_band": 2,
           "observations": dict(NOT_VALIDATED)}
    for wrong, said in (
        ({"readiness": "hybrid_transitional"}, "readiness 'classical_only', expected 'hybrid_transitional'"),
        ({"service": "ssh"}, "service 'tls', expected 'ssh'"),
        ({"min_band": 3}, "band 2, expected at least 3"),
        ({"findings": ["tls_version_not_approved"]}, "missing finding 'tls_version_not_approved'"),
    ):
        # Beside a verdict the case expects, and one it forbids. Neither missing verdict is held against it.
        for verdict in ({"findings": ["expired"]}, {"absent": ["expired"]}):
            both = {**verdict, **wrong, "findings": [*verdict.get("findings", []), *wrong.get("findings", [])]}
            result = check(case(**both), finding(**row))
            assert (result.status, result.detail, result.try_again) == (FAIL, said, False)


def test_a_forbidden_verdict_on_a_row_nobody_validated_is_still_wrong():
    """The scan reads self_signed and incomplete_chain off the certificates, with no second connection."""
    row = finding(service="tls", confidentiality_score=10, validation_failures=["self_signed"], observations=dict(NOT_VALIDATED))
    wrong = check(case(absent=["self_signed"]), row)
    assert wrong.status == FAIL and wrong.detail == "unexpected finding 'self_signed'"
    assert check(case(findings=["self_signed"]), row).status == UNREACHABLE


def test_a_row_with_neither_validation_nor_key_exchange_observed_names_both():
    row = {**UNSEEN_ROW, "observations": {**KEY_EXCHANGE_UNSEEN, **NOT_VALIDATED}}
    result = check(case(measured=True, absent=["expired"]), finding(**row))
    assert result.status == UNREACHABLE and result.try_again
    assert result.detail == "not reachable from here (certificate validation and key exchange not observed)"


def test_a_closed_tls_port_is_tried_twice_and_is_a_fail(monkeypatch):
    """The real row of a refused TLS connection, which carries no reason."""
    import asyncio
    import socket

    from pqc_scan import selftest
    from pqc_scan.parsers import RuleEngine

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    rows, real = [], selftest.run_probe

    async def probe(target, context):
        rows.append(await real(target.model_copy(update={"hostname": "127.0.0.1", "port": port}), context))
        return rows[-1]

    monkeypatch.setattr(selftest, "run_probe", probe)
    # Windows takes about two seconds to report a refused connection.
    results, _, _ = asyncio.run(selftest.run_cases_with_findings([_ssh_case()], timeout=5.0, engine=RuleEngine("asd_ism")))
    assert [row.not_testable_reason for row in rows] == [None, None] and results[0].status == FAIL
