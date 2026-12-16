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

    one_case = [c for c in selftest.load_cases("asd_ism") if c["name"] == "Hostname mismatch is detected"]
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

    one_case = [c for c in selftest.load_cases("asd_ism") if c["name"] == "Self-signed certificate is detected"]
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
