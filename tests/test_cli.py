import pathlib
from typing import ClassVar

import pytest

from pqc_scan import cli, probes
from pqc_scan.models import HostFinding, Target


def test_parse_target_spec_supports_bracketed_ipv6():
    target = cli._parse_target_spec("[::1]:443", {443: "tls"})

    assert target.hostname == "::1"
    assert target.port == 443


def test_empty_input_exits_with_usage_error(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "check_openssl_version", lambda: None)
    input_file = tmp_path / "empty.txt"
    input_file.write_text("# only a comment\n\n")

    with pytest.raises(SystemExit) as exc_info:
        cli.scan(
            target=None,
            input_file=str(input_file),
            protocol=None,
            discover_services=False,
            operator="test",
            engagement="test",
            profile="asd_ism",
            rate_limit=10.0,
            verbose=False,
            explain=False,
            confirm_authorised=True,
            report_dir=None,
            deep=False,
            json_out=None,
            cbom_out=None,
            out_dir=None,
            formats=None,
            flat=False,
            cache_dir=str(tmp_path / "cache"),
        )

    assert exc_info.value.code == 2


def test_policy_score_gate_reports_only_measured_hosts():
    findings = [
        HostFinding(target=Target(hostname="bad.example"), confidentiality_score=80),
        HostFinding(target=Target(hostname="unmeasured.example"), not_testable_reason="dns_failure"),
    ]

    failures = cli._policy_failures(findings, 50, None, False)

    assert failures == ["bad.example:443: score exceeds 50"]


def test_policy_band_gate_fails_every_row_below_the_band():
    findings = [
        HostFinding(target=Target(hostname="unsafe.example"), readiness_band=0),
        HostFinding(target=Target(hostname="dated.example"), readiness_band=1),
        HostFinding(target=Target(hostname="sound.example"), readiness_band=2),
        HostFinding(target=Target(hostname="ready.example"), readiness_band=5),
    ]

    assert cli._policy_failures(findings, None, None, False) == []
    assert cli._policy_failures(findings, None, None, False, 2) == [
        "unsafe.example:443: band 0 is below 2",
        "dated.example:443: band 1 is below 2",
    ]
    assert len(cli._policy_failures(findings, None, None, False, 5)) == 3


def test_a_row_with_no_band_does_not_fail_the_band_gate_and_is_named():
    findings = [
        HostFinding(target=Target(hostname="down.example"), not_testable_reason="dns_failure"),
        HostFinding(target=Target(hostname="example.com", port=0, protocol="domain"), service="domain"),
        HostFinding(target=Target(hostname="sound.example"), readiness_band=2),
    ]

    assert cli._policy_failures(findings, None, None, False, 2) == []
    # The unreachable host is named. The domain row is not: no band applies to it.
    assert cli._not_gated_by_band(findings) == ["down.example:443"]


def _scan_one_gateway(monkeypatch, tmp_path, integrity: str, fail_on_band: int | None = None,
                      fail_on_breach: bool = False, dh_group: str = "ECP_384"):
    from pqc_scan.ike_probe import IKEObservation

    async def fake(host, port, timeout, *args, **kwargs):
        return IKEObservation(
            responded=True, version_major=2, encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
            prf="PRF_HMAC_SHA2_512", integrity=integrity, dh_group=dh_group,
        )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(probes, "probe_ike", fake)
    monkeypatch.setattr(cli.Reporter, "write_terminal", lambda self: None)
    cli.scan(
        target="gw.example:500", input_file=None, protocol="ipsec", discover_services=False,
        operator="t", engagement="t", profile="asd_ism", rate_limit=100.0,
        verbose=False, explain=False, wide=False, deep=False, fail_on_score=None,
        fail_on_class=None, require_hybrid_kex=False, fail_on_band=fail_on_band,
        fail_on_breach=fail_on_breach,
        cache_dir=str(tmp_path / "cache"), scope_file=None, confirm_authorised=True,
        report_dir=None, json_out=None, cbom_out=None, out_dir=None, formats=None, flat=False,
    )


def test_fail_on_band_stops_a_scan_with_a_row_below_the_band(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as stop:
        _scan_one_gateway(monkeypatch, tmp_path, "AUTH_HMAC_SHA1_96", 2)

    assert stop.value.code == 1
    output = capsys.readouterr().out
    assert "Policy gate failed" in output and "gw.example:500: band 1 is below 2" in output


def test_fail_on_band_lets_a_scan_at_the_band_through(monkeypatch, tmp_path, capsys):
    _scan_one_gateway(monkeypatch, tmp_path, "AUTH_HMAC_SHA2_512_256", 2)

    assert "Policy gate failed" not in capsys.readouterr().out


@pytest.mark.parametrize("band", [0, 6, -1])
def test_fail_on_band_refuses_a_band_that_could_never_fail_or_does_not_exist(band, monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as stop:
        _scan_one_gateway(monkeypatch, tmp_path, "NONE", band)

    assert stop.value.code == 2
    output = " ".join(capsys.readouterr().out.split())
    assert f"--fail-on-band: {band} is not a band this gate can use. Give a band from 1 to 5." in output


def test_policy_breach_gate_fails_a_row_that_carries_a_breach_whatever_its_band():
    findings = [
        HostFinding(target=Target(hostname="hybrid.example"), readiness_band=4),
        HostFinding(target=Target(hostname="clean.example"), readiness_band=4),
        HostFinding(target=Target(hostname="unjudged.example")),
        HostFinding(target=Target(hostname="down.example"), not_testable_reason="dns_failure"),
        HostFinding(target=Target(hostname="example.com", port=0, protocol="domain"), service="domain"),
    ]
    carried = {"hybrid.example": ["cipher made-up"], "unjudged.example": ["made_up_finding", "mac made-up"]}

    def breaches(finding):
        return carried.get(finding.target.hostname, [])

    assert cli._policy_failures(findings, None, None, False, None, breaches) == [
        "hybrid.example:443: breach: cipher made-up",
        "unjudged.example:443: breach: made_up_finding, mac made-up",
    ]
    # Without the gate nothing fails, and the band gate alone cannot see either row.
    assert cli._policy_failures(findings, None, None, False) == []
    assert cli._policy_failures(findings, None, None, False, 2) == []
    # No band and nothing found: named. No band and a breach: judged, so not named.
    assert cli._not_gated_by_band(findings, breaches) == ["down.example:443"]
    assert cli._not_gated_by_band(findings) == ["unjudged.example:443", "down.example:443"]


def test_fail_on_breach_stops_a_post_quantum_gateway_on_a_rejected_transform(monkeypatch, tmp_path, capsys):
    # Band 4, so --fail-on-band 2 lets it through. See the next test.
    with pytest.raises(SystemExit) as stop:
        _scan_one_gateway(monkeypatch, tmp_path, "AUTH_HMAC_SHA1_96", fail_on_breach=True, dh_group="ML_KEM_768")

    assert stop.value.code == 1
    output = " ".join(capsys.readouterr().out.split())
    assert "Policy gate failed" in output and "gw.example:500: breach: mac AUTH_HMAC_SHA1_96" in output


def test_fail_on_band_alone_lets_that_gateway_through(monkeypatch, tmp_path, capsys):
    _scan_one_gateway(monkeypatch, tmp_path, "AUTH_HMAC_SHA1_96", fail_on_band=2, dh_group="ML_KEM_768")

    assert "Policy gate failed" not in capsys.readouterr().out


def test_fail_on_breach_lets_a_clean_post_quantum_gateway_through(monkeypatch, tmp_path, capsys):
    _scan_one_gateway(monkeypatch, tmp_path, "NONE", fail_on_breach=True, dh_group="ML_KEM_768")

    output = capsys.readouterr().out
    assert "Policy gate failed" not in output and "not judged" not in output


def test_fail_on_breach_names_a_gateway_it_could_not_judge(monkeypatch, tmp_path, capsys):
    # An unlisted group: no band, and nothing found against it. Not a pass: the run names it,
    # and since nothing was measured the run does not end in success either.
    with pytest.raises(SystemExit) as stop:
        _scan_one_gateway(monkeypatch, tmp_path, "NONE", fail_on_breach=True, dh_group="GROUP_1040")

    assert stop.value.code == 1
    output = " ".join(capsys.readouterr().out.split())
    assert "--fail-on-breach: no band, so not judged by this gate: gw.example:500" in output
    assert "Policy gate failed" not in output


def test_fail_on_breach_names_an_endpoint_whose_certificate_was_not_read(monkeypatch, tmp_path, capsys):
    """Unknown is never a breach, and it must not read as a valid certificate either."""

    async def measured_without_a_certificate(target, context):
        return HostFinding(
            target=target, service="tls", tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group="secp384r1", pq_status="not_supported",
        )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_probe", measured_without_a_certificate)
    monkeypatch.setattr(cli.Reporter, "write_terminal", lambda self: None)
    cli.scan(
        target="web.example", input_file=None, protocol=None, discover_services=False,
        operator="t", engagement="t", profile="asd_ism", rate_limit=100.0,
        verbose=False, explain=False, wide=False, deep=False, fail_on_score=None,
        fail_on_class=None, require_hybrid_kex=False, fail_on_breach=True,
        cache_dir=str(tmp_path / "cache"), scope_file=None, confirm_authorised=True,
        report_dir=None, json_out=None, cbom_out=None, out_dir=None, formats=None, flat=False,
    )

    output = " ".join(capsys.readouterr().out.split())
    assert "Policy gate failed" not in output and "no band" not in output
    assert "--fail-on-breach: certificate not read or not validated, so not judged on it: web.example:443" in output


def test_fail_on_breach_stops_a_scan_on_an_expired_certificate(monkeypatch, tmp_path, capsys):
    # The same endpoint with a verdict from validation. The band is 2, so the band gate
    # would pass it.
    async def expired(target, context):
        return HostFinding(
            target=target, service="tls", tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group="secp384r1", pq_status="not_supported", validation_failures=["expired"],
        )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_probe", expired)
    monkeypatch.setattr(cli.Reporter, "write_terminal", lambda self: None)
    with pytest.raises(SystemExit) as stop:
        cli.scan(
            target="web.example", input_file=None, protocol=None, discover_services=False,
            operator="t", engagement="t", profile="asd_ism", rate_limit=100.0,
            verbose=False, explain=False, wide=False, deep=False, fail_on_score=None,
            fail_on_class=None, require_hybrid_kex=False, fail_on_band=2, fail_on_breach=True,
            cache_dir=str(tmp_path / "cache"), scope_file=None, confirm_authorised=True,
            report_dir=None, json_out=None, cbom_out=None, out_dir=None, formats=None, flat=False,
        )

    assert stop.value.code == 1
    output = " ".join(capsys.readouterr().out.split())
    assert "web.example:443: breach: expired" in output and "is below 2" not in output


def test_policy_class_and_hybrid_gates():
    findings = [
        HostFinding(
            target=Target(hostname="bad.example"),
            chain_classification="NOT_APPROVED",
            pq_status="not_supported",
        )
    ]

    failures = cli._policy_failures(findings, None, "NOT_APPROVED", True)

    assert failures == [
        "bad.example:443: class is NOT_APPROVED",
        "bad.example:443: hybrid KEX is not supported",
    ]


def test_csv_comments_are_ignored(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "check_openssl_version", lambda: None)

    class FakeCollector:
        last_probe_errors: ClassVar[list] = []

        def __init__(self, **kwargs):
            pass

        async def collect_tls(self, target):
            return [], None, None, "unknown", [], [], False, None

        async def probe_pq_groups(self, target, tls_version, negotiated_group):
            return [], "not_determinable"

    monkeypatch.setattr(probes, "NativeTLSCollector", FakeCollector)
    monkeypatch.setattr(cli.Reporter, "write_terminal", lambda self: None)
    input_file = tmp_path / "hosts.csv"
    input_file.write_text("hostname,port\n# ignored comment\nexample.test,443\n")

    with pytest.raises(SystemExit) as exc_info:
        cli.scan(
            target=None,
            input_file=str(input_file),
            protocol=None,
            discover_services=False,
            operator="test",
            engagement="test",
            profile="asd_ism",
            rate_limit=100.0,
            verbose=False,
            explain=False,
            confirm_authorised=True,
            report_dir=None,
            deep=False,
            json_out=None,
            cbom_out=None,
            out_dir=None,
            formats=None,
            flat=False,
            cache_dir=str(tmp_path / "cache"),
        )

    assert exc_info.value.code == 1


def test_cache_metadata_fields_are_defined():
    # Every report carries this number. It comes from the git tag through the package
    # metadata, so there is no second copy to drift, and pyproject.toml must not grow one.
    import re
    import tomllib

    project = tomllib.loads(
        (pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml").read_text()
    )["project"]
    assert "version" not in project
    assert "version" in project["dynamic"]
    assert re.match(r"^\d+\.\d+\.\d+", cli.TOOL_VERSION), cli.TOOL_VERSION

def test_a_scope_file_that_excludes_everything_says_so(tmp_path, capsys, monkeypatch):
    # "No targets were provided" is wrong here: targets were provided and the scope file
    # removed them all. Naming the file and the hosts is the difference between a
    # two-second fix and a puzzled ten minutes.
    import pytest

    from pqc_scan import cli

    hosts = tmp_path / "hosts.csv"
    hosts.write_text("hostname,port,protocol\nexample.test,443,tls\n")
    scope = tmp_path / "scope.txt"
    scope.write_text("somewhere-else.test\n")

    with pytest.raises(SystemExit) as exit_info:
        cli.scan(
            target=None, input_file=str(hosts), operator="t", engagement="t",
            profile="asd_ism", concurrency=1, timeout=1.0, rate_limit=0.0,
            no_pq_probe=True, verbose=False, explain=False, wide=False, deep=False,
            fail_on_score=None, fail_on_class=None, require_hybrid_kex=False,
            cache_dir=str(tmp_path / "cache"), scope_file=str(scope),
            confirm_authorised=True, report_dir=None, json_out=None, cbom_out=None,
            out_dir=None, formats=None,
        )
    assert exit_info.value.code == 2
    output = capsys.readouterr().out
    assert "scope file" in output and "example.test" in output


@pytest.mark.parametrize(("argv0", "launcher", "expected"), [
    ("/home/u/.local/bin/pqc", None, "pqc"),          # pipx / pip install
    ("/home/u/.local/bin/pqscan", None, "pqscan"),
    ("/repo/pqc_scan/cli.py", "./pqc", "./pqc"),      # source checkout via the launcher
    ("/repo/pqc_scan/cli.py", None, "pqc"),           # python -m from an install
])
def test_hints_name_the_command_the_user_actually_has(monkeypatch, argv0, launcher, expected):
    # After a PyPI install, `pqc doctor` used to say "Try: ./pqc scan", which does not exist.
    monkeypatch.setattr(cli.sys, "argv", [argv0, "doctor"])
    if launcher:
        monkeypatch.setenv("PQSCAN_LAUNCHER", launcher)
    else:
        monkeypatch.delenv("PQSCAN_LAUNCHER", raising=False)
    assert cli._command_name() == expected


def test_version_is_printed_without_a_scan(monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_probe", lambda *_: pytest.fail("it scanned"))
    monkeypatch.setattr(cli.sys, "argv", ["pqc", "--version"])
    with pytest.raises(SystemExit) as ended:
        cli.main()
    assert ended.value.code == 0
    assert capsys.readouterr().out == f"pqscan {cli.TOOL_VERSION}\n"
    assert cli.sys.argv == ["pqc", "--version"]


@pytest.mark.parametrize("argv, meant", [
    (["example.com"], ["scan", "example.com"]), (["--json", "x.json", "example.com"], ["scan", "--json", "x.json", "example.com"]),
    (["doctor"], ["doctor"]), (["scan", "example.com"], ["scan", "example.com"]),
])
def test_a_target_alone_is_still_a_scan(monkeypatch, argv, meant):
    monkeypatch.setattr(cli.sys, "argv", ["pqc", *argv])
    monkeypatch.setattr(cli, "app", lambda **_: None)
    cli.main()
    assert cli.sys.argv[1:] == meant


def test_a_copy_that_is_not_installed_has_a_version_to_print(monkeypatch):
    import importlib.metadata

    def missing(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)
    assert cli._tool_version() == "unknown (not installed as a package)"


def test_doctor_prints_the_version_a_bug_report_asks_for(capsys):
    cli.doctor()
    lines = capsys.readouterr().out.splitlines()
    assert lines[1].split(None, 1) == ["PQScan", cli.TOOL_VERSION]


def _scan_host_file(tmp_path, monkeypatch, content: str, profile: str | None = "asd_ism", level: str | None = None):
    """Run `scan` on a host file far enough to load the profile and check every target."""
    from pqc_scan import cli

    monkeypatch.setattr(cli, "check_openssl_version", lambda: None)
    monkeypatch.chdir(tmp_path)
    input_file = tmp_path / "hosts.csv"
    input_file.write_text(content)
    return cli.scan(
        target=None, input_file=str(input_file), protocol=None, discover_services=False,
        operator="test", engagement="test", profile=profile, level=level, rate_limit=100.0,
        verbose=False, explain=False, confirm_authorised=True, report_dir=None, deep=False,
        json_out=None, cbom_out=None, out_dir=None, formats=None, flat=False,
        cache_dir=str(tmp_path / "cache"),
    )


def test_a_level_the_profile_does_not_have_stops_the_run(tmp_path, monkeypatch, capsys):
    """Before anything is measured: the target would otherwise be judged by another level's rules."""
    with pytest.raises(SystemExit) as exit_info:
        _scan_host_file(tmp_path, monkeypatch, "hostname,port,classification\nexample.test,443,TOPSECRET\n")
    assert exit_info.value.code == 2
    output = capsys.readouterr().out
    assert "example.test" in output and "TOPSECRET" in output and "NC, OS, P, S, TS" in output


def test_the_level_column_is_another_name_for_classification(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exit_info:
        _scan_host_file(tmp_path, monkeypatch, "hostname,port,level\nexample.test,443,NOPE\n")
    assert exit_info.value.code == 2
    assert "NOPE" in capsys.readouterr().out


# A well-formed profile name that is not installed. Made up on purpose: the name of a real
# standard would stop being "not installed" the day its profile ships.
NOT_INSTALLED = "zz_not_installed"


def test_an_unknown_profile_stops_the_run_and_lists_the_valid_names(tmp_path, monkeypatch, capsys):
    """Not a fallback to the default: the user asked for a standard this install lacks."""
    from pqc_scan import cli

    monkeypatch.setattr(cli, "check_openssl_version", lambda: None)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exit_info:
        cli.scan(
            target="example.test", input_file=None, protocol=None, discover_services=False,
            operator="test", engagement="test", profile=NOT_INSTALLED, rate_limit=100.0,
            verbose=False, explain=False, confirm_authorised=True, report_dir=None, deep=False,
            json_out=None, cbom_out=None, out_dir=None, formats=None, flat=False,
            cache_dir=str(tmp_path / "cache"),
        )
    assert exit_info.value.code == 2
    output = " ".join(capsys.readouterr().out.split())
    assert f"'{NOT_INSTALLED}' is not an installed profile" in output and "asd_ism" in output


def test_an_unknown_profile_in_the_environment_stops_the_run(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PQSCAN_PROFILE", "typo")
    with pytest.raises(SystemExit) as exit_info:
        _scan_host_file(tmp_path, monkeypatch, "hostname,port\nexample.test,443\n", profile=None)
    assert exit_info.value.code == 2
    assert "PQSCAN_PROFILE" in capsys.readouterr().out


def test_level_applies_to_targets_that_name_none_and_is_checked(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exit_info:
        _scan_host_file(tmp_path, monkeypatch, "hostname,port\nexample.test,443\n", level="NOPE")
    assert exit_info.value.code == 2
    output = capsys.readouterr().out
    assert "--level" in output and "NOPE" in output


@pytest.mark.parametrize("stored", ["../../../etc/passwd", NOT_INSTALLED, 7, None])
def test_report_does_not_trust_the_profile_name_in_the_cache(tmp_path, monkeypatch, capsys, stored):
    """`pqc report` builds nothing from the cache but data. The profile name in it used to go
    into a file path; now it is looked up among the installed profiles, and anything else
    stops the command."""
    import json

    from pqc_scan import cli

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".pqc_cache").mkdir()
    (tmp_path / ".pqc_cache" / "last_run.json").write_text(
        json.dumps({"profile": stored, "findings": [], "certs": {}})
    )
    with pytest.raises(SystemExit) as exit_info:
        cli.report(out_dir=str(tmp_path / "out"), format="json", explain=False, wide=False)
    assert exit_info.value.code == 4
    assert "is not an installed profile" in " ".join(capsys.readouterr().out.split())
    assert not (tmp_path / "out").exists()


def test_report_rebuilds_from_a_cache_that_names_an_installed_profile(tmp_path, monkeypatch):
    import json

    from pqc_scan import cli

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".pqc_cache").mkdir()
    (tmp_path / ".pqc_cache" / "last_run.json").write_text(
        json.dumps({"profile": "asd_ism", "rules_version": "x", "findings": [], "certs": {}})
    )
    cli.report(out_dir=str(tmp_path / "out"), format="json", explain=False, wide=False)
    assert json.loads((tmp_path / "out" / "findings.json").read_text())["metadata"]["profile"] == "asd_ism"


def _scan_one_domain(monkeypatch, tmp_path, resolver):
    import json as _json

    from pqc_scan.domain_probe import DomainObservation

    used = []

    async def fake(domain, timeout, wanted=None, server=None, resolver_checks=None):
        used.append(server)
        return DomainObservation(domain=domain, dnssec="unsigned", observed={"dnssec"})

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(probes, "probe_domain", fake)
    monkeypatch.setattr(cli.Reporter, "write_terminal", lambda self: None)
    cli.scan(
        target="example.test", input_file=None, protocol="domain", discover_services=False,
        operator="t", engagement="t", profile="asd_ism", rate_limit=100.0,
        verbose=False, explain=False, wide=False, deep=False, fail_on_score=None,
        fail_on_class=None, require_hybrid_kex=False, fail_on_band=None, fail_on_breach=False,
        cache_dir=str(tmp_path / "cache"), scope_file=None, confirm_authorised=True,
        report_dir=None, json_out=None, cbom_out=None, out_dir=None, formats=None, flat=False,
        resolver=resolver,
    )
    return used, _json.loads((tmp_path / "cache" / "last_run.json").read_text())


def test_the_resolver_is_used_and_named_only_when_given(monkeypatch, tmp_path):
    used, cached = _scan_one_domain(monkeypatch, tmp_path, None)
    assert used == [None] and "resolver" not in cached
    used, cached = _scan_one_domain(monkeypatch, tmp_path, "192.0.2.53")
    assert used == ["192.0.2.53"] and cached["resolver"] == "192.0.2.53"


def test_a_resolver_that_is_not_an_address_stops_the_scan(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as stop:
        _scan_one_domain(monkeypatch, tmp_path, "dns.example")
    assert stop.value.code == 2
    assert "--resolver takes an IP address" in " ".join(capsys.readouterr().out.split())


def test_a_resolver_that_is_not_an_address_stops_the_self_test(capsys):
    import typer

    with pytest.raises(typer.Exit) as stop:
        cli.selftest(timeout=1.0, report_dir="", strict=False, offline=True, profile="asd_ism", resolver="dns.example")
    assert stop.value.exit_code == 2
