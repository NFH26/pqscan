"""Results for a fixed set of observations must not move, under either profile.

The stored files are tests/golden/<profile>.json, each with its HTML report beside it. Both
are built by tools/golden.py from canned observations, so this needs no network and gives the
same answer on every machine. If this test fails, a result changed: either fix the change,
or, if the new result is the agreed one, run `python tools/golden.py --write --profile
<profile>` and commit the diff so the change is visible in review.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "tools" / "golden.py"
_spec = importlib.util.spec_from_file_location("golden", _PATH)
golden = importlib.util.module_from_spec(_spec)
sys.modules["golden"] = golden
_spec.loader.exec_module(golden)


def test_ism_results_match_the_golden_file():
    diff = golden.differences("asd_ism")
    assert not diff, "ISM results changed:\n" + "\n".join(diff[:120])


def test_ncs2_results_match_the_golden_file():
    diff = golden.differences("nca_ncs2")
    assert not diff, "NCS-2 results changed:\n" + "\n".join(diff[:120])


def test_a_sample_is_left_out_only_for_a_level_the_profile_lacks():
    """Under NCS-2 the ISM's S and TS samples are left out, by name and with the reason.
    Under the ISM nothing is, and its file has no such list."""
    ism, _ = golden.build("asd_ism")
    assert "left_out" not in ism
    ncs2, _ = golden.build("nca_ncs2")
    reasons = {item["why"] for item in ncs2["left_out"]}
    assert reasons <= {"level S is not a level of nca_ncs2", "level TS is not a level of nca_ncs2"}
    ran = {sample["id"] for sample in ncs2["samples"]}
    assert not ran & {item["id"] for item in ncs2["left_out"]}
    assert len(ran) + sum(1 for item in ncs2["left_out"] if not item["id"].startswith("independent")) \
        == len(ism["samples"])


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_the_golden_file_covers_every_service_and_every_band(profile):
    """A golden file that lost its hard cases would pass while proving nothing."""
    payload, _ = golden.build(profile)
    findings = [sample["finding"] for sample in payload["samples"]]
    assert {item["service"] for item in findings} == {"tls", "ssh", "ipsec", "domain"}
    assert {item["readiness_band"] for item in findings} == {0, 1, 2, 3, 4, 5, None}
    # Unmeasured endpoints are in the set on purpose: none may carry a score or a band.
    unmeasured = [item for item in findings if item["pq_readiness"] == "unknown"]
    assert unmeasured
    for item in unmeasured:
        assert item["confidentiality_score"] is None
        assert item["readiness_band"] is None


def test_building_the_golden_file_leaves_the_probes_as_they_were():
    """The builder swaps the network functions for canned ones; it must put them back."""
    from pqc_scan import collectors, probes

    before = (probes.probe_ssh, probes.probe_ike, probes.probe_domain,
              probes.enumerate_cipher_suites, collectors.NativeTLSCollector.collect_tls)
    golden.build("asd_ism")
    after = (probes.probe_ssh, probes.probe_ike, probes.probe_domain,
             probes.enumerate_cipher_suites, collectors.NativeTLSCollector.collect_tls)
    assert before == after


def _scored_ism_rows():
    """Every golden sample as the scan loop leaves it, with the scorer that judged it."""
    import asyncio

    from pqc_scan.parsers import RuleEngine
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    scorer = Scorer(engine)
    produced, certificates = asyncio.run(golden._probe_all(engine))
    for sample in golden._direct_samples(engine):
        for certificate in sample["certificates"]:
            certificates[certificate.fingerprint_sha256] = certificate
        produced.append((sample["id"], sample["finding"]))
    return {name: golden._finish(finding, certificates, scorer, engine) for name, finding in produced}, scorer


def test_the_breach_gate_on_the_golden_rows():
    """--fail-on-breach against every stored ISM row. The band gate reads the band, and above
    the sound band that is the key exchange alone. The breach gate reads the findings."""
    from pqc_scan import cli

    rows, scorer = _scored_ism_rows()
    failed = {name for name, finding in rows.items() if scorer.breaches(finding)}

    # The row that showed the gap: a hybrid key exchange beside algorithms ISM-0471 rejects.
    hybrid = rows["ssh-openssh-hybrid"]
    assert hybrid.readiness_band == 4
    assert any(item.startswith("unapproved_algorithm_offered") for item in hybrid.rule_findings)
    assert cli._policy_failures([hybrid], None, None, False, 2) == []
    assert "ssh-openssh-hybrid" in failed
    assert cli._policy_failures([hybrid], None, None, False, None, scorer.breaches) == [
        f"ssh-openssh-hybrid.golden.example:22: breach: {', '.join(scorer.breaches(hybrid))}"
    ]

    # Clean rows at band 4 and 5 pass.
    for name in ("ssh-approved-only", "ike-mlkem768", "ike-mlkem1024", "tls13-hybrid-rsa-chain", "tls13-pure-mlkem1024-mldsa87"):
        assert rows[name].readiness_band in (4, 5) and name not in failed, name

    # A certificate that validation rejects fails, at a band the band gate passes.
    rejected = rows["tls13-expired-wrong-host"]
    assert rejected.readiness_band == 2
    assert scorer.breaches(rejected) == ["expired", "hostname_mismatch"]
    # Unknown is never a breach: not read and not validated both pass, and both are named.
    unknown = ["tls13-certificate-not-read", "tls13-validation-not-observed"]
    assert not failed.intersection(unknown)
    named = cli._certificate_not_judged(list(rows.values()), scorer)
    assert named == [f"{name}.golden.example:443" for name in unknown]
    # Domain rows stay out of this gate, whatever they carry, and are not named.
    domains = {name for name, finding in rows.items() if finding.service == "domain"}
    assert len(domains) == 5 and not failed.intersection(domains)
    assert any(finding.rule_findings for name, finding in rows.items() if name in domains)
    assert cli._not_gated_by_band([rows[name] for name in domains], scorer.breaches) == []

    # Everything the band gate stops at the sound band, the breach gate stops too.
    below_sound = {name for name, finding in rows.items() if finding.readiness_band is not None and finding.readiness_band < 2}
    assert below_sound and below_sound <= failed
    # And it never fails a row for a note or for something it did not observe.
    for name in failed:
        assert not any("informational" in item or "not observed" in item for item in scorer.breaches(rows[name]))
