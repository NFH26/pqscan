"""ISM results for a fixed set of observations must not move.

The stored file is tests/golden/asd_ism.json, with the HTML report beside it. Both are built
by tools/golden.py from canned observations, so this needs no network and gives the same
answer on every machine. If this test fails, a result changed: either fix the change, or, if
the new result is the agreed one, run `python tools/golden.py --write` and commit the diff so
the change is visible in review.
"""
import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parent.parent / "tools" / "golden.py"
_spec = importlib.util.spec_from_file_location("golden", _PATH)
golden = importlib.util.module_from_spec(_spec)
sys.modules["golden"] = golden
_spec.loader.exec_module(golden)


def test_ism_results_match_the_golden_file():
    diff = golden.differences("asd_ism")
    assert not diff, "ISM results changed:\n" + "\n".join(diff[:120])


def test_the_golden_file_covers_every_service_and_every_band():
    """A golden file that lost its hard cases would pass while proving nothing."""
    payload, _ = golden.build("asd_ism")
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
