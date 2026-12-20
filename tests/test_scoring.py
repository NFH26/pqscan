import datetime
import re

import pytest

from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.scoring import Scorer, scaled


@pytest.fixture
def dummy_engine():
    return RuleEngine("asd_ism")

def test_chain_classification_vs_auth_score(dummy_engine):
    scorer = Scorer()

    leaf_cert = CertificateData(
        fingerprint_sha256="leaf",
        subject_cn="leaf.local",
        issuer="Root CA",
        not_before=datetime.datetime.now(datetime.UTC),
        not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="RSA",
        pub_key_size=2048,
        sig_algo="sha256WithRSAEncryption",
        sig_hash="sha256",
        is_self_signed=False,
        pub_key_classification="APPROVED",
        sig_classification="APPROVED"
    )
    strong_int = CertificateData(
        fingerprint_sha256="strong",
        subject_cn="Strong CA",
        issuer="Root CA",
        not_before=datetime.datetime.now(datetime.UTC),
        not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="ML-DSA",
        pub_key_size=None,
        sig_algo="ml-dsa-87",
        sig_hash="sha384",
        is_self_signed=False,
        pub_key_classification="APPROVED",
        sig_classification="APPROVED"
    )
    weak_int = CertificateData(
        fingerprint_sha256="weak",
        subject_cn="Weak CA",
        issuer="Root CA",
        not_before=datetime.datetime.now(datetime.UTC),
        not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="RSA",
        pub_key_size=1024,
        sig_algo="sha1WithRSAEncryption",
        sig_hash="sha1",
        is_self_signed=False,
        pub_key_classification="NOT_APPROVED_AFTER_2030",
        sig_classification="NOT_APPROVED_AFTER_2030"
    )

    certs_map = {"leaf": leaf_cert, "strong": strong_int, "weak": weak_int}

    host1 = HostFinding(target=Target(hostname="clean", criticality="medium"), certificate_fingerprints=["leaf", "strong"])
    host2 = HostFinding(target=Target(hostname="dirty", criticality="medium"), certificate_fingerprints=["leaf", "weak"])

    scorer.calculate_scores(host1, certs_map, dummy_engine)
    scorer.calculate_scores(host2, certs_map, dummy_engine)

    assert host2.authentication_score > host1.authentication_score
    assert host1.chain_classification != host2.chain_classification
    assert host2.chain_classification == "NOT_APPROVED_AFTER_2030"
    assert "worst hash in chain: NOT_APPROVED (+20)" in host2.authentication_explanation

def test_criticality_multipliers(dummy_engine):
    scorer = Scorer()
    leaf_cert = CertificateData(
        fingerprint_sha256="leaf", subject_cn="l.local", issuer="Root",
        not_before=datetime.datetime.now(datetime.UTC), not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="RSA", pub_key_size=2048, sig_algo="sha256WithRSAEncryption", sig_hash="sha256",
        is_self_signed=False, pub_key_classification="APPROVED", sig_classification="APPROVED"
    )
    certs_map = {"leaf": leaf_cert}

    # Use a known negotiated group so confidentiality score evaluates properly
    f_low = HostFinding(target=Target(hostname="t", criticality="low"), certificate_fingerprints=["leaf"], negotiated_group="X25519", pq_status="not_supported")
    f_high = HostFinding(target=Target(hostname="t", criticality="high"), certificate_fingerprints=["leaf"], negotiated_group="X25519", pq_status="not_supported")

    scorer.calculate_scores(f_low, certs_map, dummy_engine)
    scorer.calculate_scores(f_high, certs_map, dummy_engine)

    assert f_low.confidentiality_score is not None
    assert f_high.confidentiality_score is not None
    assert f_low.confidentiality_score != f_high.confidentiality_score
    assert f_high.confidentiality_score > f_low.confidentiality_score
    assert f_low.pq_readiness == "classical_only"


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_the_criticality_multiplier_is_exact_at_every_subtotal(profile):
    tenths = {"low": 7, "medium": 10, "high": 13}
    scoring = RuleEngine(profile).scoring
    for side in ("confidentiality", "authentication"):
        for criticality, multiplier in scoring[side]["criticality_multiplier"].items():
            # Past the cap of 100: at low a subtotal reaches it only at 143.
            for subtotal in range(201):
                assert scaled(subtotal, multiplier) == subtotal * tenths[criticality] // 10, (criticality, subtotal)


def test_a_multiplier_finer_than_a_tenth_is_kept():
    assert scaled(100, 0.75) == 75


def test_a_subtotal_of_90_at_low_criticality_scores_63(dummy_engine):
    finding = HostFinding(
        target=Target(hostname="t", criticality="low"), tls_version="TLSv1.3",
        cipher_suite="TLS_AES_128_GCM_SHA256", negotiated_group="x25519", pq_status="supported",
    )
    Scorer(dummy_engine).calculate_scores(finding, {}, dummy_engine)
    assert "subtotal 90 x criticality low 0.7 = 63" in finding.confidentiality_explanation
    assert finding.confidentiality_score == 63


def test_pq_readiness_uses_profile_mapping(dummy_engine):
    scorer = Scorer()
    finding = HostFinding(
        target=Target(hostname="hybrid"),
        negotiated_group="X25519MLKEM768",
        pq_status="supported",
    )

    scorer.calculate_scores(finding, {}, dummy_engine)

    assert finding.pq_readiness == "hybrid_transitional"


def test_non_tls13_adds_ism1139_finding_even_when_score_caps(dummy_engine):
    scorer = Scorer()
    finding = HostFinding(
        target=Target(hostname="legacy"),
        tls_version="TLSv1.2",
        negotiated_group="secp256r1",
        pq_status="not_supported",
    )

    scorer.calculate_scores(finding, {}, dummy_engine)

    assert "tls_version_not_approved (ISM-1139)" in finding.rule_findings


def test_cipher_and_classification_findings_are_preserved(dummy_engine):
    scorer = Scorer()
    finding = HostFinding(
        target=Target(hostname="secret", classification="S"),
        tls_version="TLSv1.3",
        cipher_suite="TLS_RSA_WITH_AES_128_CBC_SHA",
        negotiated_group="x25519",
        pq_status="not_supported",
    )

    scorer.calculate_scores(finding, {}, dummy_engine)

    assert "cipher_not_aes_gcm (ISM-1369)" in finding.rule_findings


def test_tls13_always_has_forward_secrecy_but_tls12_rsa_does_not(dummy_engine):
    scorer = Scorer()
    tls13 = HostFinding(
        target=Target(hostname="tls13"),
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group="X25519MLKEM768",
        pq_status="supported",
    )
    tls12 = HostFinding(
        target=Target(hostname="tls12"),
        tls_version="TLSv1.2",
        cipher_suite="TLS_RSA_WITH_AES_128_GCM_SHA256",
        negotiated_group="secp256r1",
        pq_status="not_supported",
    )

    scorer.calculate_scores(tls13, {}, dummy_engine)
    scorer.calculate_scores(tls12, {}, dummy_engine)

    assert "no_forward_secrecy (ISM-1372, ISM-1453)" not in tls13.rule_findings
    assert "no_forward_secrecy (ISM-1372, ISM-1453)" in tls12.rule_findings


def test_explanation_terms_sum_to_confidentiality_subtotal(dummy_engine):
    scorer = Scorer()
    finding = HostFinding(
        target=Target(hostname="terms", criticality="medium"),
        tls_version="TLSv1.2",
        cipher_suite="TLS_RSA_WITH_AES_128_CBC_SHA",
        negotiated_group="secp256r1",
        pq_status="not_supported",
    )

    scorer.calculate_scores(finding, {}, dummy_engine)

    explanation = finding.confidentiality_explanation
    subtotal = int(re.search(r"subtotal (\d+)", explanation).group(1))
    terms = [int(value) for value in re.findall(r"\(\+(\d+)\)", explanation)]
    assert sum(terms) == subtotal
    assert "tls_version_not_approved (ISM-1139)" in finding.rule_findings
    assert "cipher_not_aes_gcm (ISM-1369)" in finding.rule_findings
    assert "no_forward_secrecy (ISM-1372, ISM-1453)" in finding.rule_findings

def test_unmeasured_host_excluded(dummy_engine):
    scorer = Scorer()
    finding = HostFinding(target=Target(hostname="test", criticality="medium"), negotiated_group="unknown")
    scorer.calculate_scores(finding, {}, dummy_engine)
    assert finding.confidentiality_score is None

def test_empty_chain_is_none(dummy_engine):
    scorer = Scorer()
    finding = HostFinding(target=Target(hostname="test", criticality="medium"), certificate_fingerprints=[])
    scorer.calculate_scores(finding, {}, dummy_engine)
    assert finding.chain_classification is None


def test_single_self_signed_certificate_is_not_approved(dummy_engine):
    scorer = Scorer()
    certificate = CertificateData(
        fingerprint_sha256="self-signed",
        subject_cn="self-signed.local",
        issuer="self-signed.local",
        not_before=datetime.datetime.now(datetime.UTC),
        not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="RSA",
        pub_key_size=2048,
        sig_algo="sha256WithRSAEncryption",
        sig_hash="sha256",
        is_self_signed=True,
        pub_key_classification="NOT_APPROVED_AFTER_2030",
        sig_classification="NOT_APPROVED_AFTER_2030",
    )
    finding = HostFinding(
        target=Target(hostname="self-signed.local"),
        certificate_fingerprints=[certificate.fingerprint_sha256],
        negotiated_group="X25519",
        pq_status="not_supported",
    )

    scorer.calculate_scores(finding, {certificate.fingerprint_sha256: certificate}, dummy_engine)

    assert finding.chain_classification == "REVIEW"
    assert finding.chain_classification != "APPROVED"


def test_worst_intermediate_is_one_chain_penalty(dummy_engine):
    scorer = Scorer()
    leaf = CertificateData(
        fingerprint_sha256="leaf-ecdsa", subject_cn="Leaf", sig_algo="ecdsa-with-SHA256", sig_hash="sha256",
        not_before=datetime.datetime.now(datetime.UTC), not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="ECDSA", pub_key_classification="NOT_APPROVED_AFTER_2030",
        sig_classification="NOT_APPROVED_AFTER_2030",
    )
    rsa_one = CertificateData(
        fingerprint_sha256="rsa-1", subject_cn="RSA One", sig_algo="sha256WithRSAEncryption", sig_hash="sha256",
        not_before=datetime.datetime.now(datetime.UTC), not_after=datetime.datetime.now(datetime.UTC),
        pub_key_algo="RSA", pub_key_classification="NOT_APPROVED_AFTER_2030",
        sig_classification="NOT_APPROVED_AFTER_2030",
    )
    rsa_two = rsa_one.model_copy(update={"fingerprint_sha256": "rsa-2", "subject_cn": "RSA Two"})
    sha1 = rsa_one.model_copy(
        update={
            "fingerprint_sha256": "sha1",
            "subject_cn": "SHA1 Intermediate",
            "sig_algo": "sha1WithRSAEncryption",
            "sig_hash": "sha1",
            "sig_classification": "NOT_APPROVED",
        }
    )
    certs = {cert.fingerprint_sha256: cert for cert in (leaf, rsa_one, rsa_two, sha1)}

    one_rsa = HostFinding(target=Target(hostname="one-rsa", criticality="low"), certificate_fingerprints=["leaf-ecdsa", "rsa-1"], negotiated_group="X25519")
    two_rsa = HostFinding(target=Target(hostname="two-rsa", criticality="low"), certificate_fingerprints=["leaf-ecdsa", "rsa-1", "rsa-2"], negotiated_group="X25519")
    with_sha1 = HostFinding(target=Target(hostname="with-sha1", criticality="low"), certificate_fingerprints=["leaf-ecdsa", "rsa-1", "sha1"], negotiated_group="X25519")

    for finding in (one_rsa, two_rsa, with_sha1):
        scorer.calculate_scores(finding, certs, dummy_engine)

    assert one_rsa.authentication_score == two_rsa.authentication_score
    assert with_sha1.authentication_score > one_rsa.authentication_score
    assert "weakest signature in chain: sha1WithRSAEncryption on SHA1 Intermediate -> NOT_APPROVED" in with_sha1.authentication_explanation


def test_authentication_score_expected_policy_values(dummy_engine):
    scorer = Scorer()
    now = datetime.datetime.now(datetime.UTC)

    def certificate(name, sig_algo, sig_hash, classification, self_signed=False):
        return CertificateData(
            fingerprint_sha256=name,
            subject_cn=name,
            not_before=now,
            not_after=now,
            pub_key_algo="RSA",
            sig_algo=sig_algo,
            sig_hash=sig_hash,
            is_self_signed=self_signed,
            pub_key_classification=classification,
            sig_classification=classification,
        )

    leaf = certificate("leaf", "sha256WithRSAEncryption", "sha256", "NOT_APPROVED_AFTER_2030")
    intermediate = certificate("intermediate", "sha256WithRSAEncryption", "sha256", "NOT_APPROVED_AFTER_2030")
    sha1 = certificate("sha1", "sha1WithRSAEncryption", "sha1", "NOT_APPROVED")
    certs = {c.fingerprint_sha256: c for c in (leaf, intermediate, sha1)}

    def score(finding, fingerprints):
        finding.certificate_fingerprints = fingerprints
        scorer.calculate_scores(finding, certs, dummy_engine)
        return finding.authentication_score

    assert score(HostFinding(target=Target(hostname="clean")), ["leaf", "intermediate"]) == 60
    assert score(HostFinding(target=Target(hostname="expired"), validation_failures=["expired"]), ["leaf", "intermediate"]) == 80
    assert score(HostFinding(target=Target(hostname="hostname"), validation_failures=["hostname_mismatch"]), ["leaf", "intermediate"]) == 80
    self_signed_leaf = leaf.model_copy(update={"is_self_signed": True})
    certs["leaf"] = self_signed_leaf
    assert score(HostFinding(target=Target(hostname="self"), validation_failures=["no_chain (self_signed)", "untrusted_issuer"]), ["leaf"]) == 100
    assert score(HostFinding(target=Target(hostname="sha1")), ["leaf", "sha1"]) == 100
    assert score(HostFinding(target=Target(hostname="incomplete"), validation_failures=["untrusted_issuer", "incomplete_chain"]), ["leaf", "intermediate"]) == 100
    assert score(HostFinding(target=Target(hostname="high", criticality="high")), ["leaf", "intermediate"]) == 78


def test_remediation_maps_findings_to_actions():
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.parsers import RuleEngine
    from pqc_scan.remediation import actions_for, consolidate

    engine = RuleEngine("asd_ism")
    classical = HostFinding(
        target=Target(hostname="old.example", port=443, criticality="high"),
        pq_readiness="classical_only",
        rule_findings=["tls_version_not_approved (ISM-1139)", "expired", "key_size_below_preferred (informational)"],
    )
    hybrid = HostFinding(
        target=Target(hostname="new.example", port=443),
        pq_readiness="hybrid_transitional",
        rule_findings=["tls_version_not_approved (ISM-1139)"],
    )
    unreachable = HostFinding(
        target=Target(hostname="dead.example", port=443),
        not_testable_reason="dns_failure", rule_findings=["tls_version_not_approved (ISM-1139)"],
    )

    actions = actions_for(classical, engine)
    assert actions, "a classical host must produce advice"
    assert actions[0].priority == 1
    assert all(action.why for action in actions), "every action explains itself"
    # a preference is advice, but never the first thing asked for
    assert actions[-1].effort == "certificate"

    # an endpoint that could not be measured gets no advice: we do not know anything about it
    assert actions_for(unreachable, engine) == []

    # NOT_APPROVED_AFTER_2030 must not fall through to the NOT_APPROVED entry
    chain = HostFinding(target=Target(hostname="c.example", port=443), rule_findings=["NOT_APPROVED_AFTER_2030"])
    assert "retire at the end of 2030" in actions_for(chain, engine)[0].action

    # one config change that fixes two hosts outranks a single-host change of equal priority
    estate = consolidate([classical, hybrid, unreachable], engine)
    tls_action = next(a for a in estate if "TLS 1.3" in a.action and "disable" in a.action)
    assert sorted(tls_action.hosts) == ["new.example:443 (tls)", "old.example:443 (tls)"]
    assert estate.index(tls_action) < len(estate) - 1


@pytest.mark.parametrize(
    "profile, reference",
    [("asd_ism", "ISM-1139"), ("nca_ncs2", "NCS2-4-3-1")],
)
def test_no_tls_advice_replaces_readiness_advice(profile, reference):
    from pqc_scan.remediation import actions_for

    engine = RuleEngine(profile)
    finding = HostFinding(
        target=Target(hostname="ftp.example", port=21, protocol="starttls:ftp"),
        service="tls",
        pq_readiness="classical_only",
        rule_findings=[f"no_tls_offered ({reference})"],
    )

    actions = actions_for(finding, engine)

    assert len(actions) == 1
    assert actions[0].trigger == f"no_tls_offered ({reference})"
    assert actions[0].action.startswith("Turn on TLS")


def test_the_ism_has_advice_for_weak_suites_a_server_still_accepts():
    from pqc_scan.remediation import actions_for

    engine = RuleEngine("asd_ism")
    finding = HostFinding(
        target=Target(hostname="t"), tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group="x25519", pq_status="supported",
        accepted_cipher_suites=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
    )
    Scorer(engine).calculate_scores(finding, {}, engine)
    advice = {action.trigger.split(" ")[0]: action for action in actions_for(finding, engine)}
    for key, controls in (
        ("unapproved_cipher_accepted", ("ISM-0471", "ISM-1369")),
        ("static_rsa_key_transport_accepted", ("ISM-1372", "ISM-1453")),
    ):
        assert (advice[key].priority, advice[key].effort) == (1, "config")
        assert all(control in advice[key].why for control in controls)


@pytest.mark.parametrize("state", ["not_reached", "not_observed"])
def test_no_tls_advice_is_not_given_without_an_observed_finding(state):
    from pqc_scan.remediation import actions_for

    engine = RuleEngine("asd_ism")
    finding = HostFinding(
        target=Target(hostname="ftp.example", port=21, protocol="starttls:ftp"),
        service="tls",
        rule_findings=(
            ["no_tls_offered (ISM-1139)"] if state == "not_reached" else []
        ),
        **(
            {"not_testable_reason": "connection_timeout"}
            if state == "not_reached"
            else {"pq_readiness": "unknown"}
        ),
    )

    actions = actions_for(finding, engine)

    assert not any(action.action.startswith("Turn on TLS") for action in actions)


def test_advice_names_the_service_not_just_the_host():
    """An estate can run two VPNs and a dozen SSH hosts.

    Advice that says "12 endpoints" tells nobody which box to log into, so every action
    carries its endpoints and every endpoint carries the service it runs.
    """
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.parsers import RuleEngine
    from pqc_scan.remediation import consolidate, endpoint_label

    engine = RuleEngine("asd_ism")
    ssh = HostFinding(
        target=Target(hostname="jump.example", port=22), service="ssh",
        pq_readiness="classical_only",
    )
    vpn_a = HostFinding(
        target=Target(hostname="vpn-a.example", port=500), service="ipsec",
        pq_readiness="classical_only",
    )
    vpn_b = HostFinding(
        target=Target(hostname="vpn-b.example", port=500), service="ipsec",
        pq_readiness="classical_only",
    )
    domain = HostFinding(
        target=Target(hostname="example.com", port=0), service="domain",
        pq_readiness="classical_only",
    )

    assert endpoint_label(ssh) == "jump.example:22 (ssh)"
    assert endpoint_label(vpn_a) == "vpn-a.example:500 (ipsec)"
    # A domain control has no port, so a ":0" would be a lie.
    assert endpoint_label(domain) == "example.com (domain)"

    shared = consolidate([ssh, vpn_a, vpn_b, domain], engine)
    assert shared, "classical endpoints must produce advice"
    covered = {host for action in shared for host in action.hosts}
    # The two VPNs stay distinguishable: a reader can tell which concentrator to change.
    assert "vpn-a.example:500 (ipsec)" in covered
    assert "vpn-b.example:500 (ipsec)" in covered
    assert "jump.example:22 (ssh)" in covered


@pytest.mark.parametrize(("raw", "expected"), [
    ("TLS_AES_128_GCM_SHA256", "tls_aes128_gcm_sha256"),        # TLS 1.3 / IANA
    ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "tls_ecdhe_rsa_with_aes256_cbc_sha"),
    ("ECDHE-RSA-AES128-GCM-SHA256", "ecdhe-rsa-aes128-gcm-sha256"),  # OpenSSL, unchanged
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "tls_rsa_with_3des_ede_cbc_sha"),
    (None, ""),
])
def test_cipher_names_are_normalised_only_around_the_aes_key_size(raw, expected):
    from pqc_scan.parsers import cipher_match_name

    assert cipher_match_name(raw) == expected


@pytest.mark.parametrize("cipher", ["TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"])
def test_aes_128_is_flagged_whichever_way_the_suite_is_named(cipher):
    # The bug: the rule token is `aes128`, TLS 1.3 says AES_128, so TLS 1.3 sites on AES-128
    # never got the finding or its points.
    from pqc_scan.checks import _scored

    aes128 = _scored(negotiated_group="X25519MLKEM768", tls_version="TLSv1.3",
                     cipher_suite=cipher, pq_status="supported")
    aes256 = _scored(negotiated_group="X25519MLKEM768", tls_version="TLSv1.3",
                     cipher_suite="TLS_AES_256_GCM_SHA384", pq_status="supported")
    assert "symmetric_not_approved_after_2030" in aes128.rule_findings
    assert "symmetric_not_approved_after_2030" not in aes256.rule_findings
    assert aes128.confidentiality_score == aes256.confidentiality_score + 10


def test_validation_failures_are_explained_in_the_order_found(dummy_engine):
    """The explanation must read the same on every run.

    The failures went through a set, and a set of strings is ordered by a hash that changes
    from one run to the next. The score was stable but its explanation was not, so two reports
    of the same scan could differ. Six names in a fixed order: a set would have to land on
    this one order out of 720 to pass by luck.
    """
    order = ["untrusted_root", "expired", "hostname_mismatch", "not_yet_valid",
             "incomplete_chain_or_unknown_issuer", "strict_verify_error:x"]
    leaf = CertificateData(
        fingerprint_sha256="leaf", subject_cn="leaf.local", issuer="CN=CA",
        pub_key_algo="RSA", pub_key_size=3072, sig_algo="sha384WithRSAEncryption",
        sig_hash="sha384", sig_classification="NOT_APPROVED_AFTER_2030",
    )
    issuer = leaf.model_copy(update={"fingerprint_sha256": "ca", "subject_cn": "CA", "is_ca": True})
    finding = HostFinding(
        target=Target(hostname="leaf.local"), tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="x25519",
        pq_status="not_supported", certificate_fingerprints=["leaf", "ca"],
        validation_failures=[*order, "expired"],
    )
    Scorer().calculate_scores(finding, {"leaf": leaf, "ca": issuer}, dummy_engine)
    assert f"validation failures {order} (+60)" in finding.authentication_explanation


# --------------------------------------------------------------------------------------
# What a probe found wrong is listed once, with its reference
# --------------------------------------------------------------------------------------

def _listed(rule_findings, validation_failures, level=None):
    finding = HostFinding(
        target=Target(hostname="x.example", classification=level),
        rule_findings=list(rule_findings), validation_failures=list(validation_failures),
    )
    Scorer(RuleEngine("asd_ism")).list_validation_failures(finding)
    return finding.rule_findings


def test_a_failure_the_scorer_already_listed_is_not_listed_again():
    """It was copied across by exact text, so the bare key sat beside the cited label."""
    assert _listed(["no_tls_offered (ISM-1139)"], ["no_tls_offered"]) == ["no_tls_offered (ISM-1139)"]
    assert _listed(
        ["ike_version_not_approved (ISM-1233)", "ipsec_encryption_not_aes_gcm (ISM-1771)"],
        ["ike_version_not_approved"],
    ) == ["ike_version_not_approved (ISM-1233)", "ipsec_encryption_not_aes_gcm (ISM-1771)"]


def test_a_failure_nobody_listed_gets_the_reference_the_profile_has_for_it():
    assert _listed([], ["ssh_version_not_approved"]) == ["ssh_version_not_approved (ISM-1506)"]


def test_a_failure_the_profile_has_no_reference_for_is_listed_bare():
    assert _listed([], ["expired", "self_signed"]) == ["expired", "self_signed"]


def test_a_failure_that_already_carries_its_reference_and_detail_is_kept_as_written():
    failure = "dmarc_policy_not_reject (ISM-1540): p=quarantine"
    assert _listed([failure], [failure]) == [failure]
    assert _listed([], [failure]) == [failure]


def test_two_failures_of_one_kind_with_different_detail_are_both_kept():
    failures = ["mta_sts_not_enforcing (ISM-1589): mode=testing", "mta_sts_not_enforcing (ISM-1589): mode=none"]
    assert _listed([], failures) == failures
    assert _listed([], [failures[0], failures[0]]) == [failures[0]]


def test_a_similar_name_is_a_different_finding():
    assert _listed(["symmetric_not_approved_after_2030"], ["symmetric_not_approved"]) == [
        "symmetric_not_approved_after_2030", "symmetric_not_approved",
    ]


def test_the_reference_is_the_one_for_the_targets_level():
    assert _listed([], ["key_size_below_minimum"], "OS") == ["key_size_below_minimum (ISM-0472/0474/0475/0476)"]
    assert _listed([], ["key_size_below_minimum"], "TS") == ["key_size_below_minimum (ISM-1759, ISM-1765)"]
