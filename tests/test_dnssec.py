"""DNSSEC on domain rows (R9 for NCS-2, ISM-2231 for the ISM), and the resolver that serves it.

PQScan reads DNSSEC records and does not verify signatures. Three rules shape these tests:
a resolver that hides DNSSEC records must never make a signed zone look unsigned; what was not
observed is never a breach; and `--resolver` is never used unless given.
"""
import asyncio
import struct

import pytest

from pqc_scan import checks, dns_client, domain_probe, probes
from pqc_scan import profile as rule_files
from pqc_scan.dns_client import TYPES, Answer, Record
from pqc_scan.domain_probe import DomainObservation
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine

ZONE = "example.test"
SIGNED_DNSKEY = struct.pack(">HH", TYPES["DNSKEY"], 0)


# --------------------------------------------------------------------------------------
# The DNS client
# --------------------------------------------------------------------------------------

def test_a_txt_query_is_sent_as_before_with_no_edns():
    query = dns_client.build_query(0x1234, "example.com", TYPES["TXT"])
    assert query == struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 16, 1)


def test_a_dnssec_query_sets_the_do_bit():
    query = dns_client.build_query(0x1234, "example.com", TYPES["DNSKEY"], dnssec_ok=True)
    assert struct.unpack(">H", query[10:12])[0] == 1          # one additional record
    opt = query[-11:]
    assert opt[0] == 0                                        # owner: the root
    rtype, payload, ttl, length = struct.unpack(">HHIH", opt[1:])
    assert (rtype, payload, ttl & dns_client.DNSSEC_OK, length) == (TYPES["OPT"], 1232, 0x8000, 0)


def test_the_root_is_one_zero_byte():
    assert dns_client.encode_name(".") == b"\x00" == dns_client.encode_name("")


def test_names_are_read_through_compression_pointers():
    data = b"\x00" * 12 + b"\x07example\x03com\x00" + b"\x03www\xc0\x0c"
    assert dns_client.read_name(data, 12) == ("example.com", 25)
    assert dns_client.read_name(data, 25) == ("www.example.com", 31)


@pytest.mark.parametrize("data", [
    b"\x00" * 12 + b"\xc0\x0c",                       # points at itself
    b"\x00" * 12 + b"\xc0\x10\x00\x00\x00\x00",       # points forward
    b"\x00" * 12 + b"\x05abc",                        # runs past the end
    b"\x00" * 12 + b"\x80",                           # a label type that does not exist
])
def test_a_hostile_name_raises_instead_of_looping(data):
    with pytest.raises(ValueError):
        dns_client.read_name(data, 12)


def _message(query_id, answers=(), authority=(), rcode=0):
    """A response with the question for example.test and these records."""
    question = dns_client.encode_name(ZONE) + struct.pack(">HH", TYPES["SOA"], 1)
    header = struct.pack(">HHHHHH", query_id, 0x8180 | rcode, 1, len(answers), len(authority), 0)
    body = b""
    for owner, rtype, data in (*answers, *authority):
        body += dns_client.encode_name(owner) + struct.pack(">HHIH", rtype, 1, 300, len(data)) + data
    return header + question + body


def test_answer_and_authority_records_keep_their_owner():
    data = _message(7, answers=[(ZONE, TYPES["DNSKEY"], b"\x01\x01\x03\x0e")],
                    authority=[("test", TYPES["SOA"], b"x")], rcode=0)
    answer = dns_client.parse_message(data, 7)
    assert answer.answers == [Record(ZONE, TYPES["DNSKEY"], b"\x01\x01\x03\x0e")]
    assert answer.authority == [Record("test", TYPES["SOA"], b"x")]
    with pytest.raises(ValueError, match="dns_id_mismatch"):
        dns_client.parse_message(data, 8)
    with pytest.raises(ValueError, match="truncated_record"):
        dns_client.parse_message(data[:-1], 7)


def test_a_signature_counts_only_for_its_type_and_owner():
    answer = Answer(0, [Record(ZONE, TYPES["RRSIG"], SIGNED_DNSKEY)])
    assert answer.signed(TYPES["DNSKEY"], ZONE)
    assert not answer.signed(TYPES["DNSKEY"], "other.test")
    assert not answer.signed(TYPES["DS"], ZONE)


@pytest.mark.parametrize(("given", "used"), [(None, None), ("1.1.1.1", "1.1.1.1"), (" 2606:4700::1111 ", "2606:4700::1111")])
def test_resolver_takes_an_address(given, used):
    assert dns_client.resolver_address(given) == used


@pytest.mark.parametrize("given", ["one.one.one.one", "1.1.1", "", "1.1.1.1:53"])
def test_resolver_refuses_anything_that_is_not_an_address(given):
    with pytest.raises(ValueError, match="--resolver takes an IP address"):
        dns_client.resolver_address(given)


# --------------------------------------------------------------------------------------
# What the resolver returns, and what the zone is
# --------------------------------------------------------------------------------------

def _fake_dns(monkeypatch, table, asked=None):
    """dns_client.query answered from {(name, type name): Answer or exception}."""
    names = {number: name for name, number in TYPES.items()}

    async def query(name, rtype, server, timeout, dnssec_ok=False):
        if asked is not None:
            asked.append((name, names[rtype], server, dnssec_ok))
        result = table.get((name, names[rtype]), Answer(0))
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(dns_client, "query", query)


ROOT_SIGNED = Answer(0, [Record("", TYPES["DNSKEY"], b"\x01\x01\x03\x08"), Record("", TYPES["RRSIG"], SIGNED_DNSKEY)])


@pytest.mark.parametrize(("root", "expected"), [
    (ROOT_SIGNED, True),
    (Answer(0, [Record("", TYPES["DNSKEY"], b"\x01\x01\x03\x08")]), False),   # keys, no signature
    (Answer(0), False),                                                        # NOERROR, nothing
    (Answer(2), None),                                                         # SERVFAIL
    (TimeoutError(), None),                                                    # no answer at all
])
def test_the_resolver_check_asks_for_the_root_keys(monkeypatch, root, expected):
    asked = []
    _fake_dns(monkeypatch, {("", "DNSKEY"): root, (".", "DNSKEY"): root}, asked)
    assert asyncio.run(domain_probe.resolver_check("dnssec_records", "192.0.2.53", 1.0)) is expected
    assert asked == [(".", "DNSKEY", "192.0.2.53", True)]


def _no_ds_from(parent):
    """The parent's own "no such record" answer for a DS question: its SOA in the authority section."""
    return [Record(parent, TYPES["SOA"], b"x")] if parent is not None else []


def _zone(soa=True, ds=(), keys=(), signed=True, nsec3=(), rcode=0, parent="test"):
    """The four answers for example.test. With no DS, the parent answers so unless `parent` is None."""
    table = {
        (ZONE, "SOA"): Answer(rcode, [Record(ZONE, TYPES["SOA"], b"x")] if soa else []),
        (ZONE, "DS"): Answer(0, [Record(ZONE, TYPES["DS"], struct.pack(">HBB", 1, alg, digest)) for alg, digest in ds],
                             [] if ds else _no_ds_from(parent)),
        (ZONE, "DNSKEY"): Answer(0, [Record(ZONE, TYPES["DNSKEY"], struct.pack(">HBB", 257, 3, alg)) for alg in keys]
                                 + ([Record(ZONE, TYPES["RRSIG"], SIGNED_DNSKEY)] if keys and signed else [])),
        (ZONE, "NSEC3PARAM"): Answer(0, [Record(ZONE, TYPES["NSEC3PARAM"], bytes([h, 0, 0, 0])) for h in nsec3]),
    }
    return table


def _observe(monkeypatch, table, resolver_ok=True, name=ZONE):
    _fake_dns(monkeypatch, table)
    observation = DomainObservation(domain=name)
    error = asyncio.run(domain_probe.observe_dnssec(observation, name, "192.0.2.53", 1.0, resolver_ok))
    return observation, error


def test_a_ds_and_a_signed_dnskey_set_is_signed(monkeypatch):
    observation, error = _observe(monkeypatch, _zone(ds=[(14, 4), (14, 2)], keys=[14, 14], nsec3=[1]))
    assert error is None and "dnssec" in observation.observed
    assert observation.dnssec == "signed" and observation.dnssec_zone == ZONE
    assert (observation.dnssec_algorithms, observation.dnssec_ds_digests, observation.dnssec_nsec3_hashes) == ([14], [2, 4], [1])


def test_no_ds_and_no_dnskey_is_unsigned(monkeypatch):
    observation, _ = _observe(monkeypatch, _zone())
    assert observation.dnssec == "unsigned" and observation.dnssec_algorithms == []


def test_signed_keys_the_parent_says_it_has_no_ds_for_are_not_linked(monkeypatch):
    observation, _ = _observe(monkeypatch, _zone(keys=[13], nsec3=[1]))
    assert observation.dnssec == "not_linked" and "dnssec" in observation.observed
    assert (observation.dnssec_algorithms, observation.dnssec_ds_digests, observation.dnssec_nsec3_hashes) == ([13], [], [1])


def test_keys_with_no_signature_and_no_ds_are_unsigned(monkeypatch):
    observation, _ = _observe(monkeypatch, _zone(keys=[13], signed=False))
    assert observation.dnssec == "unsigned"


@pytest.mark.parametrize("parent", [None, ZONE])      # no SOA at all; the zone's own SOA
@pytest.mark.parametrize("keys", [(), (13,)])
def test_no_ds_counts_only_when_the_parent_says_so(monkeypatch, parent, keys):
    observation, _ = _observe(monkeypatch, _zone(keys=keys, parent=parent))
    assert observation.dnssec is None and "dnssec" not in observation.observed
    assert observation.dnssec_not_observed == "the parent did not answer for the DS record"


def test_the_root_parent_counts(monkeypatch):
    table = _zone(parent="")
    observation, _ = _observe(monkeypatch, table)
    assert observation.dnssec == "unsigned"


def test_the_zone_is_found_from_the_soa_in_the_authority_section(monkeypatch):
    table = _zone(ds=[(13, 2)], keys=[13])
    table[("www." + ZONE, "SOA")] = Answer(0, [], [Record(ZONE, TYPES["SOA"], b"x")])
    observation, _ = _observe(monkeypatch, table, name="www." + ZONE)
    assert observation.dnssec == "signed" and observation.dnssec_zone == ZONE


@pytest.mark.parametrize(("table", "why"), [
    (_zone(ds=[(13, 2)]), "the parent has a DS record and the zone returned no signed DNSKEY"),
    (_zone(ds=[(13, 2)], keys=[13], signed=False), "the parent has a DS record and the zone returned no signed DNSKEY"),
    (_zone(rcode=2), "the resolver returned SERVFAIL"),
    (_zone(soa=False), "no zone found for the name"),
])
def test_what_does_not_say_unsigned_is_not_observed(monkeypatch, table, why):
    observation, _ = _observe(monkeypatch, table)
    assert "dnssec" not in observation.observed and observation.dnssec is None
    assert observation.dnssec_not_observed == why


def test_an_alias_into_another_zone_is_not_observed(monkeypatch):
    table = _zone()
    table[(ZONE, "SOA")] = Answer(0, [], [Record("cdn.example", TYPES["SOA"], b"x")])
    observation, _ = _observe(monkeypatch, table)
    assert observation.dnssec is None and observation.dnssec_not_observed == "no zone found for the name"


def test_a_resolver_that_hides_dnssec_records_never_makes_a_zone_unsigned(monkeypatch):
    asked = []
    _fake_dns(monkeypatch, _zone(), asked)
    observation = DomainObservation(domain=ZONE)
    asyncio.run(domain_probe.observe_dnssec(observation, ZONE, "192.0.2.53", 1.0, False))
    assert observation.dnssec is None and "dnssec" not in observation.observed
    assert observation.dnssec_not_observed == "resolver doesn't return DNSSEC records"
    assert asked == []     # nothing more is asked of a resolver that cannot answer it


def test_a_failed_lookup_is_returned_and_not_observed(monkeypatch):
    table = _zone()
    table[(ZONE, "DS")] = TimeoutError("slow")
    observation, error = _observe(monkeypatch, table)
    assert observation.dnssec_not_observed == "DNS lookup failed"
    assert error == f"DNS {ZONE} DNSSEC: TimeoutError: slow"


def test_the_resolver_is_asked_once_however_many_domains(monkeypatch):
    asked = []
    table = {**_zone(), ("", "DNSKEY"): ROOT_SIGNED, (".", "DNSKEY"): ROOT_SIGNED}
    table[("other.test", "SOA")] = Answer(0, [Record("other.test", TYPES["SOA"], b"x")])
    table[("other.test", "DS")] = Answer(0, [], _no_ds_from("test"))
    _fake_dns(monkeypatch, table, asked)

    async def nothing(*_args, **_kwargs):
        return []

    monkeypatch.setattr(domain_probe, "resolve_txt", nothing)
    cache: dict = {}

    async def both():
        return await asyncio.gather(*(
            domain_probe.probe_domain(name, 1.0, {"dnssec"}, "192.0.2.53", cache) for name in (ZONE, "other.test")
        ))

    first, second = asyncio.run(both())
    assert first.dnssec == second.dnssec == "unsigned"
    assert [item for item in asked if item[0] in ("", ".")] == [(".", "DNSKEY", "192.0.2.53", True)]
    assert all(item[2] == "192.0.2.53" for item in asked)


def test_a_failed_dnssec_lookup_does_not_make_the_domain_unmeasured(monkeypatch):
    # SPF and DMARC answered. The DNSSEC lookup failing is one row line, not a DNS failure.
    table = {("", "DNSKEY"): ROOT_SIGNED, (".", "DNSKEY"): ROOT_SIGNED, (ZONE, "SOA"): TimeoutError()}
    _fake_dns(monkeypatch, table)

    async def spf(name, timeout=5.0, server=None):
        return ["v=spf1 -all"] if name == ZONE else []

    monkeypatch.setattr(domain_probe, "resolve_txt", spf)
    observation = asyncio.run(domain_probe.probe_domain(ZONE, 1.0, {"spf", "dmarc", "dnssec"}, "192.0.2.53"))
    assert observation.not_testable_reason is None
    assert observation.dnssec_not_observed == "DNS lookup failed"
    assert any("DNSSEC" in error for error in observation.errors)


# --------------------------------------------------------------------------------------
# What each profile makes of it
# --------------------------------------------------------------------------------------

def _row(monkeypatch, profile, observation, level=None, resolver=None):
    asked = {}

    async def fake(domain, timeout, wanted=None, server=None, resolver_checks=None):
        asked.update(wanted=wanted, server=server)
        return observation

    monkeypatch.setattr(probes, "probe_domain", fake)
    context = probes.ProbeContext(engine=RuleEngine(profile), resolver=resolver)
    target = Target(hostname=ZONE, port=0, protocol="domain", classification=level)
    finding = asyncio.run(probes.probe_domain_target(target, context))
    return finding, asked


def _signed(algorithms=(14,), digests=(4,), nsec3=()):
    return DomainObservation(domain=ZONE, dnssec="signed", dnssec_zone=ZONE, dnssec_algorithms=list(algorithms),
                             dnssec_ds_digests=list(digests), dnssec_nsec3_hashes=list(nsec3), observed={"dnssec"})


def test_the_ism_counts_an_unsigned_zone_against_ism_2231(monkeypatch):
    finding, asked = _row(monkeypatch, "asd_ism", DomainObservation(domain=ZONE, dnssec="unsigned", observed={"dnssec"}))
    assert "dnssec" in asked["wanted"]
    assert "dnssec_not_signed (ISM-2231)" in finding.validation_failures


def test_the_ism_judges_no_algorithm(monkeypatch):
    finding, _ = _row(monkeypatch, "asd_ism", _signed(algorithms=[8], digests=[1], nsec3=[1]))
    assert not [item for item in finding.rule_findings if item.startswith("dnssec")]
    assert finding.observations["dnssec"] == "signed (signatures not verified by PQScan)"


def test_ncs2_notes_an_unsigned_zone_and_does_not_count_it(monkeypatch):
    finding, _ = _row(monkeypatch, "nca_ncs2", DomainObservation(domain=ZONE, dnssec="unsigned", observed={"dnssec"}))
    assert "dnssec_not_signed (NCS2-4-4, informational)" in finding.rule_findings
    assert not finding.validation_failures


def _not_linked(algorithms=(14,)):
    return DomainObservation(domain=ZONE, dnssec="not_linked", dnssec_zone=ZONE, dnssec_algorithms=list(algorithms),
                             observed={"dnssec"})


def test_the_ism_counts_a_zone_not_linked_from_its_parent_against_ism_2231(monkeypatch):
    finding, _ = _row(monkeypatch, "asd_ism", _not_linked())
    assert finding.validation_failures == ["dnssec_not_linked (ISM-2231)"]
    assert "dnssec_not_signed (ISM-2231)" not in finding.rule_findings
    assert finding.observations["dnssec"] == "signed, but not linked from the parent (no DS record)"


def test_ncs2_notes_a_zone_not_linked_and_still_judges_its_algorithm(monkeypatch):
    finding, _ = _row(monkeypatch, "nca_ncs2", _not_linked(algorithms=[13]))
    assert [item for item in finding.rule_findings if item.startswith("dnssec")] == [
        "dnssec_not_linked (NCS2-4-4, informational)",
        "dnssec_algorithm_not_accepted (NCS2-4-4-1): ECDSAP256SHA256",
    ]
    assert finding.validation_failures == ["dnssec_algorithm_not_accepted (NCS2-4-4-1): ECDSAP256SHA256"]


def test_ncs2_names_every_number_it_does_not_accept(monkeypatch):
    finding, _ = _row(monkeypatch, "nca_ncs2", _signed(algorithms=[13, 14], digests=[1, 2], nsec3=[1]))
    assert finding.validation_failures == [
        "dnssec_algorithm_not_accepted (NCS2-4-4-1): ECDSAP256SHA256",
        "dnssec_ds_digest_not_accepted (NCS2-4-1-1, NCS2-2-3): SHA-1",
        "dnssec_nsec3_hash_not_accepted (NCS2-4-1-1, NCS2-2-3): SHA-1",
    ]
    assert finding.observations["dnssec_algorithms"] == ["ECDSAP256SHA256", "ECDSAP384SHA384"]


def test_ncs2_reads_the_lists_at_the_targets_level(monkeypatch):
    basic, _ = _row(monkeypatch, "nca_ncs2", _signed(algorithms=[16], digests=[2]))
    advanced, _ = _row(monkeypatch, "nca_ncs2", _signed(algorithms=[16], digests=[2]), level="advanced")
    assert basic.validation_failures == []
    assert advanced.validation_failures == ["dnssec_ds_digest_not_accepted (NCS2-4-1-1, NCS2-2-3): SHA-256"]


def test_an_unknown_number_is_named_and_not_accepted(monkeypatch):
    finding, _ = _row(monkeypatch, "nca_ncs2", _signed(algorithms=[99]))
    assert finding.validation_failures == ["dnssec_algorithm_not_accepted (NCS2-4-4-1): number 99"]


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_dnssec_that_was_not_observed_is_never_a_breach(monkeypatch, profile):
    observation = DomainObservation(domain=ZONE, dnssec_not_observed="resolver doesn't return DNSSEC records",
                                    observed={"hsts"}, hsts="max-age=1", hsts_max_age=1)
    finding, _ = _row(monkeypatch, profile, observation)
    reference = "ISM-2231" if profile == "asd_ism" else "NCS2-4-4"
    assert f"dnssec ({reference}) (not observed: resolver doesn't return DNSSEC records)" in finding.rule_findings
    assert not [item for item in finding.validation_failures if "dnssec" in item]
    assert "dnssec" not in finding.observations


def test_the_resolver_goes_to_the_domain_probe_only_when_given(monkeypatch):
    _, asked = _row(monkeypatch, "asd_ism", _signed())
    assert asked["server"] is None
    _, asked = _row(monkeypatch, "asd_ism", _signed(), resolver="192.0.2.53")
    assert asked["server"] == "192.0.2.53"


# --------------------------------------------------------------------------------------
# The profile files
# --------------------------------------------------------------------------------------

def test_every_accepted_name_is_an_iana_name():
    for profile in rule_files.available_profiles():
        engine = RuleEngine(profile)
        for level in [None, *engine.rules["profile"]["levels"]]:
            block = (engine.at(level).rules.get("domain") or {}).get("dnssec") or {}
            for key, table in (("accepted_algorithms", "algorithms"), ("accepted_ds_digests", "ds_digests"),
                               ("accepted_nsec3_hashes", "nsec3_hashes")):
                assert set(block.get(key) or []) <= set(rule_files.common()["dnssec_names"][table].values())


def _copy(tmp_path, monkeypatch):
    import shutil

    rules = tmp_path / "rules"
    shutil.copytree(rule_files.RULES_DIR, rules, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rule_files, "RULES_DIR", rules)
    rule_files.common.cache_clear()
    return rules


def test_a_misspelt_algorithm_stops_the_load(tmp_path, monkeypatch):
    rules = _copy(tmp_path, monkeypatch)
    path = rules / "nca_ncs2.yaml"
    text = path.read_text(encoding="utf-8")
    old = 'accepted_algorithms: ["ECDSAP384SHA384", "ED448"]     # NCS2-4-4-1'
    assert text.count(old) == 1
    path.write_text(text.replace(old, 'accepted_algorithms: ["ECDSA-P384", "ED448"]'), encoding="utf-8")
    try:
        with pytest.raises(rule_files.ProfileError, match="ECDSA-P384 is not an IANA name"):
            RuleEngine("nca_ncs2")
    finally:
        rule_files.common.cache_clear()


def test_a_level_must_say_again_whether_signing_is_required(tmp_path, monkeypatch):
    rules = _copy(tmp_path, monkeypatch)
    path = rules / "nca_ncs2.yaml"
    text = path.read_text(encoding="utf-8")
    old = '''    domain:
      dnssec:
        required: false
'''
    assert text.count(old) == 1
    path.write_text(text.replace(old, "    domain:\n      dnssec:\n"), encoding="utf-8")
    try:
        with pytest.raises(rule_files.ProfileError, match="required"):
            RuleEngine("nca_ncs2")
    finally:
        rule_files.common.cache_clear()


def test_a_resolver_check_of_a_type_pqscan_cannot_ask_stops(tmp_path, monkeypatch):
    rules = _copy(tmp_path, monkeypatch)
    path = rules / "common.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count('    type: "DNSKEY"\n') == 1
    path.write_text(text.replace('    type: "DNSKEY"\n', '    type: "DNSKEYS"\n'), encoding="utf-8")
    try:
        with pytest.raises(rule_files.ProfileError, match="DNSKEYS"):
            rule_files.resolver_checks()
    finally:
        rule_files.common.cache_clear()


# --------------------------------------------------------------------------------------
# Provisional references (D1)
# --------------------------------------------------------------------------------------

def test_the_three_december_controls_are_provisional_with_their_page():
    block = RuleEngine("asd_ism").rules["profile"]
    provisional = rule_files.provisional_references(block)
    assert sorted(provisional) == ["ISM-2231", "ISM-2232", "ISM-2233"]
    assert {(item["document"], item["page"], item["pdf_page"]) for item in provisional.values()} == {
        ("Information security manual (December 2026)", 229, 234)
    }
    result = checks.check_references("asd_ism")
    assert result.ok, result.detail
    assert "provisional, not yet in ASD's catalog: ISM-2231 (Information security manual (December 2026), page 229)" in result.detail


def test_a_provisional_entry_the_catalog_now_has_is_named_as_one_that_can_go(tmp_path, monkeypatch):
    rules = _copy(tmp_path, monkeypatch)
    catalog = rules / "ism_controls.txt"
    catalog.write_text(catalog.read_text(encoding="utf-8") + "ISM-2231\tDNSSEC signing\n", encoding="utf-8")
    try:
        result = checks.check_references("asd_ism")
        assert result.ok, result.detail
        assert "provisional entries can go: ISM-2231" in result.detail
        assert "ISM-2231 (Information" not in result.detail
    finally:
        rule_files.common.cache_clear()


def test_a_reference_neither_listed_nor_provisional_still_fails(tmp_path, monkeypatch):
    rules = _copy(tmp_path, monkeypatch)
    path = rules / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    old = '  "dnssec_not_signed": "ISM-2231"\n'
    assert text.count(old) == 1
    path.write_text(text.replace(old, '  "dnssec_not_signed": "ISM-2299"\n'), encoding="utf-8")
    try:
        result = checks.check_references("asd_ism")
        assert not result.ok and "ISM-2299" in result.detail
    finally:
        rule_files.common.cache_clear()


# --------------------------------------------------------------------------------------
# No resolver to ask (no fallback to a public resolver since 0.8.0)
# --------------------------------------------------------------------------------------

UNREAD = "no system resolver found; use --resolver"


@pytest.mark.parametrize(("servers", "chosen"), [
    (["10.0.0.53"], "10.0.0.53"),
    (["fe80::1", "10.0.0.53", "10.0.0.54"], "10.0.0.53"),
    (["fe80::1"], None),                    # an IPv6 resolver only: PQScan's queries go over IPv4
    ([], None),
])
def test_the_system_resolver_is_the_first_ipv4_nameserver_and_none_without_one(monkeypatch, servers, chosen):
    monkeypatch.setattr(dns_client, "_nameservers", lambda: servers)
    assert dns_client.system_resolver() == chosen


@pytest.mark.parametrize("platform", ["linux", "darwin", "freebsd"])
def test_other_systems_read_resolv_conf(tmp_path, platform):
    conf = tmp_path / "resolv.conf"
    conf.write_text("# made by hand\nsearch example\nnameserver fe80::1\nnameserver 10.0.0.53\noptions edns0\n",
                    encoding="utf-8")
    assert dns_client.nameservers_for(platform, resolv_conf=str(conf)) == ["fe80::1", "10.0.0.53"]
    assert dns_client.nameservers_for(platform, resolv_conf=str(tmp_path / "none")) == []


class FakeRegistry:
    """HKEY_LOCAL_MACHINE as a test lays it out: {key path: {value name: value}}."""

    def __init__(self, keys):
        self.keys = keys

    def value(self, path, name):
        return self.keys.get(path, {}).get(name)

    def subkeys(self, path):
        prefix = path + "\\"
        return [key[len(prefix):] for key in self.keys if key.startswith(prefix) and "\\" not in key[len(prefix):]]


TCPIP = dns_client.TCPIP_PARAMETERS


def _interface(guid, enabled=True, **values):
    """An interface, its adapter's connection key and the device behind it."""
    device = f"PCI\\VEN_8086\\{guid}"
    keys = {rf"{TCPIP}\Interfaces\{guid}": values,
            rf"{dns_client.NETWORK_ADAPTERS}\{guid}\Connection": {"PnpInstanceID": device}}
    if enabled is not None:
        keys[rf"{dns_client.DEVICES}\{device}"] = {"ConfigFlags": 0 if enabled else dns_client.CONFIGFLAG_DISABLED}
    return keys


@pytest.mark.parametrize(("keys", "expected"), [
    # The resolvers DHCP gave the machine, kept with the TCP/IP parameters.
    ({TCPIP: {"DhcpNameServer": "10.0.0.1 10.0.0.2"}}, ["10.0.0.1", "10.0.0.2"]),
    # One set by hand comes before, and instead of, what DHCP gave in the same place.
    ({TCPIP: {"NameServer": "10.9.9.9", "DhcpNameServer": "10.0.0.1"}}, ["10.9.9.9"]),
    # An empty NameServer is "not set by hand".
    ({TCPIP: {"NameServer": "", "DhcpNameServer": "10.0.0.1"}}, ["10.0.0.1"]),
    # Then each enabled interface, a list written with commas or spaces.
    ({TCPIP: {}, **_interface("{A}", DhcpNameServer="192.168.1.1,192.168.1.2")}, ["192.168.1.1", "192.168.1.2"]),
    ({TCPIP: {"DhcpNameServer": "10.0.0.1"}, **_interface("{A}", NameServer="10.0.0.1 10.0.0.3")},
     ["10.0.0.1", "10.0.0.3"]),
    # A disabled adapter, or one whose device cannot be found, is left out: its settings may be stale.
    ({TCPIP: {}, **_interface("{A}", enabled=False, DhcpNameServer="192.168.1.1")}, []),
    ({TCPIP: {}, **_interface("{A}", enabled=None, DhcpNameServer="192.168.1.1")}, []),
    # A machine with no resolver anywhere.
    ({}, []),
])
def test_windows_reads_its_resolvers_from_the_registry(keys, expected):
    registry = FakeRegistry(keys)
    assert dns_client.nameservers_for("win32", registry=registry) == expected


def test_the_registry_reader_uses_winreg_as_windows_has_it(monkeypatch):
    # winreg exists only on Windows, so a stand-in with its calls is put in its place: the
    # reader is then tested the same on every OS.
    import sys
    import types

    keys = {TCPIP: {"DhcpNameServer": "10.0.0.1"}, **_interface("{A}", NameServer="10.0.0.2")}

    class Key:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def open_key(root, path):
        assert root == "HKLM"
        if path not in keys and not any(key.startswith(path + "\\") for key in keys):
            raise FileNotFoundError(path)
        return Key(path)

    def query_value(key, name):
        if name not in keys.get(key.path, {}):
            raise FileNotFoundError(name)
        return keys[key.path][name], 1

    def enum_key(key, index):
        names = FakeRegistry(keys).subkeys(key.path)
        if index >= len(names):
            raise OSError("no more data")
        return names[index]

    winreg = types.SimpleNamespace(HKEY_LOCAL_MACHINE="HKLM", OpenKey=open_key, QueryValueEx=query_value,
                                   EnumKey=enum_key)
    monkeypatch.setitem(sys.modules, "winreg", winreg)
    registry = dns_client._WindowsRegistry()
    assert registry.value(TCPIP, "DhcpNameServer") == "10.0.0.1"
    assert registry.value(TCPIP, "NameServer") is None
    assert registry.value(r"SYSTEM\Nothing", "NameServer") is None
    assert registry.subkeys(TCPIP + r"\Interfaces") == ["{A}"]
    assert registry.subkeys(r"SYSTEM\Nothing") == []
    assert dns_client.nameservers_for("win32") == ["10.0.0.1", "10.0.0.2"]


def test_on_windows_the_system_resolver_comes_from_the_registry(monkeypatch):
    registry = FakeRegistry({TCPIP: {}, **_interface("{A}", DhcpNameServer="fe80::1 192.168.1.1")})
    monkeypatch.setattr(dns_client, "_nameservers", lambda: dns_client.nameservers_for("win32", registry=registry))
    assert dns_client.system_resolver() == "192.168.1.1"


def _probe_with_no_resolver(monkeypatch, wanted):
    sent = []

    async def query(*args, **kwargs):
        sent.append(args)
        raise AssertionError("no query may be sent without a resolver")

    async def site(domain, timeout):
        return "max-age=31536000", 31536000, True

    monkeypatch.setattr(dns_client, "query", query)
    monkeypatch.setattr(dns_client, "exchange", query)
    monkeypatch.setattr(domain_probe, "_system_resolver", lambda: None)
    monkeypatch.setattr(domain_probe, "_fetch_hsts", site)
    observation = asyncio.run(domain_probe.probe_domain(ZONE, 1.0, set(wanted)))
    assert sent == []
    return observation


def test_with_no_resolver_nothing_is_sent_and_every_dns_check_says_why(monkeypatch):
    observation = _probe_with_no_resolver(monkeypatch, domain_probe.DOMAIN_CHECKS)
    assert observation.dns_not_observed == UNREAD and observation.dnssec_not_observed == UNREAD
    assert observation.observed == {"hsts"}
    assert observation.not_testable_reason == "no_resolver"


def test_with_no_resolver_a_profile_without_email_checks_is_judged_on_hsts(monkeypatch):
    observation = _probe_with_no_resolver(monkeypatch, {"hsts", "dnssec"})
    assert observation.not_testable_reason is None and observation.observed == {"hsts"}


def test_a_resolver_given_is_used_even_when_the_system_has_none(monkeypatch):
    monkeypatch.setattr(domain_probe, "_system_resolver", lambda: None)
    asked = []

    async def txt(name, timeout=5.0, server=None):
        asked.append(server)
        return []

    monkeypatch.setattr(domain_probe, "resolve_txt", txt)
    observation = asyncio.run(domain_probe.probe_domain(ZONE, 1.0, {"spf"}, "192.0.2.53"))
    assert asked == ["192.0.2.53"] and observation.dns_not_observed is None


@pytest.mark.parametrize(("profile", "reference"), [("asd_ism", "ISM"), ("nca_ncs2", "NCS2")])
def test_the_row_points_at_resolver_for_every_dns_check(monkeypatch, profile, reference):
    observation = DomainObservation(domain=ZONE, hsts="max-age=1", hsts_max_age=1, observed={"hsts"},
                                    dns_not_observed=UNREAD, dnssec_not_observed=UNREAD)
    finding, asked = _row(monkeypatch, profile, observation)
    unread = [item for item in finding.rule_findings if "(not observed: " in item]
    dns_wanted = asked["wanted"] & domain_probe.DNS_CHECKS
    assert len(unread) == len(dns_wanted) and all(item.endswith(f"(not observed: {UNREAD})") for item in unread)
    assert all(reference in item for item in unread)
    assert not [item for item in finding.rule_findings if "inconclusive" in item]


def test_a_row_with_no_resolver_says_so_in_its_explanation():
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    row = HostFinding(target=Target(hostname=ZONE, port=0, protocol="domain"), service="domain",
                      not_testable_reason="no_resolver")
    Scorer(RuleEngine("asd_ism")).calculate_scores(row, {}, RuleEngine("asd_ism"))
    assert row.authentication_explanation == f"Not measured ({UNREAD})."
