# Requests from the NCA profile: inbox

New requests and changes since Core moved the inbox into `nca.md` (701bfae, 2026-12-15). Format:
docs/profile-spec.md, section 9. Core moves each entry into `nca.md` and answers it there.

## Change to R17: accepted groups that fall short of NCS2-2-5-2 or the level

Asked: 2026-12-15, NCA profile (Nayef's review of 537a598). For 0.7.1, with R17 and R20.
Need: R17 judges the groups a server accepts on the class with the role `not_accepted`. Under
NCS-2 the most common case falls outside it: a server that picks SecP384r1MLKEM1024 and still
accepts X25519MLKEM768 from a client that offers only that group. X25519MLKEM768 is NOT_PAIRED at
basic and BELOW_LEVEL at advanced, which have no role (see R20), so R17 as answered says nothing.
4-3-2-2 still limits the server to accepted algorithms, and 2-5-2 and 2-5-4-2 rule that group out.

The group probe already asks for each group on its own on TLS 1.3 (`groups_supported`), so the
evidence is there.

```yaml
class_findings:
  tls.accepted_groups:
    "NOT_PAIRED": ["post_quantum_group_accepted_below_choice"]
    "BELOW_LEVEL": ["post_quantum_group_accepted_below_choice"]
controls:
  "post_quantum_group_accepted_below_choice": "NCS2-4-3-2-2, NCS2-2-5-2, NCS2-2-5-4-2"
```

Raised only where the group the server picks is ranked above the accepted one, so a server whose
best group is X25519MLKEM768 gets the R20 finding for its choice and not this one too. A key of
its own, apart from `unapproved_group_accepted`, so Nayef can decide its band apart: most public
sites that offer SecP384r1MLKEM1024 will keep X25519MLKEM768 for browsers. On TLS 1.2, "not
observed", as in R17.

## R22: IKE hybrids by additional key exchange (RFC 9370)

Asked: 2026-12-15, NCA profile. For 0.7.1.
Need: NCS2-2-5-2 asks for ML-KEM in a hybrid with an accepted classical algorithm. In IKEv2 that
hybrid is RFC 9370: a classical group in Transform Type 4 and ML-KEM in an Additional Key Exchange
transform. The probe offers and reads Transform Types 1 to 4 only, so:

- a gateway that runs P-384 with ML-KEM-768 as ADDKE1 reads as P-384 alone, "classical_only", in
  band 1 or 2, where it meets 2-5-2 at basic;
- the only post-quantum IKE result the profile can give is ML-KEM in Transform Type 4, which is
  NOT_PAIRED.

It is observable, from IKE_SA_INIT alone:

- RFC 9370 section 2.2.1: additional key exchanges are "negotiated using the standard IKEv2
  mechanism via SA payload", in IKE_SA_INIT. Types 6 to 12 are ADDKE1 to ADDKE7.
- RFC 9370 section 2.1: the responder returns the transforms it chose "in the IKE_SA_INIT
  response message". Section 2.2.1 shows an SAr1 with the chosen ADDKE transforms and the
  declined ones left out.
- The additional KE payloads themselves travel in IKE_INTERMEDIATE, which is encrypted (section
  2.2.2), so the probe needs only the SA payload of the response, not the exchange.
- IANA, Transform Type 4 - Key Exchange Method Transform IDs (shared by ADDKE1 to ADDKE7):
  35 ml-kem-512, 36 ml-kem-768, 37 ml-kem-1024 (draft-ietf-ipsecme-ikev2-mlkem, section 2.2,
  registry updated 2026-11-13). 0 is NONE. The probe already names 35 to 37.
- Section 2.2.1: an initiator may add NONE to an ADDKE type it treats as optional, and a type left
  out counts as NONE. So the probe can offer ADDKE1 with ML-KEM-1024, ML-KEM-768 and NONE, and a
  gateway without post-quantum still answers. Core should check how gateways that do not know
  types 6 to 12 treat the proposal (RFC 7296 section 3.3.6), and offer a second proposal without
  them if needed.

What the profile needs:

```yaml
checks:
  "ipsec.additional_key_exchange": "on"
```

The engine judges the pair: Transform Type 4 against `ipsec.dh_groups` and each chosen ADDKE
against the same table, and the pair is a hybrid where one is post-quantum and the other an
accepted classical group. With the tables as they are: P-384 with ML-KEM-768 or ML-KEM-1024 at
basic, P-521 with ML-KEM-1024 at advanced, take the readiness state `hybrid_accepted`. P-521 with
ML-KEM-768 at advanced is `pq_below_level`. ML-KEM in Transform Type 4 stays NOT_PAIRED. Where the
gateway declines every ADDKE, the result is as today. The names to report: `ADDKE1:ML_KEM_768`
and so on, in `ipsec.dh_groups` or a field of their own, as Core prefers.
