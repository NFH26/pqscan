# Requests from the NCA profile, not yet in nca.md

Core owns `docs/requests/nca.md`. The NCA profile adds here only and never edits that file. Core
moves each entry into `nca.md` and answers it there. Format: docs/profile-spec.md, section 9.

A "Change to Rn" entry replaces part of request Rn. Its YAML is the whole YAML of the request as
it should now read, so it can replace the old block. Everything here was written after Core took
over `nca.md` in 8377cf1, most of it after the independent review of 2026-12-15.

## Change to R4: the PQC level of a root
Status: open
Asked: 2026-12-15, NCA profile
Need: two additions to R4.

- 5-1-3-1 accepts only the advanced PQC algorithms for a root, at both levels: ML-DSA-87 and
  SLH-DSA-256. 5-1-6-1 accepts basic or advanced ones for the certificates below it. So an
  ML-DSA-65, SLH-DSA-128 or SLH-DSA-192 root falls short even for a basic target. A scan sees it in
  the key of a root the server sends, and in the signature on a certificate a root issued, because
  that signature names the root's algorithm. If it is not known that the issuer is a root, the rule
  is "not observed". The signature patterns cannot do this, because they do not know the role. The
  key `not_accepted_key_types` is a suggestion; the SLH-DSA names need R13.
- A comment on brainpoolP384r1 at advanced, which is an open point of the profile.

```yaml
key_sizes:
  "RSA":
    minimum_bits: 3072                                    # NCS2-5-1-4-1
    by_role:
      "root": {minimum_bits: 4096}                        # NCS2-5-1-1-1
certificates:
  "leaf":
    max_days: 731                                         # 2 years, NCS2-5-2-3
    allowed_curves: ["secp384r1", "p-521", "ed448", "brainpoolP384r1", "brainpoolP512r1"]  # NCS2-5-1-5-1
  "intermediate":
    max_days: 1827                                        # 5 years, NCS2-5-2-2
    allowed_curves: ["secp384r1", "p-521", "ed448", "brainpoolP384r1", "brainpoolP512r1"]  # NCS2-5-1-5-1
  "root":
    max_days: 7305                                        # 20 years, NCS2-5-2-1
    allowed_curves: ["secp384r1", "p-521", "ed448", "brainpoolP384r1", "brainpoolP512r1"]  # NCS2-5-1-2-1
    not_accepted_key_types: ["ML-DSA-65", "ML-DSA-44", "SLH-DSA-SHA2-128", "SLH-DSA-SHAKE-128", "SLH-DSA-SHA2-192", "SLH-DSA-SHAKE-192"]  # NCS2-5-1-3-1
levels:
  "advanced":
    certificates:
      "leaf":
        max_days: 366                                     # 1 year, NCS2-5-2-4
        # brainpoolP384r1 at advanced is open point 6 of the profile, with both readings there:
        # NCS2-5-1-5-1 names no level, and NCS2-2-4-3-1 makes the curve basic only.
        allowed_curves: ["secp384r1", "p-521", "ed448", "brainpoolP384r1", "brainpoolP512r1"]
checks:
  "certificate.validity": "on"
controls:
  "certificate_validity_too_long": "NCS2-5-2"
  "root_key_type_not_accepted": "NCS2-5-1-3-1"
```

Answer:

## Change to R5: key exchange by level, with ML-KEM-768 at advanced as a finding
Status: open
Asked: 2026-12-15, NCA profile
Need: the decision below, and a class `BELOW_LEVEL` for it. The finding is raised the way R20
asks for, so R5 now depends on R20. The part on findings by class that was planned for R5 is R20.

Need: confirm that key exchange tables may be replaced per level in 0.7.0, from the probe to the
band. The block below is left out of the profile until then, and the report tells the reader that
advanced targets are judged by the basic lists.

At advanced the standard has no FFDH (2-4-2-2), ML-KEM-1024 only (2-5-4-2), and P-384 only where
no advanced curve is possible, such as TLS (2-4-3-1 footnote 8).

**Decided by Nayef on 2026-12-15:** at advanced, ML-KEM-768 in any form is a finding, because
2-5-4-2 lists only ML-KEM-1024. The band stays 4, because the host does use post-quantum, and the
fix is to move to ML-KEM-1024. The same holds for the ML-KEM-768 and ML-KEM-512 methods in SSH
and ML_KEM_768 in IKE.

So the advanced tables need one more class, `BELOW_LEVEL`, with a post-quantum state in band 4 and
a finding through R20. It is judged on the negotiated group (TLS, IKE) or the best
offered method (SSH). In TLS and IKE these groups also break the hybrid rule, so they raise both
findings.

```yaml
# base profile, added once Core supports it
classifications:                          # after NOT_PAIRED, before NOT_QUANTUM_SAFE
  - name: "BELOW_LEVEL"                   # post-quantum, but not at the target's level
pq_readiness:                             # after pq_not_paired
  - name: "pq_below_level"
    post_quantum: true
    from: ["BELOW_LEVEL"]
    label: "Post-quantum, below this level"
    short: "PQ (level)"
    tone: "warning"
    tile: "Post-quantum, below the level"
    note: "post-quantum in use, with a parameter set the advanced level does not accept"
class_findings:
  "key_exchange_groups":
    "BELOW_LEVEL": ["key_exchange_below_level", "key_exchange_not_paired"]
  "ipsec.dh_groups":
    "BELOW_LEVEL": ["key_exchange_below_level", "key_exchange_not_paired"]
  "ssh.key_exchange":
    "BELOW_LEVEL": ["key_exchange_below_level"]
controls:
  "key_exchange_below_level": "NCS2-2-5-4-2"
remediation:
  readiness:
    "pq_below_level":
      priority: 2
      effort: "config"
      action: "Move to ML-KEM-1024 in a hybrid: SecP384r1MLKEM1024 on TLS 1.3, and mlkem1024nistp384-sha384 on SSH. On IKEv2, use a classical group such as P-521 and add ML-KEM-1024 as an additional key exchange."
      why: "At the advanced level NCS2-2-5-4-2 accepts ML-KEM-1024 only, and NCS2-2-5-2 asks for it in a hybrid."
# scoring file
#   confidentiality.key_exchange."BELOW_LEVEL": 20
#   confidentiality.ipsec_encryption."BELOW_LEVEL": 0
#   authentication.signature_algorithm."BELOW_LEVEL": 20
#   readiness_band.levels.4.requires_readiness: ["pq_open_reading", "pq_not_paired", "pq_below_level"]
levels:
  "advanced":
    key_exchange_groups:
      "ACCEPTED": ["SecP384r1MLKEM1024"]                  # NCS2-2-5-4-2, NCS2-2-4-3-1 footnote 8
      "OPEN_READING": []
      "NOT_PAIRED": ["MLKEM1024"]                         # alone, not a hybrid: NCS2-2-5-2
      "BELOW_LEVEL": ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"]  # NCS2-2-5-4-2
      "NOT_QUANTUM_SAFE": ["p-521", "x448", "secp384r1"]  # NCS2-2-4-3-2, NCS2-2-4-3-1 footnote 8
      "REVIEW": []
      "NOT_ACCEPTED": ["x25519", "secp256r1", "secp224r1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "MLKEM512", "rsa_kx", "anon_dh"]  # FFDH: NCS2-2-4-2-2
    ssh:
      key_exchange:
        "ACCEPTED": ["mlkem1024nistp384-sha384"]          # NCS2-4-5-3-2
        "OPEN_READING": ["mlkem1024-sha384"]              # NCS2-4-5-3-2, open point 1
        "BELOW_LEVEL": ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem768-sha256", "mlkem512-sha256"]  # NCS2-4-5-3-1 only
        "NOT_QUANTUM_SAFE": ["ecdh-sha2-nistp521", "curve448-sha512"]  # NCS2-4-5-3-2
        "REVIEW": []
        "NOT_ACCEPTED": ["ecdh-sha2-nistp384", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256", "diffie-hellman-group15-sha512", "diffie-hellman-group16-sha512", "diffie-hellman-group17-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256", "rsa1024-sha1", "rsa2048-sha256", "ecdh-sha2-1.3.132.0.10"]
    ipsec:
      dh_groups:
        "ACCEPTED": []
        "OPEN_READING": []
        "NOT_PAIRED": ["ML_KEM_1024"]                     # alone, not a hybrid: NCS2-2-5-2
        "BELOW_LEVEL": ["ML_KEM_768"]                     # NCS2-2-5-4-2
        "NOT_QUANTUM_SAFE": ["ECP_521", "CURVE448", "brainpoolP512r1"]  # NCS2-2-4-3-2
        "REVIEW": []
        "NOT_ACCEPTED": ["ECP_384", "brainpoolP384r1", "ECP_256", "CURVE25519", "MODP_768", "MODP_1024", "MODP_1536", "MODP_2048", "MODP_3072", "MODP_4096", "MODP_6144", "MODP_8192", "ML_KEM_512"]
```

Expected with this in place, at advanced: X25519MLKEM768 band 4 with both findings;
SecP384r1MLKEM1024 band 5; P-384 on TLS band 2; FFDH-3072 band 1. At basic nothing changes beyond
R20. Tried in a throwaway clone with the weights above: everything here except `class_findings`
loads today and gives these bands.

The AES key length in IKE is unchanged:

`classify_ipsec` gets the transform name only. AES with a 128-bit or 192-bit key is basic
(NCS2-2-2-1-1) and with a 256-bit key is advanced (NCS2-2-2-1-2). Please let a table name the key
length, for example `ENCR_AES_GCM_16_256`, with the bare name as the fallback.

Answer:

## Change to R6: the key of a certificate, after the independent review
Status: open
Asked: 2026-12-15, NCA profile
Need: three changes to R6.

- A DH key is `NOT_ACCEPTED` at both levels: 5-1-1 to 5-1-6 name RSA, curves and PQC and nothing
  else.
- An ML-DSA or SLH-DSA key alone is `NOT_PAIRED`, because 2-5-2 asks for a hybrid. At advanced
  ML-DSA-87 is `NOT_PAIRED`, not `ACCEPTED`. The finding `certificate_key_not_paired` is raised
  through R20, with effort "vendor".
- ML-DSA-44 cites open point 5.

```yaml
levels:
  "advanced":
    public_key_algorithms:
      "ML-DSA-87": "NOT_PAIRED"                           # NCS2-2-5-6-2 alone, NCS2-2-5-2
      "ML-DSA-65": "NOT_ACCEPTED"                         # basic only, NCS2-2-5-6-1
      "ML-DSA-44": "NOT_ACCEPTED"                         # NCS2-2-5-6 footnote 10, open point 5
      "ML-DSA": "REVIEW"
      "SLH-DSA": "REVIEW"                                 # the parameter set decides, NCS2-2-5-7; NOT_PAIRED at best
      "RSA": "NOT_QUANTUM_SAFE"                           # NCS2-4-3-4 footnote 25
      "ECDSA": "NOT_QUANTUM_SAFE"
      "Ed448": "NOT_QUANTUM_SAFE"
      "DH": "NOT_ACCEPTED"                                # NCS2-5-1-1 to NCS2-5-1-6
      "Ed25519": "NOT_ACCEPTED"
      "DSA": "NOT_ACCEPTED"
      "Unknown": "REVIEW"
checks:
  "certificate.key_type": "on"
controls:
  "certificate_key_not_accepted": "NCS2-5-1-4, NCS2-5-1-5, NCS2-5-1-6"
  "certificate_key_not_paired": "NCS2-2-5-2, NCS2-5-1-6-1"
class_findings:                                           # R20
  "public_key_algorithms":
    "NOT_PAIRED": ["certificate_key_not_paired"]
```

Answer:

## Change to R7: the two readings of 5-1-10
Status: open
Asked: 2026-12-15, NCA profile
Need: a `verify:` comment with both readings. The table is unchanged.

```yaml
certificates:
  # verify: NCS2-5-1-10 does not say whose key it means, and gives no table of strengths. Reading
  # one: the key that signed, so the issuer's, because the hash is part of that signature. Reading
  # two: the key in the certificate, so the subject's. Reading one is followed, with the strengths
  # of NIST SP 800-57 part 1.
  "hash_strength":                                        # NCS2-5-1-10
    "RSA": ["sha256", "sha384", "sha512", "sha512-256", "sha3-256", "sha3-384", "sha3-512"]
    "secp384r1": ["sha384", "sha512", "sha3-384", "sha3-512"]
    "brainpoolP384r1": ["sha384", "sha512", "sha3-384", "sha3-512"]
    "p-521": ["sha512", "sha3-512"]
    "brainpoolP512r1": ["sha512", "sha3-512"]
checks:
  "certificate.hash_strength": "on"
controls:
  "certificate_hash_below_key_strength": "NCS2-5-1-10"
```

Answer:

## Change to R8: ML-DSA alone in the TLS handshake, and the advanced level
Status: open
Asked: 2026-12-15, NCA profile
Need: three changes to R8.

- The fix for `rsa_pkcs1_*` in the handshake is "config": it is the server's own choice.
- The IANA SignatureScheme registry has ML-DSA alone and no hybrid with it, so nothing is
  `ACCEPTED` yet (2-5-2). `mldsa65` and `mldsa87` are `NOT_PAIRED`, with a finding through R20.
- A table for the advanced level: no SHA-256 (2-3-1-1) and no ML-DSA-65 (basic only, 2-5-6-1).
  SHA-384 and BrainpoolP384r1 at advanced follow open points of the profile. `mldsa44` is allowed
  only on constrained systems, which a scan cannot see.

```yaml
tls:
  signature_schemes:
    "ACCEPTED": []
    "NOT_PAIRED": ["mldsa65", "mldsa87"]                  # alone, NCS2-2-5-2; NCS2-2-5-6-1, NCS2-2-5-6-2
    "NOT_QUANTUM_SAFE": ["ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512", "ed448", "ecdsa_brainpoolP384r1tls13_sha384", "ecdsa_brainpoolP512r1tls13_sha512", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512"]  # NCS2-3-8-1, NCS2-3-8-2
    "REVIEW": []
    "NOT_ACCEPTED": ["rsa_pkcs1_sha1", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ecdsa_sha1", "ecdsa_secp256r1_sha256", "ed25519", "mldsa44"]  # NCS2-2-4-1-7, NCS2-2-4-3; mldsa44: NCS2-2-5-6 footnote 10
levels:
  "advanced":
    tls:
      signature_schemes:
        "ACCEPTED": []
        "NOT_PAIRED": ["mldsa87"]                         # NCS2-2-5-2; NCS2-2-5-6-2
        "NOT_QUANTUM_SAFE": ["ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512", "ed448", "ecdsa_brainpoolP384r1tls13_sha384", "ecdsa_brainpoolP512r1tls13_sha512", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512"]  # NCS2-3-8-1; RSA: NCS2-4-3-4 footnote 25
        "REVIEW": []
        "NOT_ACCEPTED": ["mldsa65", "rsa_pss_rsae_sha256", "rsa_pss_pss_sha256", "rsa_pkcs1_sha1", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ecdsa_sha1", "ecdsa_secp256r1_sha256", "ed25519", "mldsa44"]  # mldsa65: basic only, NCS2-2-5-6-1; SHA-256: NCS2-2-3-1-1
checks:
  "tls.signature_scheme": "on"
controls:
  "tls_signature_not_accepted": "NCS2-2-4-1-7, NCS2-3-8"
  "tls_signature_not_paired": "NCS2-2-5-2"
class_findings:                                           # R20
  "tls.signature_schemes":
    "NOT_PAIRED": ["tls_signature_not_paired"]
```

Answer:

## Change to R9: DS digest and NSEC3 hash
Status: open
Asked: 2026-12-15, NCA profile
Need: the DNS answers also show two hashes: the digest type of each DS record, and the hash of
NSEC3 records. From the IANA registries, read on 2026-12-15: DS digest type 1 is SHA-1, 2 is
SHA-256 and 4 is SHA-384, and the only NSEC3 hash is 1, SHA-1. A zone with more than one DS record
is judged on all of them. A zone that uses NSEC, or no NSEC3 at all, has no NSEC3 hash to judge,
and using NSEC is the fix. `levels` does not take a `domain` block today.

```yaml
domain:
  dnssec:
    accepted_algorithms: ["ECDSAP384SHA384", "ED448"]     # NCS2-4-4-1
    # verify: the standard does not name DS or NSEC3, so this rests on NCS2-4-1-1 alone. Reading
    # one: NCS2-4-1-1 limits every protocol to the algorithms of sections 2 and 3, and SHA-1 is
    # not in NCS2-2-3. Reading two: NCS2-4-4 is the rule for DNSSEC and sets only the zone signing
    # algorithm. Reading one is followed.
    accepted_ds_digests: ["SHA-256", "SHA-384"]           # NCS2-2-3-1-1
    accepted_nsec3_hashes: []                             # SHA-1 is the only one that exists
levels:
  "advanced":
    domain:
      dnssec:
        accepted_algorithms: ["ECDSAP384SHA384", "ED448"]
        accepted_ds_digests: ["SHA-384"]                  # there is no SHA-512 type: NCS2-2-3-1-2 footnote 4
        accepted_nsec3_hashes: []
checks:
  "domain.dnssec": "on"
controls:
  "dnssec_algorithm_not_accepted": "NCS2-4-4-1"
  "dnssec_ds_digest_not_accepted": "NCS2-4-1-1, NCS2-2-3"
  "dnssec_nsec3_hash_not_accepted": "NCS2-4-1-1, NCS2-2-3"
```

Answer:

## Change to R10: two entries out of `not_observable`
Status: open
Asked: 2026-12-15, NCA profile
Need: DNSSEC zone signing (4-4-1) and RFC 5280 conformance (5-1-8) come out of the block: a scan
can see both, in a DNS answer and in a certificate. The first waits for R9. The second is on the
coverage page under "Observable, but not checked".

```yaml
not_observable:
  "NCS2-4-4-2": "Message authentication between DNS servers needs their shared key."
  "NCS2-6-1": "A certificate does not say where its private key is kept."
  "NCS2-6-2": "Key management is an internal process."
  "NCS2-7-1": "Random number generation happens inside the device."
```

Answer:

## Change to R12: the class of each new IKE name
Status: open
Asked: 2026-12-15, NCA profile
Need: the profile now lists all the names in R12, spelled as there. Their classes:
`PRF_AES128_CMAC` is accepted at basic (3-3-2) and not at advanced, because its key is 128 bits.
`AUTH_AES_CMAC_96` is not accepted: its tag is 96 bits (3-3-2-4) and it is not in 4-2-1 or 4-2-2.
Both Brainpool groups are accepted classical groups (2-4-3-1, 2-4-3-2).

Answer:

## Change to R13: hybrid certificate signatures
Status: open
Asked: 2026-12-15, NCA profile
Need: 2-5-2 asks for PQC in a hybrid, signatures included, so a hybrid is the only certificate
signature that can be `ACCEPTED`. RFC 10073 (November 2026) defines hybrids of ML-DSA with a
classical signature. The ones built from algorithms the standard accepts, each `1.3.6.1.5.5.7.6.<n>`:

| n | Name | Level |
|---|---|---|
| 41, 43 | id-MLDSA65-RSA3072-PSS-SHA512, id-MLDSA65-RSA4096-PSS-SHA512 | basic |
| 46 | id-MLDSA65-ECDSA-P384-SHA512 | basic |
| 49, 50 | id-MLDSA87-ECDSA-P384-SHA512, id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 | classical half is basic |
| 51, 54 | id-MLDSA87-Ed448-SHAKE256, id-MLDSA87-ECDSA-P521-SHA512 | advanced |
| 52, 53 | id-MLDSA87-RSA3072-PSS-SHA512, id-MLDSA87-RSA4096-PSS-SHA512 | classical half is basic |

Until the engine names them they read as `REVIEW`, never as a pass. Once it does, the profile adds
patterns for them ahead of the `ml-?dsa` ones.

Answer:

## Change to R15: narrowed to IPsec tags
Status: open
Asked: 2026-12-15, NCA profile
Need: CA signatures and SSH MACs are now findings (R20), so R15 is left with one case. For the SSH
lists the open reading works through the readiness state. For IPsec tags with 96 bits there is
nothing beside the host, so the note is only in the method section of the report. A finding with
no points and no effect on the band would be enough, and the block in R20 could carry it:
`"ipsec.encryption": {"OPEN_READING": ["ipsec_tag_open_reading"]}`.

Answer:

## Change to R16: wait for R20, and one more case
Status: open
Asked: 2026-12-15, NCA profile
Need: please wait for R20 as well as for Nayef's word that the profile is final. One more case for
the golden file: an SSH server with P-384, AES-GCM and HMAC-SHA2 (band 2).

Answer:

## R17: report the groups a server accepts, not only the one it picks (4-3-2-2)
Status: open
Asked: 2026-12-15, NCA profile. For 0.7.1 or later.
Need: 4-3-2-2 limits the server to accepted algorithms. A server that prefers SecP384r1MLKEM1024
and still accepts X25519, P-256, ffdhe2048 or MLKEM512 from a client that offers only that group
falls short, and nothing says so. Only the group the server picks is judged. The group probe
already asks for each group on its own and keeps the answers in `groups_supported`, so the evidence
is there for a server that negotiates TLS 1.3, and only the finding is missing. On TLS 1.2 the groups
are not probed one by one.

```yaml
checks:
  "tls.accepted_groups": "on"
controls:
  "unapproved_group_accepted": "NCS2-4-3-2-2, NCS2-2-4-3"
```

Judged on the groups whose class has the role `not_accepted`, at the target's level. It should not
change the band until Nayef has decided that: most public sites accept X25519 today.

Answer:

## R18: the HPKE algorithms in an ECH config (3-7-2-1)
Status: open
Asked: 2026-12-15, NCA profile. For 0.7.1 or later.
Need: 3-7-2-1 accepts HPKE only with an accepted KEM, KDF and AEAD. A site that offers Encrypted
Client Hello (RFC 9849) publishes them: the ECH config names the HPKE KEM, KDF and AEAD. It is in
the `ech` parameter of the DNS HTTPS or SVCB record, and in the `retry_configs` a TLS server sends.
The DNS record alone is enough, and needs one more lookup.

The usual KEM is DHKEM(X25519, HKDF-SHA256), 0x0020 in the IANA HPKE registry (read on
2026-12-15), and X25519 is not in 2-4-3. The profile would add one table each for the KEM, the KDF
and the AEAD. A site without an ECH config is "not observed".

Answer:

## R19: the signature hashes an IKE gateway allows (4-1-1)
Status: open
Asked: 2026-12-15, NCA profile. For 0.7.1 or later.
Need: the `SIGNATURE_HASH_ALGORITHMS` notify (RFC 7427) in the IKE_SA_INIT response lists the hashes
the gateway allows in signatures. SHA-1 is 1 in the IANA registry, and it is not in 2-3, which
4-1-1 applies to every protocol. `ike_probe.py` does not read this notify. A gateway may send it
only to a client that sent its own, so the probe may have to send one.

It shows what the gateway allows and not what it uses, so the finding should say "allowed".

```yaml
controls:
  "ike_signature_hash_not_accepted": "NCS2-4-1-1, NCS2-2-3"
```

Answer:

## R20: a classification can raise a finding
Status: open
Asked: 2026-12-15, NCA profile
Need: the classes `NOT_PAIRED`, `NOT_PSS` and `SEPARATE_MAC` must show as a finding wherever an
algorithm of that class is seen: the key exchange group (TLS, IKE), the certificate signature and
key, and the SSH MAC. So must `NOT_QUANTUM_SAFE` in a CA signature. Today a class gives points and
a band and nothing beside the host, so the reader sees a score and not the reason.

**Decided by Nayef on 2026-12-15:** the standard is clear on the rules below, so each is a real
finding and not a note or points only. The bands stay as they are.

| Rule | Class | Judged on | Finding | Effort |
|---|---|---|---|---|
| 2-5-2, 2-4-3: PQC in a hybrid with an accepted classical algorithm | `NOT_PAIRED` | the TLS or IKE group in use | `key_exchange_not_paired` | vendor |
| 5-1-7: PQC signature by the CA on all certificates | `NOT_QUANTUM_SAFE`, `NOT_PSS` | every certificate received | `ca_signature_not_post_quantum` | vendor |
| 2-4-1-7, 3-8-2: PSS for RSA signatures | `NOT_PSS` | every certificate received | `ca_signature_not_pss` | vendor |
| 2-5-2 with 5-1-3-1, 5-1-6-1 and 5-1-7: the same hybrid rule for signatures | `NOT_PAIRED` | every certificate received | `ca_signature_not_paired` | vendor |
| 4-5-4: no separate MAC in SSH | `SEPARATE_MAC` | every MAC the server offers | `ssh_separate_mac_offered` | config |

The classes, `controls`, `remediation` and `short_findings` for these are in the profile now. What
is missing is the engine raising the finding. The role `not_accepted` cannot be used for it:

- it ranks X25519MLKEM768 below P-384, so a host that accepts both is told that P-384 is the better
  group;
- `key_exchange_not_approved` and `signature_not_approved` carry one reference and one effort each,
  and they are right for X25519 and SHA-1 and wrong here;
- `signature_not_approved` blocks band 2, so every P-384 host with a public certificate would drop
  to band 1, and an HMAC in SSH would do the same.

Proposed: a block that names the findings of a class, table by table. The block name is a
suggestion.

```yaml
class_findings:
  "key_exchange_groups":
    "NOT_PAIRED": ["key_exchange_not_paired"]
  "ipsec.dh_groups":
    "NOT_PAIRED": ["key_exchange_not_paired"]
  "signature_patterns":
    "NOT_QUANTUM_SAFE": ["ca_signature_not_post_quantum"]
    "NOT_PSS": ["ca_signature_not_pss", "ca_signature_not_post_quantum"]
    "NOT_PAIRED": ["ca_signature_not_paired"]
  "public_key_algorithms":
    "NOT_PAIRED": ["certificate_key_not_paired"]          # R6
  "tls.signature_schemes":
    "NOT_PAIRED": ["tls_signature_not_paired"]            # R8
  "ssh.macs":
    "SEPARATE_MAC": ["ssh_separate_mac_offered"]
# scoring file
#   confidentiality.ssh_separate_mac_offered: 5      # once for the host, not per MAC
```

- Each finding is listed once per host. It changes no band and no order of preference.
- The points are those of the class, which are charged already. Only `ssh_separate_mac_offered` needs
  its own weight. It is low because a separate MAC is never used beside an AEAD cipher.
- The advice for `key_exchange_not_paired` is the one under `remediation.readiness."pq_not_paired"`.
  Please show it once and not twice.

`tests/test_nca_ncs2.py` has tests for all five, marked as expected failures. Once the engine
supports this and the block is in the profile they pass, the mark makes that an error, and it can go.

Answer:

## R21: SSH certificate names of security keys read REVIEW
Status: open
Asked: 2026-12-15, NCA profile
Need: `RuleEngine.classify_ssh` strips `-cert-v01@openssh.com` (and `-cert-v00`) to find the base
host key type. For the security key types that gives a name that is in no table:
`sk-ssh-ed25519-cert-v01@openssh.com` becomes `sk-ssh-ed25519`, while the base name is
`sk-ssh-ed25519@openssh.com`. The same for `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com`.
So both read `REVIEW` under both profiles, where `nca_ncs2` lists the base names as `NOT_ACCEPTED`.
Checked on 2026-12-15:

| Name | `nca_ncs2` | `asd_ism` |
|---|---|---|
| `sk-ssh-ed25519@openssh.com` | NOT_ACCEPTED | REVIEW |
| `sk-ssh-ed25519-cert-v01@openssh.com` | REVIEW | REVIEW |
| `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com` | REVIEW | REVIEW |
| `ecdsa-sha2-nistp384-cert-v01@openssh.com` | NOT_QUANTUM_SAFE | NOT_APPROVED_AFTER_2030 |

Suggested: when the stripped name has no match, try it again with `@openssh.com` added, so the
OpenSSH base name of an `sk-` type is found. No profile change is needed. The `asd_ism` column shows
that profile lists neither `sk-` name; that is for its owner to decide.

Answer:
