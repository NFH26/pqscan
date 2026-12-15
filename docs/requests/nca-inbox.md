# Requests from the NCA profile, not yet in nca.md

Core owns `docs/requests/nca.md`. The NCA profile adds here only and never edits that file. Core
moves each entry into `nca.md` and answers it there. Format: docs/profile-spec.md, section 9.

A "Change to Rn" entry adds to request Rn or replaces part of it. Where the request is not built
yet, its YAML is the whole YAML of the request as it should now read. Everything here was written after Core took
over `nca.md` in 8377cf1, most of it after the independent review of 2026-12-15.

## Change to R4: the PQC level of a root
Status: open
Asked: 2026-12-15, NCA profile
Need: one addition to R4 as built on `core/0.7.0`. 5-1-3-1 accepts only the advanced PQC
algorithms for a root, at both levels: ML-DSA-87 and SLH-DSA-256. 5-1-6-1 accepts basic or
advanced ones for the certificates below it. So an ML-DSA-65, SLH-DSA-128 or SLH-DSA-192 root falls
short even for a basic target. A scan sees it in the key of a root the server sends, and in the
signature on a certificate a root issued, because that signature names the root's algorithm. If it
is not known that the issuer is a root, the rule is "not observed". The signature patterns cannot
do this, because they do not know the role. The key `not_accepted_key_types` is a suggestion; the
SLH-DSA names need R13.

```yaml
certificates:
  "root":
    not_accepted_key_types: ["ML-DSA-65", "ML-DSA-44", "SLH-DSA-SHA2-128", "SLH-DSA-SHAKE-128", "SLH-DSA-SHA2-192", "SLH-DSA-SHAKE-192"]  # NCS2-5-1-3-1
controls:
  "root_key_type_not_accepted": "NCS2-5-1-3-1"
```

The rest of the earlier change to R4 is in the profile's notes only: brainpoolP384r1 at advanced
is open point 6.

Answer:

## Change to R5: one finding per state
Status: open
Asked: 2026-12-15, NCA profile
Need: nothing more for R5 itself. The block is in the profile since 2026-12-15, with
`finding:` on `pq_not_paired` and `pq_below_level`, and works on TLS, SSH and IKE
(`tests/test_nca_ncs2.py`). One small gap, for later: at advanced, X25519MLKEM768 falls short of
two rules, 2-5-4-2 (ML-KEM-768) and 2-5-2 (X25519 is not an accepted partner). A state raises one
finding, so the report names `key_exchange_below_level` only. Its advice already says "in a
hybrid", so nothing is lost for the reader. A list under `finding:` would name both:

```yaml
pq_readiness:
  - name: "pq_below_level"
    finding: ["key_exchange_below_level", "key_exchange_not_paired"]
```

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

## Change to R10: RFC 5280 conformance out of `not_observable`
Status: open
Asked: 2026-12-15, NCA profile
Need: RFC 5280 conformance (5-1-8) comes out of the block: a scan can see it in a certificate. It is
on the coverage page under "Observable, but not checked". DNSSEC (4-4-1) stays, as the answer to
R9 asks, until 0.7.1.

```yaml
not_observable:
  "NCS2-4-4-1": "DNSSEC algorithms are not checked yet."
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
Need: CA signatures and SSH MACs are findings (R20), so R15 is left with one case: IPsec tags with
96 bits (open point 2). The SSH lists work through the readiness state. The answer to R15
(`note: true` on a classification) covers the IPsec case: the profile will mark `OPEN_READING`.
Nothing more is needed.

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
algorithm of that class is seen. So must `NOT_QUANTUM_SAFE` in a CA signature. Today a class gives
points and a band and nothing beside the host, so the reader sees a score and not the reason.

**Checked on `core/0.7.0` with R5, 2026-12-15.** Six items, the five rules below with the hybrid
rule split into TLS and IKE:

| # | Item | Works with R5 |
|---|---|---|
| 1 | `key_exchange_not_paired` on a TLS group | yes, `finding:` on `pq_not_paired` |
| 2 | `key_exchange_not_paired` on an IKE group | yes, the same state |
| 3 | `ca_signature_not_post_quantum` | no |
| 4 | `ca_signature_not_pss` | no |
| 5 | `ca_signature_not_paired` | no |
| 6 | `ssh_separate_mac_offered` | no |

1 and 2 are in the profile now and tested. 3 to 6 are not key exchange, so no readiness state
covers them: a state is chosen by the key exchange only. They stay here, with the two tables R6 and
R8 add.

**Decided by Nayef on 2026-12-15:** the standard is clear on these rules, so each is a real finding
and not a note or points only. The bands stay as they are.

| Rule | Class | Judged on | Finding | Effort |
|---|---|---|---|---|
| 5-1-7: PQC signature by the CA on all certificates | `NOT_QUANTUM_SAFE`, `NOT_PSS` | every certificate received | `ca_signature_not_post_quantum` | vendor |
| 2-4-1-7, 3-8-2: PSS for RSA signatures | `NOT_PSS` | every certificate received | `ca_signature_not_pss` | vendor |
| 2-5-2 with 5-1-3-1, 5-1-6-1 and 5-1-7: the hybrid rule for signatures | `NOT_PAIRED` | every certificate received | `ca_signature_not_paired` | vendor |
| 4-5-4: no separate MAC in SSH | `SEPARATE_MAC` | every MAC the server offers | `ssh_separate_mac_offered` | config |

The role `not_accepted` cannot be used for these: `signature_not_approved` carries one reference
and one effort, right for SHA-1 and wrong here, and it blocks band 2, so every P-384 host with a
public certificate would drop to band 1. An HMAC in SSH would do the same.

The `note: true` planned for R15 is close, and not enough: a note says "open reading", has no
reference of its own, and the advice for these four is different from one class to the next.

Proposed: a block that names the findings of a class, table by table. The block name is a
suggestion.

```yaml
class_findings:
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

`tests/test_nca_ncs2.py` has tests for 3 to 6, marked as expected failures. Once the engine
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
