# ISM coverage

PQScan scores against the ASD Information Security Manual. This page says exactly which
controls it measures, which it cannot, and why.

**Rule profile:** `asd_ism`, rules version `2026.12.5`
**Control identifiers verified against:** ASD OSCAL catalog `2026.09.4` (published 2026-09-03)

`pqc selftest --offline` re-verifies every cited control number against the catalog. The ISM is
reissued quarterly and control numbers are retired, so a citation that was right last quarter
can quietly stop being right. `python tools/refresh_ism_controls.py` updates the local copy when
a new ISM lands.

## Measured

### Transport Layer Security

| Control | Requirement | How it is measured |
|---|---|---|
| ISM-1139 | Only the latest version of TLS is used | Negotiated version. Each older version (TLS 1.2, 1.1, 1.0, SSLv3 and SSLv2) is then asked for on its own, and one the server still accepts is the note `unapproved_tls_version_accepted`, with no points and no band change |
| ISM-0471 | Only approved algorithms are used | The group in use, the suites a server accepts (`--deep`), such as ChaCha20, which is not approved, or a DHE suite whose modulus is below 2048 bits, or 3072 at `S` and `TS` (ISM-0472, ISM-1759; one more connection reads it), and the groups a TLS 1.3 server accepts beside the one it picks. One that is not approved at the target's classification is `unapproved_group_accepted`: 35 points once for the host, as for an unapproved suite it accepts, and no band change. With `--deep`, the curves it accepts on TLS 1.2 are asked for and judged the same way. Without it, the accepted groups of a server below TLS 1.3 are "not observed" |
| ISM-1369 | AES-GCM is used for encryption | Negotiated cipher suite. With `--deep`, also a suite the server accepts and does not pick, such as AES-CBC: `accepted_cipher_not_aes_gcm` |
| ISM-1372 | Ephemeral DH or ECDH for key establishment | Cipher suite; static RSA key transport detected with `--deep`, also on a server that negotiates TLS 1.3 |
| ISM-1374 | SHA-2 based certificates | Certificate signature algorithm |
| ISM-1453 | Perfect Forward Secrecy | Cipher suite and key exchange |

### Secure Shell

| Control | Requirement | How it is measured |
|---|---|---|
| ISM-1506 | SSH version 1 is disabled | Identification string |
| ISM-0471 | Only approved algorithms are used | Every algorithm in the KEXINIT name-lists. A server advertises what it will accept, so offering a weak algorithm is itself the finding — the client chooses, and an attacker is a client |

### Internet Protocol Security

Answered from one unauthenticated, plaintext `IKE_SA_INIT` exchange. An IKE row has a
confidentiality risk and no authentication risk: who the gateway is, is settled in `IKE_AUTH`,
which needs credentials. The integrity transform is checked and named, and is in neither
score.

| Control | Requirement | How it is measured |
|---|---|---|
| ISM-1233 | IKE version 2 is used | The responder answered IKEv2 |
| ISM-1771 | AES, preferably ENCR_AES_GCM_16 | Chosen ENCR transform and key length |
| ISM-1772 | PRF_HMAC_SHA2_256/384/512, preferably 512 | Chosen PRF transform |
| ISM-0998 | AUTH_HMAC_SHA2_*, preferably NONE with AES-GCM | Chosen INTEG transform, checked against the cipher — NONE without an AEAD cipher means no integrity at all. AUTH_HMAC_SHA2_256_128 is approved and carries the note `ipsec_integrity_not_approved_after_2030`: the ISM says HMAC-SHA256 will not be approved beyond 2030. No points, no band change |
| ISM-0999 | DH or ECDH, preferably 384-bit ECP or 3072/4096 MODP | Chosen D-H group |

### Email and web transport

| Control | Requirement | How it is measured |
|---|---|---|
| ISM-0572 | Opportunistic TLS on email servers | STARTTLS probe |
| ISM-0574 | SPF specifies authorised email servers | Apex TXT record |
| ISM-1183 | A **hard fail** SPF record is used | The record ends in `-all`. `~all` only soft-fails, so forged mail is still delivered |
| ISM-1540 | DMARC configured to **reject** | `_dmarc` TXT. `p=none` and `p=quarantine` both still deliver |
| ISM-1589 | MTA-STS is enabled | `_mta-sts` TXT plus the policy file, which must be served with a 200 and be in `enforce` mode |
| ISM-1424 | HSTS in response headers | One HTTPS request |
| ISM-0861 | DKIM signing is enabled | `<selector>._domainkey` TXT for a list of common selectors. A miss is reported as **not observed: no key at common selectors**, never as a failure: selectors cannot be enumerated |
| ISM-2017 | DNS traffic encrypted | DNS over TLS on port 853 |
| ISM-0548 | Secure session initiation protocol | SIP over TLS on port 5061 |

### DNS

| Control | Requirement | How it is measured |
|---|---|---|
| ISM-2231 | Authoritative DNS zones for an organisation's principal domains are signed using DNSSEC | The zone is found from its SOA record; then its DS record at the parent and its DNSKEY set are asked for, with the DNSSEC OK bit set. A DS record and a DNSKEY set that comes with its signature read as **signed (signatures not verified by PQScan)**: PQScan reads the records and does not check the signatures. No DS and no DNSKEY is unsigned, `dnssec_not_signed`, a breach. A signed DNSKEY set with no DS at the parent is **signed, but not linked from the parent (no DS record)**, `dnssec_not_linked`, a breach too, because no resolver can validate it. "No DS" counts only when the parent itself answers so; otherwise it is not observed. Before the first zone, the resolver is asked for the root zone's keys: one that does not return DNSSEC records makes the row read "not observed: resolver doesn't return DNSSEC records", never unsigned. So do a SERVFAIL and a DS with no signed DNSKEY. `--resolver` names another resolver |

This control, and the two resolver controls under "Not observable" below, are new in the December
2026 ISM (page 229, in the networking guidelines). ASD's machine-readable catalog, which
`pqc selftest --offline` checks every citation against, does not have them yet. The profile lists
them as provisional, with that page, and the offline check prints them as "provisional, not yet
in ASD's catalog" until the catalog has them.

### Algorithms and certificates

| Control | Requirement |
|---|---|
| ISM-0469, ISM-0481 | Approved protocol for data in transit |
| ISM-0471 | Only approved algorithms |
| ISM-0472, ISM-1759 | DH modulus size |
| ISM-0474, ISM-1761, ISM-1762 | ECDH curves |
| ISM-0475, ISM-1763, ISM-1764 | ECDSA curves |
| ISM-0476, ISM-1765 | RSA modulus size |
| ISM-1446 | NIST SP 800-186 curves |
| ISM-1766, ISM-1767, ISM-1768 | SHA-2 output size: at least 224 bits, 256 at `S`, 384 at `TS` |
| ISM-1917 | Support for ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512, AES-256 by 2030 |
| ISM-1991 | ML-DSA-65 or ML-DSA-87, preferably 87 |
| ISM-1995 | ML-KEM-768 or ML-KEM-1024, preferably 1024. A key exchange built on ML-KEM-768 gets the note `key_exchange_transitional` |
| ISM-1996 | A hybrid has at least one approved half. A hybrid certificate signature or key (composite ML-DSA) is judged the same way: `TRANSITIONAL` with ML-DSA-65 or ML-DSA-87. So is a hybrid SSH host key, and an IKE gateway that takes ML-KEM as an additional key exchange beside a classical group (RFC 9370) |
| ISM-2073 | A post-quantum transition plan exists |
| ISM-2082, ISM-2083 | Cryptographic bill of materials — see [Output formats](outputs.md#cbom) |

Certificate and key exchange checks also apply the profile's `levels` rules for the level you
set per host (`NC`, `OS`, `P`, `S`, `TS`), because ASD sets different minimum curve strengths
and DH sizes by classification. At `S` the key exchange of TLS, SSH and IKEv2 must use ECDH
on P-256, P-384 or P-521 (ISM-1761) or DH of at least 3072 bits (ISM-1759). At `TS` P-256 is
out as well (ISM-1762). ML-KEM-768, ML-KEM-1024 and the hybrids are judged the same at every
level, since ISM-1995 and ISM-1996 apply to all of them. One thing is not measured: the
modulus an SSH server picks for `diffie-hellman-group-exchange-sha256`. At `S` and `TS` a
server that offers that method lists `ssh_key_exchange_strength (ISM-1759) (not observed: ...)`.
Offered beside a measured method of the same class, it is only that note. Where it is the
only method of the best class, the key exchange is reported as not measured and the endpoint
gets no band, so the missing measurement reads as neither meeting nor breaching ISM-1759.

## Not observable, and stated as such

A scanner that quietly omits a control it cannot see is more dangerous than one that says so.
These are named in the rule profile and, for IPsec, printed in the report.

| Control | Why not |
|---|---|
| ISM-0494, ISM-0496 | IPsec mode and ESP/AH are settled in `IKE_AUTH`, which needs credentials |
| ISM-0498 | IKEv2 does not carry the SA lifetime in the SA payload; it is local policy |
| ISM-1000 | Child SA Perfect Forward Secrecy appears only in `CREATE_CHILD_SA` |
| ISM-0459, ISM-1059, ISM-2109 | Full disk encryption is a property of a volume, not a connection |
| ISM-1796, ISM-1797, ISM-2050 | Code signing needs the artefact |
| ISM-0490 | S/MIME version is a message-format property |
| ISM-1449, ISM-0484, ISM-0487, ISM-0488, ISM-0489 | SSH host configuration lives in `sshd_config`, not on the wire |
| ISM-1332 and neighbours | Wi-Fi needs a radio in monitor mode — a different product |
| ISM-2163–2167 | MACsec runs at layer 2 on the local segment; a routed scanner cannot see it |
| ISM-1321 | 802.1X requires being a supplicant on the wire |
| ISM-2232, ISM-2233 | Whether recursive resolvers validate DNSSEC, and refuse an answer that fails, is a setting of the organisation's own resolvers, which answer only its own network. Reports list both |

DKIM (ISM-0861) with no key at the common selector names is reported as **not observed**, never
as a failure. A DKIM record lives at a selector name that only appears in a signed message
header, so it cannot be enumerated: absence of a hit is absence of evidence. The row then never
reads "ok".

**RDP has zero ISM controls.** It is not measured, and not for want of trying. DNSSEC had none
until the December 2026 ISM; ISM-2231 is measured above.

## Checks that are not part of the ISM

PQScan can run these checks for other standards. The ISM has no such rule, so they do not
run under this profile and no report mentions them.

| Check | Why it is not part of the ISM |
|---|---|
| `tls.cipher_suites` | Compares the negotiated cipher suite with a list of suites accepted by name. The ISM lists no suites. It sets what a suite must contain: AES-GCM (ISM-1369), ephemeral DH or ECDH (ISM-1372) and forward secrecy (ISM-1453), and those are measured above |
| `certificate.validity` | Compares how long a certificate is valid with a limit for its role (leaf, intermediate, root). The ISM sets no such limit. What it says about time is the 2030 date for the algorithms, and that is measured above |
| `certificate.hash_strength` | Holds the hash of a certificate's signature against the strength of the key that signed it. The ISM asks this only of pre-hashed ML-DSA, which certificates do not use. Its approved hashes are measured above |
| `certificate.issuer_strength` | Holds the key that signed a certificate against the strength of the key in it. The ISM sets a minimum for each key and does not compare a CA's key with the keys it signs |
| `certificate.rfc5280` | Holds a certificate against a fixed list of rules of RFC 5280. The ISM has no such rule in the controls this profile measures |
| `certificate.revocation_address` | Whether a certificate names a CRL or an OCSP responder. The ISM has no such rule in the controls this profile measures. `--revocation` asks the CA itself, under every profile: a revoked certificate is `certificate_revoked`, a failure of validation like an expired one, with no ISM reference |
| `certificate.ocsp_stapling` | Whether a server staples an OCSP response, with `--deep`. An observation and never a finding. The ISM has no such rule in the controls this profile measures, so it is not asked |
| `ipsec.signature_hashes` | Reads the hashes an IKE gateway says it allows in signatures (RFC 7427). The ISM's IPsec controls set the transforms and name no hash for these signatures, so the list is not judged |
| `domain.ech` | Reads the HPKE KEM, KDF and AEAD of the ECH configs in a domain's HTTPS record and judges them against a list. The ISM has no rule for Encrypted Client Hello, so the record is not read |
| `tls.encrypt_then_mac` | Asks a server that chose a CBC suite whether it uses encrypt-then-MAC (RFC 7366). The ISM accepts no CBC suite for TLS: ISM-1369 asks for AES-GCM, and a CBC suite is already reported as `cipher_not_aes_gcm` |
| `tls.dh_safe_prime` | Whether the prime a TLS 1.2 DHE server sends is a safe prime. The ISM sets the size of a DH modulus (ISM-0472, ISM-1759), which is measured above, and names no safe primes. ISM-1629 refers to NIST SP 800-56A for the parameters and this profile does not assess it |
| `tls.signature_scheme` | The TLS 1.2 handshake signature scheme. The ISM has no rule for it, so ISM scans don't run this probe |

## Observable, but not measured yet

A scan could see these. PQScan does not look yet, so they are listed here and not above. Until
a check exists, a clean report says nothing about either.

| Control | Requirement | What is missing |
|---|---|---|
| ISM-1373 | Anonymous DH is not used | The scanner does not offer anonymous DH suites, so it cannot tell whether a server would accept one. The profile classifies `anon_dh` as not approved, but no probe produces that name |
| ISM-1553 | TLS compression disabled | The compression method in the handshake is not read |

Both were listed as measured up to version 0.5.2. That was wrong: no code checked them.

## The deadlines, precisely

ASD's [Planning for post-quantum cryptography](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography)
sets three dates:

| By the end of | Organisations should have |
|---|---|
| 2026 | a refined plan for their transition to PQC |
| 2028 | commenced the transition, starting with critical systems and data |
| 2030 | completed the transition |

Three things worth stating carefully, because they are often summarised wrongly:

1. **ASD's own verb is *recommends*** and the ISM's wording is "by no later than 2030". There
   is no gazetted day.
2. **ISM-1917 is scoped to new development and procurement**, not to all existing systems. The
   blanket effect arrives indirectly, because RSA, DH, ECDH, ECDSA, ML-KEM-768, ML-DSA-65,
   SHA-256, AES-128 and AES-192 all lose approval beyond 2030.
3. **ML-KEM-1024 and ML-DSA-87 are *preferred*, not the only approved sets today.** They become
   the only approved sets after 2030.

## Sources

- [ASD ISM OSCAL catalog](https://github.com/AustralianCyberSecurityCentre/ism-oscal) — CC BY 4.0
- [Guidelines for cryptography](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism/cyber-security-guidelines/guidelines-for-cryptography)
- [Planning for post-quantum cryptography](https://www.cyber.gov.au/business-government/secure-design/quantum/planning-for-post-quantum-cryptography)

This project is not affiliated with or endorsed by the Australian Signals Directorate.
