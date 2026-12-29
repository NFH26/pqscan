# NCS-2 coverage

This page lists every numbered section of NCS-2:2026, the National Cryptographic Standards of
the Saudi National Cybersecurity Authority (NCA). It says what PQScan measures, what waits for
a change in the engine, and what a network scan cannot see.

**Rule profile:** `nca_ncs2`, rules version `2026.12.5`
**Sections checked against:** the Arabic PDF, page by page

A clean result means the host **meets the NCS-2:2026 items this tool can observe**. It is not a
statement about the whole standard.

Section 4-3-5 of the standard is written `NCS2-4-3-5`. A footnote is cited by the section it
belongs to. R3 to R21 are the requests in [requests/nca.md](requests/nca.md), where Core answers
each one. Newer ones wait in [requests/nca-inbox.md](requests/nca-inbox.md). The release column
below follows the current plan: R8, R11, R14 and R17 were built in 0.9.0. 0.10.0 names SLH-DSA,
hybrid and SHAKE certificate signatures (R13), SSH certificates of security keys (R21) and the
IKE transforms of R12 and its wider offer, R7, R19 and R22. It also adds checks that needed no
request: NCS2-5-1-8, NCS2-6-2-3-6, NCS2-6-2-6-2, SSLv2 and the TLS 1.2 curves.
`pqc selftest --offline` checks that every section the profile cites exists and is on this page.

Where a rule falls short by class (a hybrid that is not one, a CA signature, PSS, a separate SSH MAC,
ML-KEM-768 at advanced), the finding is listed beside the host from its class (`class_findings`),
and the band stays where the key exchange puts it.

## Measured

### Levels and general rules

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-1-2 | The two levels: basic (MODERATE) and advanced (ADVANCED) | Each target is judged at `basic` or `advanced`; a target that names none is judged at basic. A basic target may use advanced items |
| NCS2-4-1, NCS2-4-1-1 | Protocols use only the algorithms of sections 2 and 3 | The key exchange, cipher, MAC, host key and certificate the endpoint shows |
| NCS2-4-1-2, NCS2-2-5, NCS2-2-5-1 | Protocols are quantum-safe | The key exchange an ordinary client gets, and every post-quantum group the server accepts. On a domain, the KEMs of its ECH configs: all classical is the note `hpke_kem_classical_only`. On TLS 1.2, the ECDSA, Ed448 or RSA-PSS signature the server makes in the handshake is classical too: the finding `tls_signature_not_post_quantum`, with no points and no band change. On TLS 1.3 that signature is encrypted and not read |
| NCS2-2-5-2 | PQC in a hybrid with an accepted classical algorithm | The TLS group. X25519MLKEM768, SecP256r1MLKEM768 and ML-KEM alone fall short: band 4, and the finding `key_exchange_not_paired`. The same holds for ML-KEM alone in IKE, and for ML-DSA or SLH-DSA alone in a certificate signature. For SSH methods see open point 1 |

### Algorithms

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-2-2, NCS2-2-2-1, NCS2-2-2-1-1, NCS2-2-2-1-2 | AES by key length | TLS cipher suite, SSH cipher, and the key length of the IKE encryption transform the gateway chose |
| NCS2-2-1-3, NCS2-2-1-3-1, NCS2-3-2-3 | ChaCha20 and ChaCha20-Poly1305 | TLS cipher suite, SSH cipher, IKE transform |
| NCS2-2-3, NCS2-2-3-1, NCS2-2-3-1-1, NCS2-2-3-1-2, NCS2-2-3-2, NCS2-2-3-2-1, NCS2-2-3-2-2 | Accepted hash functions | Certificate signature hash, IKE PRF and integrity transform |
| NCS2-2-4, NCS2-2-4-1, NCS2-2-4-1-1, NCS2-2-4-1-3 | RSA, at least 3072 bits | Key size of the server certificate |
| NCS2-2-4-1-7, NCS2-3-8, NCS2-3-8-2, NCS2-3-8-2-1 | PSS for RSA signatures | The signature algorithm of each certificate. PKCS#1 v1.5 from a CA falls short: the finding `ca_signature_not_pss`. The TLS 1.2 server's own RSA handshake signature is checked separately; PKCS#1 is a finding when PSS was offered |
| NCS2-2-4-2, NCS2-2-4-2-1, NCS2-2-4-2-3, NCS2-3-6-2, NCS2-3-6-2-1 | Finite-field DH, at least 3072 bits | The named group, or the size of the prime the server sends. The other half of 2-4-2-3, 256 bits of entropy in the private key, cannot be seen. TLS groups from RFC 7919 are open point 7 |
| NCS2-2-4-3, NCS2-2-4-3-1, NCS2-2-4-3-2, NCS2-3-6-3, NCS2-3-6-3-1 | Accepted elliptic curves | TLS group, SSH method, IKE group, certificate key. TLS Brainpool groups are named and probed by R11; the IKE Brainpool groups are in the wider offer (R12) |
| NCS2-3-6-3-2 | Forward secrecy from ephemeral keys | TLS 1.2 cipher suite; static RSA suites that are only accepted are found with `--deep` |
| NCS2-2-5-4, NCS2-2-5-4-1 | ML-KEM | TLS group, SSH method, IKE group |
| NCS2-2-5-6, NCS2-2-5-6-1, NCS2-2-5-6-2 | ML-DSA | Certificate signature and SSH host key. ML-DSA-44 is open point 5 |
| NCS2-3-8-1 | ECDSA and EdDSA signatures | The signature algorithm of each certificate, and the SSH host key |
| NCS2-3-8-1-1 | The curve of the key that signs | The SSH host key, and the key of every certificate the server sends: leaf, intermediate and root |
| NCS2-3-1-1 | CTR mode | IKE transform, and SSH, where 4-5-4 does not list it |
| NCS2-3-2-1, NCS2-3-2-1-3, NCS2-3-2-2, NCS2-3-2-2-2 | GCM and CCM, tag of at least 128 bits | IKE transform name. The 96-bit transforms are a note (open point 2) |
| NCS2-3-3-1, NCS2-3-3-1-1, NCS2-3-3-1-2 | HMAC with an accepted hash | IKE PRF and integrity transform. In SSH, 4-5-4 decides |
| NCS2-3-5-3 | IKEv2 key derivation | The responder answers IKEv2, and its PRF |

### TLS

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-4-3, NCS2-4-3-1 | TLS 1.3 recommended, TLS 1.2 accepted for legacy | The version the server negotiates |
| NCS2-4-3-2, NCS2-4-3-2-1 | Older TLS and SSL disabled | The version the server negotiates, and then TLS 1.1, TLS 1.0, SSLv3 and SSLv2, each asked for in a connection that offers nothing newer. SSLv2 has a hello of its own shape (0.10.0), and a server that answers it with an SSLv2 hello has it on, even where it lists no cipher. An accepted one is `unapproved_tls_version_accepted`. No answer is "not observed" |
| NCS2-4-3-2-2 | Only accepted algorithms | The chosen suite. With `--deep`, also the suites the server accepts on TLS 1.2 or older, whether or not it negotiates TLS 1.3, out of the 52 that PQScan offers. They include the DHE, AES-CCM and ChaCha20 suites and the ECDHE AES-CBC suites with SHA-1, SHA-256 or SHA-384, for RSA and ECDSA keys. The groups the server accepts beside the one it picks, on TLS 1.3, where each is asked for in a connection of its own: one that is not accepted at the target's level is `unapproved_group_accepted`, listed with the section that rules it out, and a post-quantum one that is not an accepted hybrid or is below the level, such as X25519MLKEM768, is `nonconforming_post_quantum_group_accepted`, whatever group the server picks. The first costs 35 points, as an unapproved suite does, and the second 5, each once for the host. Neither changes the band. A group whose probe got no answer is "not observed", and so are all of them on a server that negotiates TLS 1.2, unless `--deep` is on. With `--deep` (0.10.0), each curve the profile has a position on is offered alone to a TLS 1.2 client, also where the server negotiates TLS 1.3, and an accepted one is judged the same way. A server with an ECDSA certificate may refuse a client that does not list the certificate's curve; it is then asked again with that curve behind the one in question, and if it picks the certificate's curve the answer is not clear and the row says "not observed" |
| NCS2-4-3-2-3 | HSTS header | One HTTPS request, on a target with protocol `domain` |
| NCS2-4-3-3, NCS2-4-3-4, NCS2-4-3-5, NCS2-4-3-6, NCS2-3-1-2, NCS2-3-2-2-2 | Accepted cipher suites by level; CBC at basic only; CCM tag length | The suite the server picks, by its IANA name, against the list of the target's level. With `--deep`, also those of PQScan's 52 listed suites that it accepts below TLS 1.3. A DHE, CCM_8 or SHA-1 suite is on no list |
| NCS2-2-4-2-4 | Safe primes in FFDH | The prime a TLS 1.2 DHE server sends, when DHE is what it picks. The primes of RFC 3526 and RFC 7919 are recognised; any other is tested up to 4096 bits, and a bigger one, or one whose test does not end within the probe timeout, is "not observed". One that is not safe is `dh_prime_not_safe`, with its size. The standard's definition of a safe prime also asks for a generator of large order, which for a safe prime means one that is not 0, 1 or p - 1: any of those is `dh_generator_not_accepted` (0.10.0), with the points of the prime finding. With `--deep`, the prime and generator of a DHE suite the server only accepts are read and judged the same way (0.10.0). On TLS 1.3 the groups have names, and their primes are safe |
| NCS2-4-3-3 (footnote 24) | CBC only with encrypt-then-MAC | Where the server picks a CBC suite below TLS 1.3 that the target's level lists, one more connection asks for encrypt-then-MAC. An unlisted one is `cipher_suite_not_accepted` already and is not asked about. No answer is "not observed". With `--deep`, each CBC suite the server accepts and the target's level lists, so at basic only, is asked the same in a connection of its own. One without it is `accepted_cbc_without_encrypt_then_mac`, with the points of an unapproved suite the server accepts (35), and it keeps a server out of band 2 |
| NCS2-2-4-1-7, NCS2-2-4-3, NCS2-3-8, NCS2-2-3-1-1, NCS2-2-3-1-2 | RSA-PSS, accepted curves and accepted TLS 1.2 handshake-signature hashes | Only when this profile runs the check, one TLS 1.2 connection offers ECDSA, RSA-PSS and RSA PKCS#1 schemes, with stronger hashes first, then Ed448 and Ed25519, and reads ServerKeyExchange; a fallback flight is reused. RSA PKCS#1 is a finding at both levels; SHA-256 ECDSA and PSS are findings at advanced. Ed448 is accepted and not post-quantum. Ed25519 is not accepted at either level, since Curve25519 is not in NCS2-2-4-3; that finding has no points (0.11.0). ECDSA is judged by hash, not the curve in the scheme name; the certificate key curve is checked separately. A timeout is not observed. Static RSA has no ServerKeyExchange signature and is not applicable. TLS 1.3 CertificateVerify is encrypted and outside this check |

### Secure Shell

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-4-5, NCS2-4-5-1 | SSH-2 only | Identification string |
| NCS2-4-5-2, NCS2-4-5-2-1, NCS2-4-5-2-2 | Public key algorithms | Every host key type the server offers, by level. An OpenSSH certificate is judged as its base key type, a security key type (`sk-...-cert-v01@openssh.com`) included (R21) |
| NCS2-4-5-3, NCS2-4-5-3-1, NCS2-4-5-3-2 | Key exchange methods | Every method the server offers (open point 1), by the list of the target's level |
| NCS2-4-5-4, NCS2-4-5-4-1, NCS2-4-5-4-2 | Encryption and MAC | Every cipher and MAC the server offers, by level. An HMAC-SHA2 MAC is not on the list: the finding `ssh_separate_mac_offered`, with a few points, and no band change |

### DNSSEC

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-4-4, NCS2-4-4-1 | Zone signing: ECDSA P-384 with SHA-384 (ECDSAP384SHA384) or Ed448 (ED448), at both levels | The zone is found from its SOA record; then its DS record at the parent, its DNSKEY set and its NSEC3PARAM record are asked for, with the DNSSEC OK bit set. A DS record and a DNSKEY set that comes with its signature read as **signed (signatures not verified by PQScan)**: PQScan reads the records and does not check the signatures. Every DNSKEY algorithm must be on the list. The standard does not ask that a zone be signed, so an unsigned zone is a note, `dnssec_not_signed`, and so is a zone that signs with no DS record at its parent, **signed, but not linked from the parent (no DS record)**, `dnssec_not_linked`; its algorithm is still judged. "No DS" counts only when the parent itself answers so; otherwise it is not observed. A resolver that does not return DNSSEC records (PQScan asks it for the root zone's keys first) makes the row read "not observed", never unsigned; so do a SERVFAIL and a DS with no signed DNSKEY. `--resolver` names another resolver |
| NCS2-4-1-1, NCS2-2-3 | The hash in DNSSEC DS and NSEC3 records | Every DS digest type at the parent: SHA-256 or SHA-384 at basic, SHA-384 at advanced. The NSEC3 hash: there is only SHA-1, so a zone that uses NSEC3 is a finding and NSEC is the fix. The standard does not name these records, so this rests on 4-1-1 alone; both readings are in R9 |

### ECH (HPKE)

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-3-7, NCS2-3-7-2, NCS2-3-7-2-1 | HPKE with an accepted KEM, KDF and AEAD | The `ech` parameter of the domain's DNS HTTPS record (RFC 9460, RFC 9849), on a target with protocol `domain`. Every config and every KDF and AEAD pair on offer is judged, since a client may use any of them: `hpke_kem_not_accepted`, `hpke_kdf_not_accepted`, `hpke_aead_not_accepted`. The KEMs follow the TLS key exchange table: at each level a KEM is accepted when TLS accepts its group there, no more, and a test fails if the two drift apart. Footnotes 4 and 8 are tested inside HPKE, as the IKE tables test them: HPKE has DHKEM on P-521 and X448 and HKDF-SHA512, so at advanced neither DHKEM(P-384) nor HKDF-SHA384 is kept; it has no ML-KEM-1024 hybrid on an advanced curve, so footnote 8 keeps MLKEM1024-P384. So DHKEM on P-384, P-521 or X448, and MLKEM1024-P384, at basic; DHKEM on P-521 or X448, and MLKEM1024-P384, at advanced. The AEADs are the GCM and ChaCha20-Poly1305 modes of NCS2-3-2-1 and NCS2-3-2-3, with AES-128 at basic only (NCS2-2-2-1-1): AES-128-GCM, AES-256-GCM or ChaCha20Poly1305 at basic, and no AES-128 at advanced. The KDFs follow the hash table of NCS2-2-3 instead: HKDF-SHA256, HKDF-SHA384 or HKDF-SHA512 at basic, and HKDF-SHA512 alone at advanced, the same hashes as inside the accepted DHKEMs. Tests fail if these drift apart. ECH whose KEMs are all classical is the note `hpke_kem_classical_only` (NCS2-2-5-1), with the advice to publish MLKEM1024-P384 first at priority 3, after the row's breaches. Like a TLS server on P-384 alone, it is classical only and no breach, and a row with nothing else wrong reads "ok" with its notes counted ("ok, 1 note"). The readings marked `verify:` are in the profile. The findings carry no points: ECH hides the site's name and is not authentication. A domain with no ECH config is "not observed". When it returns no HTTPS record at all, PQScan asks for cloudflare.com's, and when that is empty too the line says so. Other uses of HPKE are inside applications and are not seen |

### IPsec

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-4-2, NCS2-4-2-1, NCS2-4-2-2, NCS2-4-2-3, NCS2-4-2-4 | Authentication and encryption transforms | Only the transforms that protect the key exchange itself, from one `IKE_SA_INIT` exchange. See also "Not observable" |
| NCS2-2-5-2, NCS2-2-5-4, NCS2-2-5-4-1, NCS2-2-5-4-2 | IKE hybrids: ML-KEM as an additional key exchange beside a classical group (RFC 9370) | A gateway that answered gets one more offer, with ML-KEM-1024 or ML-KEM-768 as the first additional key exchange, and the same without it. If it takes the hybrid, the pair is judged: accepted beside a group accepted at the level (P-384 with either at basic, P-521 with ML-KEM-1024 at advanced), else `key_exchange_not_paired`. A gateway that needs two or more additional key exchanges, or ML-KEM-512, reads as classical. No clear answer is "not observed" |
| NCS2-4-1-1, NCS2-2-3 | The hashes a gateway allows in signatures | The list a gateway sends in its first answer (RFC 7427), after the probe sends its own. SHA-256, SHA-384 or SHA-512 at basic, SHA-512 alone at advanced, as for the IKE PRF. Any other is `ike_signature_hash_not_accepted`. The list says what the gateway allows and not what a connection uses, so the finding has no points and moves no band. "Identity" (RFC 8420) names no hash and is not judged. No list is "not observed" |
| NCS2-2-2-2, NCS2-2-2-2-1, NCS2-2-2-2-2 | Camellia | In IKE only. A gateway that refuses the first offer gets a wider one with Camellia, AES-CTR, AES-CCM, ChaCha20-Poly1305 and more groups. One that takes the first offer is not asked, so Camellia it also allows is not seen |
| NCS2-3-3-2, NCS2-3-3-2-1, NCS2-3-3-2-4 | CMAC in IKE: key length and tag | In the same wider offer. `PRF_AES128_CMAC` is accepted at basic; `AUTH_AES_CMAC_96`, whose tag is 96 bits, is not accepted |

### Certificates

| Section | Requirement | How it is measured |
|---|---|---|
| NCS2-5-1, NCS2-5-1-4, NCS2-5-1-4-1 | Intermediate and end-user RSA key, at least 3072 bits | The server certificate and every intermediate the server sends |
| NCS2-5-1-1, NCS2-5-1-1-1, NCS2-5-1-2, NCS2-5-1-2-1 | Root certificate: RSA 4096 or an accepted curve | A root the server sends. Servers rarely send it, and then the rule is "not observed", never a pass |
| NCS2-5-2, NCS2-5-2-1, NCS2-5-2-2, NCS2-5-2-3, NCS2-5-2-4 | Certificate lifetime by role | Every certificate the server sends, by role and by the target's level. A role not sent is "not observed" |
| NCS2-5-1-5, NCS2-5-1-5-1 | Intermediate and end-user key on an accepted curve | The server certificate and every intermediate the server sends |
| NCS2-5-1-7 | CA signature made with PQC | The weakest signature in the chain the server sends. RSA and ECDSA fall short: the finding `ca_signature_not_post_quantum`. The band does not change |
| NCS2-5-1-4, NCS2-5-1-6, NCS2-5-1-6-1, NCS2-2-4-1-2, NCS2-3-8-2-2 | Type of the end-user key; RSA at advanced | The key of the server certificate, by the table of the target's level. DSA, DH, Ed25519 and ML-DSA-44 are not accepted; ML-DSA-65 is not accepted at advanced (open point 8); ML-DSA or SLH-DSA alone is the finding `certificate_key_not_paired`. RSA stays at advanced, against 2-4-1-2 and 3-8-2-2, because 4-3-4 footnote 25 accepts it for certificates that meet 5-1. An intermediate's key type is judged by its curve and size only |
| NCS2-2-4-1-6 | RSA public exponent, odd and larger than 2^16 | Every certificate the server sends |
| NCS2-5-1-3, NCS2-5-1-3-1 | Root certificate with PQC: an advanced algorithm, also for a basic target | The key of a root the server sends. ML-DSA-65, ML-DSA-44, a hybrid key with either (RFC 10073), and SLH-DSA with a 128 or 192 parameter set are `root_key_type_not_accepted`. A root not sent is "not observed" |
| NCS2-2-5-7, NCS2-2-5-7-1, NCS2-2-5-7-2 | SLH-DSA | The signature and key of every certificate the server sends, named by parameter set from its OID (RFC 9909, R13), which the cryptography library does not name. SLH-DSA alone is not a hybrid: `NOT_PAIRED` at basic; at advanced the 256 sets are `NOT_PAIRED` and the 128 and 192 sets are not accepted (NCS2-2-5-7-1). Until 0.10.0 such a certificate was lost to a parse error |
| NCS2-2-3-3, NCS2-2-3-3-1, NCS2-2-3-3-2, NCS2-5-1-9 | SHAKE128 and SHAKE256 in certificate signatures | RSA-PSS and ECDSA with SHAKE (RFC 8692) are named, with SHAKE as the signature hash, and the hash is judged by the hash table. The signature itself reads as RSA-PSS, or REVIEW for ECDSA, which has no pattern with SHAKE yet. Ed448 signs with SHAKE256 inside and is judged as Ed448 |
| NCS2-5-1-9 | Accepted hash functions | The signature hash of every certificate the server sends |
| NCS2-5-1-10 | Key strength matches hash strength | R7. The hash of every certificate the server sends, against the key that signed it, by the strengths of NIST SP 800-57: SHA-384 or stronger with P-384 or RSA 7680, SHA-512 with P-521 or RSA 15360. A weaker one is the finding `certificate_hash_below_key_strength`, with a few points and no band change. "Not observed" where the signing certificate was not sent, as for a chain without its root, or its key is not listed, such as P-256, which the standard does not accept for a certificate. The section does not say whose key, and gives no table; both readings are in the request |
| NCS2-6-2-3-6 | Keys protected by a mechanism at least as strong as the key | The key that signed each certificate the server sends, against the key in it, by the strengths of NIST SP 800-57: RSA 3072, RSA 4096 and P-256 are 128 bits, P-384 is 192, Curve448 is 224 (NCS2-2-4-3-2 footnote 9), P-521 is 256. A weaker one is the finding `certificate_issuer_weaker_than_key`, with a few points and no band change. "Not observed" where the signing certificate was not sent, or was sent and is not shown to have signed it, or either key is not listed. Only this part can be seen: how private keys are wrapped or moved is internal |
| NCS2-5-1-8 | Certificates follow RFC 5280 | A fixed list of the RFC's rules, for every certificate the server sends: a positive serial number of at most 20 bytes (4.1.2.2); dates to 2049 as UTCTime and later ones as GeneralizedTime (4.1.2.5); an authority key identifier unless self-signed (4.2.1.1); for a CA, critical basic constraints (4.2.1.9), a subject key identifier (4.2.1.2) and, unless self-signed, a key usage that allows signing certificates (4.2.1.3); a certificate that signed another is marked as a CA, and one that is not a CA may not sign certificates (4.2.1.9); a subject alternative name in the leaf (4.2.1.6). A certificate of version 1 has no extensions, so it is reported for the missing identifier and name: the version itself is allowed without extensions (4.1.2.1). An extension the RFC does not define is allowed, critical or not (4.2). A broken rule is the finding `certificate_not_rfc5280`, with a few points and no band change. It is not a full conformance test, and a revocation list is not held against the RFC. A certificate the parser cannot read is a parse error and not this finding |
| NCS2-6-2-6-2 | Keys checked by CRL or OCSP | Whether each certificate that is not self-signed names a CRL or an OCSP responder. One with neither is the finding `certificate_no_revocation_address`, with a few points and no band change, unless its CA says it publishes nothing (RFC 9608). With `--revocation` (off by default) the CA is asked, by OCSP and then by CRL. A revoked certificate is `certificate_revoked`, a failure of validation. An answer counts only if the CA signed it and it is in date; anything else is "not observed". That the rule reaches the certificate itself is a reading, marked `verify:` |
| NCS2-6-2-2-1, NCS2-6-2-3-4 | Public keys bound to their owners, and carried, by certificates | A TLS server sends its key in a certificate, and the chain and the host name in it are validated: `hostname_mismatch`, `self_signed`, `untrusted_root` and a missing issuer |
| NCS2-6-2-2-3 | Trusted certificate authorities | Validation against the public trust store: untrusted root, self-signed, missing issuer |
| NCS2-2-4-2-2, NCS2-2-5-4-2, NCS2-3-6-2-2 | Key exchange by level | The TLS group, the SSH methods and the IKE group, by the table of the target's level. At advanced there is no FFDH, P-384 only in TLS, and ML-KEM-768 (X25519MLKEM768 included) is post-quantum below the level: band 4, and the finding `key_exchange_below_level`, with the fix to move to ML-KEM-1024 |

PQScan checks that are not part of this standard, so no report shows them:

- `domain.spf`, `domain.dkim`, `domain.dmarc` and `domain.mta_sts`: NCS-2 does not cover email.
- `certificate.milestones`: the standard sets no transition date.
- `tls.cipher_family` and `ipsec.encryption_family`: the standard accepts more than one family of
  ciphers, so there is no single family to require.

## Not observable

A scan from the network cannot see these. They need a review of the system or its documents.

### Algorithms that never show in a TLS, SSH or IKE handshake

| Section | Requirement | Why not |
|---|---|---|
| NCS2-2-1, NCS2-2-1-1, NCS2-2-1-1-1, NCS2-2-1-2, NCS2-2-1-2-1, NCS2-2-1-2-2 | SNOW 5G and SOSEMANUK | No TLS, SSH or IKE algorithm uses them |
| NCS2-2-1-4, NCS2-2-1-4-1, NCS2-2-1-4-2, NCS2-2-1-4-3, NCS2-2-1-4-4, NCS2-2-1-4-5 | How stream ciphers are used | Nonce handling and data limits are inside the implementation |
| NCS2-2-2-3, NCS2-2-2-3-1, NCS2-2-2-3-2 | Serpent | No accepted TLS suite or IKE transform uses it |
| NCS2-2-4-1-4, NCS2-2-4-1-5 | How RSA primes are chosen | The primes are secret |
| NCS2-2-5-3 | Secure key combiner | Fixed by the definition of the TLS group or SSH method, so there is nothing separate to see |
| NCS2-2-5-5, NCS2-2-5-5-1, NCS2-2-5-5-2 | FrodoKEM | No TLS group, SSH method or IKE group is registered for it at IANA (checked 2026-12-15) |
| NCS2-2-5-7-3 | SLH-DSA signature limit | How often a key signs is known only to its owner |
| NCS2-2-6, NCS2-2-6-1, NCS2-2-6-1-1, NCS2-2-6-1-2, NCS2-2-6-2, NCS2-2-6-2-1, NCS2-2-6-2-2, NCS2-2-6-3, NCS2-2-6-3-1, NCS2-2-6-3-2, NCS2-2-6-3-3, NCS2-2-6-4, NCS2-2-6-4-1, NCS2-2-6-4-2, NCS2-2-6-4-3, NCS2-2-6-4-4, NCS2-2-6-4-5, NCS2-2-6-4-6, NCS2-2-6-5, NCS2-2-6-5-1, NCS2-2-6-5-2, NCS2-2-6-6, NCS2-2-6-6-1 | Lightweight algorithms | For constrained devices, outside TLS, SSH and IKE |

### Modes, MACs, key derivation and other schemes

| Section | Requirement | Why not |
|---|---|---|
| NCS2-3-1, NCS2-3-1-3, NCS2-3-1-4, NCS2-3-1-5, NCS2-3-1-5-1, NCS2-3-1-5-2, NCS2-3-1-6 | OFB, CFB and XTS, and how modes are used | Storage and application encryption, and limits inside the implementation |
| NCS2-3-2, NCS2-3-2-1-1, NCS2-3-2-1-2, NCS2-3-2-1-4, NCS2-3-2-1-5, NCS2-3-2-2-1, NCS2-3-2-2-3, NCS2-3-2-3-1, NCS2-3-2-3-2, NCS2-3-2-3-3, NCS2-3-2-3-4 | Nonces and data limits of authenticated encryption | Fixed by the protocol or kept inside the implementation |
| NCS2-3-3, NCS2-3-3-2-2, NCS2-3-3-2-3, NCS2-3-3-3, NCS2-3-3-3-1, NCS2-3-3-3-2, NCS2-3-3-4, NCS2-3-3-4-1, NCS2-3-3-4-2, NCS2-3-3-4-3, NCS2-3-3-4-4, NCS2-3-3-5, NCS2-3-3-5-1, NCS2-3-3-5-2 | KMAC, GMAC and Poly1305; limits on how CMAC is used | CMAC itself is in R12. KMAC has no registered IKE transform. GMAC is agreed in `IKE_AUTH`. Poly1305 is seen only as part of ChaCha20-Poly1305 |
| NCS2-3-4, NCS2-3-4-1, NCS2-3-4-2 | Key wrap | Inside applications and key stores |
| NCS2-3-5, NCS2-3-5-1, NCS2-3-5-2, NCS2-3-5-4, NCS2-3-5-5, NCS2-3-5-6 | HKDF and other key derivation | Fixed by the protocol version, so there is nothing separate to see |
| NCS2-3-5-7, NCS2-3-5-7-1, NCS2-3-5-7-2, NCS2-3-5-7-3, NCS2-3-5-8, NCS2-3-5-8-1, NCS2-3-5-8-2, NCS2-3-5-8-3, NCS2-3-5-9, NCS2-3-5-9-1, NCS2-3-5-9-2, NCS2-3-5-9-3, NCS2-3-5-9-4, NCS2-3-5-9-5, NCS2-3-5-10 | Password hashing | Passwords are stored and checked inside the application |
| NCS2-3-6, NCS2-3-6-1, NCS2-3-6-1-1, NCS2-3-6-1-2, NCS2-3-6-4, NCS2-3-6-4-1, NCS2-3-6-4-2, NCS2-3-6-4-3, NCS2-3-6-4-4, NCS2-3-6-4-5 | RSA-OAEP transport and symmetric key exchange | Inside applications. RSA key transport in TLS is reported as `no_forward_secrecy` |
| NCS2-3-7-1 | ECIES | Inside applications |
| NCS2-3-8-3, NCS2-3-8-3-1, NCS2-3-8-3-2, NCS2-3-8-3-3, NCS2-3-8-3-4, NCS2-3-8-3-5 | Stateful hash-based signatures | Used for firmware and code. State handling is known only to the signer |
| NCS2-3-9, NCS2-3-9-1, NCS2-3-9-2, NCS2-3-9-3, NCS2-3-9-4, NCS2-3-9-5 | End-to-end encryption | A property of an application, not of one connection |

### Protocols outside this tool

| Section | Requirement | Why not |
|---|---|---|
| NCS2-4-2-1, NCS2-4-2-2, NCS2-4-2-3, NCS2-4-2-4 | IPsec transforms that protect the traffic | Agreed in `IKE_AUTH`, which requires credentials |
| NCS2-4-4-2, NCS2-4-4-3 | DNS message authentication | Between DNS servers that share a key |
| NCS2-4-6, NCS2-4-6-1, NCS2-4-6-2, NCS2-4-6-3, NCS2-4-6-4, NCS2-4-6-5, NCS2-4-6-6 | Bluetooth | Needs a radio in range |
| NCS2-4-7, NCS2-4-7-1, NCS2-4-7-2, NCS2-4-7-3, NCS2-4-7-4, NCS2-4-7-5 | Mobile networks | Needs access to the radio network or the operator core |
| NCS2-4-8, NCS2-4-8-1, NCS2-4-8-1-1, NCS2-4-8-1-2, NCS2-4-8-2 | Wi-Fi | Needs a radio in range |
| NCS2-4-9, NCS2-4-9-1, NCS2-4-9-2 | Kerberos | Inside the organisation network, and needs an account |

### Keys, random numbers and quantum key distribution

| Section | Requirement | Why not |
|---|---|---|
| NCS2-6-1, NCS2-6-1-1, NCS2-6-1-1-1, NCS2-6-1-1-2, NCS2-6-1-2, NCS2-6-1-2-1, NCS2-6-1-2-2, NCS2-6-1-3 | Key protection and lifetime | A certificate does not say where its key is kept or how old the key is |
| NCS2-6-2-1, NCS2-6-2-1-1, NCS2-6-2-2-2, NCS2-6-2-3-1, NCS2-6-2-3-2, NCS2-6-2-3-3, NCS2-6-2-3-5, NCS2-6-2-4, NCS2-6-2-4-1, NCS2-6-2-4-2, NCS2-6-2-5, NCS2-6-2-5-1, NCS2-6-2-5-2 | Key generation, root distribution, key distribution, use and storage | Internal processes, or outside any connection a scan sees |
| NCS2-6-2-7, NCS2-6-2-7-1, NCS2-6-2-7-2, NCS2-6-2-7-3, NCS2-6-2-8, NCS2-6-2-8-1, NCS2-6-2-8-2, NCS2-6-2-9, NCS2-6-2-9-1, NCS2-6-2-9-2, NCS2-6-2-9-3, NCS2-6-2-10, NCS2-6-2-10-1 | Key archival, destruction, accounting and recovery | Internal processes |
| NCS2-7-1, NCS2-7-1-1, NCS2-7-1-2, NCS2-7-2, NCS2-7-2-1, NCS2-7-2-2, NCS2-7-2-3, NCS2-7-2-4 | Random number generation | Inside the device. Good output cannot be proven from outside |
| NCS2-8-1, NCS2-8-1-1, NCS2-8-1-1-1, NCS2-8-1-1-2, NCS2-8-2, NCS2-8-2-1, NCS2-8-2-2, NCS2-8-2-3, NCS2-8-2-4, NCS2-8-2-5 | Quantum key distribution | Runs on dedicated links |

## Waiting for an engine change

The network shows these, and the engine cannot judge them yet. Each has a request with the rule
written out. Until then a clean result says nothing about them.

| Section | Requirement | What is missing | Release |
|---|---|---|---|
| NCS2-2-5-2, NCS2-5-1-7 | Certificate signatures that are a hybrid, such as ML-DSA-87 with ECDSA P-384 | R13. The only signatures that can meet both sections. The engine names the 18 of RFC 10073 (0.10.0), such as `MLDSA87-ECDSA-P384-SHA512`. The profile has no pattern that accepts one yet, so they read REVIEW, never a pass; one with ML-DSA-44 is not accepted (open point 5), nor one with ML-DSA-65 at advanced (open point 8) | 0.10.0 |

## Observable, but not checked

| Section | Requirement | Status |
|---|---|---|
| NCS2-6-2-6, NCS2-6-2-6-1 | Up-to-date CRLs and OCSP | How a CA keeps its lists up to date is not checked. With `--revocation` an answer that is out of date is "not observed", with that reason. With `--deep`, the JSON output says whether the server staples an OCSP response on TLS 1.2 (`ocsp_stapled`, 0.10.0). It is an observation and no finding: the standard does not ask for it, and the response is not opened |

## Sections that set no requirement

| Section | Requirement | What it is |
|---|---|---|
| NCS2-1-1 | Scope | Scope of the standard |
| NCS2-1-3 | Structure of the document | How the document is organised |
| NCS2-6-2, NCS2-6-2-2, NCS2-6-2-3 | Key lifecycle management processes, key registration and certification, key distribution and installation | Headings. Their parts are on this page: some can be seen from outside and some cannot |

## Open points

The standard can be read two ways on eight points. Both readings are written in
`pqc_scan/rules/nca_ncs2.yaml`, marked `verify:`. Points 1 to 3 are reported as a note and never as
a breach. Points 4 to 8 follow one reading until the NCA says.

| | Point | How it is reported until the NCA says |
|---|---|---|
| 1 | The SSH lists in NCS2-4-5, with X25519, P-256, ML-KEM alone and ML-KEM-512, against NCS2-2-4-3, NCS2-2-5-2 and NCS2-4-1-2 | Listed methods raise no finding. A listed post-quantum method that section 2 leaves out is band 4, with a note |
| 2 | IPsec transforms with a 96-bit tag in NCS2-4-2-4 against NCS2-3-2-1-3 and NCS2-3-2-2-2 | No finding |
| 3 | No transition date | No date is shown or scored |
| 4 | SHA-384 in certificates at advanced: NCS2-2-3-1-2 footnote 4 allows it where an advanced hash cannot be applied, such as in TLS | Accepted in certificates, not accepted in IKE |
| 5 | ML-KEM-512 and ML-DSA-44: NCS2-2-5-4 footnote 10 allows them only on constrained systems, which a scan cannot see | Not accepted |
| 6 | BrainpoolP384r1 certificate keys at advanced: NCS2-5-1-5-1 names no level, NCS2-2-4-3-1 makes the curve basic | Accepted at both levels |
| 7 | The TLS finite-field groups come from RFC 7919, and NCS2-3-6-2 names RFC 3526 | Accepted from 3072 bits |
| 8 | ML-DSA-65 and SLH-DSA-128/192 certificate signatures at advanced: NCS2-1-2 and NCS2-2-5-6-1 make them basic, NCS2-5-1-6-1 accepts basic or advanced PQC for intermediate and end-user certificates | Not accepted at advanced |

Two more are marked in the requests, beside the rules they belong to: whose key NCS2-5-1-10 means
(R7), and whether NCS2-4-1-1 reaches DS and NSEC3 records (R9).

Four earlier points are closed, because the text is clear: X25519MLKEM768 and ML-KEM alone in TLS
(2-5-2), classical CA signatures (5-1-7), PKCS#1 v1.5 signatures (2-4-1-7) and separate SSH MACs
(4-5-4). Each is a finding from its class. When 5-1-7 and the rest start to apply is point 3.

Annex E says RSA and DH keys are "greater than 3072" bits. The body says at least 3072
(NCS2-2-4-1-3, NCS2-2-4-2-3), and the profile follows the body.
