# Changelog

Notable changes to PQScan. Format based on [Keep a Changelog](https://keepachangelog.com/),
versioning follows [Semantic Versioning](https://semver.org/).

Rule-profile changes are called out separately, because a new rules version can change a score
without any code changing.

## [Unreleased]

### Results that change

What a scan of the same endpoint reports differently from 0.6.0, under the ISM profile.

| What is scanned | 0.6.0 | Now |
|---|---|---|
| A key exchange built on ML-KEM-768, on TLS, SSH or IKEv2 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `ML_KEM_768`) | no finding of its own | the note `key_exchange_transitional (ISM-1995, informational)`, 5 points on the confidentiality score before the criticality multiplier. ISM-1995 approves ML-KEM-768 and prefers ML-KEM-1024. The band stays 4. A key exchange built on ML-KEM-1024 is not noted |
| A certificate whose own key is of a type the ISM does not approve (Ed25519, Ed448, DSA, SLH-DSA, ML-DSA-44) | named only through its signature | also `certificate_key_not_accepted (ISM-0471): <type>`, which keeps the endpoint out of band 2. The key type counts in the authentication score as the weaker of the chain's signatures and the leaf key |
| TLS endpoint whose handshake was measured and from which no certificate was read, a server that only speaks obsolete TLS included | band and scores as measured, and nothing said the certificate was missing | also `certificate (not observed: no certificate was read)`. No points and no band change |
| Every IKEv2 gateway that answers | an authentication risk with nothing to say what it covers | also `ike_peer_authentication (not observed: it needs credentials; the authentication risk is the integrity transform only)`, and the same line in the explanation of the score. No score and no band change |
| SARIF: a line that says what the scan did not see (`... (not observed: ...)`) | the level of its endpoint, so `error` on an endpoint with a high confidentiality risk | level `note`. Unknown is neither good nor bad |
| Terminal, detailed view with IKEv2 rows | nothing under the table about the Auth risk of those rows | one more line: "IKE rows: Auth risk is the integrity transform only. Peer authentication is not observed." |
| IKEv2 gateway that chooses a transform the ISM does not approve: a D-H group, an encryption transform, a PRF or an integrity transform classed `NOT_APPROVED` for the target's level | band 1, and nothing that named the transform; a rejected PRF showed nowhere | also `ipsec_transform_not_accepted (ISM-0471): <names>`, one finding for the gateway. No points and no band change |
| IKEv2 gateway that chooses `ML_KEM_512` | `TRANSITIONAL`, band 4 "PQ in use" | `NOT_APPROVED`, classical, band 1. ISM-1995 allows ML-KEM-768 and ML-KEM-1024 only. TLS already rejected MLKEM512 |
| Target at `TS`: a certificate in the chain signed with SHA-256 | `NOT_APPROVED_AFTER_2030`, band 2 possible | `NOT_APPROVED`, `signature_not_approved (ISM-0471, ISM-1768)`, band 1. ISM-1768 needs SHA-2 of at least 384 bits at `TS` |
| Target at `S` or `TS`: a certificate in the chain signed with SHA-224 | `NOT_APPROVED_AFTER_2030` | `NOT_APPROVED`, `signature_not_approved`. ISM-1767 needs at least 256 bits at `S` |
| Any level: a certificate whose hash is not approved and whose signature name does not carry the hash (RSA-PSS with SHA-1) | the hash was scored, no finding | also lists `signature_not_approved`, so the band sees it |
| Target at `S` or `TS`: key exchange on X25519 or X448 (TLS group, SSH `curve25519-sha256`, IKEv2 `CURVE25519`, `CURVE448`) | `NOT_APPROVED_AFTER_2030`, band 2 | `NOT_APPROVED`, band 1. ISM-1761 and ISM-1762 allow only the NIST P curves at these levels. TLS lists `key_exchange_not_approved`, SSH lists `unapproved_algorithm_offered` |
| Target at `TS`: key exchange on P-256 (TLS `secp256r1`, SSH `ecdh-sha2-nistp256`, IKEv2 `ECP_256`) | `NOT_APPROVED_AFTER_2030`, band 2 | `NOT_APPROVED`, band 1 (ISM-1762: P-384 or P-521) |
| Target at `S` or `TS`: a 2048-bit DH group by name on SSH or IKEv2 (`diffie-hellman-group14-sha256`, `MODP_2048`) | `NOT_APPROVED_AFTER_2030`, band 2 | `NOT_APPROVED`, band 1 (ISM-1759: at least 3072 bits). TLS already did this |
| Target at `S` or `TS`: an SSH server that offers `diffie-hellman-group-exchange-sha256` | no finding; band 2 was possible | `ssh_key_exchange_strength (ISM-1759) (not observed: ...)`, no points. The server picks the modulus when the exchange runs and the scan does not measure it. Beside a measured method of the same class the band does not move. Where it is the only method of the best class, the key exchange is not measured: no confidentiality score and no band |
| Target at `S` or `TS`: SSH `sntrup761x25519-sha512` | `NOT_APPROVED_AFTER_2030` | `NOT_APPROVED`: sntrup761 is not approved, and X25519 is not an allowed curve at these levels, so neither half meets ISM-1996 |
| Target at `S` or `TS`: the reference on `key_exchange_not_approved` | `ISM-0471` | `ISM-0471, ISM-1759, ISM-1761` at `S`, `ISM-0471, ISM-1759, ISM-1762` at `TS` |

## [0.6.0] - 2026-12-15

The engine no longer has the ISM built in. A standard is now a rule profile: data in
`pqc_scan/rules/`, following [docs/profile-spec.md](docs/profile-spec.md). The ISM is the one
profile shipped. Moving the ISM into a profile changed no result: an offline golden file of 44
observations was compared after every step. The fixes made afterwards do change results, and
each one is listed first, below.

### Re-scan if you ran PQScan on Python 3.11 or 3.12

**Every release up to 0.5.2 collected no certificates when run on Python 3.11 or 3.12.** For
each TLS endpoint, a scan from those versions reported nothing about the certificate: no key
or signature finding, no check of its validity (an expired, self-signed or wrong-host
certificate was not reported), and no authentication score. Key exchange, cipher and protocol
findings were measured as on 3.13, but an endpoint's band could be too good, because nothing
about its certificate could hold it back. Scans run on Python 3.13 were not affected.

If any of your results came from Python 3.11 or 3.12, scan again with this release. An
affected scan is easy to recognise: no TLS endpoint has an authentication score, the
certificate inventory is empty, and `findings.json` says "No certificates collected." for
each one.

The cause was one call that only Python 3.13 has. Confirmed by running the 0.5.2 collector
against `expired.badssl.com`: 0 certificates and no `expired` finding on Python 3.11.18 and
3.12.16, 3 certificates and `expired` on 3.13.18. This release gives the 3.13 result on all
three, and CI now tests 3.12 as well and runs a real handshake.

### Results that change

What a scan of the same endpoint reports differently from 0.5.2. Anything not in this table
gives the same score, band and findings as before. "Now" is under the ISM profile.

| What is scanned | 0.5.2 | Now |
|---|---|---|
| Any TLS endpoint, scanned from Python 3.11 or 3.12 | No certificate collected: no key, signature or validity finding (an expired certificate was not reported), authentication "No certificates collected" | The certificate results Python 3.13 gives |
| TLS 1.2 server that only does RSA key transport, scanned from a python.org or uv build of Python | "Obsolete TLS", band 0 "Unprotected", no certificate measured | TLS 1.2, key exchange `rsa_kx`, certificates measured and validated, band 1 "Dated". The same as from any other build |
| TLS 1.2 server on RSA key transport, scanned from a Python that offers RSA key transport (many Linux system builds) | Not measured: no confidentiality score, no band | Key exchange `rsa_kx`, `key_exchange_not_approved (ISM-0471)`, confidentiality scored, band 1 "Dated" |
| TLS 1.2 server on finite-field DHE, prime of 2048 bits or more | Not measured | Key exchange `dhe-<bits>`, classed like the `ffdhe` group of that size, confidentiality scored, band 1 |
| Host found by the legacy probe (3DES, RC4 or NULL over RSA key transport) | Key exchange `unknown` | Key exchange `rsa_kx`. Score and band unchanged |
| Server that negotiates ML-KEM-512 | Band 3 "PQ capable", verdict "Quick fix" | Band 1 "Dated", verdict "Not ready". Score unchanged |
| Certificate with an ML-DSA key | Key shown as `MLDSA87PublicKey`, classed REVIEW, counted as a classical certificate | `ML-DSA-87` APPROVED, `ML-DSA-65` TRANSITIONAL, `ML-DSA-44` NOT_APPROVED, not counted as classical. Scores unchanged |
| DHE server whose prime the TLS library refuses (`weak_dh_parameters`) | Key exchange `unknown` | Key exchange `dhe-<bits>`, such as `dhe-1024`. Score and band unchanged |
| TLS endpoint on ARIA-GCM or CAMELLIA-GCM | No finding about the cipher | `cipher_not_aes_gcm (ISM-1369)` and `symmetric_not_approved`, 60 confidentiality points where the score is not at the cap. Band unchanged |
| TLS endpoint on ARIA or CAMELLIA in another mode (CBC) | `cipher_not_aes_gcm (ISM-1369)` | The same, and `symmetric_not_approved`, 40 more points where the score is not at the cap. Band unchanged |
| IKE gateway on ChaCha20-Poly1305 with integrity `NONE` | `ipsec_no_integrity_without_aead (ISM-0998)`, band 0 "Unprotected" | `ipsec_integrity_none_not_allowed (ISM-0998)` in its place: the exchange is protected, and ISM-0998 allows `NONE` only with AES-GCM. `ipsec_encryption_not_aes_gcm (ISM-1771)` as before, band 1 "Dated" |
| IKE gateway on AES-CCM with integrity `NONE` | No finding about integrity | `ipsec_integrity_none_not_allowed (ISM-0998)`. Score and band unchanged |
| P-521 certificate, at level `S` or `TS` | `classification_curve_violation`, band 1 | No violation, band 2 where nothing else is behind. The inventory shows the curve as `p-521`, not `secp521r1` |
| RSA certificate under 3072 bits, at level `S` or `TS` | `key_size_below_preferred (informational)` | `key_size_below_minimum (ISM-1759, ISM-1765)`, a higher authentication score, band 1 |
| `ffdhe2048` negotiated in TLS, at level `S` or `TS` | NOT_APPROVED_AFTER_2030 | NOT_APPROVED, `key_exchange_not_approved (ISM-0471)`, band 1 |
| TLS endpoint that resets the connection | Not measured, no reason given. `--require-hybrid-kex` counted it as a failure | Not measured, reason `connection_reset`. `--require-hybrid-kex` skips it, as it skips a timeout. The self-test reports it as unreachable |
| STARTTLS refused, IKEv1, IKE with no integrity, SSH version 1 | The finding listed twice, once without its control; `ssh_version_not_approved` without ISM-1506; one SARIF result for each copy | Listed once, with the control. One SARIF result fewer for each of the first three. Scores and bands unchanged |
| README and coverage page | 44 controls measured | 42. ISM-1373 and ISM-1553 were listed and never checked |

### Added

- **`--profile`** chooses the standard, by name or short name (`asd_ism`, `ism`). So does the
  `PQSCAN_PROFILE` environment variable. Every scan prints which profile it used and why.
- **`--level`** sets the level for targets that name none. A host file may call the column
  `level` or `classification`.
- **Rule files are checked when they load.** A wrong type, an unknown key, a missing weight
  or a key written twice stops the scan with the file and line.
- `pqc selftest --offline` checks every installed profile, each against its own reference
  list.

### Changed

- **Behaviour change: a domain hint can choose the profile.** When you choose nothing and
  every target is under a top-level domain a profile claims, that profile is used, and the
  printed line says a hint picked it. With only the ISM installed this changes no result:
  `.au` points to `asd_ism`, which is also the default. It will matter when a second profile
  ships. `--profile asd_ism` always gives ISM results.
- A profile name that is not installed stops the scan with exit code 2 and the list of valid
  names. It used to exit 4 with a file-not-found message.
- A level the profile does not have stops the scan before anything is measured, naming the
  host. The exit code is 2, as before.
- `pqc verify --scores` reads the worst certificate hash from the profile's hash table, like
  the scanner. It used to carry its own list of four hash names.
- The authentication explanation lists validation failures in the order they were found. The
  order used to change from run to run. No score changed.

### Fixed

- **The coverage page no longer lists two controls the tool never checked.** ISM-1373
  (anonymous DH) and ISM-1553 (TLS compression) were shown as measured. No code checked
  either. They are now under "Observable, but not measured yet", and the README count is 42
  controls, down from 44. No scan result changes: the checks were never there.
- **A certificate with an ML-DSA key is now named and classified.** The key was reported
  under the library's class name (`MLDSA87PublicKey`), which no profile lists, so it came out
  as `REVIEW`. It is now `ML-DSA-87`, `ML-DSA-65` or `ML-DSA-44`, classified by parameter
  set, the same way the signature already was. The terminal summary no longer counts these
  certificates as classical. Scores do not move: they are worked out from the signature.
- **Three warnings now name the algorithm they are about.** The lines for an unknown key
  exchange group, signature algorithm and public key printed the text `{algorithm}` instead
  of the name.
- **A post-quantum group the profile rejects no longer counts as "PQ capable".** A server
  that negotiated ML-KEM-512, which the ISM does not approve, was placed in band 3, "Quick
  fix: supports post-quantum but does not use it". It is now band 1, "Dated", because of the
  `key_exchange_not_approved` finding it already had. A group counts as a capability only
  when the profile gives it a post-quantum state. Scores do not move.
- **A TLS 1.2 server on RSA key transport or finite-field DHE is now scored.** Neither names
  a group in the handshake, so both came back with key exchange "unknown" and were reported
  as not measured. RSA key transport is now read from the cipher suite and reported as
  `rsa_kx`, which the ISM profile already classed as not approved. A DHE server's modulus is
  read from its ServerKeyExchange and reported as `dhe-<bits>`: under the ISM, below 2048
  bits is not approved (ISM-0472) and anything else stands with the `ffdhe` group of its
  size. Hosts found through the legacy probe (3DES, RC4, NULL) show `rsa_kx` in the group
  column instead of `unknown`; their scores do not move. A DHE server whose prime the TLS
  library refuses (`weak_dh_parameters`) shows the measured size too, such as `dhe-1024`.
- **Key sizes at SECRET and TOP SECRET are now enforced.** The base minimums (RSA 2048,
  DH 2048) were applied at every level. At `S` and `TS` the ISM profile now sets RSA 3072
  (ISM-1765) and DH 3072 (ISM-1759), and the finding cites those controls. A 2048-bit RSA
  certificate at `S` or `TS` gets `key_size_below_minimum`, and a 2048-bit DH group in TLS,
  named or measured, is not approved there. Nothing changes below SECRET.
- **A connection the server cut is reported as "could not test", not as a result.** A TLS
  endpoint that resets the connection now has the reason `connection_reset`, and the
  self-test counts it as unreachable, the same as a timeout. `3des.badssl.com` does this on
  some runs, and the self-test called it a failed check.
- **Each finding is listed once, with its control.** `no_tls_offered`,
  `ike_version_not_approved` and `ipsec_no_integrity_without_aead` were listed twice on the
  same endpoint, once with the control number and once without, and SARIF carried a result
  for each. `ssh_version_not_approved` was listed without ISM-1506. Labels only: no score,
  band or count of endpoints changes.
- **Certificates are measured on Python 3.11 and 3.12.** The collector read the chain
  through a call Python added in 3.13. On 3.11 and 3.12 that call is missing, so no
  certificate was collected for any TLS endpoint: no key or signature findings, no validity
  check (an expired certificate was not reported) and no authentication score. The chain is
  now read on every supported Python, and the results match 3.13.
- **A TLS 1.2 server that only does RSA key transport gets the same result on every Python
  build.** python.org and uv builds offer Python's own cipher list, which has no RSA key
  transport; many Linux system builds offer OpenSSL's, which has. On the first kind the
  server was refused, reached only by the permissive retry, and reported as obsolete TLS in
  band 0 with no certificate measured. On the second it was measured normally. When the
  handshake is refused, PQScan now asks again with a ClientHello it builds itself, offering
  the suites OpenSSL's list adds. A server that answers with TLS 1.2 and RSA key transport is
  measured in full on every build: version, suite, `rsa_kx`, certificate chain and chain
  validation.
- **A P-521 certificate is allowed at SECRET and TOP SECRET.** ISM-1763 and ISM-1764 allow
  P-521. The certificate parser called the curve `secp521r1` and the rules call it `p-521`,
  so the certificate got `classification_curve_violation` and band 1. A curve now has one
  name, the one in `common.yaml`, whether it is a key exchange group or a certificate's
  curve. The certificate inventory shows `p-521` where it showed `secp521r1`.
- **ARIA-GCM and CAMELLIA-GCM no longer pass the AES-GCM check.** The check looked for
  "gcm" in the suite name, so any GCM suite passed. It now needs AES as well. A TLS endpoint
  on ARIA-GCM or CAMELLIA-GCM gets `cipher_not_aes_gcm` (ISM-1369). Before, nothing about its
  cipher was reported.
- **ARIA and CAMELLIA are reported as not approved.** The ISM approves AES only (ISM-0471).
  The ISM profile's table of symmetric ciphers did not name either, and a cipher the table
  does not name raises no finding. A TLS endpoint on ARIA or CAMELLIA now gets
  `symmetric_not_approved`.
- **ChaCha20-Poly1305 counts as an AEAD in IKE.** An IKE gateway on
  `ENCR_CHACHA20_POLY1305` with integrity `NONE` was reported as having no integrity
  protection at all (`ipsec_no_integrity_without_aead`, band 0). The transform protects
  integrity itself, and RFC 7634 requires `NONE` beside it. The gateway is now band 1: the
  ISM does not approve ChaCha20 and asks for AES-GCM (`ipsec_encryption_not_aes_gcm`,
  ISM-1771).
- **Integrity `NONE` beside an AEAD that is not AES-GCM cites ISM-0998.** The control allows
  `NONE` "only with AES-GCM". An IKE gateway on ChaCha20-Poly1305 or AES-CCM with `NONE` now
  lists `ipsec_integrity_none_not_allowed (ISM-0998)`. The finding carries no points and
  changes no band: the exchange is protected, and the cipher is already reported.

### Rule profile

- `asd_ism.yaml` was reorganised with no change in results. Group codepoints moved to
  `common.yaml`; control numbers for findings are in a `controls` map; classification and
  readiness names, levels, report wording and milestones are declared in the profile.
- Removed four keys no code read: `disable_compression`, `require_ephemeral_key_exchange`,
  `require_perfect_forward_secrecy` and `require_sha2_certificates`.

### Known issues

- **A TLS 1.2 server that only offers CBC suites with a SHA-1 MAC still gets a result that
  depends on the Python build.** These are suites such as `ECDHE-RSA-AES256-SHA` and
  `DHE-RSA-AES256-SHA`. Python's own cipher list, used by python.org and uv builds, does not
  offer them. From such a build the server is reached only by the permissive retry and is
  reported as "obsolete TLS", band 0, with no certificate measured. From a Python that uses
  OpenSSL's default list (many Linux system builds) the handshake completes and the same
  server is band 1, with its certificate measured. The second answer is the right one. This
  release fixes the same problem for servers that only do RSA key transport; the CBC and
  SHA-1 case is planned for 0.6.1. You can recognise an affected row: it says "obsolete TLS"
  while the most the server supports is TLS 1.2.

## [0.5.2] - 2026-11-21

### Fixed

- **AES-128 is now flagged on TLS 1.3.** The rule looked for `aes128`, which is how OpenSSL
  names TLS 1.2 suites, but TLS 1.3 writes `TLS_AES_128_GCM_SHA256`. TLS 1.3 endpoints on
  AES-128 or AES-192 now get the `symmetric_not_approved_after_2030` finding and its 10
  confidentiality points, like TLS 1.2 endpoints always did. `pqc verify --scores` uses the
  same matching, so it still agrees with the scanner. The band and the plain verdict do not
  change: AES-128 is approved until 2030.

## [0.5.1] - 2026-11-21

### Fixed

- **The readiness band no longer depends on the criticality column.** Band 2 (Sound
  classical) was a limit on the weighted score, so the same classical TLS 1.3 server was
  band 2 in a CSV marked `low` and band 1 (Dated) in one marked `medium`. It is now decided by
  what was found: an endpoint is Dated only if something on it is unapproved today (TLS older
  than 1.3, a cipher that is not AES-GCM, no forward secrecy, an unapproved algorithm, an
  undersized key). The list is `blocked_by_findings` in `rules/scoring.yaml`. Scores are
  unchanged. Expect more classical endpoints in band 2 than before.
- A TLS endpoint that negotiates an unapproved key exchange group, or serves a chain with an
  unapproved signature such as SHA-1, now gets a named finding (`key_exchange_not_approved`,
  `signature_not_approved`). Both were already scored; they were just not named.
- In the plain view, the post-quantum fix is shown before certificate advice.

### Changed

- **The version comes from the git tag.** `pyproject.toml` no longer holds a version, so
  tagging `v0.5.2` and pushing is the whole release step. A hand-written version disagreed
  with its tag twice and stopped both releases.

## [0.5.0] - 2026-11-21

### Changed

- **Simpler to use.** `pqc example.com` is a scan; the word `scan` is optional and still works.
- **Asks for permission instead of failing.** Without `-y`, PQScan names the targets and asks
  before anything touches the network, discovery included. With no terminal to ask on (CI,
  cron), `-y` is still required, exactly as before.
- **One plain verdict per endpoint.** The default view is one row per site: Ready, Almost
  ready, Quick fix, Not ready, Unsafe today, Not measured or the email/web result, with the
  single most useful fix. The scores, readiness bands, findings and recommendations table are
  unchanged behind `--details` (and `--wide` or `--explain`).
- **An HTML report by default.** Without `-o`, each run writes one HTML report to
  `./reports/<target>-<time>.html`. `-o DIR` still writes every format. `--no-report` turns
  the default file off.
- **Expert options are hidden from `--help`**, not removed: `--protocol`, `--scope-file`,
  `--rate-limit`, `--concurrency`, `--timeout`, `--deep`, the CI gates, `--format` and the
  rest still work and are documented in `docs/scanning.md`. `report`, `verify` and `selftest`
  are hidden the same way. `--yes` is a new alias for `-y`.

- **New `pq_readiness` value: `not_applicable`.** Domain rows (SPF, DMARC, MTA-STS, HSTS) used
  to carry `unknown`, the same value as an endpoint the scanner could not measure. They now
  carry `not_applicable`, in every output. A domain whose DNS lookups failed is still
  `unknown`. Anything that filters JSON or CSV on `unknown` will now see fewer rows. See
  `docs/outputs.md`.

### Fixed

- Domain rows no longer count as "Not measured" or show as UNKNOWN. A testbed run with three
  domain rows and one dead host said "Not measured 4 of 40"; it now says 1. The table shows
  the email and web result instead (`email/web ok`, `email/web 2 issues`).
- The HTML readiness percentages no longer divide by domain rows, which understated the share
  of endpoints using post-quantum key exchange.
- After a PyPI install, `pqc doctor` said "Try: ./pqc scan". It now names the command you
  actually have.
- `pqc verify --run-scan` no longer calls `./pqc`, which does not exist after a PyPI install.

## [0.4.1] - unreleased

### Changed

- **Published on PyPI as `pqscan`.** `pipx install pqscan` replaces the clone-and-setup step.
  The name `pqc-scan` on PyPI belongs to an unrelated project. The `pqc` command is unchanged;
  the long alias is now `pqscan` instead of `pqc-scan`.
- The release workflow publishes to PyPI through trusted publishing, with no stored token.

## [0.4.0] - 2026-09-21

First public release.

### Added

- **Service-specific recommendations.** Every recommendation names the endpoints it applies to
  and the service each one runs (`vpn-a.example:500 (ipsec)`), in the terminal, the Markdown
  export and the HTML report, where each endpoint links to its own measurements. An estate with
  several VPNs or a dozen SSH hosts needs to know which box to change, not how many.
- **IPsec / IKEv2 probe.** One unauthenticated, plaintext `IKE_SA_INIT` answers ISM-1233, 1771,
  1772, 0998 and 0999. Handles the RFC 7296 cookie challenge, which any gateway under load
  issues — and which a probe that ignores it measures nothing against.
- **Domain controls.** SPF (ISM-0574), hard-fail SPF (ISM-1183), DMARC reject (ISM-1540),
  MTA-STS enforcing (ISM-1589) and HSTS (ISM-1424), via a hand-rolled DNS resolver so the
  install stays one command.
- **Service discovery** (`--discover`). Given a hostname, finds which of 24 ISM-relevant ports
  are live, identifies each from its greeting, and measures them all.
- **Cipher suite enumeration** (`--deep`). Reading one ServerHello only reveals a server's
  favourite suite. `badssl.com` leads with AES-GCM and still accepts 3DES and static RSA key
  transport — the suite a downgrade attack asks for.
- **CBOM export.** CycloneDX 1.6, built from observed negotiation rather than declared
  dependencies, citing ISM-2082 and ISM-2083.
- **SARIF and Markdown exports**, alongside HTML, CSV and JSON. One `-o` directory, `-f` to
  narrow. Each run lands in its own dated folder.
- **`pqc selftest`.** A real scan of every protocol against endpoints with a known answer, plus
  offline checks of the rule profile, the scoring invariants and every output format — including
  that every cited ISM control number still exists in ASD's catalog.
- **Readiness band, 0-5.** Band 3, *PQ capable but not negotiating*, is the one that matters: an
  endpoint that cannot do post-quantum and one that can but does not are both classical, and
  only the second is a configuration line from compliant.
- DNS over TLS (ISM-2017) and SIP over TLS (ISM-0548) via the port map.
- `--protocol` for a single target, `--flat`, and a per-host time budget.

### Fixed

- **Ed25519 and Ed448 certificates no longer raise.** Both key types carry no `key_size`
  attribute, so reading one raised `AttributeError` on any endpoint presenting an EdDSA
  certificate. Both curves are fixed size and are now reported as such.
- **mypy now actually runs.** It was aborting on a module-path collision before checking a
  single file, so the type gate had never caught anything. The findings it surfaced once it ran
  are fixed in this release.
- **The scanner crashed on a machine with no OpenSSL binary** — the configuration the README
  promises and `doctor` reports as fine.
- **A file descriptor leaked on every exception path** in the main TLS connection, which is the
  weak-crypto path, so scanning a legacy estate exhausted descriptors.
- **Hosts that only speak 3DES, RC4 or NULL were unmeasurable.** Current OpenSSL builds do not
  offer those suites, so the `ssl` module cannot reach such a host; PQScan now builds its own
  ClientHello and measures them.
- **Network failures were reported as ISM breaches.** A DNS timeout on `_dmarc` was
  indistinguishable from a domain publishing no DMARC.
- **IKEv2 transforms were read from a fixed offset**, ignoring the declared SPI size, producing
  plausible but wrong algorithm names.
- **A YAML null silently disabled the NULL-cipher check**, letting an unencrypted endpoint score
  better than a 3DES one.
- TLS below 1.3 reported as UNKNOWN rather than definitively classical.
- Ports treated as contracts rather than guesses — SSH on 443 is now detected and measured.
- Teardown could hang forever against a peer that went silent mid-handshake.
- `--require-hybrid-kex` failed on every domain row.
- An SSH server's `SSH_MSG_DISCONNECT` reason is quoted instead of reported as a parse error.

### Changed

- **Dependency floors raised to the versions actually tested**: jinja2 3.1.6 (a security fix),
  pydantic 2.13.5, typer 0.27.2, pytest-asyncio 1.4.0 and ruff 0.16.8. The lockfile already
  held these; the declared minimums had not moved since the first commit.
- **GitHub Actions updated**: checkout v7, upload-artifact v7, download-artifact v8, setup-uv
  v10 and action-gh-release v3.

- **The coverage page listed four IPsec controls as measured that the rule profile itself
  declares unobservable** (ISM-0494, 0496, 0498, 1000). They are settled in `IKE_AUTH` or
  `CREATE_CHILD_SA`, which an unauthenticated probe never reaches. Removed, and the offline
  check now refuses to let an unobservable control be listed as measured. The documented count
  is 44.
- **ASD's deadlines, all three.** The docs led with 2030 alone. ASD's first milestone is a
  refined transition plan by the end of 2026, then commencement by 2028, then completion by
  2030; the profile carries all three as data.

- **`pqc report` uses the same writers as `pqc scan --out`.** It carried its own thinner JSON
  and CBOM writers, so `report --format cbom` and `scan -f cbom` produced different documents.
  It now takes the same format names as `scan` and writes the same files. The `rich` and
  `jsonl` format names are gone; `rich` was the terminal output, which prints anyway.
- **The status legend lists only the bands on screen.** A six-band legend under a table holding
  one band is definitions for something the reader is not looking at.
- **A one-host scan drops the fleet summary.** "Hosts scanned 1" and "PQ readiness HYBRID 1"
  both restated the single row underneath them.
- **`pqc scan` no longer warns about an old OpenSSL.** Scanning never uses the binary, so the
  notice was a warning that trains people to ignore warnings. `pqc doctor` reports the
  capability and `pqc verify` enforces the version.
- **`pqc doctor` ends by showing how to start a scan** rather than with a scoring legend that
  belongs next to a score.
- **The summary counts endpoints, not hosts.** After `--discover` finds seven services on one
  host, "Hosts scanned 7" was simply wrong; it now reads "Endpoints 7 on 1 host(s)" and adds a
  breakdown by service when more than one kind was measured.
- **Every row names its service.** Four SSH listeners on one host differ only by port, and a
  table showing the port alone read as the same row four times.
- **Recommendations list every affected endpoint.** "+2 more" hid exactly the VPN or SSH host
  the reader was looking for.
- **Removed the PQCMM claim.** Checked against the published model: the PKI Consortium's PQC
  Maturity Model rates a named product as shipped, on evidence a handshake cannot see. PQScan
  reports its own band and says plainly why a scan can contribute evidence to a PQCMM assessment
  but cannot be one.
- **Python 3.11 and newer**, down from 3.13.
- The summary says only what is true at the scale scanned; a distribution over one host repeated
  the row below it.
- One `Status` column instead of separate Ready and Band columns, which said the same thing
  twice.
- Three export flags became `-o` and `-f`. The old flags still work.

### Rules

- `asd_ism` rules version `2026.09.1`, control identifiers verified against ASD OSCAL catalog
  `2026.09.4`.
- SSH tables now classify ML-KEM hybrids over NIST curves and ML-DSA host keys. ML-DSA-44 is
  classified unapproved: ISM-1991 lists only ML-DSA-65 and ML-DSA-87.
- NULL and EXPORT ciphers scored separately from weak-but-real ciphers, at the cap.

[0.4.0]: https://github.com/NFH26/pqscan/releases/tag/v0.4.0
