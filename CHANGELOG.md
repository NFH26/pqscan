# Changelog

Notable changes to PQScan. Format based on [Keep a Changelog](https://keepachangelog.com/),
versioning follows [Semantic Versioning](https://semver.org/).

Rule-profile changes are called out separately, because a new rules version can change a score
without any code changing.

## [Unreleased]

## [0.11.0] - 2026-12-30

### Results that change

- **The TLS 1.2 handshake signature of an Ed25519 or Ed448 key is read** under NCS-2. It read "not
  observed", because the signature probe offered neither. Ed448 is now `tls_signature_not_post_quantum`
  and Ed25519 `tls_signature_not_accepted`, as the profile already treats Ed25519 certificates and SSH
  keys. Ed25519 adds no points here, where the other signatures that are not accepted add 20. **No band
  moves, and no score of a server with one key.** Such a row no longer counts as partly observed for this
  check, so the averages in a summary can include it. The ISM has no rule for this signature and does not
  change.
- **A server with two keys that itself prefers Ed25519 or Ed448 can now give another scheme.** It
  answered the signature probe with its other key before. At advanced, where that was ECDSA with SHA-256,
  the 20 points of that signature go. With Ed25519 this shows at low criticality only, where the
  authentication score can go from 100 to 91. With Ed448 it shows at every criticality, for example from
  50 to 30 at medium.

- **A server that puts SecP384r1MLKEM1024 first, with P-384 after it, is now band 5, "Key exchange
  done"**, under NCS-2, at both levels. It was band 3, "Quick fix", and was told to do what it already
  did: today's browsers do not offer that group, so the scan saw P-384. Such a server is now asked once
  more, with the group offered last. A note says that today's browsers still get P-384. The group shown
  and the scores do not change, and a server that prefers P-384 is still "Quick fix". The ISM does not
  change.

### Added

- **The self-test tries a case on the internet that was not reached once more**, such as SSH on
  `ssh.github.com:443`. All second tries together are limited to 12 timeouts, two minutes by default. The
  output says when a second try ran out of time, and when there was no time left for one.
- **The self-test and the release check name every case that was not reached.** The share of cases a
  release needs is still 75%.

### Changed

- **A wrong self-test answer that was read is final.** It was tried again, and a second try that was
  right, or not reached, replaced it. A connection refused or cut before anything was read is still tried
  once more, and is a FAIL when that happens twice.
- **A local server of the self-test that gives no answer is a FAIL at once.** It was tried again, with no
  network in between to blame.

### Fixed

- **A greeting is kept when the connection closes slowly.** The check that finds SSH or mail on a TLS
  port closed inside its own time limit, and lost what it had read. A Ctrl+C there still stops the run.
- **`pqc verify` no longer calls `tls_signature_not_accepted` a difference**, in the findings or, with
  `--scores`, in the scores. It does not ask OpenSSL about that signature: it takes the scheme from the
  scan and adds the points itself.
- **A wrong self-test answer is no longer lost when the certificate was not validated.** A case that
  expects a certificate verdict was not reached then, whatever else on the row was wrong. What was read is
  now judged first.

- **A killed self-test ends at once.** Now and then SIGTERM, SIGHUP or Ctrl+C came just as the run began
  to wait for a server, and was acted on only when that wait was over, up to `--timeout` later. The test
  keys were removed then, not left behind.

- **A server that speaks nothing newer than TLS 1.1 is told to turn that off, first of all**, under both
  profiles. The advice was there and was never given: the finding was added only when a table was shown,
  so the first advice was to enable post-quantum, which such a server cannot do. `obsolete_tls` is now in
  the JSON, SARIF and Markdown too, once. No score and no band changes.
- **A TLS 1.2 server that takes only RC4, 3DES or NULL no longer shows `obsolete_tls (TLSv1.2)`** among its
  findings. What is wrong there is the cipher, which has a finding of its own.

### Rule profile: asd_ism 2026.12.6

- The advice for `obsolete_tls` comes first. No rule changed.

### Rule profile: nca_ncs2 2026.12.5

- The advice for `obsolete_tls` comes first.
- `tls.signature_schemes`, at both levels: `ed448` is NOT_QUANTUM_SAFE (NCS2-2-4-3-2) and `ed25519`
  NOT_ACCEPTED (Curve25519 is not in NCS2-2-4-3).
- `tls_signature_not_accepted` names the scheme, and cites NCS2-2-4-3 for Ed25519 only. Its advice
  covers Ed25519: a P-384 key first, and Ed448 only with a CA of your own.
- New in the scoring file: `tls_signature_points`, with `ed25519: 0`.
- New: `tls.new_client_groups`, with SecP384r1MLKEM1024, and the note `key_exchange_waits_for_clients`.

## [0.10.3] - 2026-12-28

### Fixed

- **Ctrl+C is no longer lost while a connection closes**, on every Python version. In a scan
  over TLS or STARTTLS and in the self-test, the run went on, up to the end of that host. The
  connection is still cut first, so none is left open.
- **The time budget of a host also holds while a connection closes.** One that ended just then was
  dropped, and the host went on without a limit. It now reads as "exceeded the budget", as it does at
  any other moment.
- **An answer that was read is kept when a time limit ends during the close.** The close is now
  outside the limit in the HSTS and MTA-STS checks, in the TLS probes and in DNS over TCP, and
  `--revocation` and the group probes keep the answer before they close. The probe for the group a
  client gets lost its answer this way before. The HSTS and MTA-STS checks can take up to 2 seconds
  past the timeout on a site that never closes.
- **The self-test never uses or deletes a folder it did not make.** If the name of its temporary folder
  was taken, by a folder or by a link to one, it wrote its test keys there and deleted the folder at
  the end. Now the local servers do not start, and what is there stays as it is.

## [0.10.2] - 2026-12-26

### Fixed

- **Ctrl+C is no longer lost on Python 3.11 when it arrives just as a connection opens.** One that
  arrives while a connection is closing can still be lost, on every Python version. A second Ctrl+C
  stops the run at once. The loss as a connection opened was in a scan and in the self-test, and the
  run went on until that host was done. It came from `asyncio.wait_for`, which Python 3.12 changed.
  Results do not change.
- **A STARTTLS server that stops answering while its certificate is checked** has its connection
  closed at once. It stayed open until Python cleaned it up, on every Python version.
- **A self-test that is killed as it starts leaves no empty folder.** SIGTERM or SIGHUP could come
  after the temporary folder was made and before they were handled.

## [0.10.1] - 2026-12-26

### Fixed

- **`--timeout` above 60 is kept.** Python ends a TLS handshake after 60 seconds of its own, so a longer
  timeout was cut short, and a silent server read as `connection_reset` (with no reason before 0.10.0).
  It now reads as `timeout`, over TLS and STARTTLS, and a server that takes longer than 60 seconds
  to answer can be read. A connection that is really cut still reads as `connection_reset`.
- **A self-test that is killed removes its test keys.** SIGTERM and SIGHUP left the temporary folder of
  the local servers behind. A SIGKILL still does, and so can ending the process on Windows.
- **`pqc --version`** prints the version. It was taken for a scan and gave an error.

## [0.10.0] - 2026-12-25

### Results that change

- **A weak group a server accepts costs what a weak suite costs**: `unapproved_group_accepted` is 35
  points once for the host, under both profiles, and the band does not change. Every scan asks for
  the TLS 1.3 groups, so **plain scans can score higher**. Under NCS-2 it was 10 points, and most
  public sites raise it, since they accept X25519 or P-256 beside a better group. Under the ISM it
  had no points. There it is raised for P-224 and ML-KEM-512, and at `S` and `TS` also for X25519,
  X448, 2048-bit DH and, at `TS`, P-256, so most public sites see no change at the default level.
- **A certificate signed with SLH-DSA, a composite ML-DSA hybrid or SHAKE is read.** The
  cryptography library names none of these, and it cannot read an SLH-DSA or composite key, so
  until now such a certificate was dropped with "Cert parse error" and its host was judged
  without it. They are named from their OIDs, checked against the published RFCs: SLH-DSA by
  parameter set (RFC 9909), such as `SLH-DSA-SHA2-256s`; the 18 composites of RFC 10073, such
  as `MLDSA87-ECDSA-P384-SHA512`; and RSA-PSS and ECDSA with SHAKE (RFC 8692), with SHAKE as
  the signature hash. A key or signature with an OID nobody names is reported by its number and
  reads REVIEW; it used to be dropped, or named "Unknown OID". **Under the ISM a composite is
  judged by ISM-1996, as a hybrid key exchange is:** with ML-DSA-87 or ML-DSA-65 it is
  TRANSITIONAL, never APPROVED. ML-DSA-44 is not approved, so with it the classical half decides:
  RSA 2048 or ECDSA P-256 is NOT APPROVED AFTER 2030 (at S only P-256, at TS neither), and
  Ed25519 is NOT APPROVED. Under NCS-2 a composite reads REVIEW until the profile gives hybrids
  a pattern. One with ML-DSA-44 is not accepted, nor is one with ML-DSA-65 at advanced. ECDSA
  with SHAKE reads REVIEW under both profiles, since neither has a pattern for it.
- **`cryptography` 43 or newer is needed** (it was 42): 42 cannot say which algorithm a key it
  does not know uses. This minimum is an assumption and may change; see
  docs/getting-started.md.
- **SSH certificates of security keys** (`sk-ssh-ed25519-cert-v01@openssh.com`,
  `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com`) are judged as their base key type (R21). Under
  NCS-2 that is not accepted (NCS2-4-5-2), where they read REVIEW before. The ISM lists neither
  base type, so they still read REVIEW there.
- **Hybrid SSH host keys under the ISM** are judged by ISM-1996, as hybrid certificates are.
  `ssh-mldsa87-p384` is TRANSITIONAL, where it was APPROVED. `ssh-mldsa44-ed25519` is NOT
  APPROVED, where it was TRANSITIONAL, because neither half is approved; the name OpenSSH sends,
  `ssh-mldsa44-ed25519@openssh.com`, reads the same, where it read REVIEW. The certificates of both,
  which OpenSSH 10.6 names `ssh-mldsa44-ed25519-cert` and `ssh-mldsa87-p384-cert`, read as their
  base key.
- **NCS-2: the hash of a certificate's signature is held against the key that signed it** (R7,
  NCS2-5-1-10): `certificate_hash_below_key_strength`, 10 points once per host and no band change.
  With a P-384 CA, SHA-256 is too weak; with P-521, SHA-512 is needed. The section does not say
  whose key it means and gives no table, so the reading and the strengths (NIST SP 800-57) are
  marked `verify:`. Where the certificate that signed was not sent, or its key is one the table
  does not list, such as P-256, the row says `certificate_hash_strength` was not observed. Most
  servers do not send their root, so most rows carry that note; it does not count a row as partly
  observed.
- **NCS-2: a CA's key is held against the key it signs** (NCS2-6-2-3-6):
  `certificate_issuer_weaker_than_key`, 10 points once per host and no band change. By NIST SP
  800-57, RSA 3072, RSA 4096 and P-256 are 128 bits and P-384 is 192; Curve448 is 224. So an RSA
  4096 CA that signs a P-384 key is a finding. The section gives no strengths, so the table is
  marked `verify:`. A signer that was not sent, or a key the table does not list, is
  `certificate_issuer_strength` "not observed", which does not count a row as partly observed.
- **NCS-2: certificates are held against RFC 5280** (NCS2-5-1-8): `certificate_not_rfc5280`, 10
  points once per host and no band change. A fixed list of the RFC's rules that a certificate shows
  from its own bytes; docs/ncs2-coverage.md lists them. It is not a full conformance test.
- **NCS-2: a certificate that names no CRL and no OCSP responder is reported** (NCS2-6-2-6-2):
  `certificate_no_revocation_address`, 10 points once per host and no band change. The address is
  not contacted without `--revocation`. A certificate whose CA says it publishes nothing (RFC 9608)
  is not reported. The reading is marked `verify:`.
- **SSLv2 is asked about** (NCS2-4-3-2-1, ISM-1139), in one more connection for each server whose
  older versions are asked for. A server that has it on is `unapproved_tls_version_accepted`, as
  for SSLv3: 20 points and no band 2 under NCS-2, a note with no points under the ISM. A server
  that says nothing is "not observed".
- **`--deep` asks which curves a server takes on TLS 1.2** (NCS2-4-3-2-2, ISM-0471), also behind
  TLS 1.3. They are judged as the groups accepted on TLS 1.3 are, once for the host. Without
  `--deep`, a server below TLS 1.3 now says "groups are asked for one by one with --deep only".
- **NCS-2: the Diffie-Hellman generator is checked** (NCS2-2-4-2-4): one that is 0, 1 or p - 1 is
  `dh_generator_not_accepted`, with the points and band rule of `dh_prime_not_safe`. With `--deep`,
  the prime and generator of a DHE suite the server only accepts are judged too.
- **NCS-2: `--deep` records OCSP stapling** as `ocsp_stapled` in the JSON output. It is not a finding.
- **NCS-2: the hashes an IKE gateway allows in signatures are read** (R19, NCS2-4-1-1, NCS2-2-3):
  `ike_signature_hash_not_accepted`, no points and no band change, since the list says what is
  allowed and not what is used. A gateway that sends no list is "not observed". The probe now
  sends its own list (RFC 7427) in every IKE request, under both profiles.
- **IKE names** (R12): `ENCR_CAMELLIA_CTR`, `ENCR_CAMELLIA_CCM_8`, `_12` and `_16`,
  `PRF_AES128_CMAC`, `AUTH_AES_CMAC_96`, and the groups `brainpoolP384r1` (29) and
  `brainpoolP512r1` (30), from the IANA IKEv2 registry. They are offered in the wider offer below.
- **An IKE gateway that refuses the first offer gets a second, wider one** (R12): Camellia, AES-CTR,
  AES-CCM, ChaCha20-Poly1305, the short-tag GCM modes, CMAC, XCBC and MD5 transforms, and the
  groups P-521, Curve25519, Curve448, Brainpool and MODP 1536. Such a gateway was not measured
  before. One that takes the first offer sees no change. A gateway that refuses both is not
  measured, and the row says so where it said "no IKE response".
- **IKE hybrids are seen** (R22, RFC 9370; ISM-1995, ISM-1996, NCS2-2-5-2). A gateway that answered gets
  one more offer: ML-KEM-1024 or ML-KEM-768 as an additional key exchange beside a classical group,
  and the same without it. One that takes the hybrid was read as its classical group alone. Under the
  ISM it is now TRANSITIONAL and band 4, as a TLS hybrid is. Under NCS-2 it is accepted, band 5, with
  P-384 at basic, or with P-521 and ML-KEM-1024 at advanced; beside a group that is not accepted it is
  `key_exchange_not_paired`, band 4. A gateway that stays classical sees no change, and one that
  gives no clear answer has `ipsec_hybrid` "not observed".
- **NCS-2: a classical TLS 1.2 handshake signature is named** (NCS2-4-1-2, NCS2-2-5). ECDSA and
  RSA-PSS were ACCEPTED and are now NOT_QUANTUM_SAFE, with the finding
  `tls_signature_not_post_quantum`. No points and no band change.
- **A TLS server is read whatever its certificate is.** The scan's own TLS 1.3 hello offered
  signatures by P-256 and RSA keys only. A server with nothing but a P-384, P-521, Brainpool,
  Ed25519, Ed448, RSA-PSS or ML-DSA certificate ended the handshake, and so read as not measured or
  as having no post-quantum key exchange, also in 0.9.0. On TLS 1.2 the key exchange was not read
  with an Ed25519, Ed448 or RSA-PSS certificate, and nothing was with a Brainpool one; such a server
  could also read as refusing TLS 1.2. **Such a host can change its band and score**, mostly from
  "not measured" to what it is. Two things stay "not observed" on TLS 1.2: whether a Brainpool
  certificate is valid, where the server does not use that curve for the key exchange too, and under
  NCS-2 the handshake signature of an Ed25519 or Ed448 key.
- **A TLS 1.3 server reads as the group a post-quantum client gets.** The scan sent a key share for
  X25519 alone, and OpenSSL takes a group it has a share for when the server lists its groups by
  hand, as nginx does with `ssl_ecdh_curve X25519MLKEM768:X25519`. Such a server read as X25519, also
  in 0.9.0, though OpenSSL and the browsers get the hybrid from it. The scan now sends a share for
  X25519MLKEM768 too, and asks again without it where that larger hello gets no valid answer, in the
  time of one probe. **Such a host can change its band and score**: it was reported as weaker than
  it is.
- **The key exchange of a TLS 1.2 server is read whatever its ECDHE suites are.** The hello that reads
  it offered four suites, and none was AES-256-GCM. A server that takes only that, a common hardened
  setup, read as not measured, also in 0.9.0. It now has a band and a score.
- **`--revocation` asks the CA whether a certificate was revoked**, by OCSP and then by CRL. Off by
  default, because it contacts the addresses in the certificates, which are hosts you did not name.
  A revoked certificate is `certificate_revoked` under every profile: 20 points, a breach, and no
  band change. The lookups are limited in time, size and where they may go; an answer the CA did not
  sign, or that is out of date, is "not observed". The reports list the hosts contacted.
- **Hybrid certificate keys under the ISM** (composite ML-DSA, RFC 10073) are judged by ISM-1996, as
  their signatures are, at every level. They read REVIEW.
- **The certificate that signed another is found by its signature**, not by its name alone. With two
  CA certificates of one name, the wrong one could be held against the leaf. A link certificate,
  which a CA makes when it changes its key, no longer counts as self-signed.
- **`pqc verify --scores` uses the profile of the scan**, and knows the findings on certificates
  above. It used the default profile whatever the scan used. It also reads the key size of an
  elliptic curve from OpenSSL 4, which words it another way. With `--scores` it asks a TLS 1.3
  server for the groups that cost points, one connection each. Known gaps include two that show
  as a difference on a correct scan. OpenSSL prints "DH, 2048 bits" for ffdhe2048 and the like, so the
  RFC 7919 groups are not recognised, neither as the group chosen nor as one accepted. And a group
  accepted on TLS 1.2 only (`--deep`) is not asked for.
- A finding lists at most ten items and says how many more there are, and cuts a certificate's name
  at 80 characters.
- **A connection that Windows reports as aborted reads as `connection_reset`**, as it does where the
  system calls it a reset. Such a row was "not measured" with no reason, also in 0.9.0, and the live
  self-test counted it as wrong instead of unreachable. No band or score changes, but
  **`--require-hybrid-kex` no longer fails on such a row**: it skips it, as it skips a reset or a timeout.

### Self-test

- **The live self-test no longer uses badssl.com**, which dropped so many connections that a release
  could not be checked. Eight cases under each profile now run on servers the self-test starts on this
  machine: RSA key transport, 2048 and 1024-bit DH, 3DES, NULL, RC4, a certificate for another name
  and a self-signed one. The expired certificate is now Amazon Trust Services' own test site, and the
  domain cases use hosts that were already on the list. Local cases say "local server" and are not
  in the share of cases a release must reach, which stays 75%. A wrong one still stops the release.

### Known limits

- `--revocation`: a hostile CRL of 10 MB, the largest that is read, can take up to 845 MB of memory
  while it is read, and up to four are read at once. The whole scan stands still while such a list
  is opened, for up to 1.75 seconds at a time where it was measured, so other hosts can time out.
- A TLS 1.3 server that is slow to answer only the larger hello, the one with the hybrid's key share,
  can read as X25519 where a post-quantum client gets the hybrid. And if such a server quickly
  answers the smaller hello with an alert, the group reads as unknown, or as the one it uses for
  TLS 1.2.
- Where one name has both TLS 1.2 and TLS 1.3 servers behind it, the larger hello can be left out
  because the first connection reached a TLS 1.2 server. A TLS 1.3 server with a list of groups
  written by hand then reads as X25519, not X25519MLKEM768. This was so in 0.9.0 too.
- Under `nca_ncs2` with `--deep`, a server that stops answering partway can use up its host's time,
  and its whole row is lost. This was so in 0.9.0 too.

### Rule profile: asd_ism 2026.12.5

- Patterns for hybrid certificate signatures, by ISM-1996, at every level.
- Hybrid SSH host keys and hybrid certificate keys follow ISM-1996 too.
- Advice for `certificate_revoked`, which `--revocation` raises.
- The IKE tables list what the wider offer can bring back: Camellia CTR and CCM (ISM-1771),
  `PRF_AES128_CMAC` (ISM-1772) and `AUTH_AES_CMAC_96` (ISM-0998) are NOT APPROVED. The Brainpool
  groups are not listed, so a gateway that picks one gets no band.
- New rules `ipsec.hybrids` and check `ipsec.additional_key_exchange`.
- `unapproved_group_accepted` (ISM-0471) has 35 points, as `unapproved_cipher_accepted` has.

### Rule profile: nca_ncs2 2026.12.4

- SLH-DSA keys are judged by parameter set (R13). A root with a 128 or 192 set is
  `root_key_type_not_accepted` (NCS2-5-1-3-1), where it was not observed. At advanced a leaf key
  with a 256 set is `NOT_PAIRED`, and one with a 128 or 192 set is not accepted (NCS2-2-5-7-1).
- New table `certificate_hash_strength` and check `certificate.hash_strength` (R7). SHAKE128 is
  accepted with RSA, and SHAKE256 with every listed key; the request did not name them.
- A root whose key is a hybrid with ML-DSA-44 or ML-DSA-65 is `root_key_type_not_accepted`
  (NCS2-5-1-3-1).
- New table `certificate_key_strength` and check `certificate.issuer_strength` (NCS2-6-2-3-6).
- New checks `certificate.rfc5280` (NCS2-5-1-8) and `certificate.revocation_address`
  (NCS2-6-2-6-2). `certificate_revoked` and `certificate_revocation` cite NCS2-6-2-6-2.
- `unapproved_group_accepted` (NCS2-4-3-2-2) has 35 points, where it had 10.
- `tls.signature_schemes` lists ECDSA and RSA-PSS as NOT_QUANTUM_SAFE, and `class_findings` can
  now attach findings to that table.
- New table `ipsec.signature_hashes` and the check of the same name (R19). At advanced only SHA-512
  is accepted, as for the IKE PRF.
- New rules `ipsec.hybrids` and check `ipsec.additional_key_exchange` (R22). NCS2-2-5-2 is no longer
  listed as not observable for IPsec.

### Docs

- `RELEASE_CHECKLIST.md` says releases go to PyPI, through the `pypi` job of `release.yml`.
- `docs/ncs2-coverage.md`: SLH-DSA and SHAKE in certificates move to "Measured", and the release
  plan reads 0.10.0.
- `docs/scanning.md` says what `--revocation` contacts and its limits, and `docs/outputs.md` where
  the reports show it. `docs/scoring.md` says what a weak accepted group costs.

## [0.9.0] - 2026-12-21

### Results that change

- **What a server still accepts below TLS 1.3.** A server is now asked which older TLS versions
  it accepts beside the one it negotiates, and `--deep` lists the TLS 1.2 suites of a server that
  negotiates TLS 1.3, which it skipped before. The version question is up to four more
  connections to each TLS host. One that gets no answer reads "not observed".
- **The groups a server accepts beside the one it picks.** On TLS 1.3 each group was already asked
  for in a connection of its own, and the answers are now judged, with no extra connection. On
  TLS 1.2 this reads "not observed". Such a row is partly observed, so the summary's averages
  leave it out unless it is already at the worst score.
- **A server that stalls on the group probes keeps its other results.** All group probes of a host
  together now take at most two probe timeouts (20 seconds at the default), and the groups not
  answered by then are "not observed". A malformed alert or part of a hello in reply to a group
  probe is no answer, not a refusal.
- **A subtotal of 90 at low criticality scores 63, not 62.** The criticality multiplier is now
  exact. No other score changes, under either profile.
- **An accepted AES-CBC suite under the ISM.** With `--deep`, a suite that is not AES-GCM and that
  the server accepts without picking it is a finding, `accepted_cipher_not_aes_gcm` (ISM-1369):
  20 confidentiality points, and it keeps a server out of band 2. Bands 3 to 5 do not change.
  NCS-2 is not affected.
- **`--deep` offers 52 suites, not 24, within a time limit.** It adds the ECDHE-ECDSA and DHE
  AES-CBC suites, ECDHE AES-CBC with SHA-256 or SHA-384, ChaCha20, DHE AES-GCM, AES-CCM and
  `TLS_RSA_WITH_AES_256_GCM_SHA384`, so the suites of an ECDSA-only server are seen too, and
  its hello offers ECDSA P-384 and P-521, RSA-PSS, Ed25519 and Ed448 signatures and every
  classical TLS 1.2 group, Brainpool and x448 included. **Under the ISM, four things now take a
  server out of band 2 on a `--deep` scan: an accepted ChaCha20 suite is
  `unapproved_cipher_accepted` (ISM-0471, 35 points); so is an accepted DHE suite whose modulus is
  below 2048 bits, or 3072 at SECRET and TOP SECRET (ISM-0472, ISM-1759; see below); and an
  accepted AES-CCM suite, ECDHE-ECDSA AES-CBC suite, ECDHE-RSA AES-CBC suite with SHA-256 or
  SHA-384, or DHE AES-CBC suite is `accepted_cipher_not_aes_gcm` (ISM-1369, 20 points), so RSA
  servers are affected as well as ECDSA-only ones. Many modern servers accept ChaCha20, so many
  `--deep` ISM scans will move from band 2 to band 1.** Bands 3 to 5 do not change. Under NCS-2, an accepted DHE suite,
  ECDHE-ECDSA AES-CBC with SHA-1, an AES-CCM_8 suite, or a `TLS_RSA_` AES-GCM or AES-CCM suite
  (`TLS_RSA_WITH_AES_256_GCM_SHA384` among them) is `unapproved_cipher_accepted`, and so is any
  AES-CBC suite, or AES-128-CCM, at advanced.
  The offers of one host, and the encrypt-then-MAC questions below, take at most three probe
  timeouts together (30 seconds at the default), and stop after three offers in a row get no
  answer: the suites not asked are "not observed". A server that stalls on every offer used to
  use up the host's budget and lose its other results. Scans without `--deep` send the same
  bytes as before.
- **The DH modulus of accepted DHE suites under the ISM.** With `--deep`, a server that accepts a
  DHE suite and does not pick DHE is asked for its modulus in one more connection, within the
  same time limit. That connection offers every ffdhe group, so a server on ffdhe4096 or larger
  is read too. Below 2048 bits, or 3072 at SECRET and TOP SECRET, its DHE suites are
  `unapproved_cipher_accepted`, cited with the control that sets the size beside ISM-0471:
  ISM-0472, or ISM-1759 at S and TS. 35 points, and the server leaves band 2. A modulus that was
  not read is "not observed". This is stricter than a group a TLS 1.3 server accepts beside the
  one it picks, such as ffdhe2048 at SECRET, which is `unapproved_group_accepted`, a note with
  no points. 0.9.1 will bring the two into line.
- **Plain NCS-2 scans: encrypt-then-MAC only for a listed CBC suite.** A server that picks a CBC
  suite the target's level does not list, such as AES-CBC with SHA-1, or any CBC suite at
  advanced, is no longer asked about encrypt-then-MAC. That suite is already
  `cipher_suite_not_accepted`, so it no longer also costs `cbc_without_encrypt_then_mac` (40) or
  carries an encrypt-then-MAC "not observed" line. Scores drop by up to 40 points; no band
  moves, because the suite still keeps the server out of band 2. This changes scans without
  `--deep` too.

### Advice

- **Enable TLS before post-quantum key exchange.** A measured host that offers no TLS receives
  only the TLS-enabling step; an unreachable or unobserved host gets no such advice.

### Rule profile: asd_ism 2026.12.4

- A host that offers no TLS gets only the "Turn on TLS with TLS 1.3 and offer ML-KEM-1024 as a key exchange group" remediation step.
- An accepted version older than TLS 1.3 is a note, `unapproved_tls_version_accepted` (ISM-1139), with no points and no band change. `--deep` can now raise ISM-0471, ISM-1372 and ISM-1453 for a server that negotiates TLS 1.3.
- An accepted group that is not approved at the target's classification is a finding, `unapproved_group_accepted` (ISM-0471), with no points and no band change.
- `unapproved_cipher_accepted` (ISM-0471) and `static_rsa_key_transport_accepted` (ISM-1372, ISM-1453) now have remediation advice, and the first names the suites to remove. No score or band changes.
- An accepted suite that is not AES-GCM and that the server does not pick is a finding, `accepted_cipher_not_aes_gcm` (ISM-1369): 20 points, like `cipher_not_aes_gcm`, and it keeps a server out of band 2.
- The forward secrecy advice allows DHE as well as ECDHE: ISM-1372 accepts both. The DH modulus is at least 2048 bits (ISM-0472), or 3072 at S and TS (ISM-1759).
- "Turn on TLS" comes before all other advice, so the terminal's short list always shows it.

### Rule profile: nca_ncs2 2026.12.3

- The NCS-2 TLS key-exchange check recognizes the Brainpool P-384 and P-512 groups in TLS 1.2 and TLS 1.3; the no-TLS advice cites NCS2-4-3-1 and NCS2-4-1-2.
- A host that offers no TLS gets only the "Turn on TLS for this service with TLS 1.3 and offer SecP384r1MLKEM1024 as a key exchange group" remediation step.
- At advanced, HPKE no longer accepts DHKEM(P-384) or HKDF-SHA384 (reading three, still verify).
- TLS 1.2 RSA signatures must use PSS; advanced also rejects SHA-256 ECDSA and PSS handshake signatures. Unanswered probes remain not observed.
- Advanced ECH advice no longer recommends a DHKEM(P-384, HKDF-SHA384) config; MLKEM1024-P384 remains accepted, with DHKEM(P-521, HKDF-SHA512) and DHKEM(X448, HKDF-SHA512) as classical fallbacks.
- HPKE advice speaks to server-published ECH configs, and the reading-three explanation remains marked for verification.
- An accepted TLS 1.1, TLS 1.0 or SSLv3 is a finding, `unapproved_tls_version_accepted` (NCS2-4-3-2-1): 20 points, and it keeps a server out of band 2.
- With `--deep`, TLS 1.2 suites that a TLS 1.3 server accepts are judged by the TLS 1.2 list (NCS2-4-3-2-2).
- A DH prime that is not a safe prime is a finding, `dh_prime_not_safe` (NCS2-2-4-2-4): 20 points, and it keeps a server out of band 2.
- An accepted group that the standard does not accept at the target's level is a finding, `unapproved_group_accepted` (NCS2-4-3-2-2), and each group is listed with the section that rules it out: 10 points, no band change.
- An accepted post-quantum group that is not an accepted hybrid, or is below the target's level, is a finding whatever group the server picks, `nonconforming_post_quantum_group_accepted` (NCS2-4-3-2-2, NCS2-2-5-2, and NCS2-2-5-4-2 at advanced): 5 points, no band change.
- At advanced, the Brainpool P-384 groups are not accepted: footnote 8 covers NIST P-384 only.
- With `--deep`, each CBC suite a server accepts and the target's level lists, so at basic only, is asked about encrypt-then-MAC. One without it is `accepted_cbc_without_encrypt_then_mac` (NCS2-4-3-3 footnote 24): 35 points, as for an unapproved suite a server accepts, and it keeps a server out of band 2. A picked CBC suite is asked about only when the level lists it. No answer is "not observed".
- "Turn on TLS" comes before all other advice, so the terminal's short list always shows it.

### Reports

- Conf/Auth ready counts require a fully observed zero score with no validation failures.
- Domain-row notes follow issue and not-observed counts without changing row status or colour.
- Markdown tables show real findings before not-observed items in the three-item summary.

## [0.8.0] - 2026-12-18

### Results that change

- **No more silent fallback to 1.1.1.1.** When no resolver is named with `--resolver` and
  PQScan found none on the system, it sent its DNS queries to 1.1.1.1, a resolver nobody chose.
  On Windows that was every run, because PQScan looked only in `/etc/resolv.conf`. Now it finds
  the system's resolver where the system keeps it, as DNS libraries do: in the registry on
  Windows (the TCP/IP settings, then each enabled network adapter), and in `/etc/resolv.conf` on
  Linux and macOS. So on Windows the domain checks now ask your own resolver. Only a machine
  that has none gets "not observed: no system resolver found; use --resolver" on every DNS
  check, and a row whose SPF and DMARC could not be read is "Not measured: No DNS resolver
  found; use --resolver." The HSTS check still runs.
- **A domain row reads "ok" only when every check was observed.** A row where nothing failed
  and a check was not observed (a lookup that timed out, a resolver that hides DNSSEC records)
  read "Email/web/DNS ok" in green. It now reads "Email/web/DNS: 1 not observed" in grey, and a
  row with failures says what was not observed after them ("1 issue, 3 not observed"). The
  same under every profile. In the detailed table a long result goes on lines of its own
  instead of being cut off, which also shows the whole issue count where it was cut before
  ("email/web/DNS 5 iss..."). A row with notes and nothing else wrong reads "ok" with the
  notes counted ("HSTS, DNSSEC, ECH ok, 1 note"), so a note is not hidden behind the word.
  Scores do not change.
- **DKIM with no key at the common selectors is not observed.** It read
  "dkim_not_found_with_common_selectors (ISM-0861, inconclusive)" and the row could still read
  "ok". It now reads "dkim (ISM-0861) (not observed: no key at common selectors)", so the row
  never reads "ok" for it, and the SARIF result is a note. Still never a failure: a selector
  name cannot be enumerated.
- **The summary is over fully observed rows.** A row with a check not observed keeps its
  scores on its own line, and is left out of "Conf ready" or "Auth ready", the spread and the
  average of the score that check stands behind (`partly_observed` in `common.yaml`). The
  summary says how many: "Auth ready 8.9% 7 partly observed", "Avg conf/auth 85.8 over 57 rows /
  64.8 over 45 rows", and in HTML "Average 64.8 over 45 rows; 7 partly observed, left out".
  Before, a domain row where nothing failed and one lookup timed out scored 0 and counted as
  ready. A row already at 100 stays in, as not ready: what was not observed can only add risk.
  A root certificate the server did not send does not count, since servers are not meant to
  send it; a missing intermediate does.

### Added

- **Requirements a scan cannot see are listed in the reports.** A profile's top-level
  `not_observable` block names each one with the reason, and the Markdown summary and the
  HTML report list them beside the checks not assessed, so an absent requirement is explained
  and never read as met (profile spec, section 4.7). The NCS-2 profile lists message
  authentication between DNS servers (NCS2-4-4-2, NCS2-4-4-3), where a private key is kept
  (NCS2-6-1), the parts of key management done inside the organisation (NCS2-6-2, by
  subsection: generation, root distribution, key distribution, use, storage, archival,
  destruction, accounting and recovery) and random number generation (NCS2-7-1, NCS2-7-2). Trusted
  CAs (NCS2-6-2-2-3) are measured, and keys carried in certificates and revocation (NCS2-6-2-6)
  can be seen, so they are not on the list. No result changes.
- **DNSSEC on domain rows.** A domain target now reads whether its zone is signed: a DS record
  at the parent and a DNSKEY set that comes with its signature. PQScan reads these records and
  does not verify the signatures, so a signed zone is reported as "signed (signatures not
  verified by PQScan)". A zone that signs while its parent has no DS record for it is "signed,
  but not linked from the parent (no DS record)"; no resolver can validate it. "No DS record"
  counts only when the parent itself answers so; otherwise it is not observed. Every DNSSEC
  query sets the DNSSEC OK bit, and before the first zone the resolver is asked for the root
  zone's keys: a resolver that does not return DNSSEC records makes the row read "not observed:
  resolver doesn't return DNSSEC records", never unsigned. A SERVFAIL, and a DS record with no
  signed DNSKEY, are not observed too.
- **ECH configs on domain rows (R18).** Where the profile has the check, a domain target reads
  the Encrypted Client Hello configs in its DNS HTTPS record and reports each HPKE KEM, KDF and
  AEAD on offer, named from the IANA HPKE registry. A domain with no ECH config reads "not
  observed". When the domain returns no HTTPS record at all, PQScan asks for cloudflare.com's,
  and if that comes back empty too the line says so. The ISM has no such rule, so under the ISM
  the record is not read.
- **`--resolver IP`** on `pqc scan` and `pqc selftest` sends PQScan's own DNS queries (the
  domain checks) to that resolver. Never used unless given. Host names of the endpoints are
  still looked up the system's way. A report names the resolver when one was given.
- **The self-test leaves out a case its resolver cannot serve.** A case that needs DNSSEC or
  HTTPS records (`needs` in the case) is LEFT OUT when the resolver does not return them, with a
  line that says what happened: "resolver doesn't return DNSSEC records; DNSSEC cases left out",
  or "cloudflare.com returned no HTTPS record; HTTPS-record cases left out". It counts neither as
  reached nor as unreachable, and the release floor counts only the cases that were run.

### Rule profile: asd_ism 2026.12.3

- **ISM-2231**: a domain whose zone is unsigned gets `dnssec_not_signed (ISM-2231)`, and one
  whose zone is signed but not linked from its parent gets `dnssec_not_linked (ISM-2231)`. Both
  are breaches.
  ISM-2232 and ISM-2233, about the organisation's own resolvers, are listed as not observable.
  The three controls are new in the December 2026 ISM (page 229). ASD's machine-readable
  catalog does not have them yet, so the profile cites them as provisional with that page, and
  `pqc selftest --offline` prints them as "provisional, not yet in ASD's catalog".
- The domain row is now named "Email/web/DNS".

### Rule profile: nca_ncs2 2026.12.2

- **R9 and its change (NCS2-4-4-1, NCS2-4-1-1).** A signed zone must use ECDSAP384SHA384 or
  ED448; its DS records SHA-256 or SHA-384 at basic and SHA-384 at advanced; and NSEC rather
  than NSEC3, whose only hash is SHA-1. Each is a finding. The standard does not ask that a zone
  be signed, so an unsigned zone is a note, and so is one not linked from its parent; the
  algorithm such a zone signs with is still judged.
- **R18 (NCS2-3-7-2-1).** Every ECH config's HPKE KEM, KDF and AEAD must be accepted. The KEM
  follows TLS: at each level HPKE accepts a KEM whose group TLS accepts there, no more. The KDF
  follows the hash table: HKDF with a hash the level accepts. The AEADs are the modes of
  NCS2-3-2-1 and NCS2-3-2-3, with AES-128 at basic only (NCS2-2-2-1-1). So DHKEM on P-384,
  P-521 or X448, and MLKEM1024-P384, at both levels; HKDF-SHA256, HKDF-SHA384 or HKDF-SHA512 at
  basic, and HKDF-SHA384 or HKDF-SHA512 at advanced, the hashes inside the accepted DHKEMs;
  AES-128-GCM, AES-256-GCM or ChaCha20Poly1305 at basic, and no AES-128 at advanced. Sites with
  ECH today use X25519 and get `hpke_kem_not_accepted`; the advice says this waits on whoever
  publishes the configs. The three findings carry no points (`domain_finding_points` in the
  scoring file): ECH hides the name of the site, it is not authentication, and with points a
  site that turned ECH on would score worse than one without it.
- **ECH whose KEMs are all classical (NCS2-2-5-1)** is the note `hpke_kem_classical_only`, with
  the advice to publish MLKEM1024-P384 first, at priority 3, after the breaches on the row. Like
  a TLS server on P-384 alone it is classical only: no breach and no points. One post-quantum
  KEM on offer is enough, since a client that has it picks that config.
- The domain row is now named "HSTS, DNSSEC, ECH".

### Changed

- **The NCS-2 profile has a golden file**, `tests/golden/nca_ncs2.json`, built from the same
  canned observations as the ISM's, so an NCS-2 result that moves fails the tests too. Its
  baseline is the profile as released in 0.7.5. A sample set at a level the profile does not
  have (the ISM's S and TS) is left out under NCS-2, and the file lists each one with the
  reason. Three samples are added to both files, the cases the NCS-2 profile asked for that
  none covered: P-384 on TLS 1.2, P-384 with a hybrid also accepted, and an SSH server on P-384
  with AES-GCM and HMAC-SHA2. No existing ISM result changes.
- **The golden files probe a sample domain for what the profile asks only.** Before, a canned
  domain observation carried every check under every profile, so the NCS-2 file showed SPF,
  DMARC and MTA-STS findings a real NCS-2 scan never looks up. Now each check's values and
  failed lookups reach the row only when the profile has the check, and whether the domain was
  read follows the probe's own rule.

### Dependencies

- **For development, ruff 0.17.7 or newer** (was 0.16.9), and `uv.lock` moves ruff to 0.17.7.
  The project selects its lint rules by name, so the new version asks for no change to the code.

## [0.7.5] - 2026-12-16

### Dependencies

- **PyYAML 6.0.3 or newer is required** (was 6.0.1). It is the library that reads the rule
  files. A new install already gets the newest PyYAML, and `uv.lock` already had 6.0.3, so
  only an environment that still has an older PyYAML changes: it is moved up when PQScan is
  upgraded. This is Dependabot's PR #14, applied by hand: it was closed while CI was broken,
  and Dependabot does not reopen it.
- **For development, ruff 0.16.9 or newer** (was 0.16.8), and `uv.lock` moves ruff to 0.16.9.
  This is Dependabot's PR #12, applied by hand for the same reason.

## [0.7.4] - 2026-12-16

### Changed

- **A version's GitHub release carries its own notes.** The release workflow takes the
  version's section of `CHANGELOG.md` as the body of the GitHub release, where it said only
  "See CHANGELOG.md" (`python3 tools/release.py --notes-for <tag>`), and nothing else:
  GitHub's own list of merged pull requests is no longer added. A tag with no notes stops the
  job rather than publishing an empty body, and `./pqc release` checks, before it tags, that
  the changelog it is about to commit gives the notes it showed.
- **The README and the PyPI summary name both standards**, the ASD ISM and the NCA
  NCS-2:2026. The README no longer calls PQScan a beta and names `--fail-on-breach` as the CI
  gate. Its count of 44 ISM controls is the coverage page's, and a test now keeps the two
  equal.
- **The issue forms name both standards and ask which profile.** The bug report asks for the
  version, the profile, the command and the output, each in its own field. The rule
  correction and feature request forms take a control of the ASD ISM or a section of the NCA
  NCS-2:2026, and the Question link names both. All three forms have the same profile list,
  and a test keeps it to the installed profiles. `pqc doctor` now prints the PQScan version,
  which the bug report asks for.

## [0.7.3] - 2026-12-16

### Rule profile

- **The ISM profile is read against the December 2026 ISM** (first published 3 December 2026).
  Every one of the 65 ISM controls PQScan cites has the same revision, date, applicability and
  wording as in the September 2026 ISM (ISM-1321 has a comma where ASD's September catalog has
  a semicolon, with no new revision), and none is in ASD's list of December 2026 changes,
  which has no section on the cryptography guidelines. So no rule and no result changes, and
  the rules version stays `2026.12.2`; the profile's source and review date now say December
  2026. The cryptography guidelines changed only in wording: "The use of ML-KEM-768 and
  ML-KEM-1024 is approved" (was "are approved"), the same for ML-DSA-65 and ML-DSA-87, and
  ISM-1802, which PQScan does not cite. `ism_controls.txt` stays on ASD's OSCAL catalog, which
  is still at the September 2026 ISM.

### Changed

- **`./pqc release` stops when too few live self-test cases were reached.** Unreachable
  endpoints are still allowed, but when fewer than 75% of a profile's cases reach their
  endpoint, the release stops with "Not enough endpoints answered; try again later", the
  profile and the count. The ISM live self-test of the 0.7.2 release passed with 11 correct
  and 12 unreachable, which shows too little to publish on. The share is
  `release.live_selftest_min_reached` in `common.yaml`. A wrong case is still named first.

### Fixed

- **No more "Task was destroyed but it is pending!" after a TLS handshake that timed out or
  was reset.** Closing that connection never finished, because TLS never came up on it, and
  the wait for the close was left running after its 2 second limit, held by nothing, until
  it was destroyed. Seen three times in the NCS-2 live self-test of the 0.7.2 release. A
  close that does not finish in time is now cancelled and the connection aborted. Results do
  not change.
- **A TLS handshake that timed out or was reset no longer costs 2 more seconds.** The close
  after it waited its full 2 second limit, though it could never finish. A connection on
  which TLS never came up is now aborted at once; a normal close keeps its limit. Results do
  not change.

## [0.7.2] - 2026-12-16

### Results that change

- **A TLS row whose key exchange probe got no answer says so.** The handshake answered and
  the probe that reads the key exchange group timed out or was reset. The row had no
  confidentiality score and no band, as it still has, and said only "Not measured
  (undetermined group or connection failed)". The simple view said "Could not connect",
  which was not true. The row now lists
  `key_exchange (not observed: the key exchange probe timed out)` (or `... got no answer`),
  and the simple view gives that reason. What the handshake showed, such as the TLS version
  and the certificate, is judged as before.
- **A TLS 1.3 row whose post-quantum group probe got no answer says so.** The group in use is
  classical and no probe found a post-quantum group supported, but the probe for one got no
  answer. It counted as "not supported". The row keeps its band, lists
  `post_quantum_support (not observed: the probe for X25519MLKEM768 got no answer)`, and the
  simple view of a band 2 row says "Post-quantum support could not be checked" where it said
  "Not ready", with the step "Check whether the server supports a post-quantum key exchange;
  if it does not, enable one." A row in a lower band keeps its result and step: the problem
  it already has comes first. The line is listed either way.
- **`--deep`: a suite whose single-suite offer timed out is not observed, not refused.** It
  is named on the row: `accepted_suites (not observed: the single-suite probe for <suite>
  got no answer)`. When no offer got an answer, the line says the whole check was not
  observed. A reset or a close right after the hello is still a refusal, after one more try,
  since some servers refuse that way. Until now any of these counted as a refusal, which fed
  the ISM-0471 finding with silence.

### Fixed

- **A network reset no longer turns a TLS 1.2 server on RSA key transport into "obsolete TLS
  only".** On a Python whose own cipher list the server refuses, the scan sends its own TLS
  1.2 hello. When that hello got no answer, the scan went on to a permissive handshake, which
  reached TLS 1.2 and called the server obsolete: band 0, "Unsafe today", with no TLS version
  or key exchange finding and no certificate read. Seen on `static-rsa.badssl.com` in the live
  self-test. A hello with no answer learned nothing, so the row is now not reached, and the
  permissive handshake is not asked. In 0.7.0 and 0.7.1 too.
- **The rest of the TLS fallback ladder follows the same rule: a step with no answer learned
  nothing.** A reset of the permissive handshake no longer hands the verdict to the probe
  that offers only weak suites, which then named a weak suite as the row's cipher; the row
  is not reached. When that weak-suite probe itself gets no answer, the row says so (a
  timeout or a reset) and is not reached, where it was "not measured" with no reason.
- **A server that closes the connection during the strict handshake is asked once more.**
  If it closes it again, the row is not measured and says why: "the server closed the
  connection during the handshake". It used to read as a connection reset.

### Changed

- **On a row whose key exchange probe got no answer, `pqc selftest` excuses only what the key
  exchange group decides**: the post-quantum state, the group, the band, the confidentiality
  score, and the key exchange findings. The list is in `common.yaml` under
  `selftest.key_exchange_not_observed`. A case that expects any of it is tried once more,
  then counts as not reached, not wrong. What the handshake read is judged as always, so a
  wrong TLS version, cipher or certificate verdict on such a row is still wrong. In CI on
  0.7.1 the probe for `self-signed.badssl.com` timed out twice, and the case was reported as
  wrong.
- **On a row whose post-quantum group probe got no answer, `pqc selftest` excuses only the
  band and the capability finding** (`selftest.post_quantum_support_not_observed` in
  `common.yaml`). The case is tried once more, then counts as not reached.
- **The level of a SARIF result comes from its finding**, not from the endpoint's
  confidentiality score. A breach (what `--fail-on-breach` fails on) is `error`, any other
  finding `warning`, and a note or a "not observed" line `note`. Until now a breach on an
  endpoint with no score was a `note`, and a note on an endpoint with a high score an
  `error`. On GitHub code scanning existing alerts change severity: in this project's own
  sample set 32 of 127 results move, and none appears or disappears. The table is
  `sarif.levels` in `common.yaml`.
- CI runs on pushes to `core/**` branches as well as `main`.
- **`./pqc release` runs the live self-test of every installed profile** before it asks to
  publish. An endpoint that cannot be reached is allowed; any wrong case stops the release,
  with the case named. `--skip-live` skips it when there is no network, and the run says it
  was skipped. A scoring change can break a live case with no connection code changed.

### Known issues

- **The ISM profile is still read from the September 2026 ISM.** Reading it against the
  December 2026 ISM was planned for this release and moves to the next one. None of the ISM
  controls PQScan cites is in ASD's list of December 2026 changes (new, amended, rescinded or
  edited controls). The full comparison, control by control, waits for the December 2026
  PDFs. `ism_controls.txt` also moves to the next release: ASD's OSCAL catalog is still at
  the September 2026 ISM.

## [0.7.1] - 2026-12-16

### Results that change

Unknown is neither good nor bad. Three cases read as good until now.

- **An IKE row has no authentication risk.** The number in that column was the weight of the
  integrity transform. On most gateways it was 0, which read as "authentication meets the
  profile", when who the gateway is was never seen: that is settled in `IKE_AUTH`, which
  needs credentials. The column now shows `n/a` and the row lists
  `ike_peer_authentication (not observed: it needs credentials)`. The integrity transform is
  in neither score. One the profile does not accept is still named by
  `ipsec_transform_not_accepted` and still keeps the gateway out of the sound band. No band
  changes. What follows from it: `--fail-on-score` gates an IKE row on its confidentiality
  risk alone (gate on breaches with the new `--fail-on-breach`, under Added), and "Auth
  ready", "Auth spread" and the average authentication risk in the summary no longer count
  IKE rows.

  Expect "Auth ready" to fall and the average authentication risk to rise on an estate with
  IKE gateways, with no endpoint changed. Both figures are taken over the rows that have an
  authentication risk. Most IKE rows had a 0 there, the best value there is, on no
  evidence: each one counted as ready and pulled the average down. With those rows out,
  the two figures describe the endpoints whose authentication was measured. In this
  project's own sample set, 7 of the 10 rows at 0 were IKE gateways: "Auth ready" goes from
  19.2% to 7.3% and the average authentication risk from 55.8 to 64.9.
- **An IKE gateway on a group the profile does not list.** It was charged the weight of the
  unknown classification and called classical, so it sat in band 2, "Sound classical", on no
  evidence. It now has no confidentiality score and no band, and the row lists
  `ipsec_dh_group (...) (not observed: this profile does not list IKE group <name>, so its
  strength is not known)`. Its other transforms are judged as before.
- **A leaf key the profile has no position on**: an ML-DSA key read without its parameter set,
  or a key type the profile does not list. It was charged the weight of the unknown
  classification where that was more than the chain's signatures cost, and said nothing
  otherwise. The row now has no authentication risk, since a number without the key in it
  would read as a verdict, and it lists
  `leaf_key_type (...) (not observed: ML-DSA key of <name>, its parameter set was not read)`.
  The band is kept, as for a certificate that was not read.
- In the simple view, a row that answered and could not be judged says why, where it said
  "Could not measure this endpoint."

One note is new, under the ISM.

- **An IKE integrity transform the ISM approves only until 2030 is noted.**
  `AUTH_HMAC_SHA2_256_128` meets ISM-0998 today, and the ISM says HMAC-SHA256 will not be
  approved beyond 2030. A gateway that chose it now lists
  `ipsec_integrity_not_approved_after_2030 (ISM-0998, informational): AUTH_HMAC_SHA2_256_128`.
  It is a note, the same way as the ML-KEM-768 one: no points and no band change.

### Added

- **`--fail-on-breach` is the gate to put in CI.** It exits 1 when any endpoint carries a
  finding the profile's band rules count against the sound band: an obsolete protocol, a
  cipher or an algorithm the profile does not accept, a key below the minimum, and the rest
  of that list. It reads the findings and not the band, so it also stops an endpoint that
  negotiates post-quantum beside a rejected algorithm, and an endpoint with no band. It
  also fails a certificate that validation rejects, at any band: expired, not yet valid,
  issued for another host, self-signed, not trusted, sent without its chain, or any other
  verdict against it. IKE rows no longer fail `--fail-on-score` through the authentication
  risk; use `--fail-on-breach` to gate on breaches. It does not read the email and web
  settings of a domain row: `--fail-on-score` is the gate for those.
- **`--fail-on-band N`** exits 1 when any endpoint's band is below N. Use it to ask whether
  the key exchange is good enough: `4` asks for post-quantum in use. N runs from 1 to 5. It
  reads the band and not the findings, so it belongs beside `--fail-on-breach`, not in its
  place.
- Neither gate fails an endpoint it could not judge, and both name it on a line of its own:
  an endpoint with no band, and for `--fail-on-breach` only one with nothing found against
  it. `--fail-on-breach` also names an endpoint whose certificate was not read or not
  validated. Unknown is never a breach, and it does not read as a pass either.
- **A profile can mark a class finding as a note** with `class_finding_notes`: named in the
  report and marked informational, with no points and no band change. A note that is given
  points, or that a band rule names, stops the load. `docs/profile-spec.md`, section 4.2.

### Changed

- **An "Almost ready" row in the simple view shows two steps.** First the key exchange step
  that answers the result, with the note "depends on client support". Then the most urgent
  other step, which is often the certificate. The row used to show the most urgent step
  alone, so a reader could do it and still see "Almost ready", for a reason the line never
  named. No score, band or finding changes.
- **The SARIF and CBOM files name the standard that judged the results.** SARIF carries
  `profile`, `profile_title` and `rules_version` in `runs[0].properties`. The CBOM carries
  `pqscan:profile` and `pqscan:profile-title` beside `pqscan:ruleset` in
  `metadata.properties`. Until now a SARIF file named the standard only in the tags of its
  rules, so a clean run named none, and the CBOM carried a version number with no name.
- **A SARIF run under any profile but `asd_ism` carries a category.** GitHub code scanning
  replaces an earlier upload from the same tool with the same category, so an ISM run and an
  NCS-2 run of one commit overwrote each other. The NCS-2 run now has
  `automationDetails.id` set to `pqscan/nca_ncs2/`, and any later profile gets
  `pqscan/<profile>/`. An `asd_ism` run is unchanged and carries none, so no existing upload
  changes category. NCS-2 results uploaded with 0.7.0 had no category: after this release
  they appear as a new set of alerts, and the old set can be deleted on GitHub.
- `./pqc release` never guesses the version. With none given it asks, and with nobody to ask
  it stops. `patch` is refused when the notes have an Added section, a new profile, a rule
  profile change or results that change. An exact number is released as typed. The old
  default, the next patch number, is how 0.7.0 was first published as 0.6.1.

### Rule profile

- `asd_ism` is now rules version `2026.12.2`: a rule changes a result.
- `asd_ism`: the IKE integrity transform `AUTH_HMAC_SHA2_256_128` raises the note
  `ipsec_integrity_not_approved_after_2030` (`class_findings`, `class_finding_notes`), and
  `leaf_key_type` cites ISM-0471. Both are read from the same September 2026 ISM as before.
- `nca_ncs2`: unchanged.

### Known issues

- **The ISM profile has not been read against the December 2026 ISM** that ASD published on
  3 December 2026. It is still read from the September 2026 ISM. Planned for 0.7.2.
- The other known issues listed under 0.7.0 still hold, except its first two: an unlisted IKE
  group, an ML-DSA key with an unread parameter set and the Auth risk of an IKE row are
  fixed in this release, under "Results that change".

### Planned for 0.7.2

- Read the ISM profile against the December 2026 ISM. The 0.7.0 notes planned it for 0.7.1.
- Update `ism_controls.txt`, the list of ISM control identifiers, once ASD publishes the
  December 2026 ISM in its OSCAL catalog. The catalog is still at the September 2026 ISM.

### Planned for 0.8.0

- The requests from the NCS-2 profile, R7 to R22, each written out in `docs/requests/nca.md`.
  The 0.7.0 notes planned them for 0.7.1.

## [0.7.0] - 2026-12-16

0.7.0 is the same code as 0.6.1, which was published under the wrong version number. Use 0.7.0.
What changed is listed under 0.6.1, below.

## [0.6.1] - 2026-12-16 (replaced by 0.7.0)

PQScan now checks against two standards. The second is NCS-2:2026, the National Cryptographic
Standards of the Saudi National Cybersecurity Authority (NCA), as the profile `nca_ncs2`. It was
added as data, with no NCS-2 value in the code. To make that possible the engine learned to
judge more things by level and by name, and the ISM profile uses some of that: several ISM
results change, most of them for targets at SECRET and TOP SECRET. Each change is listed
below with its reason. The ISM golden file, now 60 observations, was compared after every
step, and each change to it was agreed before it was written.

### What you will notice first

- **PQScan asks once which standard you report against.** Two profiles are installed, so the
  first run at a terminal asks, and saves the answer. Pressing Enter picks `asd_ism`, whatever
  the targets are. A run with `-y`, in a script or in CI, is not asked: it uses `asd_ism`, as before, unless every target is under `.sa`, which points to
  `nca_ncs2`. To fix the standard whatever is scanned, pass `--profile` or set `PQSCAN_PROFILE`.
- **Some ISM results change.** See the next section.
- **More rows say what the scan did not see.** Every IKE row, a TLS row whose certificate was
  not read, and a TLS row whose certificate could not be validated, gain a "not observed"
  line. These lines move no score and no band.

### ISM results that change

What a scan of the same endpoint reports differently from 0.6.0, under the ISM profile. No
weight changed. What changed is which rule an endpoint is judged by.

**If your targets carry no level, or `NC`, `OS` or `P`**, four things can move a result:

1. A server certificate whose own key is of a type the ISM does not approve (Ed25519, Ed448,
   DSA, SLH-DSA, ML-DSA-44) is now a finding. Such an endpoint is band 1 where it was band 2,
   and its authentication risk rises. 0.6.0 judged a certificate by its signatures only.
2. An IKEv2 gateway that uses ML-KEM-512 is band 1, not band 4. ISM-1995 allows ML-KEM-768 and
   ML-KEM-1024 only. TLS already did this.
3. A key exchange built on ML-KEM-768 gains a note and 5 points. The band stays 4. ISM-1995
   approves ML-KEM-768 and prefers ML-KEM-1024.
4. A certificate with a hash the ISM does not approve, under a signature name that does not
   carry the hash (RSA-PSS with SHA-1), is now named, so the band sees it.

**If your targets are at `S` or `TS`**, the key exchange and the certificate hash are now
judged by the rules of that level. 0.6.0 applied the level only to certificate curves, key
sizes and the DH group in TLS. A host on X25519, on a 2048-bit DH group, or at `TS` on P-256
or with a SHA-256 certificate, is band 1 where it was band 2. The controls are ISM-1759,
ISM-1761, ISM-1762, ISM-1767 and ISM-1768.

**Everything else** adds a line and moves no score and no band.

Of the 44 observations in the 0.6.0 golden file, 28 give the same result. 5 change a score, by
5 or 6 points, and none changes band. 11 gain a line only. The band changes described here are
shown by the 16 observations added since.

#### At every level

| What is scanned | 0.6.0 | Now |
|---|---|---|
| A certificate whose own key is of a type the ISM does not approve (Ed25519, Ed448, DSA, SLH-DSA, ML-DSA-44) | named only through its signature | also `certificate_key_not_accepted (ISM-0471): <type>`, which keeps the endpoint out of band 2. The key type counts in the authentication score as the weaker of the chain's signatures and the leaf key |
| IKEv2 gateway that chooses `ML_KEM_512` | `TRANSITIONAL`, band 4 "PQ in use" | `NOT_APPROVED`, classical, band 1. ISM-1995 allows ML-KEM-768 and ML-KEM-1024 only. TLS already rejected MLKEM512 |
| A key exchange built on ML-KEM-768, on TLS, SSH or IKEv2 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `ML_KEM_768`) | no finding of its own | the note `key_exchange_transitional (ISM-1995, informational)`, 5 points on the confidentiality score before the criticality multiplier. ISM-1995 approves ML-KEM-768 and prefers ML-KEM-1024. The band stays 4. A key exchange built on ML-KEM-1024 is not noted |
| Any level: a certificate whose hash is not approved and whose signature name does not carry the hash (RSA-PSS with SHA-1) | the hash was scored, no finding | also lists `signature_not_approved`, so the band sees it |

#### Only for targets at `S` or `TS`

| What is scanned | 0.6.0 | Now |
|---|---|---|
| Target at `S` or `TS`: key exchange on X25519 or X448 (TLS group, SSH `curve25519-sha256`, IKEv2 `CURVE25519`, `CURVE448`) | `NOT_APPROVED_AFTER_2030`, band 2 | `NOT_APPROVED`, band 1. ISM-1761 and ISM-1762 allow only the NIST P curves at these levels. TLS lists `key_exchange_not_approved`, SSH lists `unapproved_algorithm_offered` |
| Target at `TS`: key exchange on P-256 (TLS `secp256r1`, SSH `ecdh-sha2-nistp256`, IKEv2 `ECP_256`) | `NOT_APPROVED_AFTER_2030`, band 2 | `NOT_APPROVED`, band 1 (ISM-1762: P-384 or P-521) |
| Target at `S` or `TS`: a 2048-bit DH group by name on SSH or IKEv2 (`diffie-hellman-group14-sha256`, `MODP_2048`) | `NOT_APPROVED_AFTER_2030`, band 2 | `NOT_APPROVED`, band 1 (ISM-1759: at least 3072 bits). TLS already did this |
| Target at `TS`: a certificate in the chain signed with SHA-256 | `NOT_APPROVED_AFTER_2030`, band 2 possible | `NOT_APPROVED`, `signature_not_approved (ISM-0471, ISM-1768)`, band 1. ISM-1768 needs SHA-2 of at least 384 bits at `TS` |
| Target at `S` or `TS`: a certificate in the chain signed with SHA-224 | `NOT_APPROVED_AFTER_2030` | `NOT_APPROVED`, `signature_not_approved`. ISM-1767 needs at least 256 bits at `S` |
| Target at `S` or `TS`: SSH `sntrup761x25519-sha512` | `NOT_APPROVED_AFTER_2030` | `NOT_APPROVED`: sntrup761 is not approved, and X25519 is not an allowed curve at these levels, so neither half meets ISM-1996 |
| Target at `S` or `TS`: an SSH server that offers `diffie-hellman-group-exchange-sha256` | no finding; band 2 was possible | `ssh_key_exchange_strength (ISM-1759) (not observed: ...)`, no points. The server picks the modulus when the exchange runs and the scan does not measure it. Beside a measured method of the same class the band does not move. Where it is the only method of the best class, the key exchange is not measured: no confidentiality score and no band |
| Target at `S` or `TS`: the reference on `key_exchange_not_approved` | `ISM-0471` | `ISM-0471, ISM-1759, ISM-1761` at `S`, `ISM-0471, ISM-1759, ISM-1762` at `TS` |

#### New lines that move no score and no band

| What is scanned | 0.6.0 | Now |
|---|---|---|
| TLS endpoint whose handshake was measured and from which no certificate was read, a server that only speaks obsolete TLS included | band and scores as measured, and nothing said the certificate was missing | also `certificate (not observed: no certificate was read)`. No points and no band change |
| TLS endpoint whose certificate was read, where the connection that validates it failed or timed out | no validation finding and nothing to say the check was not made, so the certificate read as valid. The error was only in the errors column | also `certificate_validation (not observed: the connection that checks the certificate failed)`, or `... timed out`, and a line in the explanation that the score leaves validation out. No points and no band change |
| Every IKEv2 gateway that answers | an authentication risk with nothing to say what it covers | also `ike_peer_authentication (not observed: it needs credentials; the authentication risk is the integrity transform only)`, and the same line in the explanation of the score. No score and no band change |
| IKEv2 gateway that chooses a transform the ISM does not approve: a D-H group, an encryption transform, a PRF or an integrity transform classed `NOT_APPROVED` for the target's level | band 1, and nothing that named the transform; a rejected PRF showed nowhere | also `ipsec_transform_not_accepted (ISM-0471): <names>`, one finding for the gateway. No points and no band change |
| SARIF: a line that says what the scan did not see (`... (not observed: ...)`) | the level of its endpoint, so `error` on an endpoint with a high confidentiality risk | level `note`. Unknown is neither good nor bad |
| Every report: the rules version of `asd_ism`, in the header and the metadata | `2026.09.1` | `2026.12.1`. The rule file changed, so its version did. The ISM it was read from is the same |
| Terminal, detailed view with IKEv2 rows | nothing under the table about the Auth risk of those rows | one more line: "IKE rows: Auth risk is the integrity transform only. Peer authentication is not observed." |

#### What does not change

- A target with no level, on RSA or ECDSA certificates, with X25519, P-256, P-384 or a hybrid
  built on ML-KEM-1024: the band and both scores are as in 0.6.0.
- Domain rows (SPF, DMARC, MTA-STS, HSTS) are unchanged, and are still named "Email/web".
- No weight in the scoring file changed, apart from the 5-point note for ML-KEM-768.

### New profile: NCS-2:2026 (`nca_ncs2`)

The National Cryptographic Standards of the Saudi National Cybersecurity Authority, read from
the Arabic PDF, section by section. Every classification cites its section, written
`NCS2-4-3-5` for section 4-3-5.

#### How to run it

```bash
pqc example.sa --profile nca                         # judged at the basic level
pqc example.sa --profile nca --level advanced        # judged at the advanced level
pqc --input hosts.csv --profile nca -y -o reports/   # a level per host in the `level` column
pqc selftest --profile nca                           # its own live cases
```

- The short names are `nca` and `ncs2`. `nca` points to the current NCA standard. Use
  `nca_ncs2` to pin the version, for example in CI.
- The levels are `basic` (MODERATE in the standard) and `advanced`. A target that names none
  is judged at `basic`. A basic target may use advanced items.
- When you have chosen no profile and every target is under `.sa` or `.السعودية`, this profile
  is used, and the scan prints that a domain hint picked it.

#### What it measures

- **TLS:** the version, the cipher suite by its exact name against the list of the target's
  level, encrypt-then-MAC on a CBC suite below TLS 1.3, the key exchange group by level, and
  the HSTS header on a domain row. Email checks are not part of NCS-2, so a domain row is
  named "HSTS".
- **SSH:** SSH-2, and every host key, key exchange method, cipher and MAC the server offers,
  by level.
- **IPsec:** the transforms an IKEv2 gateway chooses in one `IKE_SA_INIT` exchange: the group,
  the encryption transform with its key length, the PRF and the integrity transform.
- **Certificates:** key type, key size, curve, RSA exponent and lifetime, by role (leaf,
  intermediate, root) and by level, and the signature algorithm and hash of every certificate
  the server sends. A role the server does not send is "not observed", never a pass.
- **Four rules are findings of their own**, beside the band: a post-quantum algorithm that is
  not in a hybrid with an accepted classical one (section 2-5-2, `key_exchange_not_paired`),
  a CA signature that is not post-quantum (5-1-7, `ca_signature_not_post_quantum`), an RSA
  signature without PSS (2-4-1-7, `ca_signature_not_pss`), and a separate MAC in SSH (4-5-4,
  `ssh_separate_mac_offered`). Expect the CA signature finding on almost every public
  website: it holds for every certificate signed with RSA or ECDSA.

The full list, section by section, is in [docs/ncs2-coverage.md](docs/ncs2-coverage.md).

#### What "meets" means

**A clean result means the host meets the NCS-2:2026 items this tool can observe. It is not a
statement about the whole standard.**

- The coverage page places all 340 numbered sections. 110 are measured, in full or in part.
  208 cannot be seen from the network: key management, random numbers, protocols this tool
  does not speak, and algorithms and modes that never show in a handshake. 13 wait for an
  engine change, 7 could be observed and are not checked, and 2 set no requirement.
- The top band reads "Key exchange done". It means the key exchange meets the items the tool
  can observe. The certificate can still fall short.
- The standard sets no transition date, so no date is shown or scored.

#### Open points

The standard can be read two ways on eight points. Both readings are written in the profile,
marked `verify:`. Points 1 to 3 are reported as a note and never as a breach. Points 4 to 8
follow one reading until the NCA says.

| | Point | How it is reported until the NCA says |
|---|---|---|
| 1 | The SSH lists in section 4-5 name X25519, P-256, ML-KEM alone and ML-KEM-512, against the curves of 2-4-3 and the hybrid rule of 2-5-2 | Listed methods raise no finding. A listed post-quantum method that section 2 leaves out is band 4, with a note |
| 2 | IPsec transforms with a 96-bit tag (4-2-4), against the 128-bit tag of 3-2 | The note `ipsec_tag_open_reading`. No points and no band change |
| 3 | No transition date | No date is shown or scored |
| 4 | SHA-384 in certificates at advanced (2-3-1-2 footnote 4) | Accepted in certificates, not accepted in IKE |
| 5 | ML-KEM-512 and ML-DSA-44, allowed only on constrained systems, which a scan cannot see (2-5-4 footnote 10) | Not accepted |
| 6 | BrainpoolP384r1 certificate keys at advanced (5-1-5-1 names no level) | Accepted at both levels |
| 7 | The TLS finite-field groups come from RFC 7919, and 3-6-2 names RFC 3526 | Accepted from 3072 bits |
| 8 | ML-DSA-65 and SLH-DSA-128/192 in certificates at advanced: 2-5 makes them basic, 5-1-6-1 can be read to allow them below the root | Not accepted at advanced |

Two more readings are marked in [docs/requests/nca.md](docs/requests/nca.md): whose key
section 5-1-10 means (R7), and whether 4-1-1 reaches DNSSEC DS and NSEC3 records (R9).

#### Not in this release

The network shows these and the engine cannot judge them yet, so a clean result says nothing
about them: the server's own handshake signature (PSS), DNSSEC, Camellia and CMAC in IKE,
SLH-DSA and hybrid certificate signatures, old TLS versions and TLS 1.2 suites behind TLS 1.3,
a weaker group a server accepts beside the one it picks, and IKE hybrids by RFC 9370. Each is
a request in `docs/requests/nca.md`, planned for 0.7.1. There is no golden file for this
profile yet; its results are covered by its own tests and self-test cases.

### Added

For profile authors. The contract is [docs/profile-spec.md](docs/profile-spec.md).

- **A check has three states:** `"on"`, `"off"` and `"not_in_standard"`. A check the standard
  has no rule for is shown in no report and is named once on the profile's coverage page.
  "Not assessed" stays for a check the standard has and the profile leaves off.
- **Cipher suites by exact name** (`tls.cipher_suites`), by TLS version and level, with IANA
  names. Finding `cipher_suite_not_accepted`.
- **Encrypt-then-MAC** (`tls.encrypt_then_mac`): where a server picks a CBC suite below
  TLS 1.3, one more connection asks for the extension. Finding
  `cbc_without_encrypt_then_mac`. No answer is "not observed".
- **Certificate limits by role:** key size, curve, lifetime and barred key types for leaf,
  intermediate and root. Findings `certificate_validity_too_long`,
  `key_exponent_below_minimum` and `<role>_key_type_not_accepted`.
- **The type of the leaf key** (`certificate.key_type`), judged at the target's level.
  Finding `certificate_key_not_accepted`.
- **Key exchange tables by level** on TLS, SSH and IKE, from the probe to the band. An IKE
  table may name a transform with its key length, such as `ENCR_AES_GCM_16_256`.
- **A classification can raise a finding** (`class_findings`), wherever the scan sees an
  algorithm of that class, with points only where the scoring file gives it some.
- **A readiness state can raise a finding** (`finding:` on the state). The ISM uses it for
  the ML-KEM-768 note.
- **`ssh.not_measured`:** a key exchange method whose strength the scan cannot read is
  reported as "not observed". Where it is the only method of the best class, the key exchange
  is not measured and the endpoint gets no band.
- **`ipsec_transform_not_accepted`** names every IKE transform a profile does not accept.
- `pqc selftest --offline` checks that a profile's coverage page names every check marked
  `"not_in_standard"`.

### Changed

- A line that says what the scan did not see is a SARIF `note`, whatever the endpoint's score.
- A domain row is named after the domain checks the profile runs: "Email/web" under the ISM
  as before, "HSTS" under NCS-2.
- The detailed terminal view says under the table that the Auth risk of an IKE row is the
  integrity transform only.

### Fixed

- **A certificate check that could not be made no longer reads as a valid certificate.**
  PQScan validates a certificate on a second connection. When that connection was reset or
  timed out, the row had no validation finding and a lower authentication risk than it
  should, and only the errors column said anything. The row now says validation was not
  observed. This was in every release since at least 0.5.2. A verdict on the certificate
  itself, such as an untrusted root, a wrong host or an expired certificate, is reported as
  before. On such a row `pqc selftest` counts a case that depends on validation as not
  reached, after one more try, where it could report the scanner as wrong. A case about the
  key exchange, the version, the cipher or the band is still judged.
- **The line under the detailed table read as a count, and it was not one.** It printed
  "Status: 4 post-quantum in use  2 sound classical  1 dated  0 unprotected" whatever the
  table held. The numbers were the bands, the key to the Status column. Each entry now reads
  `band = meaning` with the number of endpoints in brackets, for example
  `Status key, endpoints in brackets: 4 = post-quantum in use (8)  2 = sound classical (1)`.
  No result changes.
- `pqc selftest` printed "Unrecognised public key algorithm: 'rsaEncryption'" twelve times.
  The sample certificate the offline checks score used OpenSSL's name for an RSA key, which
  no profile lists. No scan result was affected: a scan names the key `RSA`. The sample is
  fixed, and a key now goes by one name however it is spelled (`rsaEncryption`, `rsassaPss`
  and `RSA` are all `RSA`), for its classification and for its key size rule.
- `pqc verify` scored every target by the base tables. It now reads the tables of the
  target's level, so its score agrees with the scan at `S` and `TS`.
- An IKE group that the target's level rejects is never reported as post-quantum ready.
- The table of cipher suite names lacked SEED, IDEA, 3DES and RC4 suites that some OpenSSL
  builds still have.
- The offline check "stronger crypto always scores better" compared a TLS 1.2 rung with a
  different group. It showed no fault under the ISM and a false one under a second profile.

### Rule profile

- `asd_ism` is now rules version `2026.12.1`. It was `2026.09.1` since 0.4.0, through rule
  changes in several releases. From now on the version moves when a rule changes a result.
  The source is still the September 2026 ISM, and the date the profile was last reviewed
  against the ISM has not changed.
- `asd_ism`: key exchange tables for `S` and `TS` on TLS, SSH and IKE; hashes and signature
  patterns for `S` and `TS`; IKE `ML_KEM_512` is not approved; the check
  `certificate.key_type` is on; the ML-KEM-768 note; references for the new findings. The
  checks `tls.cipher_suites`, `tls.encrypt_then_mac` and `certificate.validity` are marked
  `"not_in_standard"`, because the ISM has no such rule.
- `nca_ncs2`: new, rules version `2026.12.1`.

### Known issues

- **Unknown still reads as band 2 in two cases.** An IKE group that the profile's tables do not
  list, and a certificate with an ML-DSA key whose parameter set was not read, get band 2 with
  no finding. Unknown should not read as good. Planned for 0.7.1.
- **The Auth risk of an IKE row leaves peer authentication out.** It is the integrity
  transform only. Who the gateway is, and how it proves it, is settled in a later exchange
  that needs credentials. The row now says so; the score itself is unchanged. Planned for
  0.7.1.
- **An SSH method the tables do not list** is taken as the server's best key exchange, ahead
  of a known classical one.
- **SSH `diffie-hellman-group-exchange-sha256`:** the server picks the modulus when the
  exchange runs, and the scan does not ask for it. At `S` and `TS` the row says "not observed".
  Below `S` nothing is said, where ISM-0472 asks for at least 2048 bits.
- **At `S` and `TS`, hashes are judged in certificate signatures only.** A SHA-256 hash inside
  an IKE transform, an SSH method or a TLS suite is not held to ISM-1767 or ISM-1768.
  ISM-1770 (AES-192 or AES-256 at `TS`) is not enforced.
- **A TLS 1.2 server that only offers CBC suites with a SHA-1 MAC still gets a result that
  depends on the Python build**, as described under 0.6.0. It is not fixed in this release.
- **The HTML report and the CSV do not show the readiness band.** The terminal, JSON, Markdown
  and SARIF outputs do.
- **`pqc verify` does not see** the encrypt-then-MAC result or the findings by certificate
  role, so it cannot confirm those two.
- **NCS-2:** an IKE gateway that runs a hybrid by RFC 9370 reads as its classical group alone.
  See "Not in this release" above for the rest.

### Planned for 0.7.1

- Refresh the ISM profile against the latest ISM. It was last read against the September 2026
  ISM.
- Unknown must not read as good: the unlisted IKE group and the ML-DSA key with an unread
  parameter set.
- An IKE authentication result that does not read as peer authentication.
- The SARIF and CBOM files name the profile. Today neither says which standard judged the
  results; the CBOM carries the rules version only.
- From the NCS-2 profile, each written out in `docs/requests/nca.md`:
  - R7 hash strength against key strength, R8 the signature in the TLS handshake, R9 DNSSEC.
  - R10 a top-level `not_observable` block, R11 Brainpool groups in TLS.
  - R12 more IKE transform names and a wider offer, R13 SLH-DSA and hybrid certificate
    signatures.
  - R14 what a TLS 1.3 server still accepts below TLS 1.3, and safe primes.
  - R15 an open reading shown beside the host, R16 a golden file for `nca_ncs2`.
  - R17 the groups a server accepts beside the one it picks, R18 HPKE in an ECH config.
  - R19 the signature hashes an IKE gateway allows, R21 SSH certificates of security keys.
  - R22 IKE hybrids by RFC 9370.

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
