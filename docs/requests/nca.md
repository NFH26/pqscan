# Requests from the NCA profile

Format: docs/profile-spec.md, section 9.

## R1: update the tests that assume nca_ncs2 is not installed
Status: done
Asked: 2026-12-15, NCA profile
Need: 17 existing tests fail once `pqc_scan/rules/nca_ncs2.yaml` exists. They are outside the
files this project may edit. No engine change is needed.

How this was measured: on commit 9a93d66, in a throwaway clone outside the repo, with a
stand-in `nca_ncs2.yaml`. The stand-in is a copy of `asd_ism.yaml` with the name `nca_ncs2`,
the title `NCA NCS-2`, the aliases `ncs2` and `nca`, and the domain hints `sa` and `السعودية`.
`./pqc test` gave 17 failed, 585 passed, 1 skipped. Without the stand-in the same commit gives
602 passed, 1 skipped. With the finished profile and its own tests (2026-12-15): 17 failed, 679
passed, 1 skipped, and the 17 are the ones below.

**Use `nca_ncs2` as the example of a name that is not installed (4).** Another name, such as
`not_a_profile`, would do.

- `tests/test_cli.py::test_an_unknown_profile_stops_the_run_and_lists_the_valid_names`
- `tests/test_cli.py::test_report_does_not_trust_the_profile_name_in_the_cache[nca_ncs2]`
- `tests/test_profile.py::test_a_name_that_is_not_an_installed_profile_is_refused_before_any_file_is_read[nca_ncs2]`
- `tests/test_selection.py::test_an_unknown_name_is_an_error_never_a_fallback[nca_ncs2-environ0-'nca_ncs2' is not an installed profile]`

**Expect `asd_ism` to be the only real profile (9).**

- `tests/test_profile.py::test_every_installed_profile_is_checked`
- `tests/test_profile.py::test_a_second_profile_is_found_and_checked_with_no_code_change`
- `tests/test_profile.py::test_the_list_of_profiles_follows_the_folder`
- `tests/test_profile.py::test_a_misnamed_profile_file_is_not_loaded_and_the_offline_check_says_so[Bad-Name.yaml]`
- `tests/test_profile.py::test_a_misnamed_profile_file_is_not_loaded_and_the_offline_check_says_so[x.yaml]`
- `tests/test_profile.py::test_a_misnamed_profile_file_is_not_loaded_and_the_offline_check_says_so[9lives.yaml]`
- `tests/test_profile.py::test_a_misnamed_profile_file_is_not_loaded_and_the_offline_check_says_so[UPPER.yaml]`
- `tests/test_selection.py::test_with_one_profile_installed_nobody_is_asked`
- `tests/test_selection.py::test_the_first_run_question_is_asked_once_and_its_answer_saved`
  (it also depends on the `.sa` hint below)

**The test profile `other` claims `.sa` and `.السعودية`, which `nca_ncs2` now claims (4).**
The fixture `two_profiles` could leave the real `nca_ncs2.yaml` out of its copy, or use other
domains.

- `tests/test_selection.py::test_a_hint_applies_when_every_target_points_the_same_way[hosts0-other-the target is under .sa]`
- `tests/test_selection.py::test_a_hint_applies_when_every_target_points_the_same_way[hosts1-other-every target is under .sa]`
- `tests/test_selection.py::test_a_hint_applies_when_every_target_points_the_same_way[hosts2-other-under .السعودية]`
- `tests/test_selection.py::test_a_hint_applies_when_every_target_points_the_same_way[hosts3-other-under .xn--mgberp4a5d4ar]`

Answer: Done (Core, 2026-12-15), in the commit "Stop the tests assuming that asd_ism is the
only profile and that nca_ncs2 is not installed". Tests only; no engine file changed and the
ISM golden file is identical.

- **A name that is not installed.** The four tests use `zz_not_installed`, a well-formed name
  made up so that no real profile takes it.
- **`asd_ism` as the only real profile.** The tests in `test_profile.py` now compare the list
  of profiles with what is installed when the test starts, and check that `asd_ism` is in it.
  `test_every_installed_profile_is_checked` expects a result for every installed profile, so
  it also holds `nca_ncs2` to passing the offline checks (see R2).
  `test_with_one_profile_installed_nobody_is_asked` runs on a copy of the rules folder with
  every profile but `asd_ism` taken out.
- **The `.sa` hint.** The test profile `other` now claims `.example` (reserved for
  documentation, RFC 2606) and `.مثال`, the same word in Arabic, in no registry. The hosts in
  those tests are under those two. The first-run test looks for the two profiles it knows in
  the question and no longer counts the rest.

Checked in a scratch checkout of this commit with the six other files from
`origin/profile/nca` at 5dce1c6 put in (Python 3.13.18): 695 passed, 1 failed, 1 skipped. 16
of the 17 pass. The one left is `test_every_installed_profile_is_checked`, which now fails
for the right reason: `nca_ncs2` does not pass the offline check in R2. With R2's commit as
well, all 17 pass. Without the NCA files: 602 passed, 1 skipped.

For the NCA branch: rebase once this is on `main`. `docs/requests/nca.md` is now Core's file,
so the rebase will meet it on both sides; keep the one on `main`.

## R2: the "stronger crypto" check compares two different groups
Status: done
Asked: 2026-12-15, NCA profile
Need: `checks.py::check_weaker_crypto_never_scores_better` fails for `nca_ncs2`: "x25519 on
TLSv1.3 scored 100, worse than secp384r1 on TLSv1.2 at 70". Its description says the last rung
puts a classical group on TLS 1.2 and must not beat **the same group** on TLS 1.3. The code
compares it with whatever rung comes before it. Here that is X25519, which NCS-2 does not
accept (2-4-3), while P-384 on TLS 1.2 is accepted (4-3-1), so the scores are right. Under the
ISM both sides are at 100, which hides it.

Suggested change, tried in a throwaway clone, where the check then passes for both profiles:

```python
rungs = list(itertools.pairwise(ladder))
if classical:
    rungs.append((
        (classical, "TLSv1.3", "TLS_AES_256_GCM_SHA384"),
        (classical, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    ))
# then score both sides of each rung and compare them
```

Until this is done `pqc selftest --offline` reports one failure for `nca_ncs2`.

Answer: Done (Core, 2026-12-15), in the commit "Compare the TLS 1.2 rung with the same group
on TLS 1.3". The request is right: the description said "the same group" and the code compared
with the last rung of the ladder. The change is the one suggested. The ladder is the TLS 1.3
rungs only, compared in pairs, and the classical group on TLS 1.2 with a CBC cipher is
compared with that same group on TLS 1.3 as one more pair.

Run in a scratch checkout with the NCA profile's files from `origin/profile/nca` at 5dce1c6:

- the check as it was in 0.6.0: `asd_ism` passes, `nca_ncs2` fails with "x25519 on TLSv1.3
  scored 100, worse than secp384r1 on TLSv1.2 at 70";
- the check now: both pass. All offline checks: `asd_ism` 20 of 20, `nca_ncs2` 20 of 20;
- the whole suite: 700 passed, 1 skipped, so all 17 tests of R1 pass too.

No ISM result changes: the check is part of `pqc selftest --offline`, not of a scan. The ISM
golden file is identical, with and without `nca_ncs2` installed. Four new tests hold the
check to what it is for: an accepted classical group on TLS 1.2 scoring below a rejected group
on TLS 1.3 passes; the same group scoring better on TLS 1.2 fails; a ladder out of order
fails; the ISM profile as shipped passes.

## R3: exact TLS cipher suites by level (N1, `tls.cipher_suites`)
Status: done
Asked: 2026-12-15, NCA profile
Need: compare the suite name with the lists in NCS-2 4-3-3 to 4-3-6. Today only the cipher
inside the suite is judged, so `ECDHE-RSA-AES128-SHA` (SHA-1 MAC), `AES128-CCM_8` and every DHE
suite pass. Names checked against the IANA TLS registry on 2026-12-15. The basic lists hold the
advanced suites too (1-2). Finding `cipher_suite_not_accepted`, which should also block band 2.

```yaml
tls:
  cipher_suites:
    "TLSv1.2":                                            # NCS2-4-3-3, NCS2-4-3-4
      - "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
      - "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"
      - "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
      - "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"
      - "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
      - "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"
      - "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
      - "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
      - "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"
      - "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
      - "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
      - "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
    "TLSv1.3":                                            # NCS2-4-3-5, NCS2-4-3-6
      - "TLS_AES_128_GCM_SHA256"
      - "TLS_AES_256_GCM_SHA384"
      - "TLS_CHACHA20_POLY1305_SHA256"
levels:
  "advanced":
    tls:
      cipher_suites:
        "TLSv1.2":                                        # NCS2-4-3-4
          - "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
          - "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"
          - "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
          - "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
          - "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        "TLSv1.3":                                        # NCS2-4-3-6
          - "TLS_AES_256_GCM_SHA384"
          - "TLS_CHACHA20_POLY1305_SHA256"
    controls:
      "cipher_suite_not_accepted": "NCS2-4-3-4, NCS2-4-3-6"
checks:
  "tls.cipher_suites": "on"
controls:
  "cipher_suite_not_accepted": "NCS2-4-3-3, NCS2-4-3-5"
```

Footnote 24 accepts the CBC suites only with encrypt-then-MAC. If the probe can read the
`encrypt_then_mac` extension (RFC 7366), please expose it. If not, the profile will say so in a
note.

Answer: Built on `core/0.7.0` (commits 1487a66 and the encrypt-then-MAC commit after it). (Core, 2026-12-15.)

- `tls.cipher_suites`, keyed by TLS version as above, the check `tls.cipher_suites` and the
  finding `cipher_suite_not_accepted: <IANA name>`. A level replaces the whole `cipher_suites`
  map, so the advanced block above is the right shape.
- The scoring file needs the weight `confidentiality.protocol.cipher_suite_not_accepted`, or
  the profile does not load with the check on.
- Names: the lists hold IANA names only. Core brings a negotiated suite to its IANA name
  through `tls_suite_names` in `common.yaml` (89 TLS 1.2 suites, from OpenSSL). A name in
  your lists that is not a known IANA name stops the load. All 15 names above are known.
- A version with no list has no accepted suite. A level's `tls.cipher_suites` must list every
  version it accepts.
- Band 2: put `cipher_suite_not_accepted` in `blocked_by_findings` in your scoring file.
- With `--deep`, a suite the server accepts that is not on the list counts under
  `unapproved_cipher_accepted`.
- **Encrypt-then-MAC (footnote 24): built.** Switch on the check `"tls.encrypt_then_mac"`,
  give the weight `confidentiality.protocol.cbc_without_encrypt_then_mac` in the scoring
  file, and add references in `controls` for `cbc_without_encrypt_then_mac` and for
  `encrypt_then_mac`. Where a server chose a CBC suite below TLS 1.3, Core opens one more
  connection, offers that one suite with the RFC 7366 extension, and reads the server's
  hello. Refused: `cbc_without_encrypt_then_mac`. No answer:
  `encrypt_then_mac (<reference>) (not observed: ...)`, no points and no band change. To make
  a refusal block band 2, name `cbc_without_encrypt_then_mac` under `blocked_by_findings`.
  `pqc verify` cannot see the extension, so it does not charge this finding.

**Tried on a scratch copy of your profile** (5dce1c6), with the block above, the weight set to
40 and the finding in both `blocked_by_findings` lists:

| Negotiated suite | basic | advanced |
|---|---|---|
| ECDHE-RSA-AES128-GCM-SHA256 (TLS 1.2) | accepted | not accepted, band 1 |
| ECDHE-RSA-AES256-GCM-SHA384 (TLS 1.2) | accepted | accepted |
| ECDHE-RSA-AES128-SHA, SHA-1 MAC (TLS 1.2) | not accepted, band 1 | not accepted |
| ECDHE-RSA-AES128-SHA256 (TLS 1.2) | accepted | not accepted |
| AES128-CCM8 (TLS 1.2) | not accepted | not accepted |
| DHE-RSA-AES256-GCM-SHA384 (TLS 1.2) | not accepted | not accepted |
| TLS_AES_128_GCM_SHA256 (TLS 1.3) | accepted | not accepted |
| TLS_AES_256_GCM_SHA384 (TLS 1.3) | accepted | accepted |
| TLS_AES_128_CCM_SHA256 (TLS 1.3) | not accepted | not accepted |

What you will need to change:

- Without the block, your test `test_the_standard_sets_no_date_and_no_email_rule` fails:
  it pins the list of checks that are off, and `tls.cipher_suites` is in that list until you
  switch it on.
- **A check now has three states** (docs/profile-spec.md, section 4.5; decided by Nayef).
  `"on"` runs. `"off"` means the standard has the rule and the profile does not assess it:
  reports list it under "Not assessed under this profile". `"not_in_standard"` means the
  standard has no such rule: no report shows it, and your coverage page must name it once,
  or the offline check fails. A check you leave out counts as `"off"`. So for each check that
  is off today, say which of the two it is. The email checks and `certificate.milestones`
  read like `"not_in_standard"` from your own comments; that is your call.
- With the block, four of your tests pin today's results and fail:
  `test_a_measured_dh_prime_needs_3072_bits` for 3072 and 4096 bits (a DHE suite is on no
  list, so band 1), `test_static_rsa_key_transport_is_dated`, and
  `test_aes_128_is_for_the_basic_level` for TLS_AES_128_GCM_SHA256 at advanced.

## R4: certificate limits by role (N2)
Status: done
Asked: 2026-12-15, NCA profile
Need: validity (5-2), RSA size (5-1-1-1) and curves (5-1-2-1, 5-1-5-1) for root, intermediate
and leaf. The standard gives whole years. `max_days` below is the most days that many calendar
years can hold, so a certificate issued for exactly 2 years never fails because of a leap day.
A role that was not received stays "not observed".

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
levels:
  "advanced":
    certificates:
      "leaf":
        max_days: 366                                     # 1 year, NCS2-5-2-4
        allowed_curves: ["secp384r1", "p-521", "ed448", "brainpoolP384r1", "brainpoolP512r1"]
checks:
  "certificate.validity": "on"
controls:
  "certificate_validity_too_long": "NCS2-5-2"
```

Answer: Done on `core/0.7.0` (Core, 2026-12-15; plan agreed by Nayef). The shapes above are
the ones that were built. docs/profile-spec.md, section 4.5, has the rules.

- Roles: the first certificate sent is the leaf, a later one that signs itself is a root,
  anything else is an intermediate.
- Which roles are judged is the profile's choice: the leaf always, and any other role the
  profile names under `certificates`. Your block names all three, so `key_sizes` and its
  `by_role` apply to all three. (Nayef's call: the ISM stays leaf-only, which this rule gives.)
- `max_days` is compared with notAfter minus notBefore in whole days. Exactly `max_days` is
  inside the limit.
- Each certificate over a limit is named with its role, subject and numbers:
  `certificate_validity_too_long (NCS2-5-2): leaf <subject>, 398 days, limit 366`. The points
  for a finding are added once, however many certificates raise it.
- The scoring file needs `authentication.certificate_validity_too_long`, or the profile does
  not load with the check on.
- A role you have rules for that the server did not send:
  `certificate_root (<reference>) (not observed: the server sent no root certificate)`, and
  the same for `certificate_intermediate`. No points, no band change. Give both keys a
  reference in `controls`.
- A level replaces a role's whole entry. Your advanced block names the leaf only, so the
  intermediate and the root keep their base limits there. That is what you wrote, and it works.
- A role name other than `leaf`, `intermediate`, `root` stops the load.
- `pqc verify` reads the leaf only and no notBefore, so it does not charge the role findings.

**Tried on a scratch copy of your profile** (5dce1c6), with the block above, the weight set to
20, and references for `certificate_root` and `certificate_intermediate`:

| Chain | basic | advanced |
|---|---|---|
| leaf 398 days, intermediate 1800 days, root 7000 days, all RSA 4096 | nothing raised | `certificate_validity_too_long`: leaf, 398 days, limit 366 |
| leaf 800 days | `certificate_validity_too_long`: leaf, 800 days, limit 731 | same finding, limit 366 |
| root RSA 3072 | `key_size_below_minimum`: root, RSA 3072 bits, minimum 4096 | same |
| no root sent | `certificate_root (not observed)` | same |
| leaf alone | `certificate_intermediate` and `certificate_root`, both not observed | same |

What you will need to change when you add the block: eleven of your tests score one
certificate alone and pin the exact findings (`test_the_key_of_the_server_certificate`, ten
cases, and `test_a_certificate_problem_does_not_make_post_quantum_dated`). With rules for
three roles, a chain of one certificate also carries the two "not observed" notes.

## R5: key exchange by level (TLS, SSH, IKE), and the AES key length in IKE
Status: done
Asked: 2026-12-15, NCA profile
Need: confirm that key exchange tables may be replaced per level in 0.7.0, from the probe to the
band. The loader already accepts the block below; it is left out of the profile until then, and
the report tells the reader that advanced targets are judged by the basic lists.

At advanced the standard has no FFDH (2-4-2-2), ML-KEM-1024 only (2-5-4-2), and P-384 only where
no advanced curve is possible, such as TLS (2-4-3-1 footnote 8).

**Decided by Nayef on 2026-12-15:** at advanced, ML-KEM-768 in any form is a finding, because
2-5-4-2 lists only ML-KEM-1024. The band stays 4, because the host does use post-quantum, and the
fix is to move to ML-KEM-1024. The same holds for the ML-KEM-768 and ML-KEM-512 methods in SSH
and ML_KEM_768 in IKE.

A classification with the role `not_accepted` cannot do this: it makes the host classical and
band 1. So this needs one more thing from Core: a post-quantum state that raises a finding.
Proposed: a classification `BELOW_LEVEL`, declared in the base profile and used only in the
advanced tables, whose readiness state is post-quantum, sits in band 4, and raises
`key_exchange_below_level` when it is the negotiated group (TLS, IKE) or the best offered method
(SSH). The names are suggestions. The keys `role: "below_level"` and `finding:` do not exist yet.

```yaml
# base profile, added once Core supports it
classifications:
  - name: "ACCEPTED"
  - name: "OPEN_READING"
  - name: "BELOW_LEVEL"                   # post-quantum, but not at the target's level
    role: "below_level"
  - name: "NOT_QUANTUM_SAFE"
  - name: "REVIEW"
    role: "unknown"
  - name: "NOT_ACCEPTED"
    role: "not_accepted"
pq_readiness:
  - name: "pq_below_level"
    post_quantum: true
    from: ["BELOW_LEVEL"]
    finding: "key_exchange_below_level"
    label: "Post-quantum, below this level"
    short: "PQ (level)"
    tone: "warning"
    tile: "Post-quantum, below the level"
    note: "post-quantum in use, with a parameter set the advanced level does not accept"
controls:
  "key_exchange_below_level": "NCS2-2-5-4-2"
remediation:
  readiness:
    "pq_below_level":
      priority: 2
      effort: "config"
      action: "Move to ML-KEM-1024: SecP384r1MLKEM1024 on TLS 1.3, mlkem1024nistp384-sha384 on SSH, ML_KEM_1024 on IKEv2."
      why: "At the advanced level NCS2-2-5-4-2 accepts ML-KEM-1024 only."
# scoring file
#   confidentiality.key_exchange."BELOW_LEVEL": 20
#   authentication.signature_algorithm."BELOW_LEVEL": 20
#   readiness_band.levels.4.requires_readiness: ["pq_open_reading", "pq_below_level"]
levels:
  "advanced":
    key_exchange_groups:
      "ACCEPTED": ["SecP384r1MLKEM1024"]                  # NCS2-2-5-4-2, NCS2-2-4-3-1 footnote 8
      "OPEN_READING": ["MLKEM1024"]                       # alone, not a hybrid: open point 1
      "BELOW_LEVEL": ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"]  # NCS2-2-5-4-2
      "NOT_QUANTUM_SAFE": ["p-521", "x448", "secp384r1"]  # NCS2-2-4-3-2, NCS2-2-4-3-1 footnote 8
      "REVIEW": []
      "NOT_ACCEPTED": ["x25519", "secp256r1", "secp224r1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "MLKEM512", "rsa_kx", "anon_dh"]  # FFDH: NCS2-2-4-2-2
    ssh:
      key_exchange:
        "ACCEPTED": ["mlkem1024nistp384-sha384"]          # NCS2-4-5-3-2
        "OPEN_READING": ["mlkem1024-sha384"]              # NCS2-4-5-3-2, open point 2
        "BELOW_LEVEL": ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem768-sha256", "mlkem512-sha256"]  # NCS2-4-5-3-1 only
        "NOT_QUANTUM_SAFE": ["ecdh-sha2-nistp521", "curve448-sha512"]  # NCS2-4-5-3-2
        "REVIEW": []
        "NOT_ACCEPTED": ["ecdh-sha2-nistp384", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256", "diffie-hellman-group15-sha512", "diffie-hellman-group16-sha512", "diffie-hellman-group17-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256", "rsa1024-sha1", "rsa2048-sha256", "ecdh-sha2-1.3.132.0.10"]
    ipsec:
      dh_groups:
        "ACCEPTED": []
        "OPEN_READING": ["ML_KEM_1024"]
        "BELOW_LEVEL": ["ML_KEM_768"]                     # NCS2-2-5-4-2
        "NOT_QUANTUM_SAFE": ["ECP_521", "CURVE448"]       # NCS2-2-4-3-2
        "REVIEW": []
        "NOT_ACCEPTED": ["ECP_384", "ECP_256", "CURVE25519", "MODP_768", "MODP_1024", "MODP_1536", "MODP_2048", "MODP_3072", "MODP_4096", "MODP_6144", "MODP_8192", "ML_KEM_512"]
```

Expected with this in place, at advanced: X25519MLKEM768 band 4 with `key_exchange_below_level`;
SecP384r1MLKEM1024 band 5; P-384 on TLS band 2; FFDH-3072 band 1. At basic nothing changes.
The blocks without `BELOW_LEVEL` were tried in a throwaway clone and load today.

Also: `classify_ipsec` gets the transform name only. AES-128 is basic and AES-256 is
advanced (2-2-2-1-1, 2-2-2-1-2). Please let a table name the key length,
for example `ENCR_AES_GCM_16_256`, with the bare name as the fallback.

Answer: Done on `core/0.7.0`, with one change to what was asked (Core, 2026-12-15; plan agreed
by Nayef). Commits af47b60, 6b75dd3, f96cd6b and fa59862. The contract is in
docs/profile-spec.md, sections 4.2, 4.3, 4.4 and 5.

- **Key exchange by level.** Confirmed for TLS, SSH and IKE, from the probe to the band. A
  level may replace `key_exchange_groups`, `ssh.key_exchange` and `ipsec.dh_groups`. Core now
  has its own tests for this with made-up tables.
- **A post-quantum state that raises a finding.** Yes, and without a new role. A readiness
  state may carry `finding: "<key>"`. An endpoint in that state lists the finding, with the
  reference `controls` gives it. The band comes from `requires_readiness` in the scoring file,
  as it does now. So `BELOW_LEVEL` is an ordinary classification with no `role`, and the state
  `pq_below_level` is as you wrote it. Please drop `role: "below_level"`: the loader refuses a
  role it does not know.
- The finding adds no points of its own; the classification's weight is the score. A profile
  that wants a token weight for it names the finding under `confidentiality.informational` in
  its scoring file, and the label then says "informational".
- One more key, which you do not need for this block: `finding_only_for: ["<name>", ...]` on
  the state limits the finding to some algorithms of the state.
- **AES key length in IKE.** Done: a table may list `ENCR_AES_GCM_16_256`. The transform with
  the key length the responder chose is looked up first, then the bare name.

**Tried on a scratch copy of your profile** (5dce1c6, not edited in the repo), with the block
above put in, `role: "below_level"` left out, `"BELOW_LEVEL": 20` added to the three scoring
tables that list `OPEN_READING`, and `pq_below_level` added to band 4:

| At advanced | Result |
|---|---|
| X25519MLKEM768, SecP256r1MLKEM768, MLKEM768 on TLS | `pq_below_level`, band 4, `key_exchange_below_level (NCS2-2-5-4-2)`, confidentiality 20 |
| SecP384r1MLKEM1024 on TLS | `hybrid_accepted`, band 5 |
| MLKEM1024 on TLS | `pq_open_reading`, band 4 |
| P-384 on TLS | `classical_only`, band 2 |
| FFDH-3072 on TLS | `classical_only`, band 1, `key_exchange_not_approved` |
| SSH offering `mlkem768x25519-sha256` as its best method | `pq_below_level`, band 4, with the finding |
| IKE `ML_KEM_768` | `pq_below_level`, band 4, with the finding |
| IKE `ECP_384` | `classical_only`, band 1, confidentiality 100 |

At basic, the 41 offline samples that go through the probes give findings identical to those
your profile gives today, in every field.

What you will need to change when you add the block:

- Five of your tests pin today's classes at advanced and fail with it:
  `test_an_open_reading_is_never_a_breach` for advanced with X25519MLKEM768, SecP256r1MLKEM768
  and MLKEM768, and `test_ipsec_transforms_by_level` for `ML_KEM_768` and `ECP_384`.
- An IKE group that is not accepted gets band 1 and the full score, and no finding names it
  yet. That finding is `ipsec_transform_not_accepted`, in R12.

## R6: judge the type of the certificate's own key
Status: answered
Asked: 2026-12-15, NCA profile
Need: `public_key_algorithms` is shown in the inventory and never scored. NCS-2 5-1-4 to 5-1-6
say which key types a certificate may have. An Ed25519 leaf is caught by its curve today; a DSA
or ML-DSA-44 leaf raises nothing. Please judge the leaf key at the target's level and raise a
finding when its class has the role `not_accepted`. Suggested names below.

RSA stays at advanced, because 4-3-4 footnote 25 accepts it as an exception for certificates that
meet 5-1.

```yaml
levels:
  "advanced":
    public_key_algorithms:
      "ML-DSA-87": "ACCEPTED"                             # NCS2-2-5-6-2
      "ML-DSA-65": "NOT_ACCEPTED"                         # basic only, NCS2-2-5-6-1
      "ML-DSA-44": "NOT_ACCEPTED"                         # NCS2-2-5-6 footnote 10
      "ML-DSA": "REVIEW"
      "SLH-DSA": "REVIEW"                                 # the parameter set decides, NCS2-2-5-7
      "RSA": "NOT_QUANTUM_SAFE"                           # NCS2-4-3-4 footnote 25
      "ECDSA": "NOT_QUANTUM_SAFE"
      "Ed448": "NOT_QUANTUM_SAFE"
      "DH": "NOT_ACCEPTED"                                # NCS2-2-4-2-2
      "Ed25519": "NOT_ACCEPTED"
      "DSA": "NOT_ACCEPTED"
      "Unknown": "REVIEW"
checks:
  "certificate.key_type": "on"
controls:
  "certificate_key_not_accepted": "NCS2-5-1-4, NCS2-5-1-5, NCS2-5-1-6"
```

The RSA public exponent is in the certificate too. NCS-2 2-4-1-6 asks for an odd exponent larger
than 2^16. A small addition, if you agree: `key_sizes: {"RSA": {minimum_exponent: 65537}}`.

Answer: Accepted for 0.7.0 (Core, 2026-12-15; plan agreed by Nayef). Not done yet.

- The check `certificate.key_type` judges the leaf key by `public_key_algorithms` at the
  target's level and raises `certificate_key_not_accepted` when its class has the role
  `not_accepted`. A level may replace `public_key_algorithms`, as in the block above.
- The class of the leaf key also counts in the authentication score, as the weakest of the
  chain's signatures and the leaf key.
- `key_sizes: {"RSA": {minimum_exponent: 65537}}`: accepted. The finding will be
  `key_exponent_below_minimum`.

## R7: hash strength against key strength (5-1-10)
Status: answered
Asked: 2026-12-15, NCA profile
Need: 5-1-10 says the strength of the asymmetric key matches the strength of the hash. The key
that matters is the one that **signed**, so it is the issuer's key, which is the next certificate
in the chain. If the issuer was not received, the rule is "not observed".

The standard gives no table of strengths. The one below is the usual mapping of NIST SP 800-57
part 1 (RSA 3072 is 128 bits, P-384 is 192, P-521 is 256), where a hash gives half its length
against collisions. A stronger hash than needed passes. The block name is a suggestion.

```yaml
certificates:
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

Answer: Accepted for 0.7.0, with two changes (Core, 2026-12-15; plan agreed by Nayef). Not
done yet.

- The rule is as you describe: the hash of a certificate's signature is held against the key
  that signed it, which is the next certificate in the chain. No issuer received: not observed.
- The table cannot sit inside `certificates`, because that block is keyed by role. It becomes
  a block of its own, `certificate_hash_strength`, keyed by the signing key: a curve name for
  an elliptic-curve key, the algorithm name otherwise.
- From Nayef: mark the table `verify:` in the profile, because the strengths are a reading of
  NIST SP 800-57 and not the standard's own text.

## R8: the signature in the TLS handshake (PSS, 2-4-1-7)
Status: answered
Asked: 2026-12-15, NCA profile
Need: the scheme the server signs its own handshake with. It is in `ServerKeyExchange` in TLS 1.2
and in `CertificateVerify` in TLS 1.3. NCS-2 2-4-1-7 and 3-8-2 name PSS for RSA. TLS 1.3 always
uses PSS for RSA (RFC 9846), so the case to catch is TLS 1.2 with `rsa_pkcs1_*`. This is the
server's own choice, so it is a real finding and not an open reading. Names from the IANA TLS
SignatureScheme registry, read on 2026-12-15.

```yaml
tls:
  signature_schemes:
    "ACCEPTED": ["mldsa65", "mldsa87"]                    # NCS2-2-5-6-1, NCS2-2-5-6-2
    "NOT_QUANTUM_SAFE": ["ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512", "ed448", "ecdsa_brainpoolP384r1tls13_sha384", "ecdsa_brainpoolP512r1tls13_sha512", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512"]  # NCS2-3-8-1, NCS2-3-8-2
    "REVIEW": []
    "NOT_ACCEPTED": ["rsa_pkcs1_sha1", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ecdsa_sha1", "ecdsa_secp256r1_sha256", "ed25519", "mldsa44"]  # NCS2-2-4-1-7, NCS2-2-4-3
checks:
  "tls.signature_scheme": "on"
controls:
  "tls_signature_not_accepted": "NCS2-2-4-1-7, NCS2-3-8"
```

Answer: Accepted for 0.7.0 for TLS 1.2 (Core, 2026-12-15; plan agreed by Nayef). Not done
yet.

- TLS 1.2: the scheme is read from `ServerKeyExchange` in Core's own hello, which offers PSS
  and PKCS#1 schemes in the order OpenSSL does, so the server chooses as it would for a real
  client. `tls.signature_schemes`, the check and the finding are as above.
- TLS 1.3: `CertificateVerify` is encrypted and Python does not expose the scheme, so it is
  reported as not observed. It is never assumed.

## R9: DNSSEC algorithm (N3, 4-4-1)
Status: answered
Asked: 2026-12-15, NCA profile
Need: 4-4-1 accepts two zone signing algorithms, at both levels.

```yaml
domain:
  dnssec:
    accepted_algorithms: ["ECDSAP384SHA384", "ED448"]     # NCS2-4-4-1
checks:
  "domain.dnssec": "on"
controls:
  "dnssec_algorithm_not_accepted": "NCS2-4-4-1"
```

The names are the mnemonics of the IANA DNSSEC algorithm registry, numbers 14 and 16.

Answer: Accepted, for 0.7.1 (Nayef's call, 2026-12-15). It needs a new DNS query type and
one decision first: what an unsigned zone reports. Until then keep NCS2-4-4-1 under
`not_observable` (R10).

## R10: a top-level `not_observable` block
Status: answered
Asked: 2026-12-15, NCA profile
Need: spec section 4.7 describes a top-level `not_observable` map, and `schema.py` does not know
the key, so a profile that uses it does not load. Only `ipsec.not_observable` works. Until this is
done the reasons are on the coverage page only, and DNSSEC is not named in the report.

```yaml
not_observable:
  "NCS2-4-4-1": "DNSSEC algorithms are not checked yet."
  "NCS2-4-4-2": "Message authentication between DNS servers needs their shared key."
  "NCS2-5-1-8": "PQScan does not test certificates for conformance with RFC 5280."
  "NCS2-6-1": "A certificate does not say where its private key is kept."
  "NCS2-6-2": "Key management is an internal process."
  "NCS2-7-1": "Random number generation happens inside the device."
```

Answer: Accepted for 0.7.0 (Core, 2026-12-15; plan agreed by Nayef). Not done yet. The spec
promised the block and the schema did not have it; that is Core's miss. The block above will
load as written, and the report will list its entries with the checks that were not assessed.

## R11: Brainpool groups in common.yaml
Status: answered
Asked: 2026-12-15, NCA profile
Need: NCS-2 2-4-3-1 and 2-4-3-2 accept BrainpoolP384r1 and BrainpoolP512r1. Codepoints from the
IANA TLS Supported Groups registry, read on 2026-12-15:

| Group | TLS 1.2 (RFC 7027) | TLS 1.3 (RFC 8734) |
|---|---|---|
| P384r1 | `brainpoolP384r1`, 27, 0x001b | `brainpoolP384r1tls13`, 32, 0x0020 |
| P512r1 | `brainpoolP512r1`, 28, 0x001c | `brainpoolP512r1tls13`, 33, 0x0021 |

```yaml
# common.yaml
tls_groups:
  "brainpoolP384r1": "0x001b"
  "brainpoolP512r1": "0x001c"
  "brainpoolP384r1tls13": "0x0020"
  "brainpoolP512r1tls13": "0x0021"
group_aliases:
  "brainpoolp384r1": "brainpoolP384r1"
  "brainpoolp512r1": "brainpoolP512r1"
  "brainpoolp384r1tls13": "brainpoolP384r1tls13"
  "brainpoolp512r1tls13": "brainpoolP512r1tls13"
```

The profile would add all four names to `key_exchange_groups` under `NOT_QUANTUM_SAFE`. Please
keep the certificate curve names `brainpoolP384r1` and `brainpoolP512r1` as they are.

Answer: Accepted for 0.7.0 (Core, 2026-12-15; plan agreed by Nayef). Not done yet. Core
checks the four codepoints against the IANA registry before adding them. The TLS 1.2 group
probe will offer only the groups the profile in use classifies, so adding these does not
change what a scan under another profile sends. Certificate curve names stay
`brainpoolP384r1` and `brainpoolP512r1`.

## R12: IKE transforms the probe does not name or offer
Status: answered
Asked: 2026-12-15, NCA profile
Need: names for these transforms, from the IANA IKEv2 registry, read on 2026-12-15. The profile
already lists the encryption names. Today they would show as `ENCR_27` or `GROUP_29` and be
classified as `REVIEW`.

| Type | Number and name |
|---|---|
| Encryption | 24 `ENCR_CAMELLIA_CTR`, 25 `ENCR_CAMELLIA_CCM_8`, 26 `ENCR_CAMELLIA_CCM_12`, 27 `ENCR_CAMELLIA_CCM_16` |
| PRF | 8 `PRF_AES128_CMAC` |
| Integrity | 8 `AUTH_AES_CMAC_96` |
| D-H group | 29 `brainpoolP384r1`, 30 `brainpoolP512r1` |

The probe offers AES-GCM_16, AES-CBC and 3DES only. A gateway that accepts nothing but CTR, CCM,
Camellia or ChaCha20, all in NCS-2 4-2, refuses the offer and is not measured. Please offer them,
or in a second attempt.

A hybrid in IKEv2 adds ML-KEM as an additional key exchange (RFC 9370). The probe does not offer
one, so a gateway with a hybrid reads as classical. The report says so under NCS2-2-5-2.

Two more points on IPsec results. A `NOT_ACCEPTED` transform moves the host to band 1 and raises
no named finding, so the reader sees the band and not the reason; a finding such as
`ipsec_transform_not_accepted` would fix that. And GMAC (4-2-1, 4-2-2) needs no work here, because
RFC 4543 does not allow it in the key exchange.

Answer: Accepted for 0.7.0 (Core, 2026-12-15; plan agreed by Nayef). Not done yet.

- Names: added after each number is checked against the IANA IKEv2 registry.
- Offer: the wider proposal is sent as a second attempt, only when the gateway refuses the
  first. So a gateway measured today gets the same answer, and one that refused is measured.
- A transform whose class has the role `not_accepted` raises `ipsec_transform_not_accepted`,
  naming the transform, under every profile.
- A hybrid by RFC 9370 is not offered in 0.7.0. Your note under NCS2-2-5-2 stays right.

## R13: name SLH-DSA certificate signatures
Status: answered
Asked: 2026-12-15, NCA profile
Need: NCS-2 2-5-7 accepts SLH-DSA. The `cryptography` library names the ML-DSA signature OIDs and
not the SLH-DSA ones, so such a certificate cannot match the profile's pattern and reads as
`REVIEW`. OIDs as OpenSSL 4.1.1 lists them, each `2.16.840.1.101.3.4.3.<n>`:

| n | Name | n | Name |
|---|---|---|---|
| 20, 21 | SLH-DSA-SHA2-128s, 128f | 26, 27 | SLH-DSA-SHAKE-128s, 128f |
| 22, 23 | SLH-DSA-SHA2-192s, 192f | 28, 29 | SLH-DSA-SHAKE-192s, 192f |
| 24, 25 | SLH-DSA-SHA2-256s, 256f | 30, 31 | SLH-DSA-SHAKE-256s, 256f |

With the name in `sig_algo`, the patterns already in the profile decide the rest, by level.

Answer: Accepted for 0.7.0 (Core, 2026-12-15; plan agreed by Nayef). Not done yet. The
twelve OIDs go into `common.yaml` as names, after a check against the NIST registry, and the
parser uses them where the library gives no name.

## R14: what a TLS 1.3 server still accepts below TLS 1.3, and safe primes
Status: answered
Asked: 2026-12-15, NCA profile
Need: three gaps in how far the probe looks. No profile change is needed for any of them.

1. 4-3-2-1 asks for older versions to be disabled. The probe finds TLS 1.0 or 1.1 only when the
   server offers nothing newer. A server with TLS 1.3 and TLS 1.0 both on passes.
2. 4-3-2-2 limits the server to accepted algorithms. `--deep` lists the suites of a server only
   when it negotiates TLS 1.2 or older (`probes.py`, `enumerate_ciphers`). The TLS 1.2 suites of
   a server that prefers TLS 1.3 are never listed.
3. 2-4-2-4 asks for safe primes in FFDH. The named groups have them. For a prime the server makes
   itself, the probe has the value and reads only its size.

Answer: 1 and 2 accepted for 0.7.0; 3 for 0.7.1 (Core, 2026-12-15; Nayef's calls). Not
done yet.

1. A new check, `tls.accepted_versions`: Core asks the server for each older version in turn
   and raises `unapproved_tls_version_accepted` for one it accepts that is not in
   `tls.approved_versions`. Your profile approves TLS 1.2, so only TLS 1.0, TLS 1.1 and SSL
   count, as 4-3-1 has it. Whether it carries points is your scoring file's choice. (Under
   the ISM it is a note with no points.)
2. `--deep` will list the TLS 1.2 suites of a server that prefers TLS 1.3.
3. Safe primes: 0.7.1. It needs a primality test on the server's value.

## R15: show an open reading beside the host it applies to
Status: answered
Asked: 2026-12-15, NCA profile
Need: an informational finding for an algorithm in a class that is neither best nor not accepted.
Nayef asked for the open points to be "reported as notes, not hard fails". For key exchange this
works through the readiness state. For certificate signatures (points 3 and 5), SSH MACs (point 6)
and IPsec tags (point 7) there is no finding, so the note is only in the method section of the
report, and the advice under `remediation.findings."NOT_QUANTUM_SAFE"` is never shown. A
finding such as `signature_note: NOT_QUANTUM_SAFE`, with no points and no effect on the band,
would be enough.

Answer: Accepted for 0.7.0, with one change (Core, 2026-12-15; plan agreed by Nayef). Not
done yet. The profile says which classifications give a note: `note: true` on the
classification. An algorithm in such a class that decides a result (a certificate signature,
an SSH algorithm, an IKE transform) then adds a finding named after what it is, such as
`signature_note`, with the class and the reference. No points and no effect on the band. A
class without the mark gives no note, so marking `NOT_QUANTUM_SAFE` is your choice.

## R16: golden file for nca_ncs2
Status: answered
Asked: 2026-12-15, NCA profile
Need: Core writes the golden file for this profile. Please wait for R2, and for Nayef's word that
the profile is final. Cases worth having, with the band each one gives today: X25519MLKEM768 with
a P-256 certificate (4), SecP384r1MLKEM1024 (5), P-384 on TLS 1.2 (2), X25519 where P-384 or a
hybrid is also accepted (1), P-384 where a hybrid is also accepted (3), ML-KEM-512 (1).

Answer: Accepted (Core, 2026-12-15; plan agreed by Nayef). After the 0.7.0 work, Core builds
`tests/golden/nca_ncs2.json` from a scratch checkout with your profile as it is. Nayef's call:
the cases in your list that the 44 observations lack are added to both profiles' golden files.
Anything the profile needs changed comes back to you through Nayef as a note.
