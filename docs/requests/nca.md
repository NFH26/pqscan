# Requests from the NCA profile

Format: docs/profile-spec.md, section 9.

## Scope (decided by Nayef, 2026-12-15)

- **0.7.0, frozen:** R3, R4, R5, R6, R20, and the ISM changes Nayef has approved. One part of
  R12 was pulled in by Nayef on 2026-12-15: the finding that names a rejected IKE transform,
  `ipsec_transform_not_accepted`.
- **0.8.0 (moved from 0.7.1 by Nayef on 2026-12-16):** R7 to R19, R21 and R22, with the rest
  of R12 (the new names and the wider offer) and the change to R17. A status of "answered" on
  one of those means "agreed, to be built in 0.8.0". Where an answer below says 0.7.1 for one
  of these, read 0.8.0. 0.7.1 holds no request from the profile: it is report wording, the
  ISM refresh and the release tool.
- **State on 2026-12-15:** everything in the 0.7.0 list is built. The profile branch at
  e762224 is merged into `core/0.7.0` (merge commit 2003f66). Two things Core found that day,
  for the profile to fix. Core does not edit the profile's files.
  - `nca_ncs2.selftest.yaml`, the live case "SSH ML-KEM hybrid at the advanced level"
    (gitlab.com, port 22, advanced), expects `readiness: "pq_open_reading"`. The live scan
    gives `pq_below_level`, band 4, with `key_exchange_below_level (NCS2-2-5-4-2)`. That is
    what your advanced table says for `mlkem768x25519-sha256`, and what your own test expects
    (`tests/test_nca_ncs2.py`, the SSH case at advanced). So the expectation in the self-test
    file is the one to change. Run twice from Core's machine, the same both times. The offline
    self-test does not run this case, which is why 43 correct did not show it.
  - `docs/ncs2-coverage.md`, open point 2, says "No finding". The profile raises the note
    `ipsec_tag_open_reading` for a 96-bit tag, with no points and no band change.
- **One line of the profile changed by Core, on Nayef's word (2026-12-16):** `profile.title`
  in `nca_ncs2.yaml` is now `"NCA NCS-2:2026"` (it was `"NCA NCS-2"`). The line a scan prints
  reads `Profile: nca_ncs2 (NCA NCS-2:2026), ...`, so a run started with the short name `nca`
  still says which standard and year judged it. Keep it when the profile branch next rebases.
  Nothing else in the profile's files was touched.
- New requests and changes arrive in `docs/requests/nca-inbox.md` on the profile branch. Core
  moves each one into this file and answers it here. The entries marked "Change to Rn" below
  were moved from the inbox at 87044d5 on 2026-12-15, word for word. The change to R17 and R22
  were moved from the inbox at c5d67c3 the same day.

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
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R4" below differ, the change is right.
Need: validity (5-2), RSA size (5-1-1-1) and curves (5-1-2-1, 5-1-5-1) for root, intermediate
and leaf. The standard gives whole years. `max_days` below is the most days that many calendar
years can hold, so a certificate issued for exactly 2 years never fails because of a leap day.
A role that was not received stays "not observed".

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R4" below is the request as it now reads.)*

Answer to the request as first asked (the answer to the change below holds where the two differ): Done on `core/0.7.0` (Core, 2026-12-15; plan agreed by Nayef). The shapes above are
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

### Change to R4: the PQC level of a root (from the inbox, 2026-12-15)
Status: answered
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

Answer to this change: Built together with R6, with one part that waits for 0.7.1
(Core, 2026-12-15). It is on `core/0.7.0`: Nayef approved the one batch of ISM changes for
0.7.0 on 2026-12-15.

**Decided by Nayef on 2026-12-15:** a certificate lifetime that is too long does not block
band 2, the same as validity under the ISM. It stays a finding. So do not name
`certificate_validity_too_long` under `blocked_by_findings`.

- `certificates.<role>.not_accepted_key_types` is accepted for any role, with the finding
  `<role>_key_type_not_accepted`, so `root_key_type_not_accepted` as you wrote it. It is judged
  on the key of a certificate in that role that the server sent. Names match the way
  `public_key_algorithms` matches them.
- `ML-DSA-65` and `ML-DSA-44` work with the names the engine reports today.
- **The SLH-DSA names depend on R13, which is now 0.7.1.** Until then the engine reports an
  SLH-DSA key as `SLH-DSA`, with no parameter set. In 0.7.0 an SLH-DSA root is reported as
  `root_key_type (<reference>) (not observed: SLH-DSA key of <subject>, its parameter set was
  not read)`. It is not read as a pass, and it is not a finding. Give `root_key_type` a
  reference in `controls` beside `root_key_type_not_accepted`.
- The finding adds no points of its own. To move a band with it, name it under
  `blocked_by_findings`.
- The signature route is not built. When the server does not send the root, nothing shows
  that the issuer of the last certificate is a root, so the rule is "not observed"
  (`certificate_root`, as R4 already reports). When the root is sent, its key is read
  directly. The signature adds no case between those two.
- The comment on brainpoolP384r1 is yours and changes nothing in the engine.
- The rest of the block is what R4 built.

## R5: key exchange by level (TLS, SSH, IKE), and the AES key length in IKE
Status: done
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R5" below differ, the change is right.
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

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R5" below is the request as it now reads.)*

Expected with this in place, at advanced: X25519MLKEM768 band 4 with `key_exchange_below_level`;
SecP384r1MLKEM1024 band 5; P-384 on TLS band 2; FFDH-3072 band 1. At basic nothing changes.
The blocks without `BELOW_LEVEL` were tried in a throwaway clone and load today.

Also: `classify_ipsec` gets the transform name only. AES-128 is basic and AES-256 is
advanced (2-2-1-1, 2-2-1-2). Please let a table name the key length,
for example `ENCR_AES_GCM_16_256`, with the bare name as the fallback.

Answer to the request as first asked (the answer to the change below holds where the two differ): Done on `core/0.7.0`, with one change to what was asked (Core, 2026-12-15; plan agreed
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
- An IKE group that is not accepted gets band 1 and the full score. The finding that names
  it, `ipsec_transform_not_accepted`, was pulled from R12 into 0.7.0. See the answer to the
  change to R12.

### Change to R5: key exchange by level, with ML-KEM-768 at advanced as a finding (from the inbox, 2026-12-15)
Status: answered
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

Answer to this change: Checked against what was built (Core, 2026-12-15).

- **Key exchange by level:** built and unchanged (commits af47b60, fa59862). Your advanced
  tables load. On a scratch copy the bands were the ones you expect: X25519MLKEM768 band 4,
  SecP384r1MLKEM1024 band 5, P-384 on TLS band 2, FFDH-3072 band 1.
- **The finding:** what R5 built is one finding on a readiness state (`finding:` on the
  state). It cannot give two findings, and it cannot give TLS and IKE one list and SSH
  another. Your block needs both, so it does need R20's `class_findings`, which is in 0.7.0.
  Leave `finding:` off the state `pq_below_level`, as you have. The state key stays in the
  engine because the ISM uses it.
- `BELOW_LEVEL` is an ordinary class with no role, and `pq_below_level` as written loads
  today. The three weights you list for it are the ones the loader asks for.
- "Judged on the negotiated group (TLS, IKE) or the best offered method (SSH)" is how R20
  will read the key exchange tables.
- `brainpoolP512r1` and `brainpoolP384r1` in `ipsec.dh_groups`: they load. The IKE probe does
  not report those names until R12 (0.7.1), so until then they match nothing.
- `ACCEPTED: []` for IKE is right for now: the probe does not read an additional key
  exchange (RFC 9370). That is R22, for 0.7.1.
- **AES key length in IKE:** built (af47b60). `ENCR_AES_GCM_16_256` is looked up first, then
  the bare name.

## R6: judge the type of the certificate's own key
Status: done
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R6" below differ, the change is right.
Need: `public_key_algorithms` is shown in the inventory and never scored. NCS-2 5-1-4 to 5-1-6
say which key types a certificate may have. An Ed25519 leaf is caught by its curve today; a DSA
or ML-DSA-44 leaf raises nothing. Please judge the leaf key at the target's level and raise a
finding when its class has the role `not_accepted`. Suggested names below.

RSA stays at advanced, because 4-3-4 footnote 25 accepts it as an exception for certificates that
meet 5-1.

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R6" below is the request as it now reads.)*

The RSA public exponent is in the certificate too. NCS-2 2-4-1-6 asks for an odd exponent larger
than 2^16. A small addition, if you agree: `key_sizes: {"RSA": {minimum_exponent: 65537}}`.

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted for 0.7.0 (Core, 2026-12-15; plan agreed by Nayef). Not done yet.

- The check `certificate.key_type` judges the leaf key by `public_key_algorithms` at the
  target's level and raises `certificate_key_not_accepted` when its class has the role
  `not_accepted`. A level may replace `public_key_algorithms`, as in the block above.
- The class of the leaf key also counts in the authentication score, as the weakest of the
  chain's signatures and the leaf key.
- `key_sizes: {"RSA": {minimum_exponent: 65537}}`: accepted. The finding will be
  `key_exponent_below_minimum`.

### Change to R6: the key of a certificate, after the independent review (from the inbox, 2026-12-15)
Status: done
Asked: 2026-12-15, NCA profile
Need: three changes to R6.

- A DH key is `NOT_ACCEPTED` at both levels: 5-1-1 to 5-1-6 name RSA, curves and PQC and nothing
  else.
- An ML-DSA or SLH-DSA key alone is `NOT_PAIRED`, because 2-5-2 asks for a hybrid. At advanced
  ML-DSA-87 is `NOT_PAIRED`, not `ACCEPTED`. The finding `certificate_key_not_paired` is raised
  through R20, with effort "vendor".
- ML-DSA-44 cites open point 5.

*(Core, 2026-12-15, after Nayef's final review: "ML-DSA-65 is basic only" in the block below is
one reading, not settled. It is open point 8 of the profile: NCS2-5-1-6-1 can be read to allow
ML-DSA-65 below the root at advanced. The comment in the block now says so.)*

```yaml
levels:
  "advanced":
    public_key_algorithms:
      "ML-DSA-87": "NOT_PAIRED"                           # NCS2-2-5-6-2 alone, NCS2-2-5-2
      "ML-DSA-65": "NOT_ACCEPTED"                         # basic only by NCS2-2-5-6-1; open point 8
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

Answer to this change: Built (Core, 2026-12-15). It is on `core/0.7.0`: Nayef approved the
one batch of ISM changes for 0.7.0 on 2026-12-15, and the ISM now runs this check.
`key_sizes: {"RSA": {minimum_exponent: 65537}}` is built too:
`key_exponent_below_minimum`, for every judged role, under the check `certificate.key_size`.
The label of the key finding carries the type: `certificate_key_not_accepted (<reference>): DSA`.

- The check `certificate.key_type` judges the leaf key by `public_key_algorithms` at the
  target's level. A class with the role `not_accepted` gives `certificate_key_not_accepted`.
  The class also counts in the authentication score, as the weaker of the chain signatures
  and the leaf key.
- `NOT_PAIRED` gives `certificate_key_not_paired` through R20's `class_findings`, and the
  effort comes from your `remediation.findings` entry.
- DH as `NOT_ACCEPTED`, and ML-DSA-87 as `NOT_PAIRED` at advanced, are your tables. Nothing
  in the engine is needed for either.
- `"SLH-DSA"` is matched by family only until R13 (0.7.1), so `REVIEW` for it is the honest
  class in 0.7.0.
- A key type the table does not list gets your `unknown` class without an `"Unknown"` entry.
  The entry does no harm.
- A root's own rule is `not_accepted_key_types` in the change to R4.

## R7: hash strength against key strength (5-1-10)
Status: done in 0.10.0
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R7" below differ, the change is right.
Need: 5-1-10 says the strength of the asymmetric key matches the strength of the hash. The key
that matters is the one that **signed**, so it is the issuer's key, which is the next certificate
in the chain. If the issuer was not received, the rule is "not observed".

The standard gives no table of strengths. The one below is the usual mapping of NIST SP 800-57
part 1 (RSA 3072 is 128 bits, P-384 is 192, P-521 is 256), where a hash gives half its length
against collisions. A stronger hash than needed passes. The block name is a suggestion.

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R7" below is the request as it now reads.)*

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted, now for 0.7.1 (scope set by Nayef on 2026-12-15), with two changes (Core, 2026-12-15; plan agreed by Nayef). Not
done yet.

- The rule is as you describe: the hash of a certificate's signature is held against the key
  that signed it, which is the next certificate in the chain. No issuer received: not observed.
- The table cannot sit inside `certificates`, because that block is keyed by role. It becomes
  a block of its own, `certificate_hash_strength`, keyed by the signing key: a curve name for
  an elliptic-curve key, the algorithm name otherwise.
- From Nayef: mark the table `verify:` in the profile, because the strengths are a reading of
  NIST SP 800-57 and not the standard's own text.

### Change to R7: the two readings of 5-1-10 (from the inbox, 2026-12-15)
Status: done in 0.10.0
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

Answer to this change: Moved to 0.7.1 by Nayef (Core, 2026-12-15). The `verify:` comment
is yours to keep. One thing has to change before R7 is built: since R4, every key under
`certificates` must be a role (`leaf`, `intermediate`, `root`), and `"hash_strength"` there
stops the load. The table goes in its own top-level block, `certificate_hash_strength`, as the
first answer to R7 said.

## R8: the signature in the TLS handshake (PSS, 2-4-1-7)
Status: done in 0.9.0
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R8" below differ, the change is right.
Need: the scheme the server signs its own handshake with. It is in `ServerKeyExchange` in TLS 1.2
and in `CertificateVerify` in TLS 1.3. NCS-2 2-4-1-7 and 3-8-2 name PSS for RSA. TLS 1.3 always
uses PSS for RSA (RFC 9846), so the case to catch is TLS 1.2 with `rsa_pkcs1_*`. This is the
server's own choice, so it is a real finding and not an open reading. Names from the IANA TLS
SignatureScheme registry, read on 2026-12-15.

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R8" below is the request as it now reads.)*

Answer to the request as first asked (the answer to the change below holds where the two differ): Implemented in 0.9.0 (Core, commit 851889b; review fixes in ef80434).

- TLS 1.2: the scheme is read from `ServerKeyExchange` in Core's own hello, which offers RSA-PSS
  and ECDSA schemes before PKCS#1, with stronger hashes first in each family, so the server can
  choose. The chosen scheme is checked against `tls.signature_schemes`.
- TLS 1.3: `CertificateVerify` is encrypted and Python does not expose the scheme, so it is
  outside this check; it is never assumed.

### Change to R8: ML-DSA alone in the TLS handshake, and the advanced level (from the inbox, 2026-12-15)
Status: done in 0.9.0
Asked: 2026-12-15, NCA profile
Need: three changes to R8.

- The fix for `rsa_pkcs1_*` in the handshake is "config": it is the server's own choice.
- The IANA SignatureScheme registry has ML-DSA alone and no hybrid with it, so nothing is
  `ACCEPTED` yet (2-5-2). `mldsa65` and `mldsa87` are `NOT_PAIRED`, with a finding through R20.
- A table for the advanced level: no SHA-256 (2-3-1-1) and no ML-DSA-65 (basic only by 2-5-6-1,
  which is open point 8: 5-1-6-1 can be read to allow it below the root at advanced).
  SHA-384 and BrainpoolP384r1 at advanced follow open points of the profile. `mldsa44` is allowed
  only on constrained systems, which a scan cannot see.

*(Core, 2026-12-15, after Nayef's final review: the words on ML-DSA-65 above and in the block
below were changed to name open point 8. They read "basic only" as plain fact before.)*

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
        "NOT_ACCEPTED": ["mldsa65", "rsa_pss_rsae_sha256", "rsa_pss_pss_sha256", "rsa_pkcs1_sha1", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ecdsa_sha1", "ecdsa_secp256r1_sha256", "ed25519", "mldsa44"]  # mldsa65: basic only by NCS2-2-5-6-1, open point 8; SHA-256: NCS2-2-3-1-1
checks:
  "tls.signature_scheme": "on"
controls:
  "tls_signature_not_accepted": "NCS2-2-4-1-7, NCS2-3-8"
  "tls_signature_not_paired": "NCS2-2-5-2"
class_findings:                                           # R20
  "tls.signature_schemes":
    "NOT_PAIRED": ["tls_signature_not_paired"]
```

Answer to this change: Implemented in 0.9.0 (Core, commit 851889b; review fixes in ef80434).
The handshake check is a validation finding, not a class finding.

## R9: DNSSEC algorithm (N3, 4-4-1)
Status: answered
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R9" below differ, the change is right.
Need: 4-4-1 accepts two zone signing algorithms, at both levels.

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R9" below is the request as it now reads.)*

The names are the mnemonics of the IANA DNSSEC algorithm registry, numbers 14 and 16.

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted, for 0.7.1 (Nayef's call, 2026-12-15). It needs a new DNS query type and
one decision first: what an unsigned zone reports. Until then keep NCS2-4-4-1 under
`not_observable` (R10).

### Change to R9: DS digest and NSEC3 hash (from the inbox, 2026-12-15)
Status: answered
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

Answer to this change: Moved to 0.7.1 by Nayef (Core, 2026-12-15). DS digest types and
the NSEC3 hash are noted as part of R9. A `domain` block inside `levels` will be allowed when
R9 is built. Core will read the IANA registries again at that time.

## R10: a top-level `not_observable` block
Status: answered
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R10" below differ, the change is right.
Need: spec section 4.7 describes a top-level `not_observable` map, and `schema.py` does not know
the key, so a profile that uses it does not load. Only `ipsec.not_observable` works. Until this is
done the reasons are on the coverage page only, and DNSSEC is not named in the report.

*(A YAML block stood here. It was superseded on 2026-12-15 and removed, so that only one value can be read. The block under "Change to R10" below is the request as it now reads.)*

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted, now for 0.7.1 (scope set by Nayef on 2026-12-15) (Core, 2026-12-15; plan agreed by Nayef). Not done yet. The spec
promised the block and the schema did not have it; that is Core's miss. The block above will
load as written, and the report will list its entries with the checks that were not assessed.

### Change to R10: two entries out of `not_observable` (from the inbox, 2026-12-15)
Status: answered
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

Answer to this change: Moved to 0.7.1 by Nayef (Core, 2026-12-15). The block as it now
reads is the one that will be accepted.

Changed in 0.8.0 after the Review of 2026-12-18 (Core, 2026-12-18): `NCS2-6-2` is listed by
subsection, since part of it can be seen. NCS2-6-2-2-3 is measured, and NCS2-6-2-2-1,
NCS2-6-2-3-4, NCS2-6-2-3-6 and NCS2-6-2-6 are on the coverage page as observable but not
checked. From 0.10.0 all of these but NCS2-6-2-6-1 are measured, and NCS2-5-1-8 too.
NCS2-4-4-3 and NCS2-7-2 are added. The profile has the block as it now stands; the one
above is kept as it was asked.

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

Answer: Accepted (scope set by Nayef on 2026-12-15) (Core, 2026-12-15; plan agreed by Nayef).
Done in 0.9.0. The TLS 1.2 and TLS 1.3 group names use their version-specific IANA codepoints,
and only profiles that classify a group offer it. Certificate curve names stay
`brainpoolP384r1` and `brainpoolP512r1`.

## R12: IKE transforms the probe does not name or offer
Status: done in 0.10.0, names and the wider offer
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R12" below differ, the change is right.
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

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted, now for 0.7.1 (scope set by Nayef on 2026-12-15) (Core, 2026-12-15; plan agreed by Nayef). Not done yet.

- Names: added after each number is checked against the IANA IKEv2 registry.
- Offer: the wider proposal is sent as a second attempt, only when the gateway refuses the
  first. So a gateway measured today gets the same answer, and one that refused is measured.
- A transform whose class has the role `not_accepted` raises `ipsec_transform_not_accepted`,
  naming the transform, under every profile. This one part is built for 0.7.0. See the answer
  to the change below.
- A hybrid by RFC 9370 is not offered in 0.7.0. Offering and reading it is R22, for 0.7.1.
  Your note under NCS2-2-5-2 stays right until then.

### Change to R12: the class of each new IKE name (from the inbox, 2026-12-15)
Status: answered
Asked: 2026-12-15, NCA profile
Need: the profile now lists all the names in R12, spelled as there. Their classes:
`PRF_AES128_CMAC` is accepted at basic (3-3-2) and not at advanced, because its key is 128 bits.
`AUTH_AES_CMAC_96` is not accepted: its tag is 96 bits (3-3-2-4) and it is not in 4-2-1 or 4-2-2.
Both Brainpool groups are accepted classical groups (2-4-3-1, 2-4-3-2).

Answer to this change: The names and the wider offer stay in 0.7.1, as Nayef set the scope
(Core, 2026-12-15). The classes are yours and are noted.

**The named finding is built for 0.7.0**, pulled in by Nayef on 2026-12-15. It is on
`core/0.7.0`: Nayef approved the one batch of ISM changes on 2026-12-15. What was built, which
is also in docs/profile-spec.md, section 4.3:

1. **When.** A transform the responder chose whose class has the role `not_accepted`, read from
   the table of the target's level. All four tables count: `ipsec.dh_groups`,
   `ipsec.encryption`, `ipsec.prf`, `ipsec.integrity`. No block in the profile is needed.
2. **The label.** One finding for the gateway, naming each rejected transform in that order:
   `ipsec_transform_not_accepted (<reference>): MODP_1024, ENCR_3DES`. The name is the one your
   table judged the transform under, so a key length you reject is in it:
   `ENCR_AES_GCM_16_128`.
3. **Points and band.** None of its own. The class is charged where it always was and already
   keeps the gateway out of band 2. Do not add the finding to `blocked_by_findings`; it changes
   nothing there.
4. **A rejected PRF** is now visible. The PRF has no line in either score, so until now it
   moved the band and showed nowhere.
5. **Unknown is not rejected.** A transform your tables do not list is classed with the role
   `unknown` and is not named by this finding.

Run from a scratch checkout with your files at 537a598 on top of this work
(Core, 2026-12-15): the profile loads, your offline self-test gives 43 correct, and no test of
yours changes result. At advanced, a gateway on `ECP_384` with a 128-bit AES-GCM key gives
`ipsec_transform_not_accepted: ECP_384, ENCR_AES_GCM_16_128`, band 1. Without a level the same
gateway has no finding and band 2.

For the profile, your call:

- `controls."ipsec_transform_not_accepted"`: the finding shows without a reference until you
  give it one. It takes one reference for all four transform types, and a level may replace
  it under `levels.<level>.controls`.
- `remediation.findings."ipsec_transform_not_accepted"` and a `short_findings` entry, if you
  want advice and a short label for it.

## R13: name SLH-DSA certificate signatures
Status: done in 0.10.0
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R13" below differ, the change is right.
Need: NCS-2 2-5-7 accepts SLH-DSA. The `cryptography` library names the ML-DSA signature OIDs and
not the SLH-DSA ones, so such a certificate cannot match the profile's pattern and reads as
`REVIEW`. OIDs as OpenSSL 4.1.1 lists them, each `2.16.840.1.101.3.4.3.<n>`:

| n | Name | n | Name |
|---|---|---|---|
| 20, 21 | SLH-DSA-SHA2-128s, 128f | 26, 27 | SLH-DSA-SHAKE-128s, 128f |
| 22, 23 | SLH-DSA-SHA2-192s, 192f | 28, 29 | SLH-DSA-SHAKE-192s, 192f |
| 24, 25 | SLH-DSA-SHA2-256s, 256f | 30, 31 | SLH-DSA-SHAKE-256s, 256f |

With the name in `sig_algo`, the patterns already in the profile decide the rest, by level.

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted, now for 0.7.1 (scope set by Nayef on 2026-12-15) (Core, 2026-12-15; plan agreed by Nayef). Not done yet. The
twelve OIDs go into `common.yaml` as names, after a check against the NIST registry, and the
parser uses them where the library gives no name.

### Change to R13: hybrid certificate signatures (from the inbox, 2026-12-15)
Status: answered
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

Answer to this change: Moved to 0.7.1 by Nayef (Core, 2026-12-15). Core will check each
OID against the published RFC and the IANA registry before a name goes into `common.yaml`,
and has not done that yet. Until then these signatures read `REVIEW`, as you say.

Built in 0.10.0: the engine names the 18 of RFC 10073, signatures and keys. The profile has no
pattern that accepts one yet, so they still read `REVIEW`. That part is the profile's.

## R14: what a TLS 1.3 server still accepts below TLS 1.3, and safe primes
Status: done in 0.9.0
Asked: 2026-12-15, NCA profile
Need: three gaps in how far the probe looks. No profile change is needed for any of them.

1. 4-3-2-1 asks for older versions to be disabled. The probe finds TLS 1.0 or 1.1 only when the
   server offers nothing newer. A server with TLS 1.3 and TLS 1.0 both on passes.
2. 4-3-2-2 limits the server to accepted algorithms. `--deep` lists the suites of a server only
   when it negotiates TLS 1.2 or older (`probes.py`, `enumerate_ciphers`). The TLS 1.2 suites of
   a server that prefers TLS 1.3 are never listed.
3. 2-4-2-4 asks for safe primes in FFDH. The named groups have them. For a prime the server makes
   itself, the probe has the value and reads only its size.

Answer: Built in 0.9.0 (Core, 2026-12-19).

1. The check `tls.accepted_versions`. Each version below the one the server negotiates that is not
   in `tls.approved_versions` is asked for in a connection that offers nothing newer. For this
   profile that is TLS 1.1, TLS 1.0 and SSLv3, as 4-3-1 has it, on a server that negotiates
   TLS 1.3 or TLS 1.2. An accepted one is `unapproved_tls_version_accepted` (4-3-2-1). Silence is
   "not observed". SSLv2 is asked about since 0.10.0. (Under the ISM it is a note with no points.)
2. `--deep` lists the TLS 1.2 suites of a server that negotiates TLS 1.3, judged by the TLS 1.2
   list (4-3-2-2). It offers the same 24 suites as before. Suites outside those 24, such as DHE
   with AES, are not found unless the server picks one.
3. The check `tls.dh_safe_prime`, finding `dh_prime_not_safe` (2-4-2-4), for the prime of a
   server that picks DHE on TLS 1.2. The RFC 3526 and RFC 7919 primes are recognised. Any other
   is tested up to 4096 bits, and a bigger one is "not observed". Primes are tested one at a time,
   each for no longer than the probe timeout, so a server's prime cannot hold up a scan.

Scoring, set by Nayef on 2026-12-19: 20 points for each finding, and both are named in band 2's
`blocked_by_findings`.

## R15: show an open reading beside the host it applies to
Status: answered
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R15" below differ, the change is right.
Need: an informational finding for an algorithm in a class that is neither best nor not accepted.
Nayef asked for the open points to be "reported as notes, not hard fails". For key exchange this
works through the readiness state. For certificate signatures (points 3 and 5), SSH MACs (point 6)
and IPsec tags (point 7) there is no finding, so the note is only in the method section of the
report, and the advice under `remediation.findings."NOT_QUANTUM_SAFE"` is never shown. A
finding such as `signature_note: NOT_QUANTUM_SAFE`, with no points and no effect on the band,
would be enough.

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted, now for 0.7.1 (scope set by Nayef on 2026-12-15), with one change (Core, 2026-12-15; plan agreed by Nayef). Not
done yet. The profile says which classifications give a note: `note: true` on the
classification. An algorithm in such a class that decides a result (a certificate signature,
an SSH algorithm, an IKE transform) then adds a finding named after what it is, such as
`signature_note`, with the class and the reference. No points and no effect on the band. A
class without the mark gives no note, so marking `NOT_QUANTUM_SAFE` is your choice.

### Change to R15: narrowed to IPsec tags (from the inbox, 2026-12-15)
Status: answered
Asked: 2026-12-15, NCA profile
Need: CA signatures and SSH MACs are now findings (R20), so R15 is left with one case. For the SSH
lists the open reading works through the readiness state. For IPsec tags with 96 bits there is
nothing beside the host, so the note is only in the method section of the report. A finding with
no points and no effect on the band would be enough, and the block in R20 could carry it:
`"ipsec.encryption": {"OPEN_READING": ["ipsec_tag_open_reading"]}`.

Answer to this change: Covered by R20, so it comes with 0.7.0 (Core, 2026-12-15). R20
takes every classification table the engine has, `ipsec.encryption` included, so
`"ipsec.encryption": {"OPEN_READING": ["ipsec_tag_open_reading"]}` gives the finding beside
the host with no points and no band change. The `note: true` idea from the first answer to
R15 is dropped: one way to do this is enough.

## R16: golden file for nca_ncs2
Status: answered
Asked: 2026-12-15, NCA profile
**Superseded in part on 2026-12-15.** This is the request as first asked. Where it and "Change to R16" below differ, the change is right.
Need: Core writes the golden file for this profile. Please wait for R2, and for Nayef's word that
the profile is final. Cases worth having, with the band each one gives today: X25519MLKEM768 with
a P-256 certificate (4), SecP384r1MLKEM1024 (5), P-384 on TLS 1.2 (2), X25519 where P-384 or a
hybrid is also accepted (1), P-384 where a hybrid is also accepted (3), ML-KEM-512 (1).

Answer to the request as first asked (the answer to the change below holds where the two differ): Accepted (Core, 2026-12-15; plan agreed by Nayef). After the 0.7.0 work, Core builds
`tests/golden/nca_ncs2.json` from a scratch checkout with your profile as it is. Nayef's call:
the cases in your list that the 44 observations lack are added to both profiles' golden files.
Anything the profile needs changed comes back to you through Nayef as a note.

### Change to R16: wait for R20, and one more case (from the inbox, 2026-12-15)
Status: answered
Asked: 2026-12-15, NCA profile
Need: please wait for R20 as well as for Nayef's word that the profile is final. One more case for
the golden file: an SSH server with P-384, AES-GCM and HMAC-SHA2 (band 2).

Answer to this change: Moved to 0.7.1 by Nayef (Core, 2026-12-15). Core waits for R20
and for Nayef's word that the profile is final. The SSH case (P-384, AES-GCM, HMAC-SHA2,
band 2) is added to the list.

## R17: report the groups a server accepts, not only the one it picks (4-3-2-2)
Status: done in 0.9.0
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

Answer: Accepted for 0.7.1 (Core, 2026-12-15). The check `tls.accepted_groups`
and the finding `unapproved_group_accepted`, from the groups the probe already asks for one
by one on TLS 1.3. It moves no band unless a profile names it under `blocked_by_findings`,
which is Nayef's decision for each profile. On TLS 1.2, where the groups are not asked for
one by one, it is "not observed". Under the ISM this would be a result change, so Nayef sees
it first.

### Change to R17: accepted groups that fall short of NCS2-2-5-2 or the level (from the inbox, 2026-12-15)
Status: done in 0.9.0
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

Answer to this change: Accepted for 0.7.1, built with R17 (Core, 2026-12-15).

- `tls.accepted_groups` becomes one more table that `class_findings` can name. It is judged on
  the groups the probe found the server accepts on TLS 1.3, other than the one it picks.
- The finding is raised only where the group the server picks is of a better class than the
  accepted one, by the order of your `classifications` list.
- It is a key of its own, so it moves no band unless a profile names it under
  `blocked_by_findings`. That is Nayef's decision.
- On TLS 1.2 it is "not observed", as in R17.
- The ISM has no `class_findings` block, so this part changes no ISM result.

### Built in 0.9.0
R17 and its change, as answered above, with what Nayef decided on 2026-12-20:

1. Under NCS-2 `unapproved_group_accepted` has 10 points and
   `nonconforming_post_quantum_group_accepted` has 5, once per host. No band rule names them.
2. Under the ISM `unapproved_group_accepted` is a finding with no points (ISM-0471, and the
   controls of the level at S and TS). The ISM has no finding for the change.
3. A server below TLS 1.3 says "not observed" under both profiles. So does a TLS 1.3 server for a
   group whose probe got no answer, or none that could be read, where accepting the group would be
   a finding.
4. All group probes of one host together take at most two probe timeouts, 20 seconds at the
   default. A group not answered by then is "not observed".

No hello and no number of connections changed.

### Review fix in 0.9.0 (2026-12-20)
This replaces "raised only where the group the server picks is of a better class" above.
NCS2-4-3-2-2 limits the server to accepted algorithms, so an accepted NOT_PAIRED or BELOW_LEVEL
group is a finding whatever the pick is, for example X25519MLKEM768 beside P-384. The key is now
`nonconforming_post_quantum_group_accepted`, still 5 points once per host and no band. It cites
NCS2-2-5-4-2 at advanced only. `unapproved_group_accepted` cites NCS2-4-3-2-2, and each group it
lists carries its own section. No ISM result changes.

### Changed in 0.10.0
`unapproved_group_accepted` has 35 points under both profiles, as `unapproved_cipher_accepted` has
(Nayef, 2026-12-21). Still once per host, and still no band rule names it.

## R18: the HPKE algorithms in an ECH config (3-7-2-1)
Status: answered
Asked: 2026-12-15, NCA profile. For 0.7.1 or later.
Need: 3-7-2-1 accepts HPKE only with an accepted KEM, KDF and AEAD. A site that offers Encrypted
Client Hello (RFC 9849) publishes them: the ECH config names the HPKE KEM, KDF and AEAD. It is in
the `ech` parameter of the DNS HTTPS or SVCB record, and in the `retry_configs` a TLS server sends.
The DNS record alone is enough, and needs one more lookup.

The usual KEM is DHKEM(X25519, HKDF-SHA256), 0x0020 in the IANA HPKE registry (read on
2026-12-15), and X25519 is not in 2-4-3. The profile would add one table each for the KEM, the KDF
and the AEAD. A site without an ECH config is "not observed".

Answer: Accepted for 0.7.1 (Core, 2026-12-15; scope set by Nayef). It needs a DNS lookup
for the HTTPS or SVCB record and a reader for the ECH config, and a public test host in
`selftest.yaml`, which Nayef adds. Core will check the RFC and the IANA HPKE registry when it
is built. A site with no ECH config is "not observed".

## R19: the signature hashes an IKE gateway allows (4-1-1)
Status: done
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

Answer: Accepted for 0.7.1 (Core, 2026-12-15). The probe will send its own
`SIGNATURE_HASH_ALGORITHMS` notify and read the one that comes back. The finding will say
"allowed", since the notify shows what the gateway allows and not what it uses. No answer is
"not observed".

Built in 0.10.0 as the check `ipsec.signature_hashes`, with no points and no band change. At
advanced only SHA-512 is accepted, as for the IKE PRF.

## R20: a classification can raise a finding
Status: done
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

Answer: Built, with `class_findings` under the name you gave it (Core, 2026-12-15). It is on
`core/0.7.0` together with R6: Nayef approved the one batch of ISM changes for 0.7.0 on
2026-12-15. R20 itself changes no ISM result. What was built, which is
also in docs/profile-spec.md, section 4.2:

1. **The block.** `class_findings`: table, then class, then a list of finding keys. A table
   or a class the profile does not have stops the load. So does a finding key no reader
   could ever see, such as one for a class the table never uses at any level.
2. **Tables.** Every classification table the engine has: `key_exchange_groups`,
   `ssh.key_exchange`, `ipsec.dh_groups`, `signature_patterns`, `public_key_algorithms`
   (with R6), `ssh.host_keys`, `ssh.ciphers`, `ssh.macs`, `ipsec.encryption`, `ipsec.prf`,
   `ipsec.integrity`. `tls.signature_schemes` arrives with R8 in 0.7.1.
3. **Where a class is seen.**
   - A key exchange table: the group in use on TLS and IKE, and on SSH the method taken as
     the key exchange.
   - `signature_patterns`: the signature of every certificate received.
   - `public_key_algorithms`: the leaf key, when the check `certificate.key_type` is on.
   - SSH host keys, ciphers and MACs: every algorithm the server offers.
   - IKE transforms: the one the responder chose.
   The class is read from the table of the target's level.
4. **The label.** Each finding once per host, with its reference and what raised it:
   `ssh_separate_mac_offered (<reference>): hmac-sha2-256, hmac-sha2-512`. For a certificate
   it names the algorithm and the subject.
5. **Points.** The class weights are charged as today. A finding gets points of its own only
   if the scoring file lists it, once per host. The place is a map,
   `confidentiality.class_findings` or `authentication.class_findings`, and not a bare key:
   `confidentiality: {class_findings: {"ssh_separate_mac_offered": 5}}`. A weight for a
   finding no class raises stops the load.
6. **Bands and preference.** Unchanged. A class finding moves a band only if the profile
   names it under `blocked_by_findings`. No class gets a role from this, so the order of
   preference between groups stays as the classes give it.
7. **Advice.** `remediation.findings.<key>` as for any finding, effort included. An action
   with the same text as the readiness action is shown once.
8. **`pqc verify`** charges a class finding's own weight where it can see the algorithm.
9. **The ISM** has no `class_findings` block, so none of its results change. Its golden file
   is checked after every commit.
10. Your five tests marked as expected failures are run from a scratch checkout once this is
    built. Core tells you which pass, so you can take the mark off.

The `finding:` key on a readiness state, from R5, stays for what the ISM uses it for. Use
`class_findings` and not that key for the rules above.

## R21: SSH certificate names of security keys read REVIEW
Status: done in 0.10.0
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

Answer: Accepted for 0.7.1, as you suggest (Core, 2026-12-15): when the stripped
name matches nothing, it is tried again with `@openssh.com` added. Checked: under `asd_ism`
both `sk-` names read `REVIEW` today, and they still will, because that profile lists
neither. Whether the ISM should list them is Nayef's call and would be an ISM result change.

## R22: IKE hybrids by additional key exchange (RFC 9370)
Status: done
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

Answer: Accepted for 0.7.1 (Core, 2026-12-15; Nayef set the release on 2026-12-15).

- The probe will offer ADDKE1 with ML-KEM-1024, ML-KEM-768 and NONE, and read the chosen
  additional key exchanges from the SA payload of the IKE_SA_INIT response.
- Before it is built, Core checks how a gateway that does not know Transform Types 6 to 12
  answers, as you ask. If it refuses the proposal, a second proposal without them is sent, so
  a gateway measured today is still measured.
- The pair is judged as you describe: Transform Type 4 and each chosen ADDKE against
  `ipsec.dh_groups` at the target's level. The names are reported as `ADDKE1:ML_KEM_768`.
- The check is `ipsec.additional_key_exchange`. A profile that leaves it out gets today's
  result.
- Under the ISM this can change a result for a gateway that runs such a hybrid, so Nayef sees
  that diff first.
- Until then a gateway with an RFC 9370 hybrid reads as its classical group alone. Your note
  under NCS2-2-5-2 stays right for 0.7.0.

Built in 0.10.0. The request without a hybrid still goes first, so a gateway that does not know the
new types is measured as before. The pairs are rules in `ipsec.hybrids`, not derived from
`ipsec.dh_groups`; a test holds the two together. A live gateway, vpn.strongswan.org, takes P-384 with
ML-KEM-1024.
