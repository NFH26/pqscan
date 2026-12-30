# Profile contract

Status: **version 1, approved by Nayef on 2026-12-14.** Each part says which build step (E1 to
E12, N1 to N3) makes it true. Until that step is merged, the part describes the target, not
the code.

A profile is one published crypto standard, written as data. This page is the contract
between the engine (Core) and whoever writes a profile. If a profile follows it, the engine
needs no code change to run it.

Two profiles are in view: `asd_ism` (Australian ISM, shipped) and `nca_ncs2` (Saudi NCA
NCS-2:2026, being written). Examples below use the ISM because it exists. Nothing here is
specific to either.

## 1. What the engine promises

1. **No value from a standard lives in Python.** Algorithm names, sizes, dates, weights,
   labels and reference numbers come from the profile. Code holds only generic checks.
2. **Missing data never shows as a pass.**
   - A name the profile does not list gets the profile's `unknown` classification.
   - A check that is on but could not be observed is reported as "not observed".
   - A check that is off is listed as "not assessed under this profile".
   - A check the profile marks as no part of its standard is shown in no report, and named
     on the coverage page.
   - A key the engine does not read stops the load. A profile cannot claim a check that
     never runs.
3. **A profile never changes another profile's results.** Wire facts are shared; positions
   are not.

## 2. Files

A profile named `<name>` is these files in `pqc_scan/rules/`:

| File | Required | Named by | Holds |
|---|---|---|---|
| `<name>.yaml` | yes | the name itself | classifications, checks, references, advice, report text |
| scoring file | yes | `profile.files.scoring` | weights and the readiness band |
| reference list | yes | `profile.references.file` | every valid reference number, one per line |
| self-test cases | no | `profile.files.selftest` | live cases with this profile's expected answers |

Plus one page in `docs/`, named by `profile.files.coverage`: what is measured, what is not,
and why.

By convention new profiles use `<name>.scoring.yaml` and `<name>.selftest.yaml`. The ISM
keeps its current file names (`scoring.yaml`, `ism_controls.txt`, `selftest.yaml`).

Shared files, owned by Core, that no profile repeats:

| File | Holds |
|---|---|
| `common.yaml` (new, E1) | TLS group codepoints, group spellings, the default client offer, the names that mark a group as post-quantum, the fallback profile |
| `port_map.yaml` | port to protocol |
| `selftest.yaml` | the only hosts a self-test may contact, apart from the servers it starts itself |

**Name rule (E10).** `<name>` matches `^[a-z][a-z0-9_]{1,31}$` and equals `profile.name`. The
engine lists `rules/` and accepts only a name it finds there. It never builds a path from
user input or from a cache file.

**Needs a codepoint or a host that is not in a shared file?** Ask in
`docs/requests/<name>.md` (section 9). Core adds it.

## 3. Writing rules

- **Quote every string.** Names, labels, references, dates, versions, `"on"` and `"off"`,
  and every mapping key that is a name. Numbers and `true`/`false` stay bare.
- **The loader checks every type.** A bare `null`, `no`, `on`, `1.2` or `2.0` where a name
  belongs stops the load with the path of the bad value. (A bare `null` once switched off
  the no-encryption check without any error.)
- **Unknown keys stop the load.** So does a check id the engine does not know.
- **Every position cites its source.** A classification, check or weight that comes from the
  standard carries the reference in a comment or in `controls`.
- **Mark doubt.** Put `verify:` in the comment of any entry that is a reading of unclear
  text. `pqc selftest --offline` counts them so they are not forgotten.
- **Honest provenance.** `last_reviewed` is the day a person checked the file against the
  source. No made-up dates or versions.
- **Wording.** Say "meets the items this tool can observe", never "compliant".

## 4. The profile file

| Block | Required | Purpose |
|---|---|---|
| `profile` | yes | identity, source, levels, companion files |
| `classifications` | yes | the names this standard sorts algorithms into |
| `pq_readiness` | yes | the post-quantum states a key exchange can be in |
| `key_exchange_groups` | yes | TLS groups by classification |
| `public_key_algorithms` | yes | certificate key types by classification |
| `signature_patterns` | yes | ordered patterns for certificate signatures |
| `hashes` | yes | hash functions by classification |
| `checks` | yes | which checks run |
| `controls` | yes | the reference behind each finding |
| `remediation` | yes | what to do about each finding |
| `text` | yes | report wording that belongs to the standard |
| `key_sizes` | if `certificate.key_size` is on | minimum and preferred key sizes |
| `certificates` | if `certificate.validity` is on | lifetime limits by certificate role |
| `certificate_hash_strength` | if `certificate.hash_strength` is on | hashes strong enough for each signing key |
| `certificate_key_strength` | if `certificate.issuer_strength` is on | key strengths in bits: `curves` by name, `sizes` by key type and size |
| `tls`, `ssh`, `ipsec`, `domain` | if any check of that protocol is on | protocol tables and parameters |
| `levels` | no | changes that apply at one assurance level |
| `not_observable` | no | requirements a scan cannot see, and why |

### 4.1 `profile`

| Key | Required | Meaning |
|---|---|---|
| `spec` | yes | version of this contract the file follows. `"1"` |
| `name` | yes | equals the file name |
| `title` | yes | short name for reports, for example `"ASD ISM"` |
| `rules_version` | yes | version of this rule file |
| `source_document`, `source_url` | yes | what was read, and where |
| `source_published` | no | when the source was published, as the source states it |
| `last_reviewed` | yes | `"YYYY-MM-DD"` |
| `levels` | yes | every assurance level a target may have, for example `["NC", "OS", "P", "S", "TS"]` or `["basic", "advanced"]` |
| `default_level` | yes | the level used when a target names none |
| `files` | yes | `scoring`, and optionally `selftest` and `coverage` |
| `references` | yes | `file`, the reference list, and `pattern`, a regular expression matching one whole reference, for example `"ISM-\\d{4}"`. Optional: `catalog`, how the list is named to a reader ("ASD's catalog"), and `provisional`, references the standard has published that the list does not have yet (section 4.6) |
| `milestones` | no | named dates, `"YYYY-MM-DD"`. A certificate still valid after one is charged the weight the scoring file gives that name; only the latest one it outlives counts. Leave the block out when the standard sets no dates; then nothing is charged for an expiry date. The engine has no default dates (E7) |
| `aliases` | no | short names `--profile` accepts (E9) |
| `tld_hints` | no | top-level domains that suggest this profile (E9, section 8) |

A reference pattern must be specific. A bare section number such as `\d-\d+` also matches
`sha2-256`, so write references with a prefix the pattern can anchor on.

### 4.2 `classifications` and `pq_readiness` (E6)

The names are data. Each profile declares its own, and the ISM keeps its names.

```yaml
classifications:              # best first; this order is the severity order
  - name: "APPROVED"
  - name: "TRANSITIONAL"
  - name: "REVIEW"
    role: "unknown"           # what an unlisted name gets
  - name: "NOT_APPROVED_AFTER_2030"
  - name: "NOT_APPROVED"
    role: "not_accepted"      # a breach today

pq_readiness:                 # best first
  - name: "pure_pq_approved"
    post_quantum: true
    from: ["APPROVED"]
    label: "Post-quantum"                       # HTML report
    short: "PQ"                                 # terminal
    tone: "good"                                # good | warning | critical
    tile: "Post-quantum today"                  # summary tile in the HTML report
    note: "negotiating a pure approved group"   # the line under that tile
  - name: "classical_only"
    post_quantum: false
    from: ["NOT_APPROVED_AFTER_2030", "NOT_APPROVED", "REVIEW"]
    ...
```

- The engine uses the **order** and the **roles**, never the spelling. A test renames every
  ISM name and checks that nothing but the names changes.
- Classifications: exactly one has `role: "unknown"`. The last one has `role: "not_accepted"`;
  others may too. The first one has no role. Names are shown as written; they have no label.
- Readiness: exactly one state has `post_quantum: false`. Every classification is in exactly
  one state's `from` list. `unknown` and `not_applicable` are reserved for the engine.
- A key exchange gets the state whose `from` list holds its classification. Where a table's
  classifications do not line up with post-quantum (ISM IPsec, where a preferred classical
  group sits above the others), the protocol block names the state by group:
  `ipsec.pq_readiness: {"ML_KEM_1024": "pure_pq_approved", ...}`. A group not named there
  gets the `post_quantum: false` state. So does a group whose classification at the
  target's level has the role `not_accepted`, whatever the map says of its name.
- A state may raise a finding of its own: `finding: "<key>"`. Every endpoint in the state
  lists it, with the reference `controls` gives that key. It adds no points and does not
  move the band: the state's classification is the score. It is for a choice that is good
  enough to keep its band and still needs saying. To make it a note with a token weight,
  the scoring file lists the key under `confidentiality.informational` (section 5).
  `finding_only_for: ["<name>", ...]` limits the finding to some algorithms of the state,
  under the names each protocol uses, in any letter case. It is then raised only when every
  algorithm that put the endpoint in the state is on the list: the negotiated group for
  TLS and IKE, every method of the best class on offer for SSH.
- **A classification may raise findings: `class_findings`.** A top-level block: table, then
  classification, then a list of finding keys.

  ```yaml
  class_findings:
    "ssh.macs":
      "SEPARATE_MAC": ["ssh_separate_mac_offered"]
    "signature_patterns":
      "NOT_PSS": ["ca_signature_not_pss", "ca_signature_not_post_quantum"]
  ```

  - Tables: `key_exchange_groups`, `tls.accepted_groups`, `tls.signature_schemes`,
    `signature_patterns`, `public_key_algorithms`,
    `ssh.key_exchange`, `ssh.host_keys`, `ssh.ciphers`, `ssh.macs`, `ipsec.dh_groups`,
    `ipsec.encryption`, `ipsec.prf`, `ipsec.integrity`. Any other name stops the load. So
    does a class the profile does not declare, and a class the table uses at no level.
  - Where a class is seen. A key exchange: the one in use, which is the negotiated group on
    TLS, the chosen group on IKE, and on SSH the method taken as the key exchange. A
    certificate signature: every certificate received. The key type: the leaf, when the
    check `certificate.key_type` is on. SSH host keys, ciphers and MACs: every algorithm on
    offer. An IKE transform: the one the responder chose. A TLS signature scheme: the one a TLS
    1.2 server signed the handshake with, when the check `tls.signature_scheme` is on. The class is read at the target's
    level. The block itself is not replaced by a level.
  - `tls.accepted_groups` is not a table of its own: it is the groups a TLS 1.3 server accepts
    beside the one it picks, by the classes of `key_exchange_groups`. A group raises its finding
    whatever the class of the group the server picks, and only with the check
    `tls.accepted_groups` on. Where the group the server picks was not read, none is raised.
  - Each finding is listed once per endpoint, with its reference and what raised it:
    `ssh_separate_mac_offered (<reference>): hmac-sha2-256, hmac-sha2-512`.
  - The class is charged where it always was. A finding has points of its own only where the
    scoring file lists it under `confidentiality.class_findings` or
    `authentication.class_findings`, once per endpoint. A weight for a finding no entry
    raises stops the load.
  - It moves no band and no order of preference. A profile moves a band with it by naming
    the finding under `blocked_by_findings`.
  - A class finding can be a **note**: something the standard accepts today and that is
    still worth saying. List its key under the top-level `class_finding_notes`.

    ```yaml
    class_findings:
      "ipsec.integrity":
        "NOT_APPROVED_AFTER_2030": ["ipsec_integrity_not_approved_after_2030"]
    class_finding_notes:
      - "ipsec_integrity_not_approved_after_2030"
    ```

    The finding is then marked beside its reference:
    `<key> (<reference>, informational): <what raised it>`. A note has no points and moves
    no band, and it is listed after an endpoint's other findings. The load stops when a note has a weight under either `class_findings` in the
    scoring file, when `disqualifiers` or a `blocked_by_findings` list names it, and when no
    `class_findings` entry raises it.
  - Advice comes from `remediation.findings.<key>`. Advice with the same text as the
    readiness state's advice is shown once.
  - The `finding:` key on a readiness state (above) is for the endpoint's key exchange state
    as a whole. `class_findings` is by table and class, takes several findings, and reaches
    signatures, keys, ciphers and MACs.
- Two orders come from the list. **Severity** is the list order: how bad a choice is.
  **Preference** is which of two algorithms a server should rather pick: the same, except an
  unknown algorithm ranks below every one the profile places and above a rejected one.
- A table may only use declared names, and every name needs its weights (section 5). A name
  that is used but not declared stops the load.
- These names appear as they are written in JSON, CSV, SARIF and explanations.

### 4.3 Algorithm tables

Every table has the same shape: classification name, then a list of algorithm names.
An algorithm appears in one list only. An empty list is written `[]`.

| Table | Names are | Notes |
|---|---|---|
| `certificates.<role>.allowed_curves`, `key_sizes.<algorithm>.preferred_curve` | curve names | any spelling in `common.yaml`'s `group_aliases` (`p-521`, `secp521r1`, `P-521`). A certificate's curve and the list are both brought to the one name `group_aliases` gives before they are compared. A curve with no alias is compared as written |
| `key_exchange_groups` | TLS group names from `common.yaml` | the capability probe tries only the groups listed here, in `common.yaml` order. The default handshake always offers what a real client offers, whatever the profile (E1). Two names stand for a key exchange that has no group. `rsa_kx` is RSA key transport below TLS 1.3, read from the cipher suite. `dhe-<bits>` is a finite-field DH prime the server made itself, measured from the handshake, and a profile does not list it: below `key_sizes.DH.minimum_bits` it gets the worst `not_accepted` classification, otherwise the classification of the largest `ffdhe` group listed here that is no bigger, and with no such group the `unknown` classification |
| `public_key_algorithms` | key type, mapped to one classification | the engine reports `RSA`, `ECDSA`, `Ed25519`, `Ed448`, `DH`, `DSA`, and ML-DSA by parameter set: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. Names match in any letter case. A parameter set the profile does not list falls back to its family name (`ML-DSA-99` to `ML-DSA`), and with no family entry it gets the `unknown` classification. So a profile that accepts one parameter set lists that set and gives the bare family name a non-passing classification. OpenSSL's names for the same keys (`rsaEncryption`, `rsassaPss`, `id-ecPublicKey`, `dsaEncryption`) are brought to the names above by `common.yaml`'s `key_type_aliases` before this table and `key_sizes` are read, so a profile lists `RSA` once A hybrid (composite) key the table does not list is classified by `signature_patterns` under its name, such as `MLDSA87-ECDSA-P384-SHA512` (0.10.0) |
| `signature_patterns` | ordered list of `pattern` and `classification` | first match wins, so `ml-dsa` goes before `dsa` |
| `hashes` | hash names | |
| `tls.signature_schemes` | TLS 1.2 signature schemes by IANA name | read by the check `tls.signature_scheme`. An `ecdsa_` scheme takes the worse of its class here and the class of its hash in `hashes`; one the table does not list takes the hash's class |
| `tls.new_client_groups` | optional: post-quantum groups the advice asks for and today's browsers do not offer | where a server supports one and gives an ordinary client a classical group, it is asked once more with this group offered last. If it picks it, and the classical group is accepted too, the state, the band and the advice follow the hybrid, with the note `key_exchange_waits_for_clients`. The negotiated group and the score stay those of today's clients. Each must be a post-quantum group in `common.yaml` that is not in `default_client_groups` |
| `tls.symmetric` | substrings of a cipher suite name | a suite in the first classification is clean; any other gives the finding `symmetric_<classification in lower case>` |
| `tls.cipher_suites` | TLS version, then a list of IANA cipher suite names | not a classification table: the suites the standard accepts by name on that version (`"TLSv1.2"`, `"TLSv1.3"`). Read by the check `tls.cipher_suites`. A negotiated suite is brought to its IANA name through `tls_suite_names` in `common.yaml`, so the list never holds OpenSSL names, and a name that is not a known IANA name stops the load. A suite that is not on the list for its version gives `cipher_suite_not_accepted: <IANA name>`, with the weight `confidentiality.protocol.cipher_suite_not_accepted`. A version with no list has no accepted suite. A name with no known IANA form is on no list. With `--deep`, a suite the server accepts that is not on the list counts under `unapproved_cipher_accepted`. A level replaces the whole `cipher_suites` map, so it lists every version it accepts. To keep such an endpoint out of a band, the scoring file names `cipher_suite_not_accepted` under `blocked_by_findings` |
| `ssh.key_exchange`, `ssh.host_keys`, `ssh.ciphers`, `ssh.macs` | names as sent in KEXINIT | `ssh.ignore` lists signalling entries. `ssh.not_measured` is a map from a key exchange method to the reason the scan cannot tell how strong it is, such as a DH modulus the server picks when the exchange runs. The method keeps its classification. An endpoint that offers it also lists `ssh_key_exchange_strength (<reference>) (not observed: <method>, <reason>)`, with no points. Unknown is neither good nor bad, so the note never moves a band. Where a measured method of the best class is on offer, that method is taken as the key exchange and the score and band come from it. Where every method of the best class is unmeasured, the key exchange is not measured: no confidentiality score, readiness `unknown` and no band, as for any endpoint that could not be read; the host keys stay scored. A method the profile rejects is not listed this way |
| `ipsec.encryption`, `ipsec.prf`, `ipsec.integrity`, `ipsec.dh_groups` | IKEv2 transform names | an encryption transform may be listed with its key length, `ENCR_AES_GCM_16_256`. The engine looks up the name with the length the responder chose first, and the bare name second, so a table may list both. A transform the responder chose whose class has the role `not_accepted` is named in one finding for the gateway, `ipsec_transform_not_accepted (<reference>): <names>`, by the name the table judged it under (with the key length where the table lists it that way). It adds no points and moves no band: the class is charged where it always was and already keeps the gateway out of the "sound" band. It is the only place a rejected PRF shows, since the PRF has no line in either score. A transform the tables do not list is unknown and is not named |
| `ipsec.hybrids` | a list of rules: `kems`, `classification`, and `groups` where the rule holds for some groups only | not a classification table. The first rule that has both halves classes the pair, named `ECP_384+ML_KEM_768`. A pair no rule has is unknown |
| `ipsec.signature_hashes` | names of the IANA registry "IKEv2 Hash Algorithms", such as `SHA2-256` | read by the check of the same name. `Identity` names no hash and is never judged, so it is not listed |

### 4.4 `levels` (E5)

A level is a named set of replacements. The rules for a target are the base profile with that
level's tables put in place of the base ones.

```yaml
levels:
  "TS":
    certificates:
      "leaf": {allowed_curves: ["secp384r1", "p-521"]}
    key_sizes:
      "RSA": {minimum_bits: 3072, preferred_bits: 3072}
    controls:
      "key_size_below_minimum": "ISM-1759, ISM-1765"
```

- A level replaces **whole tables**, never single entries. The unit is a top-level block,
  or one key down inside `tls`, `ssh`, `ipsec`, `certificates`, `key_sizes` and `domain`. So
  `key_sizes: {"RSA": {...}}` in a level replaces the RSA entry and keeps the others, and
  `domain: {dnssec: {...}}` replaces the whole `dnssec` block, so a level writes `required`
  again beside its lists.
- **A level may replace single `controls` entries.** `controls` in a level lists only the
  findings whose reference is different at that level. Each entry replaces the base
  reference for that one finding; every other finding keeps its base reference. This is
  for a limit that one control sets at the base level and another control sets higher up,
  where the finding is the same: under the ISM, `key_size_below_minimum` cites ISM-0476 and
  ISM-0472 at the base level and ISM-1765 and ISM-1759 at S and TS.
- `controls` is the only block a level may touch that is not a table of algorithms. A level
  cannot switch a check on or off, and cannot change `remediation`, `text` or the scoring
  file.
- **Levels do not inherit from each other.** Some standards let a lower level use the higher
  level's items too (NCS-2 1-2: a basic target may use basic or advanced components). The
  engine does not work that out. The lower level's table must list both sets itself.
- **Key exchange follows the level** on TLS, SSH and IKE, from the probe to the band: a
  level may replace `key_exchange_groups`, `ssh.key_exchange` and `ipsec.dh_groups`. The TLS
  capability probe tries the groups of the target's level, each SSH method and IKE group is
  classified by the level's table, and the score, the readiness state and the band follow.
- A level with nothing to change is left out. It still has to be in `profile.levels`.
- A target's level comes from the host file (`classification` column, or `level`), then
  `--level`, then `profile.default_level`. A level the profile does not list is an error.
- In JSON the level stays in `target.classification`, so ISM output does not change.
- One certificate can serve endpoints at different levels. The certificate inventory lists it
  once, classified by the base tables. Scores and findings always use the target's level.

### 4.5 `checks` (E11)

```yaml
checks:
  "tls.version": "on"
  "domain.spf": "off"
  "tls.cipher_suites": "not_in_standard"
```

A check has one of three states:

| State | Meaning | In reports | On the coverage page |
|---|---|---|---|
| `"on"` | the check runs. Its parameters and its weight must exist, or the load stops | its findings | the references it cites |
| `"off"` | the standard has this rule and the profile does not assess it | listed under "Not assessed under this profile" | as the author sees fit |
| `"not_in_standard"` | the standard has no such rule, so there is nothing to assess | not shown anywhere | named once, with the reason. The offline check fails if the page does not name it |

- A check left out of `checks` is `"off"`. A check the engine gains later therefore shows as
  not assessed under every profile until its author says which of the three it is. Nothing
  disappears from a report by default.
- "Not assessed" is for a requirement the standard has that nobody looked at, and for a
  check that could not be carried out. "Not part of this standard" is never mixed into it:
  a reader of a report must be able to take every "not assessed" line as a gap.
- A check that is `"off"` or `"not_in_standard"` raises no finding and costs no points.
- A check id the engine does not have stops the load, so a check that arrives in a later
  step (N1 to N3 below) can be switched on only once that step is merged.

A domain check that is off sends no lookup at all. A family named by
`tls.required_cipher_family` or `ipsec.required_encryption_family` must be one that
`common.yaml` defines under `cipher_families`.

| Check | Findings | Parameters | Step |
|---|---|---|---|
| `tls.version` | `tls_version_not_approved` | `tls.approved_versions` | exists |
| `tls.cipher_family` | `cipher_not_aes_gcm` | `tls.required_cipher_family` | exists, wired to the profile in E11 |
| `tls.cipher_suites` | `cipher_suite_not_accepted` | `tls.cipher_suites`: TLS version, then the exact IANA suite names | exists (0.7.0) |
| `tls.encrypt_then_mac` | `cbc_without_encrypt_then_mac`; `accepted_cbc_without_encrypt_then_mac: <suites>`; `encrypt_then_mac (...) (not observed: ...)` when the server gave no answer | none. Weights `confidentiality.protocol.cbc_without_encrypt_then_mac` and `confidentiality.protocol.accepted_cbc_without_encrypt_then_mac` | exists (0.7.0). Asked only of a server that chose a CBC suite below TLS 1.3 that the profile's list holds (any CBC suite where `tls.cipher_suites` is off), in one more connection: a TLS 1.2 hello with that one suite and the RFC 7366 extension. The handshake is not finished. With `--deep` (0.9.0), each other CBC suite the server accepts and the target's level lists is asked the same. No answer costs nothing and moves no band |
| `tls.symmetric` | `symmetric_<classification>`, `no_encryption` | `tls.symmetric` | exists |
| `tls.forward_secrecy` | `no_forward_secrecy`, `static_rsa_key_transport_accepted` | none | exists |
| `tls.accepted_suites` | `unapproved_cipher_accepted`; `accepted_cipher_not_aes_gcm: <suites>` where `tls.cipher_family` is on too, for a suite outside the required family that the server does not pick | `tls.symmetric` or `tls.cipher_suites`. With `tls.cipher_family`, weight `confidentiality.protocol.accepted_cipher_not_aes_gcm` | exists (`--deep`). Judged by the TLS 1.2 list on a server that negotiates TLS 1.3 (0.9.0). An accepted DHE suite is `unapproved_cipher_accepted` when the server's modulus, read in one more connection, is below the level's `key_sizes.DH` minimum, and its reference then adds `controls` `unapproved_cipher_accepted.dhe_modulus` where the profile (or the level) gives one; `accepted_suites (...) (not observed: the DH modulus ...)` when it was not read. Not asked where the server picks DHE, or where the profile's list leaves out every DHE suite it accepts |
| `tls.accepted_versions` | `unapproved_tls_version_accepted: <versions>`; `accepted_versions (...) (not observed: ...)` for a version whose probe got no answer | `tls.approved_versions`. Optional weight `confidentiality.protocol.unapproved_tls_version_accepted` | exists (0.9.0, R14). Each version below the negotiated one that is not approved, down to SSLv2 (0.10.0), is asked for in one connection that offers nothing newer. Without the weight it is a note: marked informational, no points, and no band rule may name it |
| `tls.dh_safe_prime` | `dh_prime_not_safe`; `dh_generator_not_accepted` for a generator that is 0, 1 or p - 1; `dh_prime (...) (not observed: ...)` for a prime that was not read, is too big to test, or whose test did not end within the probe timeout | none. Weights `confidentiality.protocol.dh_prime_not_safe` and `confidentiality.protocol.dh_generator_not_accepted` | exists (0.9.0, R14). The prime the DHE probe already reads and, with `--deep` (0.10.0), that of a DHE suite the server only accepts. `common.yaml` `safe_primes` holds the digests of the RFC 3526 and RFC 7919 primes; any other is tested up to 4096 bits |
| `tls.accepted_groups` | `unapproved_group_accepted: <groups>`, for a group whose class has the role `not_accepted`, each with its own reference where `controls` gives one (section 4.6); the findings of `class_findings.tls.accepted_groups`; `accepted_groups (...) (not observed: ...)` for a group whose probe got no answer, where accepting it would be a finding, and for a server below TLS 1.3 without `--deep` | `key_exchange_groups`. Optional weight `confidentiality.protocol.unapproved_group_accepted` | exists (0.9.0, R17). Read from the group probes of TLS 1.3, so it costs no connection there. With `--deep` (0.10.0), each curve is also asked for on TLS 1.2, one connection each, inside the time limit of the suite offers. The group the server picks is not named here. Without the weight the finding has no points; both profiles here give it the points of an unapproved suite (0.10.0) |
| `tls.capability` | `capability_exceeds_default_negotiation` | none | exists |
| `certificate.key_size` | `key_size_below_minimum`, `key_size_below_preferred`, `curve_below_preferred` | `key_sizes`, with `by_role` for a role's own minimum | exists; by role since 0.7.0 |
| `certificate.curves` | `classification_curve_violation` | `certificates.<role>.allowed_curves` | exists; every role since 0.7.0 |
| `certificate.milestones` | charged in the score only | `profile.milestones` | exists, optional in E7 |
| `certificate.key_type` | `certificate_key_not_accepted: <type>`; `<role>_key_type_not_accepted` | `public_key_algorithms`; `certificates.<role>.not_accepted_key_types` | exists (0.7.0). The leaf key is classified by `public_key_algorithms` at the target's level. A class with the role `not_accepted` is named. The key counts in the authentication score on the scale of `signature_algorithm`, as the weaker of the chain's signatures and the leaf key, so a key no worse than the signatures adds nothing |
| `certificate.validity` | `certificate_validity_too_long` | `certificates.<role>.max_days`. Weight `authentication.certificate_validity_too_long` | exists (0.7.0) |
| `certificate.hash_strength` | `certificate_hash_below_key_strength`; `certificate_hash_strength (...) (not observed: ...)` for a certificate whose signer was not sent or has a key the table does not list | `certificate_hash_strength`: the signing key (a curve name, or the key type where there is no curve), then the hashes strong enough for it. Weight `authentication.certificate_hash_below_key_strength` | exists (0.10.0, R7). Every certificate the server sends, against the key of the certificate whose subject is its issuer, or its own key when it signs itself. A signature that names no hash, such as Ed448 or ML-DSA, is not asked. Charged once A row may carry a size, `"RSA 7680"`, which holds from that size up |
| `certificate.issuer_strength` | `certificate_issuer_weaker_than_key`; `certificate_issuer_strength (...) (not observed: ...)` for a certificate whose signer was not sent, or where the table lists only one of the two keys or neither | `certificate_key_strength`: `curves` (curve name -> bits) and `sizes` (key type -> size -> bits, from that size up). Weight `authentication.certificate_issuer_weaker_than_key` | exists (0.10.0). Every certificate the server sends that does not sign itself, its key against the key of its signer, found as `certificate.hash_strength` finds it. Charged once |
| `certificate.rfc5280` | `certificate_not_rfc5280`; `certificate_rfc5280 (...) (not observed: ...)` for a certificate described by hand or by an export | none: the rules are the RFC's own (`rfc5280.py`). Weight `authentication.certificate_not_rfc5280` | exists (0.10.0). Every certificate the server sends. Charged once however many rules are broken |
| `certificate.revocation_address` | `certificate_no_revocation_address`; `certificate_revocation_address (...) (not observed: ...)` as above | none. Weight `authentication.certificate_no_revocation_address` | exists (0.10.0). A CRL distribution point or an OCSP responder in every certificate that does not sign itself, unless its CA says it publishes nothing (RFC 9608). The address is not contacted by this check: `--revocation` does that, for every profile, and gives `certificate_revoked` or `certificate_revocation (...) (not observed: ...)`. Charged once |
| `certificate.ocsp_stapling` | none | none | exists (0.10.0). With `--deep`, one TLS 1.2 connection asks for a stapled OCSP response; the observation `ocsp_stapled` is true, false, or null where the server did not say. No finding and no points |
| `ssh.version` | `ssh_version_not_approved` | `ssh.approved_protocol_versions` | exists |
| `ipsec.version` | `ike_version_not_approved` | `ipsec.approved_versions` | exists |
| `ipsec.encryption_family` | `ipsec_encryption_not_aes_gcm` | `ipsec.required_encryption_family` | exists, wired in E11 |
| `ipsec.integrity` | `ipsec_no_integrity_without_aead`; `ipsec_integrity_none_not_allowed` where the profile sets `ipsec.integrity_none_only_with` | none | exists. Integrity `NONE` beside a transform that is not an AEAD is the first finding, and puts the endpoint in band 0. Where the profile names the one cipher family NONE is accepted with (`integrity_none_only_with`, a family from `common.yaml`), NONE beside any other AEAD is the second finding; it is listed with its reference and changes no score or band |
| `ipsec.additional_key_exchange` | none of its own: the pair's class and readiness state; `ipsec_hybrid (...) (not observed: ...)` where the gateway gave the offer no clear answer | `ipsec.hybrids` | exists (0.10.0). One more offer to a gateway that answered, with ML-KEM beside a classical group (RFC 9370). Off: the offer is not sent |
| `ipsec.signature_hashes` | `ike_signature_hash_not_accepted`; `ike_signature_hashes (...) (not observed: ...)` where the gateway sent no list, or a hash the table does not list | `ipsec.signature_hashes` | exists (0.10.0). The hashes a gateway says it allows in signatures (RFC 7427). No points: allowed is not used |
| `domain.spf` | `spf_absent`, `spf_not_hard_fail` | none | exists |
| `domain.dmarc` | `dmarc_absent`, `dmarc_policy_not_reject` | none | exists |
| `domain.dkim` | none | none | exists. No key at the common selector names is "not observed: no key at common selectors", never a failure: selectors cannot be enumerated |
| `domain.mta_sts` | `mta_sts_absent`, `mta_sts_not_enforcing` | none | exists |
| `domain.hsts` | `hsts_absent` | none | exists |
| `domain.ech` | `hpke_kem_not_accepted`, `hpke_kdf_not_accepted`, `hpke_aead_not_accepted`, `hpke_kem_classical_only` | `domain.ech`, with optional `accepted_kems`, `accepted_kdfs`, `accepted_aeads`, named as `common.yaml` `hpke_names` names the IANA HPKE identifiers, and optional `post_quantum_required` | exists (0.8.0, R18). Read from the `ech` parameter of the domain's HTTPS record. Every config and suite on offer is judged. With `post_quantum_required`, configs whose KEMs are all classical (none matches `post_quantum_markers`) are `hpke_kem_classical_only`: a breach when true, a note when false. A KEM the registry does not name is not known to be classical, so then nothing is said. No ECH config, a version PQScan does not read, and no HTTPS record for the domain or for cloudflare.com (`resolver_checks.https_records`) are not observed |
| `domain.dnssec` | `dnssec_not_signed`, `dnssec_not_linked`; `dnssec_algorithm_not_accepted`, `dnssec_ds_digest_not_accepted`, `dnssec_nsec3_hash_not_accepted` | `domain.dnssec.required`; optional `accepted_algorithms`, `accepted_ds_digests`, `accepted_nsec3_hashes`, named as `common.yaml` `dnssec_names` names the IANA numbers | exists (0.8.0). Signed is a DS record at the parent and a signed DNSKEY set, reported as "signed (signatures not verified by PQScan)". Unsigned, and signed but not linked from the parent (no DS record, as the parent itself answered), are each a failure where `required` is true and a note where it is false. A zone that signs is judged on each list the profile has. How each state is worded is `common.yaml` `dnssec_states`. A resolver that does not return DNSSEC records (`common.yaml` `resolver_checks`), a SERVFAIL and a DS with no signed DNSKEY are not observed, never unsigned |

Always on, because they are the measurement itself: classifying the key exchange, the
certificate chain and every SSH and IPsec algorithm (`key_exchange_not_approved`,
`signature_not_approved`, `unapproved_algorithm_offered`, `ipsec_transform_not_accepted`),
certificate validation (`expired`,
`hostname_mismatch`, `self_signed` and the rest), and the cases with no protection at all
(`no_tls_offered`, `null_or_export_cipher`, `broken_stream_cipher`, `obsolete_cipher`,
`weak_dh_parameters`).

Certificate roles are `leaf`, `intermediate` and `root`. Size, curve and lifetime limits
may differ by role:

```yaml
key_sizes:
  "RSA": {minimum_bits: 2048, by_role: {"root": {minimum_bits: 4096}}}
certificates:
  "leaf": {max_days: 398, allowed_curves: ["secp384r1"]}
```

(The numbers above only show the shape. They are not from any standard.)

- **Which certificate has which role.** The first certificate the server sends is the leaf.
  A later one that signs itself is a root. Anything else is an intermediate.
- **Which roles are judged.** The leaf always. An intermediate or a root only where the
  profile names that role under `certificates`, at the target's level. A profile that names
  no other role judges the leaf alone, as the ISM does.
- **Key size.** `key_sizes.<algorithm>.minimum_bits` holds for every judged role.
  `by_role.<role>.minimum_bits` replaces it for that role. The preferred size and the
  preferred curve are notes on the leaf only.
- **RSA exponent.** `key_sizes."RSA".minimum_exponent` is the smallest public exponent an
  RSA key may have, for every judged role: `key_exponent_below_minimum`, charged like a key
  below its minimum size. It belongs to the check `certificate.key_size`.
- **Key types of one role.** `certificates.<role>.not_accepted_key_types` names key types a
  certificate in that role may not have, as `public_key_algorithms` names them. The finding
  is `<role>_key_type_not_accepted`. It adds no points of its own; a profile moves a band
  with it by naming it under `blocked_by_findings`. Where the list names parameter sets of a
  family and the key was read without one, the rule is "not observed" for that certificate.
  It belongs to the check `certificate.key_type`.
- **Lifetime.** `max_days` is compared with notAfter minus notBefore in whole days. Exactly
  `max_days` is inside the limit.
- **One charge per finding.** Every certificate over a limit is named, with its role, its
  subject and the numbers. The points for a finding are added once, however many
  certificates raise it.
- A role name other than the three stops the load.

**A role the scan did not see is "not observed", never a pass.** The label is
`certificate_<role> (<reference>) (not observed: the server sent no <role> certificate)`,
with the reference `controls` gives `certificate_root` or `certificate_intermediate`. It
adds no points and moves no band. Servers usually do not send
the root certificate. A rule for a role (key size, curve, lifetime) is judged only on
certificates of that role that were actually received. If none was received, the report says
the rule was not observed for that role. The same holds for an intermediate that is missing
from the chain.

**`--revocation` is an option of the scan and not a check**, so it runs under every profile and is
not in `checks`. A revoked certificate is `certificate_revoked: <certificate>`, a failure of
certificate validation, with `authentication.validation_failure_penalty`. A certificate with no
usable answer is listed in `certificate_revocation (...) (not observed: ...)`. A profile gives both
their reference in `controls`, where its standard has one, and its advice in `remediation`.

**Three more lines say what a row did not see**, under every profile. Each adds no points and
moves no band, and each takes a reference from `controls` if the profile gives its key one.

- `certificate (not observed: no certificate was read)`: a TLS endpoint whose handshake was
  measured and from which the scan read no certificate. The band comes from the handshake
  and stays. The authentication score is not measured. A server that offers no TLS, and an
  endpoint that was not measured at all, do not get the line.
- `ike_peer_authentication (not observed: it needs credentials)`: every IKE gateway that
  answered. An IKE row has no authentication score. Who the gateway is, and how it proves it,
  is settled in IKE_AUTH, which needs credentials, so the scan does not see it. The integrity
  transform is classed by `ipsec.integrity` and shown in the explanation, and it is scored on
  neither side: one the profile rejects is named by `ipsec_transform_not_accepted` and keeps
  the gateway out of the sound band.
- `certificate_validation (not observed: the connection that checks the certificate failed)`,
  or `... timed out`: a TLS endpoint whose certificate was read and whose validity could not
  be checked. Validation runs on a second connection. When that connection fails for a reason
  that is not a verdict on the certificate, there is no validation finding, and that is not a
  valid certificate. The explanation of the authentication score says it leaves validation
  out. A TLS failure that is a verdict on the certificate (an untrusted root, a wrong host, an
  expired certificate) is its finding as always, never "not observed". `pqc selftest` counts
  a case that depends on validation as not reached on such a row, after one more try. What the
  first connection read (key exchange, version, cipher, band) is still judged, in such a case too:
  a wrong answer there is a FAIL.
- `key_exchange (not observed: the key exchange probe timed out)`, or `... got no answer`: a
  TLS endpoint whose handshake answered and whose key exchange group could not be read,
  because the probe that reads it heard nothing back (a timeout, a reset). The row has no
  confidentiality score and no band, and the simple view gives the reason. A probe that was
  answered with something it could not read is not this case, and neither is a suite that
  names the key exchange itself (RSA key transport). On such a row `pqc selftest` excuses
  only what the group decides, as `common.yaml` lists it under
  `selftest.key_exchange_not_observed`: the post-quantum state, the group, the band, the
  confidentiality score, and the key exchange findings (`key_exchange_*`,
  `weak_dh_parameters`, `capability_exceeds_default_negotiation`). A case that expects any
  of it is tried once more, then counts as not reached. What the handshake read is judged as
  always: the TLS version, the cipher, the certificate verdicts. A wrong one is still wrong.
- `post_quantum_support (not observed: the probe for X25519MLKEM768 got no answer)`: a TLS 1.3
  endpoint on a classical group where no probe found a post-quantum group supported and one
  or more of those probes got no answer. The band is what the probes that answered say, so
  band 3 is not ruled out. On a band 2 row the simple view says "Post-quantum support could
  not be checked", with the step "Check whether the server supports a post-quantum key
  exchange; if it does not, enable one." (`common.yaml`, `simple_view`). A lower band keeps
  its own result and step, so a known problem is not hidden behind an unknown one; the line
  is still listed. `pqc selftest` excuses only the band and the capability
  finding on such a row (`common.yaml`, `selftest.post_quantum_support_not_observed`).
- `accepted_suites (not observed: the single-suite probe for <suite> got no answer)`, or
  `... no single-suite probe got an answer`: `--deep` offers one suite per connection. A
  timeout is no answer: the suite is named here, and is neither accepted nor refused. A reset
  or a close right after the hello is how some servers refuse, so it is asked once more and
  then counts as refused. When no offer got an answer, the whole check is not observed.
  The offers, and the encrypt-then-MAC questions for the CBC suites they find, take at most
  three probe timeouts together, inside the host's budget. After three offers in a row with no
  answer the rest are not asked; they are named here, as unanswered.
  On a server that negotiates TLS 1.3, TLS 1.2 is asked for once first. If that gets no answer,
  no suite is offered and the line reads `... the TLS 1.2 probe got no answer`.
- A server that closes the connection during the strict handshake is asked once more. If it
  closes it again, the row is not measured and says why: "the server closed the connection
  during the handshake" (`closed_during_handshake`). A reset is not a close.

**What the profile has no position on is not judged**, under every profile. Unknown is neither
good nor bad.

- `ipsec_dh_group (<reference>) (not observed: this profile does not list IKE group <name>,
  so its strength is not known)`: an IKE gateway that chose a group in none of the profile's
  `ipsec.dh_groups` lists, or in the list of its `unknown` classification. The row has no
  confidentiality score, the readiness state `unknown` and no band, like an SSH server whose
  key exchange could not be measured. The other transforms are judged as always.
- `leaf_key_type (<reference>) (not observed: <type> key of <name>, its parameter set was not
  read)`, or `... this profile does not list that key type`: a leaf key whose entry in
  `public_key_algorithms` is the `unknown` classification. The first wording is for a family
  name the profile lists parameter sets of (`ML-DSA` beside `ML-DSA-65`). The row has no
  authentication score, since a number without the key in it would read as a verdict, and
  the band is kept, as for a certificate that was not read. The other findings on the
  certificate are listed as always. A profile that wants a bare family name judged gives it
  a classification of its own.

### 4.6 `controls` and the reference list (E3, E4)

```yaml
controls:
  "tls_version_not_approved": "ISM-1139"
  "no_forward_secrecy": "ISM-1372, ISM-1453"
```

- The engine emits only the finding key. Where the profile gives a reference, output shows
  `tls_version_not_approved (ISM-1139)`. Where it gives none, the key stands alone.
- `unapproved_group_accepted` lists groups that different rules can bar. An entry
  `"unapproved_group_accepted.<group>"` gives one group its own reference, shown after its name:
  `unapproved_group_accepted (NCS2-4-3-2-2): x25519 (NCS2-2-4-3), ffdhe2048 (NCS2-2-4-2-3)`. A
  group without an entry is listed by name alone. A level may replace these entries too.
  `tls_signature_not_accepted` names its scheme the same way, with `"tls_signature_not_accepted.<scheme>"`:
  `tls_signature_not_accepted (NCS2-2-4-1-7, NCS2-3-8): ed25519 (NCS2-2-4-3)`.
- Other code matches findings by the start of the string, so a key is never a prefix of
  another key unless they mean the same family.
- **Check:** every match of `profile.references.pattern`, anywhere in the profile's files,
  must be in the reference list. The list is a text file: `#` comments, then one reference
  per line, optionally followed by a tab and a title.
- **Provisional references.** A standard can publish a reference before its machine-readable
  list has it: the December 2026 ISM added ISM-2231 to ISM-2233, and ASD's OSCAL catalog did not
  have them yet. `profile.references.provisional` lists each one with the document and page it
  is printed on (`document`, `page`, `pdf_page`). The check accepts them and prints them as
  "provisional, not yet in" the catalog, named by `references.catalog`. Once the list has a
  reference, the check says its provisional entry can go.

### 4.7 `not_observable`

A map from reference to the reason a scan cannot see it. It feeds the coverage page and the
report, so an absent requirement is explained and never silently missing. The Markdown summary
and the HTML report list each entry, with its reason, beside the checks not assessed, and the
JSON behind the HTML carries the list. Every reference must match `profile.references` like
any other, and must be named on the profile's coverage page (a test checks both). The
existing `ipsec.not_observable` map stays where it is, with the IPsec rows.

### 4.8 `remediation`

As today. `readiness.<state>` and `findings.<key or classification name>`, each with
`priority` (1 is first), `effort`, `action` and `why`.

`effort` is `config`, `certificate`, `vendor` or `design`. `config` and `certificate` mean
the owner can fix it today. `vendor` means it waits on someone else. Reports can group by
that, so no separate "result state" is needed.

Two optional parts (0.9.0):

- `leads: true` puts the advice before all other advice, however few hosts need it. The
  terminal's short list shows it beside its five, not as one of them.
- `{suites}` in the `action` of `unapproved_cipher_accepted` or `accepted_cipher_not_aes_gcm` is
  filled with the suites the server accepts. Hosts with different suites share one action. The
  two findings keep an action each, even where their wording is the same. A
  terminal table names three and counts the rest. Anywhere else, `{...}` stops the load.

**Check:** every finding an enabled check can emit, and every readiness state, has an entry.

### 4.9 `text` (E8)

Wording that belongs to the standard. Every key is required; write `""` or `[]` where the
standard has nothing to say.

| Key | Where it shows |
|---|---|
| `report_subtitle` | under the HTML report's title (ISM: "LATICE Locate phase") |
| `method_source` | "Method and limitations": ends the sentence "Classifications come from the rule profile X, ..." |
| `method_wording` | same paragraph: how the standard's own wording sets what is mandatory |
| `method_notes` | list of `title` and `body`: notes on this standard, before the notes that hold for every profile |
| `footer_citation` | one line in the report footer |
| `short_findings` | finding key to a short label for the terminal table. A key with no entry shows in full |
| `domain_verdict_meaning` | what a domain row stands for in the plain view |
| `sarif_tag` | the tag a dashboard filters on |
| `cbom.classification_property` | the property name a classification goes under in the CBOM |
| `cbom.properties` | list of `name` and `value` added to the CBOM's metadata |

Text is escaped before it goes into the HTML report. A long text can be written as a block
(`|-`); its line breaks are kept in the HTML source and mean nothing to the reader.

The name of a domain row is not in `text`. It follows the domain checks the profile runs,
from `domain_rows` in `common.yaml`: "Email/web" when email checks and the web check run,
and the name of the checks when they all sit in one group, such as "HSTS". So "HSTS ok"
never reads as "Email/web ok". `domain_verdict_meaning` stays the profile's line for what
the row means. Under every profile a row with a check not observed never reads "ok": it says
"1 not observed" in grey, or puts it after the failures ("1 issue, 3 not observed"), in the
words of `domain_rows.results`. A row with notes (findings the profile marks informational)
and nothing else wrong reads "ok, 1 note".

## 5. The scoring file (E2)

Same three blocks as `scoring.yaml` today: `confidentiality`, `authentication`,
`readiness_band`.

- Every classification name has a weight under `key_exchange` and `signature_algorithm`,
  and every name the `hashes` table uses has one under `hashes`. Every scored finding of an
  enabled check has a weight. A missing weight stops the load; it is never read as zero.
- `readiness_band.levels` is always `0` to `5`, so bands compare across profiles. The
  profile gives each one its `name`, `summary`, plain-language `verdict`, `verdict_meaning`
  and `legend`. Bands may share a verdict. Rules use the profile's own readiness states and
  finding keys.
- `confidentiality.ipsec_encryption` gives a weight per classification for the IKEv2
  encryption transform. Needed when the profile has an `ipsec.encryption` table.
- `authentication.domain_finding_points` (optional) gives a finding on a domain row points of
  its own instead of `validation_failure_penalty`. `0` keeps the finding and its advice with
  no points. Every key must be a finding the profile's `controls` name, or the load stops.
- `authentication.tls_signature_points` (optional) gives a TLS 1.2 handshake signature scheme points
  of its own when it is `tls_signature_not_accepted`, instead of `validation_failure_penalty`. `0`
  keeps the finding and its advice with no points. `pqc verify --scores` takes the scheme from the
  scan and adds the same points. Every key must be a scheme in `common.yaml`
  `tls12_signature_schemes`, or the load stops.
- `confidentiality.informational` gives a token weight per finding key, for a finding that
  is a note and not a breach. Only a finding that a readiness state raises (section 4.2)
  may be listed; any other key stops the load. The report marks the finding
  `(informational)`. `confidentiality.informational_note_cap` is the most one such note
  may add.
- Bands come from evidence, never from the weighted score.
- **The sound band** is the lowest band with a `blocked_by_findings` list: the lowest band a
  finding can keep an endpoint out of. Above it a band is decided by the key exchange. The
  gate `--fail-on-breach` asks, at every band and with no band, what the sound band asks:
  it fails an endpoint that carries a finding on that list, an algorithm of a class with
  the role `not_accepted`, a `disqualifiers` entry, or nothing but an obsolete protocol
  where `disqualify_obsolete_protocol` is on. So that list is also what a CI gate treats
  as a breach of the standard. A note and a "not observed" line are never on it. The gate
  fails on a verdict of certificate validation as well (expired, issued for another host,
  not trusted and the like). Those verdicts are the engine's, the same under every profile,
  and a profile does not list them. Domain rows are not read by this gate.
- `authentication.certificate_outlives` has one entry per milestone in the profile, each
  with `points` and the `label` shown in the explanation. A milestone without an entry, or
  an entry without a milestone, stops the load.

## 6. Self-test cases and the golden file (E12)

**Self-test cases.** Same format as `selftest.yaml`, with an optional `level` per case.
`expect.readiness` uses the profile's own state names.

A profile's cases may use only host and port pairs that are already in `rules/selftest.yaml`.
The offline check enforces it. That file is the full list of hosts PQScan will contact on
its own.

A case may instead be answered by a server the self-test starts on this machine: `local: "rc4"`, with
`host: "localhost"` and `port: 0`. The kinds are in `pqc_scan/local_servers.py`: `static_rsa`, `dh2048`,
`dh1024`, `3des`, `null`, `rc4`, `wrong_host` and `self_signed`. It is for what no public test server
shows reliably. The result says "local server". It reached no public site, so the release floor does
not count it, and one that is wrong or gives no answer is a FAIL and stops the release.

A case may name records it needs the resolver to return: `needs: ["dnssec_records"]`, a key of
`common.yaml` `resolver_checks`. Before the cases, the self-test asks the resolver once. When it
does not return them, the case is LEFT OUT with the check's `left_out` line (a row reads its
`says` line instead): it was not run, so it is neither reached nor unreachable, and the
release floor (`release.live_selftest_min_reached`) counts only the cases that were run. When the resolver does not answer at all, the case is
unreachable, like any endpoint the network blocks. `--resolver IP` names another resolver; it
is never used unless given.

`expect.observed` lists observations the row must have a value for, whatever the value:
`observed: ["dnssec_algorithms"]` passes when an algorithm was read, without pinning which one,
so a case does not break when the site changes it.

A case on the internet is tried once more when it ends UNREACHABLE, or when the connection was
refused or cut before anything was read. One case at a time: at most 4 timeouts for a case and 12 for
the whole run, and the refused ones first. The second answer is the verdict, right or wrong. Refused or
cut both times is a FAIL; refused once and not reached once is UNREACHABLE. When the second try runs
out of time, or there is no time for one, the first result stands and the output says which. A wrong
answer that was read is final and is not tried again. A case with `local` is never tried again: a local
server that gave no answer is a FAIL. The output and the release check name every case not reached.

**Golden file.** Every profile has its own golden file, `tests/golden/<name>.json` with the
HTML report beside it, built by `tools/golden.py` from the same fixed observations as the
ISM one. It freezes that profile's results the way the ISM file freezes the ISM's. Core
creates it when the profile first loads, and from then on a change needs the diff to be
shown and agreed before the file is rewritten.

## 7. What `pqc selftest --offline` checks for every profile (E3)

1. It loads: name rule, required blocks, types, no unknown keys.
2. Every reference cited is in the reference list.
3. Every table uses declared classification names, and no algorithm is in two lists.
4. Every classification and every enabled check has its weight.
5. Every enabled check has its parameters; every finding has advice.
6. Band rules name only known readiness states and finding keys.
7. Self-test cases stay inside the shared host list, or name a local server that exists.
8. The coverage page lists every cited reference, measured or not, and names every check
   the profile marks `"not_in_standard"`.
9. The scoring invariants hold under this profile: weaker never scores better, no
   encryption is the worst case, unmeasured is never a pass, the band ignores criticality.

## 8. Choosing a profile at run time (E9)

One profile per run. In order:

1. `--profile`, by name or alias. It always wins, so `--profile asd_ism` gives ISM results
   whatever the targets are.
2. `PQSCAN_PROFILE`, or a saved first-run answer.
3. `tld_hints`, only when every target in the run points to the same profile.
4. The fallback in `common.yaml`, which is `asd_ism`.

- The run prints which profile was used and why. When a hint chose it, the line says so and
  names the hint.
- **An unknown name is an error.** A name in `--profile` or `PQSCAN_PROFILE` that is not an
  installed profile or one of its aliases stops the run with the list of valid names. It
  never falls back to another profile.
- The server's location is never used.

## 9. Requests

A profile project does not edit Core files. It writes to `docs/requests/<name>.md`:

```
## R3: add brainpool TLS 1.3 groups to common.yaml
Status: open            (open, answered, done, declined)
Asked: 2026-12-15, NCA profile
Need: brainpoolP384r1tls13 (0x0020) and ...; source: RFC 8734, IANA registry link
Answer:                 (Core writes here: what was done, in which commit, or why not)
```

Core answers every request in that file. Nothing is settled in chat only.

## 10. Decisions (Nayef, 2026-12-14)

- **Names are profile data.** Classification and readiness names are declared by each
  profile (section 4.2). The ISM keeps `NOT_APPROVED_AFTER_2030`, `pure_pq_approved` and
  `hybrid_transitional`, so ISM JSON and CSV do not change. JSON values differ by profile;
  the band (0 to 5) and the two scores mean the same across profiles, and `metadata.profile`
  says which names apply.
- **Three finding keys keep their ISM wording:** `classification_curve_violation`,
  `cipher_not_aes_gcm` and `ipsec_encryption_not_aes_gcm`.
- **`asd_ism` is the profile when none is given.** Top-level-domain hints stay, under the
  rules in section 8.
- **Quoting:** strings quoted, numbers and `true`/`false` bare, types checked at load.

## 11. Differences from the build plan (accepted)

- `tls_groups`, `group_aliases` and `default_client_groups` move to `common.yaml` (the plan
  allowed either). A profile asks for new codepoints by request.
- `level_curve_rules` is not a separate block. Curves per level are written with `levels`
  like every other per-level rule.
- Self-test expectations are a file per profile, not extra keys in `selftest.yaml`.
