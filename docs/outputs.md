# Output formats

```bash
pqc scan --input hosts.csv -y -o reports/              # every format
pqc scan --input hosts.csv -y -o reports/ -f sarif,md  # just these
```

Each run writes into its own dated subfolder — `reports/20260921-011457-ACME-2026/` — because a
compliance report is evidence, and evidence that a later run silently replaced is not evidence.
`--flat` writes straight into the directory instead.

| Format | File | For |
|---|---|---|
| `html` | `report.html` | A person. Self-contained, light and dark, per-host remediation |
| `csv` | `findings.csv` | A spreadsheet |
| `json` | `findings.json` | Another tool |
| `cbom` | `cbom.json` | CycloneDX cryptographic bill of materials |
| `sarif` | `findings.sarif` | CI and code-scanning dashboards |
| `md` | `summary.md` | A ticket, an email, a pull request comment |

## Readiness values

Every row carries a `pq_readiness` value. It is the same in the JSON, CSV, Markdown and CBOM
(`pqscan:pq-readiness`) outputs.

| Value | Meaning |
|---|---|
| `pure_pq_approved` | Negotiates a pure post-quantum group that ASD approves |
| `hybrid_transitional` | Negotiates a hybrid group. Approved now, not beyond 2030 |
| `classical_only` | No post-quantum key exchange |
| `unknown` | The scanner tried and could not measure this endpoint. Counted as "Not measured" |
| `not_applicable` | A domain row (SPF, DMARC, MTA-STS, HSTS). There is no key exchange to judge |

`unknown` and `not_applicable` are kept apart on purpose. `unknown` is a gap in the measurement.
`not_applicable` is a measurement that worked and has no post-quantum answer. A domain row is
`not_applicable` unless its DNS lookups failed, in which case it is `unknown`.

`not_applicable` rows are left out of the readiness counts, the "Not measured" count and the
HTML readiness percentages. In the terminal and HTML tables they show the result of the email
and web checks (for example `email/web ok` or `email/web 2 issues`), coloured by their
authentication risk. The row is named after the domain checks the profile runs: under a
profile that has no email rules and checks HSTS only, it reads `HSTS ok` or `HSTS 1 issue`.
A row reads `ok` only when every check was observed. Otherwise it says how many were not, in
grey when nothing failed (`email/web 1 not observed`) and after the failures when something
did (`email/web 1 issue, 3 not observed`). A row with notes and nothing else wrong reads
`ok` with the notes (`HSTS, DNSSEC, ECH ok, 1 note`), so a note is never hidden behind the
word. The words are `domain_rows.results` in `common.yaml`.

The summary ("Conf ready", "Auth ready", the spreads and the averages, and the score charts in
HTML) is over fully observed rows. A row with a check not observed keeps its scores, and is
left out of the score that check stands behind, as `partly_observed` in `common.yaml` lists
them; a check listed nowhere there counts against both. Two exceptions: a row already at the
worst score, 100, stays in (as not ready), because what was not observed can only add risk;
and a root certificate the server did not send counts against neither score (`neither`), since
servers are not meant to send it. The summary says how many rows were left out ("7 partly
observed") and how many each average is over ("over 45 rows").

```bash
jq '.findings[] | select(.pq_readiness == "unknown") | .target.hostname' findings.json
```

## HTML

Self-contained: no external requests, so opening a report does not tell anyone that you read it,
so it opens safely on an isolated network. Renders in light and dark. Carries the full remediation
advice per host, the certificate inventory, and the scan's provenance — operator, engagement,
timestamp, rule version, and which probe produced each result.

## JSON

Everything the scan observed, including the fields the terminal has no room for: every
algorithm with its classification, the full score explanations, certificate details, the
capability probe results, and per-host errors.

```bash
jq '.findings[] | select(.readiness_band <= 1) | .target.hostname' findings.json
```

With `--revocation`, `metadata.revocation_hosts` lists the hosts that were contacted, and a TLS row's
`observations.revocation` holds one entry per certificate asked about: `status` (`good`, `revoked`
or `not_observed`), `source` (`OCSP` or `CRL`), `since` for a revoked one and `reason` for one with
no answer. The HTML report lists the hosts too.

## CBOM

A [CycloneDX 1.6](https://cyclonedx.org/) **Cryptographic Bill of Materials** — an inventory of
the cryptography in use, the way an SBOM is an inventory of software. It lists algorithms,
protocols and certificates as components, with key sizes, NIST security categories and the
endpoints each certificate serves.

ASD names the CBOM in **ISM-2082** and **ISM-2083**, and the June 2026 US executive order
directed CISA to define its minimum elements. Both matter if you sell software or sell into US
federal.

Two things make this document different from a CBOM produced by a source-code scanner, and both
are stated in its metadata rather than implied:

- **It is built from observed negotiation, not declared dependencies.** Every algorithm records
  whether it was `negotiated` or merely `offered`. A source scan cannot make that distinction:
  it can tell you a library supports ML-KEM, not whether your server ever uses it.
- **Each certificate lists every endpoint that served it.** That is what makes the document
  actionable — it answers *what breaks when this key has to be replaced*.

The scoping caveat, stated plainly because overclaiming here is easy: ISM-2082 and ISM-2083 sit
in the *Guidelines for software development*. They bind an organisation as a software
**producer**. This document makes an adjacent claim — an inventory of deployed endpoints — and
says so in `metadata.properties`.

The same place names the standard that classified the algorithms: `pqscan:profile` is the
profile's full name, such as `asd_ism`, `pqscan:profile-title` is the name of the standard, and
`pqscan:ruleset` is the version of the rule file.

## SARIF

[SARIF 2.1.0](https://sarifweb.azurewebsites.net/), so findings appear natively in CI and code-scanning dashboards. Each distinct finding becomes a SARIF rule carrying its ISM control
number. The level of a result comes from its finding, never from the endpoint's score:

| Finding | Level |
|---|---|
| A breach: what `--fail-on-breach` fails on, such as a protocol, cipher or algorithm the profile does not accept, a key below the minimum, an expired or untrusted certificate | `error` |
| Any other finding: not a breach today, such as AES-128 (not approved beyond 2030), a stronger group the server could use, and the email and web settings of a domain | `warning` |
| A note the profile marks `informational` | `note` |
| A line that says what the scan did not see, `(not observed: ...)` | `note` |

So a breach on an endpoint with no score is still an `error`, and a note on an endpoint with
a high score is still a `note`. The table is `sarif.levels` in `pqc_scan/rules/common.yaml`.

The run says which standard judged it, in `runs[0].properties`: `profile` (the full name, such
as `asd_ism`, whichever short name chose it), `profile_title` and `rules_version`. A run with no
finding carries them too.

GitHub code scanning replaces an earlier upload from the same tool with the same category. So
that a commit can be scanned under two standards, the run of every profile except `asd_ism`
carries its own category in `runs[0].automationDetails.id`: `pqscan/nca_ncs2/` for NCS-2. An
`asd_ism` run carries none, as before, so existing uploads keep their category and their
alerts. If you set `category` on the upload step yourself, give each profile's upload its own.

```yaml
- name: Upload to code scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/findings.sarif
```

## Markdown

A table with endpoint, service, key exchange, readiness, band, both scores and the findings,
ordered worst first. Written to be pasted rather than read as a file.

## Adding a format

`pqc_scan/exporters.py` is a registry: findings in, one file out.

```python
def write_yaml(path, findings, certificates, engine, metadata, reporter=None):
    path.write_text(yaml.safe_dump(_payload(findings, certificates, metadata)))

FORMATS["yaml"] = Format("findings.yaml", write_yaml, "YAML, for people who prefer it")
```

A function and a dict entry. Nothing else in the tool changes, and
`pqc selftest --offline` will check the new format produces a well-formed file.
