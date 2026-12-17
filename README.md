# PQScan

**Post-quantum readiness scanning for TLS, SSH, IPsec and email, scored against a published
standard: the Australian ASD ISM or the Saudi NCA NCS-2:2026.**

[![CI](https://github.com/NFH26/pqscan/actions/workflows/ci.yml/badge.svg)](https://github.com/NFH26/pqscan/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)

The Australian Signals Directorate (ASD) recommends that Australian organisations have a
refined post-quantum transition plan **by the end of 2026**, have started transitioning by 2028,
and have finished by 2030. The standard behind those dates is its
[Information Security Manual](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism)
(ISM), and the ISM is what PQScan measures against. Every classification cites the ISM control
behind it, and every control number is checked on each run against ASD's machine-readable
[OSCAL catalog](https://github.com/AustralianCyberSecurityCentre/ism-oscal).

PQScan tells you where you actually stand. It connects to your endpoints, reads what they
negotiate, and reports each one against the ISM controls that govern it: the control numbers, a
risk score, and what to change.

PQScan is an independent project. It is not affiliated with, endorsed by, or produced by ASD or
the NCA.

Every protocol it supports is checked against public endpoints with known answers before each
release. Treat its output as evidence towards your transition plan, not as an assessment, and
please [report anything it gets wrong](https://github.com/NFH26/pqscan/issues).

```console
$ pqc www.ato.gov.au
Only scan systems you own or have permission to test.
Scan www.ato.gov.au? [y/N]: y

 Site             Result      What to do
 ───────────────────────────────────────────────────────────────────────────────
 www.ato.gov.au   Quick fix   Reorder the server's group preference so the
                              stronger group is negotiated by default.

Quick fix = supports post-quantum but does not use it, usually one setting

Full report: reports/www.ato.gov.au-20261121-093000.html
```

**Quick fix** means the server already supports a post-quantum key exchange and negotiates a
classical one anyway. It is one configuration line from compliant, and no tool I am aware of
reports that: a scanner that reads only the negotiated group cannot see it.

Every result is one of six plain verdicts: **Ready**, **Almost ready**, **Quick fix**,
**Not ready**, **Unsafe today** or **Not measured**. Add `--details` for the scores, readiness
bands and every finding behind them.

That example is a single TLS handshake against a public website, which is what any browser does
on every visit. PQScan still asks first, every time, unless you pass `-y`.

---

## Why this exists

Most scanners answer "is this TLS configuration good?". PQScan answers a different question:
**"does this endpoint meet the ISM, and what do I change?"**

- **It maps to ASD ISM control numbers.** 45 controls across TLS, SSH, IPsec, email, DNS and
  certificates, verified against ASD's published OSCAL catalog on every run. A control too new
  for that catalog is cited from the page of the ISM it is printed on until the catalog has it.
  No tool I am aware of maps findings to ISM control numbers.
- **It measures what OpenSSL will not.** Modern OpenSSL builds do not offer 3DES, RC4 or
  EXPORT suites at all, and offer NULL only at security level 0, so a host that speaks only
  those cannot be reached through Python's `ssl` module. PQScan builds its own ClientHello and
  measures them anyway — those are the hosts a readiness report most needs to name.
- **It separates *can't* from *doesn't*.** A server that supports ML-KEM but negotiates x25519
  scores as classical in the tools I have tried. PQScan calls it **PQ capable**, which is the
  difference between a morning's work and a procurement cycle.
- **It knows Australia is different.** ASD does **not** recommend hybrid schemes, where NIST,
  NCSC and several European agencies do. Under the ISM, both halves of the world's default
  `X25519MLKEM768` lose approval after 2030, so adopting the global default commits you to a
  second migration. [Scoring](docs/scoring.md#why-hybrids-are-transitional-not-approved) quotes
  ASD's wording and shows the reasoning.

## Install

Requires Python 3.11 or newer. Nothing else, not even OpenSSL.

```bash
pipx install pqscan      # or: uv tool install pqscan
pqc example.com
```

Plain `pip install pqscan` works too, inside a virtual environment.

From source, for development:

```bash
git clone https://github.com/NFH26/pqscan.git
cd pqscan
./pqc setup
```

## Common commands

```bash
pqc example.com                        # one site; asks before it scans
pqc example.com --details              # scores, bands and every finding
pqc example.com --discover             # also check the host's mail, SSH and VPN
pqc --input hosts.csv -y               # many hosts, no question (for scripts and CI)
pqc --input hosts.csv -y -o reports/   # every report format: HTML, CSV, JSON, CBOM, SARIF, Markdown
pqc --input hosts.csv -y --fail-on-breach   # the CI gate: exit 1 if any endpoint breaches the standard
```

Each run writes one HTML report to `./reports` unless you pass `-o`. `pqc scan ...` still works
exactly as before.

**In CI, gate on `--fail-on-breach`.** It fails an endpoint that carries a finding the standard
does not allow today, such as an obsolete protocol, an algorithm the profile does not accept or
a key below the minimum, and one whose certificate fails validation. An endpoint that could
not be measured is named, never passed. The other gates are in
[CI and automation](docs/ci.md); scope files and rate limits are in [Scanning](docs/scanning.md).

**Only scan what you are authorised to scan.** `-y` (or `--confirm-authorised`) answers the
permission question for you, so use it only when that is true for every target.

## What it measures

| Protocol | How | ISM controls |
|---|---|---|
| **TLS** (all versions) | Own ClientHello; negotiated group, capability probe, certificate chain | ISM-1139, 1369, 1372, 1374, 1453 |
| **SSH** | Unauthenticated KEXINIT read — every algorithm the server accepts | ISM-1506, 0471 |
| **IPsec / IKEv2** | One plaintext `IKE_SA_INIT` datagram; the responder's chosen transforms | ISM-1233, 1771, 1772, 0998, 0999 |
| **STARTTLS** | SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL | as TLS |
| **Domain** | SPF, DMARC, MTA-STS, HSTS via DNS and one HTTPS request | ISM-0574, 1183, 1540, 1589, 1424 |
| **Certificates** | Signature and hash algorithms, key sizes, curves, chain validation | ISM-0472, 0474, 0475, 0476, 1446, 1759, 1761-1766 |

DNS over TLS (ISM-2017) and SIP over TLS (ISM-0548) need no extra code — they are TLS on
another port, and the port map already knows them.

## A second standard: NCS-2:2026

PQScan can also check against NCS-2:2026, the National Cryptographic Standards of the Saudi
National Cybersecurity Authority (NCA). It is a rule profile, `nca_ncs2`, with two levels,
`basic` and `advanced`.

```bash
pqc example.sa --profile nca --level advanced
```

`nca` points to the current NCA standard. Use `nca_ncs2` to pin the version, for example in CI.

A clean result means the host meets the NCS-2:2026 items a scan can observe. It is not a
statement about the whole standard. What is measured, what a scan cannot see, and the points
where the standard can be read two ways are in [NCS-2 coverage](docs/ncs2-coverage.md).
PQScan is not affiliated with, endorsed by, or produced by the NCA.

## Documentation

| Guide | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Install, first scan, reading the output |
| [Scanning](docs/scanning.md) | Host files, protocols, discovery, every flag |
| [Scores and bands](docs/scoring.md) | How the numbers are built and what they mean |
| [ISM coverage](docs/ism-coverage.md) | Every control, what is measured, what cannot be |
| [NCS-2 coverage](docs/ncs2-coverage.md) | Every section of NCS-2:2026, what is measured, what cannot be |
| [Output formats](docs/outputs.md) | HTML, CSV, JSON, CBOM, SARIF, Markdown |
| [CI and automation](docs/ci.md) | Exit codes, policy gates, GitHub Actions |
| [Architecture](docs/architecture.md) | How it works, and how to add a protocol |

## Verifying the tool

A compliance tool that quietly gets something wrong is worse than no tool. Two commands:

```bash
pqc test        # unit tests, no network, about ten seconds
pqc selftest    # a real scan of every protocol against endpoints with a known answer
```

`selftest` also checks the tool against itself: the scoring invariants, the output formats, and
**every ISM control number cited, against ASD's catalog** — the ISM is reissued quarterly and
control numbers are retired. [CI and automation](docs/ci.md#verifying-the-tool-in-ci) has the
full list and the offline variant for pre-commit hooks.

## What PQScan cannot measure

Some ISM controls are not observable from a network, and PQScan says so rather than guessing:
full disk encryption (ISM-0459, 1059), code signing (ISM-1796, 1797), S/MIME version
(ISM-0490), IPsec mode and SA lifetime (ISM-0494, 0496, 0498, 1000), and most SSH host
configuration. Wi-Fi needs a radio in monitor mode and MACsec is link-local, so neither is
reachable from a routed scanner.

An endpoint that could not be measured is reported as **not measured**, never as a pass.

## Contact

PQScan is built by Nayef Alharbi. For questions, feedback, or to share what you found, connect
on [LinkedIn](https://www.linkedin.com/in/nayefalharbi). For bugs and feature requests, open a
[GitHub issue](https://github.com/NFH26/pqscan/issues).

## Licence and attribution

Apache-2.0. Copyright 2026 Nayef Alharbi. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

ISM control identifiers in `pqc_scan/rules/ism_controls.txt` are extracted from the Australian
Signals Directorate's [OSCAL catalog](https://github.com/AustralianCyberSecurityCentre/ism-oscal),
published under CC BY 4.0. This project is not affiliated with or endorsed by ASD.
