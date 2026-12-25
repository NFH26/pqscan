# Scanning

## Targets

Three ways to say what to scan.

```bash
pqc scan example.com -y                 # one host, protocol from the port
pqc scan example.com:22 -y              # explicit port
pqc scan --input hosts.csv -y           # a host file
```

The protocol is chosen from the port when you do not name one. A port is a convention rather
than a contract, so a wrong guess recovers: if the TLS probe fails at the record layer, PQScan
reads the server's greeting and retries with the protocol it actually speaks. `ssh.github.com:443`
is measured as SSH with no annotation from you.

To force it:

```bash
pqc scan example.com -y --protocol domain
pqc scan example.com -y -p starttls:smtp
```

Valid protocols: `tls`, `ssh`, `ipsec`, `domain`, and `starttls:` plus `smtp`, `imap`, `pop3`,
`ftp`, `ldap` or `postgres`.

## Discovery

```bash
pqc scan example.com -y --discover
```

Given a hostname, PQScan asks the host which of the 24 ISM-relevant ports are live, identifies
each service from its greeting, and measures them all — plus the domain's email and web
transport controls. The ports an operator forgets to list are the ones still running TLS 1.0 or
an SSH daemon nobody owns, so asking the host beats asking the person.

It is **not** a port scanner. It tries a short list of ports the ISM has something to say about,
one connection each, and never sweeps a range.

A public host you can try it on is `sdf.org`, a free shell provider that has run for decades:

```bash
pqc scan sdf.org -y --discover
```

`sdf.org` answers SSH on port 22, and on 110, 143 and 993 as well - ports a port map would have
read as POP3 and IMAP. PQScan identifies each service from its greeting rather than from its port number,
so all four come back as SSH and are measured as SSH. That is the case a scan driven by a
port list gets wrong.

## Host files

CSV with a header row. Only `hostname` is required. Copy
[`examples/hosts.csv`](../examples/hosts.csv) for your own estate, or run
[`examples/testbed.csv`](../examples/testbed.csv) to see the tool work against public endpoints
with a known answer.

```csv
hostname,port,protocol,owner,system_name,criticality,data_lifetime_years,classification
www.example.com,443,tls,Web team,Public website,medium,3,OS
mail.example.com,587,starttls:smtp,IT,Mail submission,high,7,OS
vpn.example.com,500,ipsec,Network,Remote access,high,10,OS
example.com,0,domain,IT,Email controls,medium,5,OS
```

| Column | Effect |
|---|---|
| `hostname` | Required |
| `port` | Chooses the protocol when `protocol` is blank. `0` means "no port", used by `domain` |
| `protocol` | Overrides the port map |
| `owner`, `system_name` | Carried into the report, so a finding has a name and a team |
| `criticality` | `low` (×0.7), `medium` (×1.0), `high` (×1.3) — multiplies the score |
| `data_lifetime_years` | Raises confidentiality risk past 5 and again past 10 years. This is the harvest-now-decrypt-later dimension: data that must stay secret until 2040 is at risk from a machine built in 2035 |
| `classification` | The level the host is judged at. The valid names are the profile's: `NC`, `OS`, `P`, `S`, `TS` under the ISM, where it selects the curve rules ASD sets for that level. The column may also be called `level`. A level the profile does not have stops the scan |

Lines beginning with `#` are comments.

## Which standard a scan uses

A scan is judged by one rule profile: one published standard, as data. PQScan ships with two:

| Profile | Short names | Standard | Levels |
|---|---|---|---|
| `asd_ism` | `ism`, `asd` | The Australian ISM, Guidelines for cryptography | `NC`, `OS`, `P`, `S`, `TS`. Default `OS` |
| `nca_ncs2` | `ncs2`, `nca` | NCS-2:2026, the National Cryptographic Standards of the Saudi National Cybersecurity Authority | `basic`, `advanced`. Default `basic` |

`pqc selftest --offline` checks every profile installed. What each one measures, and what a
scan cannot see, is on its coverage page: [ISM](ism-coverage.md), [NCS-2](ncs2-coverage.md).

### `--profile`

```bash
pqc example.gov.au --profile asd_ism     # by name
pqc example.gov.au --profile ism         # by short name
PQSCAN_PROFILE=ism pqc example.gov.au    # for every run in this shell
pqc example.sa --profile nca             # NCS-2:2026, at the basic level
pqc example.sa --profile nca --level advanced
pqc example.sa --profile nca_ncs2        # the same, pinned to this version
```

`nca` points to the current NCA standard. Use `nca_ncs2` to pin the version, for example in CI.
A short name only chooses the profile: the printed line and every report carry the full name.

The profile is chosen in this order, and the first that applies wins:

1. `--profile NAME`. It always wins.
2. The `PQSCAN_PROFILE` environment variable.
3. Your saved choice. PQScan asks once, the first time more than one profile is installed and
   a person is at the terminal, and saves the answer. Pressing Enter picks `asd_ism`, whatever
   the targets are. With one profile installed it never asks.
4. A domain hint, described below.
5. The default, `asd_ism`.

Every scan prints the profile it used and why, before any result:

| Line printed | Meaning |
|---|---|
| `Profile: asd_ism (ASD ISM), set with --profile` | You chose it for this run |
| `Profile: asd_ism (ASD ISM), set with PQSCAN_PROFILE` | The environment variable chose it |
| `Profile: asd_ism (ASD ISM), your saved choice (<path>)` | The answer you gave the first time |
| `Profile: asd_ism (ASD ISM), picked by a domain hint: every target is under .au. --profile overrides it` | Nothing was chosen, and the targets pointed to it. With one target the line reads "the target is under .au" |
| `Profile: asd_ism (ASD ISM), the default` | Nothing was chosen and nothing pointed anywhere |

A name that is not an installed profile stops the scan with exit code 2 and the list of valid
names. This holds for `--profile`, for `PQSCAN_PROFILE` and for a saved choice. PQScan never
falls back to another profile: results under the wrong standard would look like results.

### The domain hint

A profile may claim top-level domains. The ISM profile claims `.au`, and the NCS-2 profile
claims `.sa` and `.السعودية`. When you have chosen
nothing (no `--profile`, no `PQSCAN_PROFILE`, no saved choice) and **every** target is under
a domain one profile claims, that profile is used, and the printed line says a hint picked it.

- One target under another domain, or under none (an IP address, `localhost`), and there is
  no hint: the default is used. A mixed list says nothing clear about which standard applies.
- Where a server is hosted is never used. A standard follows the organisation, not the data
  centre.
- The hint only suggests. `--profile asd_ism` always gives ISM results, whatever the targets.

For targets under `.au` the hint changes no result: it points to `asd_ism`, which is also the
default. A run whose targets are all under `.sa` is judged under `nca_ncs2`, and the printed
line says so. If your reports must be under one standard whatever is scanned, set `--profile`
or `PQSCAN_PROFILE` and the hint is never consulted.

### `--level`

A standard may set different rules for different levels. The ISM does, by data classification:
`NC`, `OS`, `P`, `S` and `TS`. At `S` and `TS` it limits the curves a certificate and a key
exchange may use and raises the RSA and DH minimum to 3072 bits. NCS-2 has two levels, `basic`
and `advanced`. At `advanced` it accepts less: no finite-field Diffie-Hellman, no AES with a
128-bit key, no P-384 in SSH and IKE, and ML-KEM-768 counts as post-quantum below the level.

```bash
pqc --input hosts.csv --level S     # hosts that name no level are judged at SECRET
```

A target's level is taken from, in order:

1. The host file: the `classification` column, which may also be called `level`.
2. `--level NAME`, for targets whose row names none.
3. The profile's default: `OS` under the ISM, `basic` under NCS-2.

Each report shows the level every endpoint was judged at. A level the profile does not have
stops the scan before anything is measured, with exit code 2 and the host named. Judging a
`TS` system by the rules for a lower level would read as a pass.

The self-test takes the same flag for its live cases: `pqc selftest --profile ism`.

## Flags

`pqc --help` shows only the everyday options: `--input`, `--discover`, `-y`, `-o` and
`--details`. Everything below works the same whether or not it is listed there. `pqc scan ...`
and `pqc ...` are the same command.

### Selecting and shaping

| Flag | Effect |
|---|---|
| `--input FILE` | CSV or plain list of hosts |
| `--yes`, `-y`, `--confirm-authorised` | Skip the permission question. Required when there is no terminal to ask on (CI, cron) |
| `--protocol`, `-p` | Force the protocol for the target |
| `--discover` | Find and measure every service on each host |
| `--profile NAME` | The standard to check against, by name or short name. See "Which standard a scan uses" |
| `--level NAME` | The level for targets that name none; the profile's default otherwise |
| `--scope-file FILE` | Hostnames or domain suffixes you are authorised to scan; anything else is skipped |

### Measurement

| Flag | Effect |
|---|---|
| `--deep` | Also test which of 52 listed cipher suites each host *accepts* on TLS 1.2 or older, not just the one it prefers. The offers of one host take at most three timeouts together (30 seconds at the default), and stop after three in a row get no answer; the suites not asked are "not observed". That includes hosts that negotiate TLS 1.3. A suite whose offer gets no answer is named on the row as not observed, never counted as refused. Within the same limit, it also asks which curves the host takes on TLS 1.2 and, where the profile has the rule, reads the prime of an accepted DHE suite and whether an OCSP response is stapled. One connection per suite — slower, and the only way to find a server that leads with AES-GCM and still accepts 3DES |
| `--revocation` | Also ask each certificate's CA whether it was revoked. **This sends requests to hosts you did not name**: the OCSP and CRL addresses in the certificates the server sends. Off by default. See "Asking whether a certificate was revoked" |
| `--no-pq-probe` | Skip the capability probe. Faster, but you lose band 3 |
| `--timeout SECONDS` | Per operation, default 10. A server that is silent for longer reads as a timeout |
| `--concurrency N` | Hosts in parallel, default 20 |
| `--rate-limit N` | Maximum connections per second per host |

With `--deep`, a finding on the curves a host accepts can name one you did not expect. A server
that uses a P-384 certificate on TLS 1.2 usually accepts P-384 for the key exchange too, and a
server that prefers X25519 may still accept P-256 from an older client. The list is what the server
takes, not what a modern browser gets.

#### Asking whether a certificate was revoked

`--revocation` asks the CA by OCSP, and by CRL where OCSP gives no answer. The server you scan
chooses the addresses, so the lookups are limited:

- http and https only, and a redirect is not followed.
- Not to a private address, unless the certificate came from one. What counts is the address the
  scan was connected to, not what the scanned name says in DNS, which its owner controls.
- Not to an address this machine has itself, on any interface, unless the certificate came from
  loopback or from that same address. Before it connects, the scan asks the system whether the
  address is its own, by binding a socket to it. A public address that a router or a cloud keeps
  for this machine (NAT) looks like any other, and is asked. Where Linux is set to bind any address
  (`ip_nonlocal_bind`), every address looks like its own, and no CA is asked.
- Never to a link-local address, nor to the metadata services of Akamai, Alibaba Cloud, AWS, Azure,
  Google Cloud, Oracle Cloud and Scaleway at their other addresses.
- 3 seconds for each lookup and 12 for each host, inside the host's own limit. At most 64 KiB for
  an OCSP answer and 10 MiB for a CRL, and the first four certificates of a chain.
- An answer counts only if the CA signed it, it is about that certificate and it is in date.

A revoked certificate is the finding `certificate_revoked`: 20 points on the authentication score, a
breach for `--fail-on-breach`, and no change to the band. Everything else is "not observed" with the
reason, never a pass. The top certificate of a chain usually reads so, because the root that signed
it is not sent. The JSON and HTML reports list the hosts that were contacted. A scope file limits
what is scanned, and not these lookups.

### Output

| Flag | Effect |
|---|---|
| `--out DIR`, `-o` | Write every format into a dated subfolder of `DIR` |
| *(no `-o`)* | One HTML report in `./reports/<target>-<time>.html` |
| `--no-report` | Write no file at all |
| `--format LIST`, `-f` | `all` (default) or a subset of `html,csv,json,cbom,sarif,md` |
| `--flat` | Write straight into `--out` instead of a dated subfolder |
| `--details` | The full table: scores, readiness bands, findings and recommendations, instead of one verdict per endpoint |
| `--wide` | The full table with every column (implies `--details`) |
| `--explain` | Print the full score breakdown per host (implies `--details`) |

### Policy gates

See [CI and automation](ci.md).

| Flag | Effect |
|---|---|
| `--fail-on-breach` | Exit 1 if any endpoint carries a finding the profile's band rules count against the sound band, or a certificate that validation rejects, at any band and with no band. The main CI gate. Domain rows are not read. An endpoint it could not judge does not fail, and is named |
| `--fail-on-band N` | Exit 1 if any endpoint's band is below N (1 to 5): is the key exchange good enough. An endpoint with no band does not fail, and is named |
| `--fail-on-score N` | Exit 1 if any score exceeds N |
| `--fail-on-class CLASS` | Exit 1 if any certificate chain has this classification |
| `--require-hybrid-kex` | Exit 1 unless every measurable endpoint negotiates post-quantum. The name is historical; the gate accepts hybrid or pure |

## Scanning responsibly

- Without `-y`, PQScan names the targets and asks before it sends anything. `-y` answers
  that question for you: it is an assertion about authorisation, not a formality.
- `--scope-file` is the guard rail for an engagement: list the domains in the statement of work
  and anything outside it is skipped rather than scanned.
- `--rate-limit` matters on shared infrastructure. Several public test services rate-limit, and
  PQScan reports that as *not reachable* rather than as a finding.
- Every scan records the operator, the engagement reference and the timestamp in every report,
  so a report carries its own provenance.
