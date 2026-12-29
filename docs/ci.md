# CI and automation

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed, no policy gate failed |
| `1` | A policy gate failed, or authorisation was not confirmed |
| `2` | Bad input — no targets, an unknown format, a scope file that excluded everything |
| `70` | Internal error. This is a bug; please [report it](https://github.com/NFH26/pqscan/issues) |

## Policy gates

Gates turn a scan into a build step. Each one exits `1` and names the endpoint that failed.

**Start with `--fail-on-breach`. It is the gate to put in CI.**

```bash
pqc scan --input hosts.csv -y --fail-on-breach
```

It fails every endpoint that carries a finding the profile's band rules count against the
sound band: an obsolete protocol, a cipher or an algorithm the profile does not accept, a key
below the minimum, and the rest of that list. It also fails an endpoint whose certificate
validation rejects: expired, not yet valid, issued for another host, self-signed, not
trusted, sent without its chain, or any other verdict against it. It reads the findings and
not the band, so:

- An endpoint that negotiates post-quantum and still offers a rejected algorithm fails. Its
  band is 4 or 5, because above the sound band a band is decided by the key exchange alone.
- An endpoint with no band fails too, when it carries such a finding.
- A certificate that validation rejects fails at any band. No band rule names it.
- A note (`informational`) and a "not observed" line are not breaches. Unknown is never a
  breach.

The failure line says what was found:

```
Policy gate failed:
  gw.example.com:500: breach: mac AUTH_HMAC_SHA1_96
```

The other gates answer narrower questions:

| Gate | The question it answers |
|---|---|
| `--fail-on-breach` | Does any endpoint breach the standard today? The main gate |
| `--fail-on-band N` | Is the key exchange good enough? `4` asks for post-quantum in use, `5` for the profile's top band |
| `--fail-on-score N` | Is any risk number above N? This is the gate that sees the email and web settings of a domain row |
| `--fail-on-class CLASS` | Does any certificate chain have this classification? |
| `--require-hybrid-kex` | Does every measurable endpoint negotiate post-quantum? |

```bash
# is the key exchange good enough? fail if any endpoint is below band 4
pqc scan --input hosts.csv -y --fail-on-breach --fail-on-band 4

# fail if anything scores worse than 50
pqc scan --input hosts.csv -y --fail-on-score 50

# fail if any certificate chain is unapproved
pqc scan --input hosts.csv -y --fail-on-class NOT_APPROVED

# fail unless every measurable endpoint negotiates post-quantum
pqc scan --input hosts.csv -y --require-hybrid-kex
```

What each gate does not see:

- **`--fail-on-breach`** does not read domain rows. The email and web settings of a domain
  (SPF, DMARC, MTA-STS, HSTS) are not band rules and not certificate verdicts. Add
  `--fail-on-score` for those.
- **`--fail-on-band N`** reads the band and not the findings. `--fail-on-band 2` stops every
  endpoint that is "Dated" or "Unprotected", and passes an endpoint at band 3 or above
  whatever else it carries. Use it for the key exchange, beside `--fail-on-breach`. The
  bands run from 0 to 5, so N runs from 1 to 5, and any other number is a usage error (exit
  `2`).
- **`--fail-on-score N`** judges an IKE gateway on its confidentiality risk alone. An IKE
  row has no authentication risk, because the scan does not see who the gateway is.
- **`--require-hybrid-kex`**, despite the name, accepts a post-quantum key exchange of any
  kind, hybrid or pure. It exempts `domain` rows, which have no key exchange to judge.

An endpoint that could not be judged does not fail a gate, and it did not pass one either.
For the breach gate and the band gate that is an endpoint with no band: one that was not
reached, or one whose key exchange could not be judged. The run names it:

```
--fail-on-breach: no band, so not judged by this gate: gw.example.com:500
--fail-on-band 4: no band, so not judged by this gate: gw.example.com:500
```

The breach gate names it only when nothing was found against it. With no band and a breach,
it fails. No gate fails an endpoint that was not reached: it has no score either. A run in
which no endpoint at all could be measured exits `1`.

The breach gate also names an endpoint that passed it with no verdict on its certificate:
the certificate was not read, or the connection that validates it gave no answer. Unknown is
never a breach, and it is not a valid certificate either.

```
--fail-on-breach: certificate not read or not validated, so not judged on it: www.example.com:443
```

## GitHub Actions

```yaml
name: post-quantum readiness
on:
  schedule: [{cron: "0 19 * * 0"}]   # Monday 05:00 Brisbane
  workflow_dispatch:

permissions:
  contents: read
  security-events: write             # for the SARIF upload

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.13"}
      - run: pip install .
      - name: Scan
        run: |
          pqc scan --input hosts.csv \
            --operator "${{ github.actor }}" \
            --engagement "${{ github.run_id }}" \
            --confirm-authorised \
            --out reports/ --flat \
            --fail-on-breach
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: reports/findings.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: pqscan-reports
          path: reports/
```

`if: always()` matters: when the gate fails you want the reports most.

## Scheduling

Weekly is the right cadence for an estate. The thing you are watching for is drift — a
certificate renewed onto a weaker algorithm, a load balancer replaced with different defaults, a
new host that nobody added to the inventory. `--discover` is worth running monthly against your
main domains for the same reason.

## Verifying the tool in CI

```bash
pqc selftest --offline   # no network, about a second
pqc selftest             # live, every protocol
pqc selftest --strict    # unreachable endpoints count as failures
```

`--offline` belongs in a pre-commit hook and in any pipeline that changes the rule profile: it
checks the profile is coherent, the scoring invariants hold, every output format is well formed,
and every ISM control number cited still exists in ASD's catalog.

Use plain `selftest` on a runner with open egress. Without `--strict`, endpoints this network
cannot reach are reported as skipped rather than failed — outbound UDP 500 and port 21 are
commonly filtered, and a rate-limited public test server is not a defect in your scanner. Each is
tried once more, within a time limit, and named at the end.

Old cipher suites, small Diffie-Hellman primes and some broken certificates have no dependable public
test server. For those the self-test starts servers of its own on loopback, for as long as it runs.
Their results say "local server" and are counted apart from the public ones. Their keys are in a
temporary folder, `pqscan-selftest-…`, which is removed at the end, and also on Ctrl+C, SIGTERM and
SIGHUP. A SIGKILL cannot be caught, and on Windows a process that is ended is not asked first, so
there the folder can stay. Nothing trusts those keys, and it is safe to delete.

## Machine-readable output

```bash
pqc scan --input hosts.csv -y -o out/ --flat -f json

# every endpoint that is capable but not using it
jq -r '.findings[] | select(.readiness_band == 3) | .target.hostname' out/findings.json

# worst first
jq -r '.findings | sort_by(-.confidentiality_score)[] |
       [.target.hostname, .confidentiality_score] | @tsv' out/findings.json
```
