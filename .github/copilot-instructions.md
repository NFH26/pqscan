# PQScan: working rules

PQScan checks TLS, SSH, IPsec and domain settings against a published crypto standard. Two
profiles: `asd_ism` (ASD ISM) and `nca_ncs2` (NCA NCS-2:2026).

## Results

- Missing data never reads as a pass. A check that was not seen is "not observed", with the
  reason.
- Unknown is neither good nor bad. It is never a breach, and never counts as ready.
- A network failure (timeout, reset, no answer) is never a verdict. The row is "not reached"
  or the check is "not observed", never a finding.

## Profiles are data, not Python

- Values from a standard, and weights, labels and lists, live in `pqc_scan/rules/*.yaml` and
  `common.yaml`. Code stays generic and names only keys.
- In YAML, quote every string. Numbers and true/false stay bare.

## Changes that move results

- No ISM result changes without a golden diff shown to Nayef first. Compare with
  `python tools/golden.py`. Write with `--write` only after he approves.
- Changes to the NCS-2 files (`pqc_scan/rules/nca_ncs2*.yaml`, `ncs2_sections.txt`,
  `docs/ncs2-coverage.md`) go to the Review chat, through Nayef, before a release. Show the
  diff from `python tools/golden.py --profile nca_ncs2`.

## Checks

- Never report a check that was not run. Say it was not run, and why.
- Every check report prints the Python version from `sys.version`, never from the name of an
  environment.
- Test on Python 3.11, 3.12 and 3.13: `pytest`, `ruff check .` and `mypy pqc_scan/`, each with
  its own exit code, and `pqc selftest --offline`. `./pqc` pins 3.13 and rebuilds the
  environment it is pointed at, so run 3.11 and 3.12 with that environment's own python.
- Tests must not depend on the OS.
- Before a release, the live self-test runs for both profiles.

## Git

- Never push, tag or release. Never commit to `main`. Work on a branch; Nayef merges, pushes
  and runs `./pqc release`.
- Check the current branch right before every commit.
- Commands for Nayef have no inline `#` comments, and steps that must stop on a failure are
  joined with `&&`.

Open work: `Claude outputs/handover-0.9.0.md` in the local folder (git-ignored).
