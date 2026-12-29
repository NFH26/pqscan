# Release checklist

Not part of the published documentation. Delete this file, or keep it out of the repo, once
the first release is out.

## Before the first push to GitHub

**1. History is clean.** The repository was re-initialised, so the ISM PDF that was once
committed under `Ref/` is gone with the old history. `Ref/` is in `.gitignore`. Confirm before
pushing, and confirm nothing local slipped in:

```bash
git rev-list --all --objects | grep -c "Ref/"   # must be 0
git ls-files | grep -Ei "ref/|linkedin|test-plan|reports/"   # must be empty
```

If you ever restore an older clone, the PDF is back in its history; delete that clone rather
than pushing it.

**2. Set the repository URL.** The docs assume
`https://github.com/NFH26/pqscan`. If your username or repository name differs:

```bash
grep -rl "NFH26/pqscan" --include="*.md" --include="*.yml" --include="*.py" --include="*.toml" . \
  | xargs sed -i.bak 's|NFH26/pqscan|YOUR-USER/YOUR-REPO|g' && find . -name '*.bak' -delete
```

**3. Check the author name and email on every commit** if you are publishing history:

```bash
git log --format='%an <%ae>' | sort -u
```

## Repository settings after the first push

- Description: *Post-quantum readiness scanning for TLS, SSH, IPsec and email, scored against
  the ASD ISM.*
- Topics: `post-quantum`, `pqc`, `ml-kem`, `tls`, `ssh`, `ipsec`, `security-scanner`,
  `compliance`, `asd-ism`, `cbom`, `australia`
- Enable Issues and Discussions. Disable Wiki and Projects until you need them.
- Settings > Security: enable private vulnerability reporting, so `SECURITY.md` has somewhere
  to point.
- Branches: protect `main`, require the `ci` check to pass.
- Actions: allow only actions from GitHub and verified creators.

## Every release

While you work, write what changed under `## [Unreleased]` in `CHANGELOG.md`. When you are
ready to publish:

| Command | What it does |
|---|---|
| `./pqc release 0.7.1` | Releases that exact version |
| `./pqc release minor` | 0.7.0 becomes 0.8.0 |
| `./pqc release patch` | 0.7.0 becomes 0.7.1. Refused when the notes have an Added section, a new profile, a rule profile change or results that change |
| `./pqc release` | Asks which version it is. With nobody to ask, it stops |
| `./pqc release 0.7.1 --dry-run` | Runs the checks and shows the plan. Changes nothing |
| `./pqc release 0.7.1 --skip-live` | For when there is no network: skips the live self-test, and says so before asking |

The version is never guessed. It used to default to the next patch number, and 0.7.0 went out
as 0.6.1 that way. The commands are in a table on purpose: a comment after a command is not a
comment when the line is pasted into zsh.

It checks that you are on main with nothing uncommitted and not behind GitHub, that the
changelog says what changed, and that the tests, lint and offline self-test pass. Then it
runs the live self-test of every installed profile (`asd_ism` and `nca_ncs2` today). An
endpoint that cannot be reached, also on a second try, is allowed and named; any wrong case stops the release, with the case
named. So does a run where fewer than 75% of a profile's cases were reached: "not enough
endpoints answered; try again later". The share is `release.live_selftest_min_reached` in
`pqc_scan/rules/common.yaml`. Then it shows the commits and notes and asks once. On yes it moves the `[Unreleased]` notes under the
new version, commits, tags, and pushes main and the tag together. Pushing the tag is what
publishes: the release workflow builds the package, uploads it to PyPI and creates the GitHub
release. The command waits until PyPI serves the new version and prints the links, so when it
says done, `pipx upgrade pqscan` works.

If the push is refused, the local commit and tag are undone and nothing is published.

The version comes from the git tag. There is no version number to edit anywhere. Between
releases `pqc --version` shows something like `0.5.2.dev3+g1a2b3c4`: three commits after the
last tag. That is expected.

## First release

```bash
./pqc test && ./pqc selftest && ./pqc lint
git tag -a v0.4.0 -m "PQScan 0.4.0"
git push origin main --tags
```

The release workflow builds, refuses to release if the tag and the packaged version disagree,
and creates the GitHub release with the wheel and sdist attached.

**PyPI.** The `pypi` job of `release.yml` uploads every tagged release to PyPI as `pqscan`,
through a trusted publisher (no token is stored): project `pqscan`, owner `NFH26`, repository
`pqscan`, workflow `release.yml`, environment `pypi`, registered at
<https://pypi.org/manage/account/publishing/>. A version on PyPI cannot be uploaded again, so
a broken release is fixed by the next version number. Users install with `pipx install pqscan`;
a clone and `./pqc setup` still works.

## Worth doing soon, not before launch

- A short asciinema recording of `pqc selftest` in the README. Thirty seconds of real output is more
  convincing than any description of it.
- Drift tracking between scans. Every scan is currently a
  fresh snapshot with nothing to compare against.
- A published quarterly `.au` readiness benchmark. Nobody publishes one, and it would make this
  the reference dataset.
