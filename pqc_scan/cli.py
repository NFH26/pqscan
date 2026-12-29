import asyncio
import csv
import datetime
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, cast

import typer
import yaml
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from pqc_scan.cbom import build_cbom, write_cbom
from pqc_scan.checks import run_offline_checks
from pqc_scan.collectors import RateLimiter
from pqc_scan.discovery import candidate_ports, discover
from pqc_scan.dns_client import resolver_address
from pqc_scan.exporters import FORMATS, export, run_directory
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.profile import ProfileError
from pqc_scan.reporters import Reporter
from pqc_scan.revocation import RevocationChecker
from pqc_scan.scoring import Scorer
from pqc_scan.selection import choose_profile
from pqc_scan.selftest import (
    FAIL,
    LEFT_OUT,
    PASS,
    UNREACHABLE,
    is_local,
    left_out_line,
    load_cases,
    run_cases_with_findings,
    unreachable_lines,
)
from pqc_scan.verify import (
    independent_scores,
    load_scan,
    openssl_display,
    openssl_version,
    scan_profile,
    verify_hosts,
)

app = typer.Typer(
    help="Check whether your servers are ready for post-quantum cryptography, against a "
         "published crypto standard. Every scan says which one it used."
         "\n\nExample:  pqc example.com",
    context_settings={"help_option_names": ["-h", "--help"]},
    no_args_is_help=True,
)
# What `pqc example.com` means: anything that is not one of these is a scan.
COMMANDS = frozenset({"scan", "doctor", "report", "verify", "selftest"})

console = Console()
def _tool_version() -> str:
    """The installed package version, so it cannot drift from pyproject.toml.

    It was hardcoded, and within one release it disagreed with the packaged version - which
    is a support problem forever, because every report carries this number.
    """
    try:
        from importlib.metadata import version

        return version("pqscan")
    except Exception:
        return "unknown (not installed as a package)"


TOOL_VERSION = _tool_version()


def _print_version(asked: bool) -> None:
    if asked:
        typer.echo(f"pqscan {TOOL_VERSION}")
        raise typer.Exit


@app.callback()
def _options(
    version: Annotated[bool, typer.Option(
        "--version", callback=_print_version, is_eager=True, help="Show the version and exit")] = False,
) -> None:
    pass


# Everything else in the cache file is scan metadata and travels straight into the report.
_CACHE_ONLY_KEYS = frozenset({"findings", "certs", "scope_skipped"})


def _parse_target_spec(value: str, port_map: dict[int, str]) -> Target:
    value = value.strip()
    if value.startswith("["):
        closing = value.find("]")
        if closing < 0:
            raise ValueError("IPv6 target is missing closing bracket")
        hostname = value[1:closing]
        port_text = value[closing + 1:]
        port = int(port_text[1:]) if port_text.startswith(":") and port_text[1:] else 443
    elif value.count(":") == 1:
        hostname, port_text = value.rsplit(":", 1)
        port = int(port_text) if port_text else 443
    else:
        hostname, port = value, 443
    if not hostname:
        raise ValueError("target hostname is empty")
    return Target(hostname=hostname, port=port, protocol=port_map.get(port, "tls"), criticality="medium")


def check_openssl_version(fatal: bool = True):
    """OpenSSL is OPTIONAL for scanning.

    Group detection is done by our own ClientHello (pqc_scan.tls_probe), so a scan runs on a
    machine with an old OpenSSL or none at all. Only `pqc verify`, which cross-checks results
    against the openssl binary, needs 3.5 or newer.
    """
    text, version = openssl_version()
    if version is None or version < (3, 5):
        console.print(
            f"[dim]OpenSSL 3.5+ not available ({text.split('(')[0].strip()}); "
            "scanning is unaffected, `pqc verify` is unavailable.[/dim]"
        )
        if fatal:
            sys.exit(3)


def _policy_failures(
    findings: list[HostFinding],
    fail_on_score: int | None,
    fail_on_class: str | None,
    require_hybrid_kex: bool,
    fail_on_band: int | None = None,
    breaches: Callable[[HostFinding], list[str]] | None = None,
) -> list[str]:
    failures = []
    for finding in findings:
        target_name = f"{finding.target.hostname}:{finding.target.port}"
        # The breach gate reads what the endpoint carries, not its band: above the sound
        # band a band is decided by the key exchange alone, and a row can have no band.
        carried = breaches(finding) if breaches is not None else []
        if carried:
            failures.append(f"{target_name}: breach: {', '.join(carried)}")
        # The band gate judges the band a row has. A row with no band is not below N, so it
        # does not fail here. It did not pass either: _not_gated_by_band names it.
        band = finding.readiness_band
        if fail_on_band is not None and band is not None and band < fail_on_band:
            failures.append(f"{target_name}: band {band} is below {fail_on_band}")
        if fail_on_score is not None and any(
            score is not None and score > fail_on_score
            for score in (finding.confidentiality_score, finding.authentication_score)
        ):
            failures.append(f"{target_name}: score exceeds {fail_on_score}")
        if fail_on_class and finding.chain_classification and finding.chain_classification == fail_on_class:
            failures.append(f"{target_name}: class is {fail_on_class}")
        # Domain findings carry no key exchange at all, so a hybrid-KEX gate cannot apply to
        # them. It used to fire on every one, failing any CI pipeline with a domain row.
        if (
            require_hybrid_kex
            and finding.service != "domain"
            and finding.not_testable_reason is None
            and finding.pq_status != "supported"
        ):
            failures.append(f"{target_name}: hybrid KEX is not supported")
    return failures

def _not_gated_by_band(
    findings: list[HostFinding], breaches: Callable[[HostFinding], list[str]] | None = None,
) -> list[str]:
    """The endpoints a band gate or the breach gate could not judge: a band applies to them
    and they have none.

    Unknown must not read as good. A row that could not be reached, or whose key exchange
    could not be judged, has no band. It is not below N, so it does not fail the band gate,
    and it did not pass it either, so the run names it. A domain row has no key exchange, no
    band applies to it, and it is not listed.

    For the breach gate, pass `breaches`: a row with no band that carries a breach was
    judged, and failed, so only the rows with no band and nothing found are named.
    """
    return [
        f"{finding.target.hostname}:{finding.target.port}"
        for finding in findings
        if finding.service != "domain" and finding.readiness_band is None
        and not (breaches is not None and breaches(finding))
    ]


def _certificate_not_judged(findings: list[HostFinding], scorer: Scorer) -> list[str]:
    """The endpoints the breach gate let through without a verdict on the certificate.

    The gate fails a certificate that validation rejects. Where the certificate was not
    read, or was read and not validated, there is no verdict, and unknown is never a breach.
    It must not read as a valid certificate either, so the run names the endpoint. One that
    failed the gate for another reason is not named: the run already stops on it.
    """
    return [
        f"{finding.target.hostname}:{finding.target.port}"
        for finding in findings
        if scorer.certificate_not_judged(finding) and not scorer.breaches(finding)
    ]


def _command_name() -> str:
    """How the user started this tool, so the hints we print are ones they can paste.

    A source checkout runs through the ./pqc launcher, which says so in PQSCAN_LAUNCHER. A
    PyPI install runs the `pqc` or `pqscan` entry point, where "./pqc" does not exist.
    """
    launcher = os.environ.get("PQSCAN_LAUNCHER")
    if launcher:
        return launcher
    name = Path(sys.argv[0]).name
    return name if name in {"pqc", "pqscan"} else "pqc"


def _write_parents(path: str) -> None:
    """Create the directory for an output file so --json reports/x.json just works."""
    parent = Path(path).parent
    if str(parent) not in ("", "."):
        os.makedirs(parent, exist_ok=True)


def _ask_profile(titles: dict[str, str], suggested: str) -> str:
    """The first-run question: which standard do you report against?

    Asked once, and only when more than one profile is installed, a person is at the
    terminal and nothing has been chosen yet. The answer is saved, so later runs do not ask.
    """
    console.print("PQScan can check against more than one standard:")
    for name, title in titles.items():
        console.print(f"  [bold]{name}[/bold]  {title}")
    console.print(
        f"[dim]Press Enter for {suggested}. Your answer is saved. "
        "--profile chooses another for one run.[/dim]"
    )
    return typer.prompt("Which one do you report against?", default=suggested)


def _ask_permission(targets: list[Target], input_file: str | None) -> bool:
    """Ask before scanning, instead of failing on a flag the user has never heard of.

    Consent is still an explicit act. Without a terminal to ask on (CI, a cron job) the
    old rule stands: -y or nothing is scanned.
    """
    if len(targets) == 1:
        what = targets[0].hostname
    elif input_file:
        what = f"{len(targets)} hosts from {Path(input_file).name}"
    else:
        what = f"{len(targets)} hosts"
    if not sys.stdin.isatty():
        console.print(
            "[bold red]Error: add -y to confirm you are allowed to scan these targets.[/bold red]"
        )
        sys.exit(1)
    console.print("[dim]Only scan systems you own or have permission to test.[/dim]")
    if not typer.confirm(f"Scan {what}?", default=False):
        console.print("Cancelled. Nothing was scanned.")
        sys.exit(1)
    return True


@app.command()
def doctor():
    """Report what this installation can do."""
    console.print("[bold]pqscan preflight[/bold]")
    console.print(f"  PQScan                 {TOOL_VERSION}")
    console.print(f"  Python                 {sys.version.split()[0]}  [green]ok[/green]")
    try:
        engine = RuleEngine()
    except Exception as error:
        console.print(f"  Rule profile           [bold red]failed to load: {error}[/bold red]")
        raise typer.Exit(4) from error
    profile = engine.rules.get("profile", {})
    console.print(
        f"  Rule profile           {engine.profile_name}"
        f" (rules {profile.get('rules_version', 'unversioned')},"
        f" reviewed {profile.get('last_reviewed', 'unknown')})  [green]ok[/green]"
    )
    console.print("  TLS group probe        native, no OpenSSL required  [green]ok[/green]")
    _, version = openssl_version()
    text = openssl_display()
    if version and version >= (3, 5):
        console.print(f"  OpenSSL (verify only)  {text}  [green]ok[/green]")
    else:
        console.print(f"  OpenSSL (verify only)  {text}")
        console.print("                         [yellow]scanning works; `pqc verify` is unavailable[/yellow]")
    # What doctor is for is "can this machine run a scan", so it ends by saying how to
    # start one. The scoring legend belongs with a score, and printing it here trained the
    # reader to skip the line that carries it.
    console.print(
        f"\n[dim]Ready. Try:[/dim]  {_command_name()} example.com"
    )


@app.command(epilog="More options (CI gates, scope files, rate limits, other formats): "
             "https://github.com/NFH26/pqscan/blob/main/docs/scanning.md")
def scan(
    target: str = typer.Argument(None, help="Website or host to check, e.g. example.com.au"),
    input_file: str = typer.Option(None, "--input", help="A CSV or text file listing many hosts"),
    protocol: str = typer.Option(
        None, "--protocol", "-p", hidden=True,
        help="Force the protocol for the target: tls, ssh, ipsec, domain, or starttls:smtp",
    ),
    discover_services: bool = typer.Option(
        False, "--discover",
        help="Also find and check the host's other services (mail, SSH, VPN)",
    ),
    operator: str = typer.Option(None, "--operator", hidden=True, help="Who ran the scan (defaults to the OS user)"),
    engagement: str = typer.Option(None, "--engagement", hidden=True, help="Engagement or ticket reference (defaults to a dated one)"),
    profile: Annotated[str | None, typer.Option(
        "--profile",
        help="The standard to check against, by name or short name. Without it: PQSCAN_PROFILE, "
             "then your saved choice, then a hint from the targets' domain, then the default",
    )] = None,
    level: Annotated[str | None, typer.Option(
        "--level",
        help="The assurance level for targets that name none in the host file. The valid "
             "levels are the profile's; without it the profile's default applies",
    )] = None,
    concurrency: Annotated[int, typer.Option("--concurrency", hidden=True)] = 20,
    timeout: Annotated[float, typer.Option("--timeout", hidden=True)] = 10.0,
    rate_limit: float = typer.Option(10.0, "--rate-limit", hidden=True, help="Maximum scan requests per second"),
    no_pq_probe: Annotated[bool, typer.Option("--no-pq-probe", hidden=True)] = False,
    verbose: bool = typer.Option(False, "--verbose", hidden=True, help="Print full exception traces for failures"),
    explain: bool = typer.Option(False, "--explain", hidden=True, help="Print detailed score breakdowns"),
    wide: bool = typer.Option(False, "--wide", hidden=True, help="Show every column, for wide terminals"),
    deep: bool = typer.Option(False, "--deep", hidden=True, help="Also test which cipher suites each host ACCEPTS, not just prefers"),
    check_revocation: bool = typer.Option(False, "--revocation", hidden=True, help="Also ask each certificate's CA whether it was revoked. Sends requests to the addresses in the certificates"),
    fail_on_score: int | None = typer.Option(None, "--fail-on-score", hidden=True, help="Exit 1 when either score exceeds N"),
    fail_on_class: str | None = typer.Option(None, "--fail-on-class", hidden=True, help="Exit 1 when a chain has this class"),
    require_hybrid_kex: bool = typer.Option(False, "--require-hybrid-kex", hidden=True, help="Exit 1 when hybrid KEX is not supported"),
    fail_on_band: int | None = typer.Option(None, "--fail-on-band", hidden=True, help="Exit 1 when any endpoint's band is below N"),
    fail_on_breach: bool = typer.Option(False, "--fail-on-breach", hidden=True, help="Exit 1 when any endpoint carries a finding the profile's band rules count against the sound band"),
    cache_dir: str = typer.Option(".pqc_cache", "--cache-dir", hidden=True, help="Directory for scan cache"),
    scope_file: str | None = typer.Option(None, "--scope-file", hidden=True, help="Allowed hostnames or domain suffixes"),
    confirm_authorised: bool = typer.Option(
        False, "--yes", "-y", "--confirm-authorised",
        help="Skip the permission question: you confirm you may scan every target",
    ),
    out_dir: str = typer.Option(
        None, "--out", "-o",
        help="Folder for every report format. Without it, one HTML report goes in ./reports",
    ),
    flat: bool = typer.Option(
        False, "--flat", hidden=True, help="Write straight into --out instead of a dated subfolder per run"
    ),
    formats: str = typer.Option(
        None, "--format", "-f", hidden=True,
        help="Which formats to write: all (default), or a comma-separated subset of "
             "html, csv, json, cbom, sarif, md",
    ),
    report_dir: str = typer.Option(None, "--report", hidden=True, help="Deprecated alias for --out"),
    json_out: str = typer.Option(None, "--json", hidden=True, help="Deprecated: use --out with --format json"),
    cbom_out: str = typer.Option(None, "--cbom", hidden=True, help="Deprecated: use --out with --format cbom"),
    details: Annotated[bool, typer.Option(
        "--details", help="Show the full table: scores, readiness bands and every finding",
    )] = False,
    no_report: Annotated[bool, typer.Option(
        "--no-report", hidden=True, help="Do not write the default HTML report",
    )] = False,
    resolver: Annotated[str | None, typer.Option(
        "--resolver",
        help="The DNS resolver PQScan's own DNS queries go to (domain checks), by IP address. "
             "The system's otherwise. Host names of the endpoints are still looked up the system's way",
    )] = None,
):
    """Check endpoints against a published crypto standard and say what to change.

    Covers TLS, SSH, IPsec, mail servers (STARTTLS) and a domain's email and web settings.
    """
    operator = operator or os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
    # UTC, so a scan run at 23:00 Brisbane and one at 09:00 UTC the next day do not land in
    # the same engagement by accident.
    engagement = engagement or (
        f"ad-hoc-{datetime.datetime.now(datetime.UTC).strftime('%Y%m%d')}"
    )
    # The plain view is the default. --wide and --explain only make sense on the full table.
    simple = not (details is True or wide is True or explain is True)
    # No OpenSSL check here on purpose. Scanning never uses the binary - the group probe is
    # native Python - so a notice about it on every scan is a warning the reader learns to
    # ignore. `pqc doctor` reports the capability and `pqc verify`, which does need it,
    # enforces the version.
    if not isinstance(fail_on_score, int):
        fail_on_score = None
    if not isinstance(fail_on_class, str):
        fail_on_class = None
    if not isinstance(require_hybrid_kex, bool):
        require_hybrid_kex = False
    if not isinstance(fail_on_band, int):
        fail_on_band = None
    if not isinstance(fail_on_breach, bool):
        fail_on_breach = False
    if not isinstance(scope_file, str):
        scope_file = None
    scan_time = datetime.datetime.now(datetime.UTC).isoformat()
    # Never let a missing openssl binary stop a scan. Scanning does not use it - only the
    # report header and `pqc verify` do - and an unguarded subprocess call here crashed the
    # tool outright on exactly the machine the README promises it runs on.
    openssl_runtime_version = openssl_display()
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    targets = []

    with (Path(__file__).resolve().parent / "rules" / "port_map.yaml").open() as f:
        port_map = yaml.safe_load(f)["ports"]

    if target:
        try:
            targets.append(_parse_target_spec(target, port_map))
        except Exception as e:
            console.print(f"[bold red]Target Parse Error for target '{target}': {e}[/bold red]")
            sys.exit(2)
    elif input_file:
        with open(input_file) as f:
            if input_file.endswith(".csv"):
                reader = csv.DictReader(line for line in f if not line.lstrip().startswith("#"))
                for row_idx, row in enumerate(reader, start=2):
                    p = int((row.get("port") or "443").strip())
                    try:
                        t = Target(
                            hostname=row["hostname"],
                            port=p,
                            protocol=row.get("protocol") or port_map.get(p, "tls"),
                            owner=row.get("owner", "Unknown"),
                            system_name=row.get("system_name", "Unknown"),
                            criticality=cast(Any, row.get("criticality", "medium")),
                            # `level` is the neutral name; `classification` is the ISM's
                            # word and the column existing host files use. Checked against
                            # the profile once it is loaded.
                            classification=(row.get("level") or row.get("classification") or "").strip() or None,
                            data_lifetime_years=int((row.get("data_lifetime_years") or "0").strip())
                        )
                        targets.append(t)
                    except Exception as e:
                        console.print(f"[bold red]CSV Parse Error on row {row_idx} (hostname: {row.get('hostname')}): {e}[/bold red]")
                        sys.exit(2)
            elif input_file.endswith(".txt"):
                for line_idx, line in enumerate(f, start=1):
                    value = line.split("#", 1)[0].strip()
                    if not value:
                        continue
                    try:
                        targets.append(_parse_target_spec(value, port_map))
                    except Exception as e:
                        console.print(f"[bold red]Target Parse Error on line {line_idx}: {e}[/bold red]")
                        sys.exit(2)

    unique_targets = {f"{t.hostname}:{t.port}": t for t in targets}
    targets = list(unique_targets.values())

    scope_entries = []
    skipped_scope = []
    if scope_file:
        with open(scope_file) as scope_handle:
            scope_entries = [line.strip().lower() for line in scope_handle if line.strip() and not line.lstrip().startswith("#")]
        allowed = []
        for candidate in targets:
            hostname = candidate.hostname.lower()
            if any(hostname == entry or hostname.endswith(entry if entry.startswith(".") else "." + entry) for entry in scope_entries):
                allowed.append(candidate)
            else:
                skipped_scope.append(candidate.hostname)
        targets = allowed

    # Consent comes before anything touches the network, discovery included.
    if targets and confirm_authorised is not True:
        confirm_authorised = _ask_permission(targets, input_file)

    if discover_services and targets:
        # Replace each host with whatever it is actually running. The ports an operator
        # forgets to list are the ones still running TLS 1.0 or an SSH daemon nobody owns,
        # so asking the host beats asking the person.
        console.print(
            f"[dim]Discovering services on {len(targets)} host(s) across "
            f"{len(candidate_ports())} ports the scanner covers ...[/dim]"
        )

        async def _discover_all() -> list[Target]:
            found: list[Target] = []
            for base in targets:
                for service in await discover(base.hostname, timeout=min(timeout, 4.0)):
                    found.append(base.model_copy(update={
                        "port": service.port, "protocol": service.protocol,
                        "system_name": f"{base.system_name} ({service.protocol} on {service.port})"
                        if base.system_name != "Unknown" else f"{service.protocol}:{service.port}",
                    }))
                # A domain's email and web controls have no port, so discovery would never
                # find them, but they are part of the picture for any real domain.
                if "." in base.hostname and not base.hostname.replace(".", "").isdigit():
                    found.append(base.model_copy(update={"port": 0, "protocol": "domain"}))
            return found

        discovered = asyncio.run(_discover_all())
        if not discovered:
            console.print("[bold red]Error: no services found on the given host(s).[/bold red]")
            sys.exit(2)
        console.print(
            "[dim]Found: " + ", ".join(
                f"{t.hostname}:{t.port} {t.protocol}" for t in discovered[:12]
            ) + (f" and {len(discovered) - 12} more" if len(discovered) > 12 else "") + "[/dim]\n"
        )
        targets = discovered

    if protocol and targets:
        # So a single target does not need a CSV. Checking a domain's email controls was
        # "write a two-column CSV to /tmp first", which is a step nobody should have to
        # learn to ask one question.
        targets = [t.model_copy(update={"protocol": protocol}) for t in targets]

    if not targets:
        if skipped_scope:
            # "No targets were provided" is wrong and confusing here: targets WERE provided
            # and the scope file excluded every one. Naming the file and the hosts is the
            # difference between a two-second fix and a puzzled ten minutes.
            console.print(
                f"[bold red]Error: the scope file {scope_file} excluded all "
                f"{len(skipped_scope)} target(s).[/bold red]\n"
                f"[dim]Excluded: {', '.join(skipped_scope[:8])}"
                + (f" and {len(skipped_scope) - 8} more" if len(skipped_scope) > 8 else "")
                + "\nA scope file lists hostnames or domain suffixes you are authorised to "
                "scan, one per line.[/dim]"
            )
        else:
            console.print("[bold red]Error: No targets were provided.[/bold red]")
        sys.exit(2)

    noun = "target" if len(targets) == 1 else "targets"
    if simple:
        what = targets[0].hostname if len(targets) == 1 else f"{len(targets)} endpoints"
        console.print(f"[dim]Checking {what} ...[/dim]")
    else:
        console.print(
            f"[bold blue]Scope Notice:[/bold blue] Operator {operator} initiating scan for "
            f"Engagement {engagement} ({len(targets)} {noun})."
        )

    # Which standard this run is judged by. The user's word comes first; a name that is not
    # an installed profile stops here and is never swapped for another.
    try:
        choice = choose_profile(
            profile if isinstance(profile, str) else None,
            [item.hostname for item in targets],
            # The first-run question needs a person. -y means nobody is there to answer.
            ask=_ask_profile if (sys.stdin.isatty() and not confirm_authorised) else None,
        )
    except ProfileError as e:
        console.print(f"[bold red]Error: {e}[/bold red]")
        sys.exit(2)

    try:
        resolver = resolver_address(resolver if isinstance(resolver, str) else None)
    except ValueError as e:
        console.print(f"[bold red]Error: {e}[/bold red]")
        sys.exit(2)

    try:
        engine = RuleEngine(choice.name)
        scorer = Scorer(engine)
    except (OSError, KeyError, ValueError, yaml.YAMLError) as e:
        console.print(f"[bold red]Rule/configuration error: {e}[/bold red]")
        sys.exit(4)
    # Always said, and with the reason: a reader of the results has to know which standard
    # they are for, and whether they chose it or the tool did.
    console.print(f"[dim]{choice.line()}[/dim]")

    if fail_on_band is not None:
        # The bands are the profile's. Nothing is below the lowest one, so a gate set there
        # could never fail, and a gate that cannot fail reads as a pass.
        bands = sorted(int(level) for level in scorer.weights["readiness_band"]["levels"])
        if not bands[0] < fail_on_band <= bands[-1]:
            console.print(
                f"[bold red]--fail-on-band: {fail_on_band} is not a band this gate can use. "
                f"Give a band from {bands[0] + 1} to {bands[-1]}.[/bold red]"
            )
            sys.exit(2)

    # Every target gets the level it will be judged at before anything is measured, so a
    # level the profile does not have stops the run instead of being judged by another's rules.
    if isinstance(level, str) and level.strip():
        try:
            engine.resolve_level(level.strip())
        except ValueError as e:
            console.print(f"[bold red]--level: {e}[/bold red]")
            sys.exit(2)
        for item in targets:
            if item.classification is None:
                item.classification = level.strip()
    for item in targets:
        try:
            engine.for_target(item)
        except ValueError as e:
            console.print(f"[bold red]{item.hostname}: {e}[/bold red]")
            sys.exit(2)

    async def process_batch():
        semaphore = asyncio.Semaphore(concurrency)
        # `is True`: a caller that leaves the option out hands over typer's own object.
        checker = RevocationChecker() if check_revocation is True else None
        limiter = RateLimiter(rate_limit)
        findings: list[HostFinding] = []
        global_certs: dict[str, CertificateData] = {}
        context = ProbeContext(
            engine=engine, timeout=timeout, verbose=verbose,
            no_pq_probe=no_pq_probe, certificates=global_certs,
            enumerate_ciphers=deep, resolver=resolver, revocation=checker,
        )

        async def work(t: Target):
            async with semaphore, limiter.get_lock(t.hostname):
                await limiter.wait_for_slot()
                await asyncio.sleep(0.05)
                try:
                    # The only protocol-aware line in the scan loop.
                    finding = await run_probe(t, context)
                    scorer.calculate_scores(finding, global_certs, engine)
                    scorer.assign_readiness_band(finding)
                    scorer.list_validation_failures(finding)
                    # The chain classification is NOT a finding. It already has its own
                    # column and the HTML report gives it with the reason that set it;
                    # appending the bare enum put an unexplained NOT_APPROVED_AFTER_2030
                    # in the Findings column next to readable text.
                except Exception as error:
                    finding = HostFinding(
                        target=t,
                        observations={"hostname": t.hostname, "port": t.port},
                        not_testable_reason=(
                            "dns_failure" if "gaierror" in str(error)
                            else "timeout" if "timed out" in str(error).lower()
                            else "probe_failure"
                        ),
                        handshake_errors=[
                            f"{type(error).__name__}: {str(error) or 'unknown host processing error'}"
                        ],
                    )
                findings.append(finding)
        try:
            await asyncio.gather(*(work(t) for t in targets))
        finally:
            if checker:
                checker.close()
        return findings, global_certs, sorted(checker.hosts) if checker else None

    findings, global_certs, revocation_hosts = asyncio.run(process_batch())

    # One dictionary, written to the cache and handed to the reporter. These were two
    # hand-maintained copies of the same ten keys, and `pqc report` rebuilt a third from the
    # cache, so a key added in one place quietly went missing in the others.
    report_metadata = {
        "profile": engine.profile_name,
        "scan_time": scan_time,
        "tool_version": TOOL_VERSION,
        "openssl_version": openssl_runtime_version,
        "operator": operator,
        "engagement": engagement,
        "rules_version": engine.rules.get("profile", {}).get("rules_version"),
        "authorised": confirm_authorised,
        "scope_file": scope_file,
        "probe_method": "native",
        # Only when one was named, so a report says which resolver its DNS answers came from.
        **({"resolver": resolver} if resolver else {}),
        # Only with --revocation: the hosts it contacted, which the user did not name.
        **({"revocation_hosts": revocation_hosts} if revocation_hosts is not None else {}),
    }

    os.makedirs(cache_dir, exist_ok=True)
    with open(Path(cache_dir) / "last_run.json", "w") as handle:
        json.dump({
            **report_metadata,
            "scope_skipped": skipped_scope,
            "findings": [json.loads(f.model_dump_json()) for f in findings],
            "certs": {k: json.loads(v.model_dump_json()) for k, v in global_certs.items()},
        }, handle)
    reporter = Reporter(
        findings, global_certs, engine.profile_name, explain=explain, wide=wide, engine=engine,
        metadata=report_metadata, simple=simple,
    )
    reporter.write_terminal()

    # One directory, one --format list. The three separate output flags are still accepted so
    # existing commands and scripts keep working, but they are hidden from --help.
    destination = out_dir or report_dir
    chosen = formats
    legacy = [name for name, path in (("json", json_out), ("cbom", cbom_out)) if path]
    if legacy and not destination:
        # The old flags named a FILE; honour that exactly rather than guessing a directory.
        for name, path in (("json", json_out), ("cbom", cbom_out)):
            if not path:
                continue
            _write_parents(path)
            FORMATS[name].writer(
                Path(path), findings, global_certs, engine, report_metadata, reporter
            )
            console.print(f"[green]{name} written to {path}[/green]")
    elif legacy and destination and not chosen:
        chosen = ",".join(legacy + (["html", "csv"] if report_dir else []))

    if destination:
        # A dated subfolder per run by default, so a scan is never overwritten by the next
        # one. A report is evidence; evidence that quietly changed is not evidence.
        folder = str(destination) if flat else str(
            run_directory(destination, engagement, scan_time)
        )
        try:
            written = export(
                folder, chosen, findings, global_certs, engine, report_metadata, reporter
            )
        except ValueError as error:
            console.print(f"[bold red]{error}[/bold red]")
            raise typer.Exit(2) from error
        console.print(
            f"\n[green]Wrote {len(written)} file(s) to {folder}/[/green]  "
            + "[dim]" + ", ".join(p.name for p in written) + "[/dim]"
        )

    if not destination and not legacy and no_report is not True:
        # One file a person can open, without having to know that -o exists.
        stem = re.sub(r"[^A-Za-z0-9._-]+", "-", target or Path(input_file or "scan").stem).strip("-") or "scan"
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d-%H%M%S")
        default_report = Path("reports") / f"{stem}-{stamp}.html"
        try:
            default_report.parent.mkdir(parents=True, exist_ok=True)
            FORMATS["html"].writer(
                default_report, findings, global_certs, engine, report_metadata, reporter
            )
            console.print(f"\nFull report: [bold]{default_report}[/bold]")
        except OSError as error:
            console.print(f"[yellow]Could not write the report to {default_report}: {error}[/yellow]")
    if simple:
        hint = "More detail: add --details." + ("" if destination else " All formats: add -o FOLDER.")
        console.print(f"[dim]{hint}[/dim]")

    if json_out:
        _write_parents(json_out)
        with open(json_out, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "tool_version": TOOL_VERSION,
                    "profile": engine.profile_name,
                    "rules_version": engine.rules.get("profile", {}).get("rules_version"),
                    "scan_time": scan_time,
                    "operator": operator,
                    "engagement": engagement,
                    "findings": [json.loads(f.model_dump_json()) for f in findings],
                    "certificates": {k: json.loads(v.model_dump_json()) for k, v in global_certs.items()},
                },
                handle, indent=2,
            )
        console.print(f"[green]JSON written to {json_out}[/green]")

    if cbom_out:
        _write_parents(cbom_out)
        write_cbom(cbom_out, build_cbom(
            findings, global_certs,
            rules_version=str(engine.rules.get("profile", {}).get("rules_version")),
            operator=operator, engagement=engagement, engine=engine,
        ))
        console.print(f"[green]CBOM written to {cbom_out}[/green]")

    # An endpoint counts as measured if EITHER axis produced a score. ftp.gnu.org has no
    # certificate to judge, so it has no authentication score - but it was measured, and
    # scored 100 for refusing to encrypt. Counting only the authentication axis reported
    # "No endpoints could be measured" directly under a row full of measurements.
    measured_any = sum(
        1 for f in findings
        if f.confidentiality_score is not None or f.authentication_score is not None
    )
    breaches = scorer.breaches if fail_on_breach else None
    policy_failures = _policy_failures(
        findings, fail_on_score, fail_on_class, require_hybrid_kex, fail_on_band, breaches,
    )
    if fail_on_band is not None and _not_gated_by_band(findings):
        console.print(
            f"[yellow]--fail-on-band {fail_on_band}: no band, so not judged by this gate: "
            f"{', '.join(_not_gated_by_band(findings))}[/yellow]"
        )
    if breaches is not None and _not_gated_by_band(findings, breaches):
        console.print(
            "[yellow]--fail-on-breach: no band, so not judged by this gate: "
            f"{', '.join(_not_gated_by_band(findings, breaches))}[/yellow]"
        )
    if breaches is not None and _certificate_not_judged(findings, scorer):
        console.print(
            "[yellow]--fail-on-breach: certificate not read or not validated, so not judged on it: "
            f"{', '.join(_certificate_not_judged(findings, scorer))}[/yellow]"
        )
    if policy_failures:
        console.print("[bold red]Policy gate failed:[/bold red]")
        for failure in policy_failures:
            console.print(f"  {failure}")
        sys.exit(1)
    if measured_any == 0:
        console.print("[bold red]Error: No endpoints could be measured.[/bold red]")
        sys.exit(1)


@app.command(hidden=True)
def report(
    out_dir: str = typer.Option("./reports", "--out-dir", "--out", help="Output directory"),
    format: str = typer.Option(
        None, "--format", "-f",
        help="Comma-separated formats, or all. Same names as `scan`: " + ", ".join(FORMATS),
    ),
    explain: bool = typer.Option(False, "--explain", help="Include explanations in reports"),
    wide: bool = typer.Option(False, "--wide", help="Show every column, for wide terminals"),
):
    """Re-export the last scan without measuring anything again.

    Every format comes from the same writers `scan --out` uses, so a report produced here and
    a report produced during the scan are the same document. This command used to carry its
    own thinner JSON and CBOM writers, which meant `report --format cbom` and
    `scan -f cbom` disagreed about what a CBOM looks like.
    """
    try:
        with open(".pqc_cache/last_run.json") as handle:
            data = json.load(handle)
            findings = [HostFinding(**item) for item in data["findings"]]
            certs = {key: CertificateData(**value) for key, value in data["certs"].items()}
            prof = data.get("profile", "Unknown")
    except FileNotFoundError:
        console.print("[bold red]No scan data found. Run `scan` first.[/bold red]")
        sys.exit(1)

    # The profile name comes out of a file on disk, so it is treated as untrusted input: it
    # is looked up among the installed profiles and never used to build a path.
    try:
        engine = RuleEngine(str(prof))
    except (OSError, KeyError, ValueError, yaml.YAMLError) as error:
        console.print(
            f"[bold red]The last scan used a profile this install cannot load: {error}[/bold red]"
        )
        sys.exit(4)

    metadata = {key: value for key, value in data.items() if key not in _CACHE_ONLY_KEYS}
    metadata.setdefault("profile", prof)
    metadata.setdefault("authorised", "unknown")
    metadata.setdefault("probe_method", "native")
    reporter = Reporter(
        findings, certs, engine.profile_name, explain=explain, wide=wide,
        engine=engine, metadata=metadata,
    )
    try:
        written = export(out_dir, format, findings, certs, engine, metadata, reporter)
    except ValueError as error:
        console.print(f"[bold red]{error}[/bold red]")
        raise typer.Exit(code=2) from error
    console.print(
        f"[green]Wrote {len(written)} file(s) to {out_dir}/[/green]  "
        + ", ".join(path.name for path in written)
    )


@app.command(hidden=True)
def verify(
    input_file: str = typer.Option("hosts.csv", "--input"),
    scan_file: str = typer.Option(".pqc_cache/last_run.json", "--scan"),
    host: str | None = typer.Option(None, "--host"),
    pq: bool = typer.Option(False, "--pq"),
    timeout: float = typer.Option(15.0, "--timeout"),
    csv_out: str | None = typer.Option(None, "--csv-out"),
    run_scan: bool = typer.Option(False, "--run-scan"),
    scores: bool = typer.Option(False, "--scores"),
):
    """Compare scanner observations with independent OpenSSL observations."""
    if run_scan:
        subprocess.run(
            # The running interpreter, not "./pqc": after a PyPI install there is no launcher,
            # and this is the one command that is right for both.
            [sys.executable, "-m", "pqc_scan.cli", "scan", "--input", input_file,
             "--operator", "verify", "--engagement", "verify", "--confirm-authorised"],
            check=True,
        )
    version_text, version = openssl_version(timeout)
    print(f"Local openssl: {version_text}")
    print(f"CA bundle: {__import__('ssl').get_default_verify_paths().cafile or 'system default'}")
    if pq and (version is None or version < (3, 5)):
        raise typer.Exit(code=3)
    results = verify_hosts(input_file, scan_file, host, timeout, pq, scores)
    scan_entries = load_scan(scan_file) if scores else {}
    judged_by = scan_profile(scan_file) if scores else None
    differences = 0
    rows = []
    for result in results:
        if scores and result.status != "NOT_TESTABLE" and "validation_failures" not in result.fields and isinstance(result.values.get("openssl"), dict):
            finding, _ = scan_entries.get(result.host, ({}, {}))
            expected_scores = (finding.get("confidentiality_score"), finding.get("authentication_score"))
            actual_scores = independent_scores(result.values.get("openssl", {}), finding.get("target", {}), judged_by)
            if expected_scores != actual_scores:
                result.status = "DIFF"
                result.fields.append("scores")
                result.values["scan_scores"] = expected_scores
                result.values["openssl_scores"] = actual_scores
        if result.status == "DIFF":
            differences += 1
        print(f"{result.status:14} {result.host:40} {', '.join(result.fields) or result.reason or ''}")
        rows.append({"host": result.host, "status": result.status, "fields": ";".join(result.fields), "reason": result.reason or ""})
    print(f"{len(results)} hosts checked, {differences} with differences.")
    if csv_out and rows:
        with open(csv_out, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    raise typer.Exit(code=1 if differences else 0)

@app.command(hidden=True)
def selftest(
    timeout: float = typer.Option(10.0, "--timeout", help="Seconds per endpoint"),
    report_dir: str = typer.Option("reports/selftest", "--report", help="Where to write the reports"),
    strict: bool = typer.Option(
        False, "--strict", help="Treat unreachable endpoints as failures (CI with open egress)"
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Only the checks that need no network (about a second)"
    ),
    profile: Annotated[str | None, typer.Option(
        "--profile", help="Whose live cases to run, by name or short name. The default profile's otherwise",
    )] = None,
    resolver: Annotated[str | None, typer.Option(
        "--resolver", help="The DNS resolver PQScan's own DNS queries go to, by IP address. The system's otherwise",
    )] = None,
) -> None:
    """Scan every protocol against known endpoints and check the answers.

    This is a real scan, not a simulation. It runs the same probes, the same scoring and the
    same reporter as `pqc scan`, over a bundled set of endpoints chosen to exercise every
    protocol and every awkward case - post-quantum TLS and SSH, an SSH server on a TLS port,
    ciphers OpenSSL refuses to negotiate, broken certificates, STARTTLS, a server that will
    not encrypt at all, DNS over TLS, an IKEv2 VPN gateway and domain email controls.

    You get the product's own output first, which is what to show someone who asks what the
    tool does, and then a verdict on whether every one of those results was correct.
    """
    try:
        choice = choose_profile(profile if isinstance(profile, str) else None, [])
        engine = RuleEngine(choice.name)
        resolver = resolver_address(resolver if isinstance(resolver, str) else None)
    except (OSError, KeyError, ValueError, yaml.YAMLError) as error:
        console.print(f"[bold red]Error: {error}[/bold red]")
        raise typer.Exit(2) from error
    scan_time = datetime.datetime.now(datetime.UTC).isoformat()

    if offline:
        # Rules, scoring invariants and output formats, with no network at all. Useful in a
        # pre-commit hook and on a machine with no egress.
        console.print("[bold]Self-test[/bold]  offline checks only\n")
        offline_only = run_offline_checks()
        table = Table(box=box.SIMPLE, header_style="bold", expand=True, pad_edge=False, show_header=False)
        table.add_column("", no_wrap=True, width=6)
        table.add_column("Check", no_wrap=True, overflow="ellipsis", max_width=46)
        table.add_column("Detail", overflow="fold", ratio=1)
        for item in offline_only:
            table.add_row(
                "[green]ok[/green]" if item.ok else "[bold red]FAIL[/bold red]",
                f"{item.suite}: {item.name}", item.detail or "",
            )
        console.print(table)
        failures = sum(not item.ok for item in offline_only)
        console.print(
            f"\n[bold]{len(offline_only) - failures} correct[/bold]"
            + (f"  [bold red]{failures} wrong[/bold red]" if failures else "")
        )
        raise typer.Exit(1 if failures else 0)

    cases = load_cases(engine.profile_name)
    console.print(f"[dim]{choice.line()}[/dim]")
    if not cases:
        console.print(
            f"[yellow]Profile {engine.profile_name} has no live self-test cases "
            "(profile.files.selftest). Nothing was scanned.[/yellow]"
        )
        raise typer.Exit(0)

    on_this_machine = sum(bool(case.get("local")) for case in cases)
    console.print(Panel(
        "[bold]Scanning every supported protocol against endpoints with a known answer.[/bold]\n"
        f"[dim]{len(cases)} endpoints. {len(cases) - on_this_machine} are public reference services and "
        f"{on_this_machine} are servers this command starts on this machine.\nNothing here needs credentials. "
        "What follows is the real scan output, then a check of whether each result was right.[/dim]",
        border_style="cyan", padding=(0, 2),
    ))

    results, findings, certificates = asyncio.run(
        run_cases_with_findings(cases, timeout=timeout, engine=engine, resolver=resolver)
    )

    # The product's own output, for every protocol at once.
    reporter = Reporter(
        findings, certificates, engine.profile_name, wide=True, engine=engine,
        metadata={
            "authorised": True, "scope_file": None, "probe_method": "native",
            "openssl_version": openssl_display(), "operator": "selftest",
            "engagement": "selftest", "scan_time": scan_time, "tool_version": TOOL_VERSION,
            "rules_version": engine.rules.get("profile", {}).get("rules_version"),
            **({"resolver": resolver} if resolver else {}),
        },
    )
    reporter.write_terminal()

    # Then whether the tool itself is behaving: the rule profile, the scoring invariants and
    # every output format. These need no network and take about a second.
    console.print("\n[bold]Checks[/bold]  [dim]rules, scoring invariants and output formats[/dim]")
    offline_results = run_offline_checks()
    checks = Table(box=box.SIMPLE, header_style="bold", expand=True, pad_edge=False, show_header=False)
    checks.add_column("", no_wrap=True, width=6)
    checks.add_column("Check", no_wrap=True, overflow="ellipsis", max_width=46)
    checks.add_column("Detail", overflow="fold", ratio=1)
    for item in offline_results:
        mark = "[green]ok[/green]" if item.ok else "[bold red]FAIL[/bold red]"
        checks.add_row(mark, f"{item.suite}: {item.name}", item.detail or "")
    console.print(checks)
    offline_failed = sum(not item.ok for item in offline_results)

    console.print("\n[bold]Were the results correct?[/bold]  [dim]each endpoint against its known answer[/dim]")
    verdicts = Table(box=box.SIMPLE, header_style="bold", expand=True, pad_edge=False, show_header=False)
    verdicts.add_column("", no_wrap=True, width=6)
    verdicts.add_column("Case", no_wrap=True, overflow="ellipsis", max_width=46)
    verdicts.add_column("Detail", overflow="fold", ratio=1)
    status_style = {PASS: "green", FAIL: "bold red", UNREACHABLE: "yellow", LEFT_OUT: "dim"}
    status_mark = {PASS: "ok", FAIL: "FAIL", UNREACHABLE: "skip", LEFT_OUT: "out"}
    order = {FAIL: 0, UNREACHABLE: 1, LEFT_OUT: 2, PASS: 3}
    for result in sorted(results, key=lambda r: (order[r.status], r.name)):
        verdicts.add_row(
            f"[{status_style[result.status]}]{status_mark[result.status]}"
            f"[/{status_style[result.status]}]",
            result.name, "; ".join(filter(None, [result.endpoint if is_local(result.endpoint) else "", result.detail])),
        )
    console.print(verdicts)

    if report_dir:
        written = export(
            report_dir, None, findings, certificates, engine,
            {
                "operator": "selftest", "engagement": "selftest", "authorised": True,
                "probe_method": "native", "profile": engine.profile_name,
                "tool_version": TOOL_VERSION, "scan_time": scan_time,
                "rules_version": engine.rules.get("profile", {}).get("rules_version"),
                **({"resolver": resolver} if resolver else {}),
            },
            reporter,
        )
        console.print(
            f"\n[dim]Every output format written to {report_dir}/ - "
            + ", ".join(p.name for p in written) + "[/dim]"
        )

    passed = sum(r.status == PASS for r in results) + (len(offline_results) - offline_failed)
    failed = sum(r.status == FAIL for r in results) + offline_failed
    unreachable = sum(r.status == UNREACHABLE for r in results)
    left_out = sum(r.status == LEFT_OUT for r in results)
    console.print(
        f"\n[bold]{passed} correct[/bold]"
        + (f"  [bold red]{failed} wrong[/bold red]" if failed else "")
        + (f"  [yellow]{unreachable} unreachable[/yellow]" if unreachable else "")
        + (f"  [dim]{left_out} left out[/dim]" if left_out else "")
    )
    local = [r for r in results if is_local(r.endpoint)]
    if local:
        right = sum(r.status == PASS for r in local)
        console.print(
            f"[dim]{right} of the {len(local)} cases on local servers are correct. They ran on this machine and "
            f"reached no public site; {sum(r.status == PASS for r in results) - right} of the correct cases did.[/dim]"
        )
    line = left_out_line(results)
    if line:
        console.print(f"[dim]{line}[/dim]")
    if unreachable:
        console.print("[yellow]Not reached:[/yellow]")
        for named in unreachable_lines(results):
            console.print(f"  {escape(named)}", soft_wrap=True)
    if unreachable and not strict:
        console.print(
            "[dim]Unreachable endpoints were not counted against the tool: usually a firewall "
            "in between or a rate-limited public test server, not a defect. --strict requires them.[/dim]"
        )
    if failed:
        console.print(
            "\n[bold red]A wrong result means the scanner disagreed with a known answer.[/bold red]\n"
            "[dim]The detail says what was expected and what was found. If the endpoint itself "
            "changed configuration, update pqc_scan/rules/selftest.yaml.[/dim]"
        )
    raise typer.Exit(1 if failed or (strict and unreachable) else 0)


def main() -> None:
    """Entry point. `pqc example.com` is a scan, so the word "scan" is optional."""
    args = sys.argv[1:]
    if args and args[0] not in COMMANDS and args[0] not in {
        "-h", "--help", "--version", "--install-completion", "--show-completion",
    }:
        sys.argv.insert(1, "scan")
    app(prog_name=_command_name())


if __name__ == "__main__":
    try:
        main()
    except typer.Exit:
        raise
    except Exception as e:
        console.print(f"[bold red]Internal error: {e}[/bold red]")
        raise SystemExit(70) from e
