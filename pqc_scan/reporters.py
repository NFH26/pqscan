import csv
import html
import re
from collections import Counter
from typing import ClassVar

from jinja2 import Environment, Template
from markupsafe import Markup
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pqc_scan import profile as rule_files
from pqc_scan import schema
from pqc_scan.models import CertificateData, HostFinding
from pqc_scan.parsers import RuleEngine
from pqc_scan.remediation import actions_for, consolidate, endpoint_label
from pqc_scan.report_template import REPORT_TEMPLATE

# One risk scale, defined once. Four copies of these edges lived in this file - the terminal
# score colour, the terminal distribution, the HTML colour and the HTML histogram - so
# changing the scale meant finding all four and getting all four right.
RISK_BANDS: tuple[tuple[int, str, str, str], ...] = (
    (25, "0-25", "green", "good"),
    (50, "26-50", "yellow", "warning"),
    (75, "51-75", "dark_orange", "serious"),
    (100, "76-100", "bold red", "critical"),
)


def _lines(text: str, indent: int) -> Markup:
    """A block of profile text for the HTML source: escaped, with its line breaks kept and
    each following line indented to sit under the first.

    Quotes are left as written. In running text they are safe, and escaping them would change
    the report's bytes for wording that used to be part of the template.
    """
    escaped = (html.escape(line, quote=False) for line in str(text).splitlines())
    return Markup(("\n" + " " * indent).join(escaped))


def _template() -> Template:
    environment = Environment(autoescape=True)
    environment.filters["lines"] = _lines
    return environment.from_string(REPORT_TEMPLATE)


def _risk_band(score: int) -> tuple[int, str, str, str]:
    """The band a risk score falls in: (upper edge, label, terminal style, HTML status)."""
    for band in RISK_BANDS:
        if score <= band[0]:
            return band
    return RISK_BANDS[-1]


def _not_observed_checks(finding: HostFinding) -> list[str]:
    """The checks a row says it did not observe: the key of each "not observed" line."""
    return [re.split(r"[\s:(]", item, maxsplit=1)[0] for item in finding.rule_findings if "(not observed" in item]


def _dedupe(items: list[str]) -> list[str]:
    """Order-preserving deduplication.

    A validation failure is copied into rule_findings by the scan loop, so without this
    no_tls_offered was printed twice on the same row.
    """
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _display_findings(finding: HostFinding) -> list[str]:
    """What a row says it found, in the order it found it.

    Three renderers show this list and they have to agree. Deduplicated because the scan loop
    copies a validation failure into rule_findings, which printed no_tls_offered twice.
    """
    items = _dedupe(finding.rule_findings or finding.validation_failures)
    # The scorer lists it. A scan saved by an older version does not have it there.
    if finding.obsolete_tls and finding.obsolete_tls not in items:
        items.insert(0, finding.obsolete_tls)
    return items


def _anchor(finding: HostFinding) -> str:
    """A stable HTML id for one endpoint, so advice can link to its evidence."""
    raw = f"{finding.target.hostname}-{finding.target.port}-{finding.service}"
    return "ep-" + re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")


class Reporter:
    def __init__(self, findings: list[HostFinding], certs: dict[str, CertificateData], profile_name: str, explain: bool = False, metadata: dict | None = None, wide: bool = False, engine=None, simple: bool = False):
        self.findings = findings
        self.certs = certs
        self.profile_name = profile_name
        self.explain = explain
        self.metadata = metadata or {}
        self.wide = wide
        # Optional: without it the reports still render, just without advice.
        self.engine = engine
        # Where a finding's reference starts depends on how the standard writes one, so the
        # profile's engine does the cutting. Without one, try the named profile; a report of
        # a profile this install does not have keeps its labels whole.
        label_engine = engine
        if label_engine is None:
            try:
                label_engine = RuleEngine(profile_name)
            except (OSError, ValueError, KeyError):
                label_engine = None
        self._without_reference = label_engine.without_reference if label_engine else (lambda label: label)

        self.checks_off: list[str] = label_engine.checks_off() if label_engine else []
        self.not_observable: list[tuple[str, str]] = label_engine.not_observable() if label_engine else []
        # Wording that belongs to the standard. Empty for a profile this install lacks.
        self.text: dict = label_engine.rules["text"] if label_engine else {}
        # A domain row is named after the domain checks this profile runs, so "ok" on a row
        # never claims more than was checked.
        self.domain = rule_files.domain_row_words(
            [check for check in schema.CHECKS if label_engine.check_on(check)] if label_engine else None
        )

        # How each readiness state is shown. The states, their wording and their tone are the
        # profile's; the two the engine sets itself are the same under every profile.
        states = label_engine.readiness_states if label_engine else []
        self.readiness_html: dict[str, tuple[str, str]] = {
            **{item["name"]: (item["label"], item["tone"]) for item in states},
            "unknown": ("Not determined", "muted"),
            "not_applicable": (f"{self.domain.label} only", "muted"),
        }
        self.readiness_style: dict[str, tuple[str, str]] = {
            **{item["name"]: (item["short"], self.TONE_STYLE[item["tone"]]) for item in states},
            "unknown": ("UNKNOWN", "dim"),
            "not_applicable": (self.domain.label.upper(), "cyan"),
        }
        # Worst first: the host needing attention is the first thing read.
        self.readiness_order: tuple[str, ...] = (
            *reversed([item["name"] for item in states]), "unknown", "not_applicable",
        )
        self.readiness_tiles = [
            {"key": item["name"], "title": item["tile"], "note": item["note"], "tone": item["tone"]}
            for item in states
        ]

        # The band wording: its plain verdict, what the verdict means and the short legend.
        # All three are the profile's, because "Ready" means something different under each
        # standard. Bands are 0 to 5 under every profile, so the colours stay here.
        levels = (label_engine.scoring.get("readiness_band", {}).get("levels", {}) if label_engine else {})
        self.band_legend = tuple((band, levels[band]["legend"]) for band in sorted(levels, reverse=True))
        self.verdicts = {band: (levels[band]["verdict"], self.BAND_STYLE.get(band, "red")) for band in levels}
        verdict_order: list[str] = []
        self.verdict_meaning = {
            # Which domain checks a profile runs is its own business, so it words this line.
            self.domain.label: self.text.get("domain_verdict_meaning", "domain checks, no post-quantum verdict"),
            "Not measured": "could not connect, never counted as a pass",
        }
        for band in sorted(levels):
            name = levels[band]["verdict"]
            if name not in verdict_order:
                verdict_order.append(name)
                self.verdict_meaning[name] = levels[band]["verdict_meaning"]
        # The verdict of the top band is the one result that needs no explaining.
        self.top_verdict = levels[max(levels)]["verdict"] if levels else None
        # A row whose post-quantum group probes got no answer keeps its band, and says that
        # whether the server could use post-quantum is not known, instead of the band's word.
        self.pq_unchecked = rule_files.simple_view_text("post_quantum_support_not_observed")
        self.verdict_meaning[self.pq_unchecked] = rule_files.simple_view_text("post_quantum_support_not_observed_meaning")
        self.pq_unchecked_step = rule_files.simple_view_text("post_quantum_support_not_observed_step")
        self.verdict_order = (*verdict_order, self.pq_unchecked, self.domain.label, "Not measured")
        # The default terminal view: one plain verdict and one fix per endpoint. The scores,
        # bands and findings table are still there behind --details and in every file report.
        self.simple = simple

    # Status palette. Reserved for state, never reused as a series colour, and always
    # rendered beside a text label so meaning never rests on hue alone.
    STATUS: ClassVar = {"good": "#0ca30c", "warning": "#fab219", "serious": "#ec835a",
                        "critical": "#d03b3b", "muted": "#898781"}
    # The width of the detailed table's Status column. A domain row's result longer than this
    # is broken into lines between its parts.
    STATUS_WIDTH: ClassVar = 20
    # Terminal colour for each tone a profile may give a readiness state.
    TONE_STYLE: ClassVar = {"good": "bold green", "warning": "yellow", "critical": "red"}

    def _readiness_key(self, finding: HostFinding) -> str:
        return finding.pq_readiness if finding.pq_readiness in self.readiness_style else "unknown"

    @staticmethod
    def _domain_result(finding: HostFinding) -> tuple[str, str]:
        """The words after a domain row's name and what they say ("ok", "issues",
        "not_observed"). A check that was not observed is a "not observed" line on the row,
        and a note is a line the profile marks informational, as Scorer.finding_kind reads it."""
        lines = _dedupe(finding.rule_findings)
        unseen = sum("(not observed" in item for item in lines)
        notes = sum("informational)" in item and "(not observed" not in item for item in lines)
        return rule_files.domain_result(len(finding.validation_failures), unseen, notes)

    def _email_web_result(self, finding: HostFinding) -> tuple[str, tuple | None]:
        """What a domain row shows where a TLS row shows its readiness: the outcome of the
        domain checks the profile runs, named for those checks and coloured by the
        authentication risk they produced. With nothing failed and a check not observed there
        is no colour: unknown is neither good nor bad."""
        words, kind = self._domain_result(finding)
        text = f"{self.domain.lower} {words}"
        score = finding.authentication_score
        if kind == "not_observed" or score is None:
            return text, None
        return text, _risk_band(score)

    def _short_finding(self, name: str) -> str:
        """Table labels only. The control reference and the informational marker are kept in
        --explain and in every file report; in the table they crowd out the finding itself."""
        label = self._without_reference(name).replace(" (informational)", "")
        # The profile's own short wording: what reads as "TLS not 1.3" under one standard
        # is a different limit under another.
        for key, short in self.text.get("short_findings", {}).items():
            label = label.replace(key, short)
        return label

    @staticmethod
    def _score_cell(score: int | None) -> str:
        if score is None:
            return "[dim]n/a[/dim]"
        style = _risk_band(score)[2]
        return f"[{style}]{score}[/{style}]"

    # Colour by band, so the column reads at a glance before anyone parses the words.
    BAND_STYLE: ClassVar = {
        5: "bold green", 4: "green", 3: "yellow", 2: "dark_orange", 1: "red", 0: "bold red",
    }

    @staticmethod
    def _waits_for_clients(finding: HostFinding) -> bool:
        """Does this server prefer a hybrid that today's browsers do not offer? Its state is that of
        the hybrid, so wherever states are counted the report says what browsers get."""
        return any(
            item.startswith("key_exchange_waits_for_clients") and "(not observed" not in item
            for item in finding.rule_findings
        )

    def _tile_note(self, tile: dict[str, str], keys: dict[int, str]) -> str:
        waiting = sum(keys.get(id(f)) == tile["key"] and self._waits_for_clients(f) for f in self.findings)
        return f"{tile['note']}; {waiting} only with clients that offer it, which today's browsers do not" if waiting else tile["note"]

    @staticmethod
    def _endpoint_cell(finding: HostFinding) -> str:
        """Host, port and service. Four SSH listeners on one host differ only by port, and a
        row that shows the port alone reads as the same row printed four times."""
        if finding.service == "domain" or finding.target.port == 0:
            return f"{finding.target.hostname} [dim]domain[/dim]"
        # For a STARTTLS port, "starttls:ftp" says more than "tls": it is the upgrade that
        # was measured, and whether it happened at all is the finding.
        protocol = finding.target.protocol or ""
        label = protocol if protocol.startswith("starttls:") else finding.service
        return f"{finding.target.hostname}:{finding.target.port} [dim]{label}[/dim]"

    @staticmethod
    def _status_shown(finding: HostFinding, readiness: str) -> int | str:
        """What the Status cell of this row shows: a band number, or the name of the state
        that stands in for one. The key under the table counts rows by it, so the key and
        the column cannot disagree."""
        if finding.pq_readiness == "not_applicable":
            return "not_applicable"
        if finding.readiness_band is None:
            return readiness
        return finding.readiness_band

    def _status_cell(self, finding: HostFinding, fallback_style: str, fallback_label: str) -> str:
        """One cell carrying both the band and what it means."""
        if finding.pq_readiness == "not_applicable":
            text, band = self._email_web_result(finding)
            style = band[2] if band else "dim"
            if len(text) > self.STATUS_WIDTH:
                # Broken into lines between its parts rather than cut off by the column: the end
                # of "1 issue, 3 not observed" is what the reader needs.
                parts = self._domain_result(finding)[0].split(", ")
                units = [self.domain.lower, *[f"{part}," for part in parts[:-1]], parts[-1]]
                lines = [units[0]]
                for unit in units[1:]:
                    if len(lines[-1]) + 1 + len(unit) <= self.STATUS_WIDTH:
                        lines[-1] += f" {unit}"
                    else:
                        lines.append(unit)
                text = "\n".join(lines)
            return f"[{style}]{text}[/{style}]"
        if finding.readiness_band is None:
            return f"[{fallback_style}]{fallback_label}[/{fallback_style}]"
        style = self.BAND_STYLE.get(finding.readiness_band, "white")
        return f"[{style}]{finding.readiness_band} {finding.readiness_band_name}[/{style}]"

    def _score_is_ready(self, finding: HostFinding, score: str) -> bool:
        value = getattr(finding, f"{score}_score")
        return (
            value == 0
            and not finding.validation_failures
            and not rule_files.partly_observed(_not_observed_checks(finding), score)
        )

    def _observed_scores(self, score: str) -> tuple[list[int], int]:
        """The `score` ("confidentiality" or "authentication") of every fully observed row,
        and how many scored rows have it only partly observed. A row with a check behind the
        score not observed keeps its score on its own line, and is left out of the summary's
        "ready" share, spread and average, which would otherwise read the unknown as good. A
        row already at the worst score stays: what was not observed can only add risk."""
        worst = RISK_BANDS[-1][0]
        full: list[int] = []
        partly = 0
        for finding in self.findings:
            value = getattr(finding, f"{score}_score")
            if value is None:
                continue
            if value < worst and rule_files.partly_observed(_not_observed_checks(finding), score):
                partly += 1
            else:
                full.append(value)
        return full, partly

    def _summary_panel(self, stats: dict) -> Panel:
        grid = Table.grid(padding=(0, 3))
        grid.add_column(justify="right", style="dim")
        grid.add_column(justify="left")
        grid.add_column(justify="right", style="dim")
        grid.add_column(justify="left")
        for left, right in stats["tiles"]:
            grid.add_row(left[0], left[1], right[0] if right else "", right[1] if right else "")
        return Panel(grid, title=f"[bold]PQC Readiness[/bold]  [dim]profile {self.profile_name}[/dim]",
                     border_style="blue", padding=(1, 2))


    # The plain-language view: each verdict is a band (or a domain or unmeasured row) put in
    # words a manager can act on without reading the scoring page. The wording comes from the
    # profile and is set up in __init__.
    NOT_MEASURED_REASONS: ClassVar = {
        "dns_failure": "Could not find this host (DNS).",
        "no_resolver": "No DNS resolver found; use --resolver.",
        "site_unreachable": "Could not reach the site.",
        "timeout": "No answer before the timeout.",
        "closed_during_handshake": "The server closed the connection during the handshake.",
    }

    def _site_cell(self, finding: HostFinding) -> str:
        """The name a person would type: a bare hostname for an ordinary website."""
        if finding.service == "domain" or finding.target.port == 0:
            return f"{finding.target.hostname} [dim]({self.domain.lower})[/dim]"
        protocol = finding.target.protocol or ""
        label = protocol if protocol.startswith("starttls:") else finding.service
        if finding.target.port == 443 and label == "tls":
            return finding.target.hostname
        return f"{finding.target.hostname}:{finding.target.port} [dim]({label})[/dim]"

    def _verdict(self, finding: HostFinding) -> tuple[str, str, str]:
        """(group, label, style) for one endpoint."""
        if finding.pq_readiness == "not_applicable":
            name = self.domain.label
            words, kind = self._domain_result(finding)
            label = f"{name} {words}" if kind == "ok" else f"{name}: {words}"
            return name, label, {"ok": "green", "issues": "yellow", "not_observed": "dim"}[kind]
        if finding.readiness_band is None:
            return "Not measured", "Not measured", "dim"
        if self._post_quantum_unchecked(finding):
            return self.pq_unchecked, self.pq_unchecked, "yellow"
        label, style = self.verdicts[finding.readiness_band]
        return label, label, style

    @staticmethod
    def _post_quantum_unchecked(finding: HostFinding) -> bool:
        """A band 2 row whose post-quantum group probe got no answer. Its band is what the
        groups that answered say, and band 3 is not ruled out, so the row says it could not be
        checked. A lower band is a problem already known: it keeps its own result and step,
        so the known problem is not hidden behind the unknown one."""
        return finding.readiness_band == 2 and bool(finding.observations.get("post_quantum_support_not_observed"))

    @staticmethod
    def _first_sentence(text: str) -> str:
        head = text.split(". ")[0].strip()
        return head if head.endswith(".") else head + "."

    def _next_step(self, finding: HostFinding) -> str:
        """The most useful thing to do for this endpoint. One step, or two on a band 4 row."""
        if finding.pq_readiness != "not_applicable" and finding.readiness_band is None:
            reason = self.NOT_MEASURED_REASONS.get(finding.not_testable_reason or "")
            if reason:
                return reason
            # The endpoint answered, and what decides its result could not be judged: a key
            # exchange whose strength is not known, or a probe that read the key exchange and
            # got no answer. The scorer says which, and so does the row.
            explained = finding.confidentiality_explanation or ""
            why = (
                explained[len("Not measured ("):-2]
                if explained.startswith("Not measured (") and explained.endswith(").") else None
            )
            # It did connect, so "Could not connect" would be wrong here.
            if why and finding.observations.get("key_exchange_not_observed"):
                return why[:1].upper() + why[1:] + "."
            if finding.handshake_errors:
                detail = finding.handshake_errors[0]
                return "Could not connect: " + (detail if len(detail) <= 70 else detail[:67] + "...")
            if why:
                return why[:1].upper() + why[1:] + "."
            return "Could not measure this endpoint."
        if self._post_quantum_unchecked(finding):
            return self.pq_unchecked_step
        if self.engine is None:
            return ""
        actions = actions_for(finding, self.engine)
        if not actions:
            return ""
        # Band 3 is the case the tool exists to catch: the server can already do it, so
        # "reorder the preference" is the right advice, not "enable post-quantum".
        if finding.readiness_band == 3:
            preferred = [a for a in actions if a.trigger.startswith("capability_exceeds")]
            if preferred:
                return self._first_sentence(preferred[0].brief)
        # Band 4 has post-quantum in use and is one step from the top band. One line was not
        # enough there. The most urgent action is often about the certificate, and a reader who
        # did it still saw the same verdict, for a reason the line never named. So the row
        # shows two steps. First the key exchange step that answers the verdict: reordering,
        # where the server can already do better, and the readiness state's own advice
        # otherwise. It carries a note, because a stronger key exchange is only used with
        # clients that offer it. Then the most urgent other step.
        if finding.readiness_band == 4:
            answer = next(
                (a for a in actions if a.trigger.startswith("capability_exceeds")),
                next((a for a in actions if a.trigger == finding.pq_readiness), None),
            )
            if answer is not None:
                first = self._first_sentence(answer.brief)[:-1] + f" ({rule_files.key_exchange_note()})."
                others = [a for a in actions if a is not answer]
                if not others:
                    return first
                return f"1. {first}\n2. {self._first_sentence(others[0].brief)}"
        # Bands 0 and 1 are weak today. Fixing that (old TLS, broken ciphers) comes before
        # adding post-quantum, and TLS 1.2 cannot carry a post-quantum key exchange anyway.
        if finding.readiness_band in (0, 1):
            # Only urgent problems (old TLS, broken ciphers) jump the queue. A certificate to
            # renew some day is not more important than turning on post-quantum.
            today = [a for a in actions if a.trigger != finding.pq_readiness and a.priority == 1]
            if today:
                return self._first_sentence(today[0].brief)
        return self._first_sentence(actions[0].brief)

    def _write_simple(self, console: Console) -> None:
        rows = []
        for finding in self.findings:
            group, label, style = self._verdict(finding)
            rows.append((self.verdict_order.index(group), group, label, style, finding))
        rows.sort(key=lambda row: (row[0], row[4].target.hostname, row[4].target.port))

        table = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False, expand=True)
        table.add_column("Site", no_wrap=True, overflow="ellipsis", max_width=40)
        table.add_column("Result", no_wrap=True)
        table.add_column("What to do", overflow="fold", ratio=1)
        for _, _, label, style, finding in rows:
            table.add_row(self._site_cell(finding), f"[{style}]{label}[/{style}]", self._next_step(finding))
        console.print(table)

        counts = Counter(row[1] for row in rows)
        total = len(rows)
        # A verdict is a few words and reads in lower case. The domain row's name may be the
        # name of a mechanism, such as HSTS, which keeps its capitals.
        parts = [
            f"{counts[group]} {self.domain.lower if group == self.domain.label else group.lower()}"
            for group in self.verdict_order if counts[group]
        ]
        noun = "endpoint" if total == 1 else "endpoints"
        if total > 1:
            console.print(f"[bold]{total} {noun} checked:[/bold] " + ", ".join(parts))
        meanings = [
            f"[bold]{group}[/bold] = {self.verdict_meaning[group]}"
            for group in self.verdict_order
            if counts[group] and group != self.top_verdict
        ]
        if waiting := sum(self._waits_for_clients(finding) for finding in self.findings):
            meanings.append(
                f"[bold]{waiting} of {total}[/bold] {'puts' if waiting == 1 else 'put'} a post-quantum hybrid first that "
                "today's browsers do not offer, so browsers still get a classical key exchange"
            )
        if meanings:
            console.print("[dim]" + "\n".join(meanings) + "[/dim]")

    def write_terminal(self) -> None:
        # Auto-detect the terminal width. A hardcoded width is what made the borders interleave
        # with wrapped text on narrower terminals.
        console = Console()
        if self.simple:
            self._write_simple(console)
            return
        width = console.width
        # Determinable means "we reached a readiness verdict", not "we read a group name".
        # A TLS 1.2 host has no key exchange group we can name and is still definitively
        # classical, so counting group names understated how much the scan actually resolved.
        keys = {id(f): self._readiness_key(f) for f in self.findings}
        unmeasured = sum(key == "unknown" for key in keys.values())
        conf_scores, conf_partly = self._observed_scores("confidentiality")
        auth_scores, auth_partly = self._observed_scores("authentication")
        conf_ready = sum(self._score_is_ready(finding, "confidentiality") for finding in self.findings)
        auth_ready = sum(self._score_is_ready(finding, "authentication") for finding in self.findings)
        readiness_counts = {
            readiness: sum(key == readiness for key in keys.values())
            for readiness in self.readiness_order
        }
        certificate_hosts = [f for f in self.findings if f.certificate_fingerprints]
        post_quantum_keys = rule_files.post_quantum_signature_keys()
        classical_hosts = sum(
            all(
                (self.certs.get(fingerprint) is not None)
                and not any(
                    self.certs[fingerprint].pub_key_algo.upper() == key
                    or self.certs[fingerprint].pub_key_algo.upper().startswith(key + "-")
                    for key in post_quantum_keys
                )
                for fingerprint in finding.certificate_fingerprints
            )
            for finding in certificate_hosts
        )

        def distribution(scores: list[int]) -> str:
            counts = {band[1]: 0 for band in RISK_BANDS}
            for score in scores:
                counts[_risk_band(score)[1]] += 1
            return "  ".join(
                f"[{style}]{label} {counts[label]}[/{style}]"
                for _, label, style, _ in RISK_BANDS
            )

        def percentage(part: int, whole: int, partly: int) -> str:
            shown = f"{part / whole * 100:.1f}%" if whole else "n/a"
            return shown + (f"  [dim]{rule_files.partly_observed_words('partly', partly)}[/dim]" if partly else "")

        def average(scores: list[int]) -> str:
            # Over fully observed rows only, and it says how many.
            if not scores:
                return "n/a"
            return f"{sum(scores) / len(scores):.1f} [dim]{rule_files.partly_observed_words('over', len(scores))}[/dim]"

        average_conf, average_auth = average(conf_scores), average(auth_scores)
        readiness_summary = "  ".join(
            f"[{self.readiness_style[name][1]}]{self.readiness_style[name][0]} {count}[/{self.readiness_style[name][1]}]"
            for name, count in readiness_counts.items() if count and name != "not_applicable"
        ) or "[dim]none[/dim]"

        # The summary says only what is true at the scale you scanned. A distribution, an
        # average and a "100.0% determinable" are statements about a population; printed over
        # one host they repeat the row below them in a way that reads as noise, and noise in a
        # compliance tool trains people to skim past the part that matters.
        total = len(self.findings)
        tiles: list[tuple[tuple[str, str], tuple[str, str] | None]] = []
        if total > 1:
            services = Counter(f.service for f in self.findings)
            mix = "  ".join(f"{name} {count}" for name, count in sorted(services.items()))
            # "Hosts scanned 7" was wrong after --discover found seven services on one host,
            # and the count a reader needs is how many of each kind they are looking at.
            tiles.append((
                ("Endpoints", f"{total} [dim]on {len({f.target.hostname for f in self.findings})} host(s)[/dim]"),
                ("PQ readiness", readiness_summary),
            ))
            if len(services) > 1:
                tiles.append((("Services", mix), None))
        # Over one host, "Hosts scanned 1", "PQ readiness HYBRID 1" and the endpoint name all
        # restate the single row printed directly underneath. What is left worth printing is
        # provenance, which the tiles below add.
        if total >= 10:
            tiles += [
                (("Conf ready", percentage(conf_ready, len(conf_scores), conf_partly)),
                 ("Conf spread", distribution(conf_scores))),
                (("Auth ready", percentage(auth_ready, len(auth_scores), auth_partly)),
                 ("Auth spread", distribution(auth_scores))),
                (("Avg conf/auth", f"{average_conf} / {average_auth}"),
                 ("Classical certs", f"{classical_hosts} of {len(certificate_hosts)}")),
            ]
        elif total > 1:
            tiles.append(
                (("Avg conf/auth", f"{average_conf} / {average_auth}"),
                 ("Classical certs", f"{classical_hosts} of {len(certificate_hosts)}"))
            )
        # Only worth a line when something actually went unmeasured. "100% determinable" is
        # not news; "3 not measured" is.
        if unmeasured:
            tiles.append((("Not measured", f"[yellow]{unmeasured} of {total}[/yellow]"), None))
        # Provenance, so a verdict is attributable to the endpoint rather than to the scanner.
        tiles.append(
            (("Profile", f"{self.profile_name} [dim]{self.metadata.get('rules_version', '')}[/dim]"),
             ("OpenSSL", str(self.metadata.get("openssl_version", "not recorded"))))
        )
        if self.metadata.get("scope_file"):
            tiles.append((("Scope file", str(self.metadata.get("scope_file"))), None))

        self._summary_stats = {"tiles": tiles, "unmeasured": unmeasured}
        console.print(self._summary_panel(self._summary_stats))

        # Narrow terminals drop the optional columns rather than wrapping into unreadable rows.
        compact = width < 100 and not self.wide
        table = Table(
            box=box.SIMPLE_HEAVY, header_style="bold", expand=True, pad_edge=False, padding=(0, 1),
        )
        table.add_column("Endpoint", no_wrap=True, overflow="ellipsis", max_width=34, min_width=16)
        if not compact:
            table.add_column("Version", no_wrap=True, min_width=7)
        table.add_column("Key exchange", no_wrap=True, overflow="ellipsis", max_width=34, min_width=14)
        # One column, not two. The band subsumes readiness - 4 and 5 ARE post-quantum, 3 is
        # classical-but-capable, 2 and 1 are classical, 0 is broken - so printing both said
        # the same thing twice and made the reader check which one to trust.
        table.add_column("Status", no_wrap=True, overflow="ellipsis", min_width=self.STATUS_WIDTH, max_width=self.STATUS_WIDTH)
        table.add_column("Conf risk", justify="right", no_wrap=True, min_width=9)
        table.add_column("Auth risk", justify="right", no_wrap=True, min_width=9)
        if self.wide:
            table.add_column("Chain", no_wrap=True, overflow="ellipsis", max_width=24)
            table.add_column("Probe", no_wrap=True)
        if not compact:
            table.add_column("Findings", no_wrap=True, overflow="ellipsis", ratio=1, min_width=12)

        def sort_key(finding: HostFinding):
            return (self.readiness_order.index(keys[id(finding)]), -(finding.confidentiality_score or -1))

        ordered = sorted(self.findings, key=sort_key)
        previous_readiness = None
        for finding in ordered:
            readiness = keys[id(finding)]
            if previous_readiness is not None and readiness != previous_readiness:
                table.add_section()
            previous_readiness = readiness

            tls = finding.version or finding.tls_version or (finding.max_supported_tls if finding.obsolete_tls_only else None) or "n/a"
            group = "obsolete TLS" if finding.obsolete_tls_only else finding.negotiated_group
            # Capability is shown inline rather than as its own column: what an endpoint COULD
            # do only matters where it differs from what it actually negotiates.
            if finding.capability_exceeds_default and finding.best_supported_group:
                group = f"{group} [dim](can: {finding.best_supported_group})[/dim]"
            items = _display_findings(finding)
            labels: list[str] = []
            for item in items:
                label = self._short_finding(item)
                if label not in labels:
                    labels.append(label)
            shown = ", ".join(labels[:2]) + (f" [dim]+{len(labels) - 2}[/dim]" if len(labels) > 2 else "")
            label, style = self.readiness_style[readiness]

            row = [self._endpoint_cell(finding)]
            if not compact:
                row.append(tls)
            row.extend([
                group,
                self._status_cell(finding, style, label),
                self._score_cell(finding.confidentiality_score),
                self._score_cell(finding.authentication_score),
            ])
            if self.wide:
                row.append(finding.chain_classification if finding.chain_classification else "[dim]none[/dim]")
                row.append(finding.probe_method or "[dim]n/a[/dim]")
            if not compact:
                row.append(shown or "[dim]none[/dim]")
            table.add_row(*row)

        console.print(table)
        # Only the bands actually on screen. The full 0-5 legend under a table holding one
        # band is five lines of definitions for something the reader is not looking at, and
        # a legend that is mostly irrelevant is one they stop reading.
        #
        # This line is the key to the Status column: the number is the band, not a count. It
        # used to print "4 post-quantum in use  2 sound classical" under a table holding eight
        # and one of them, and it read as a count that was wrong. Each entry now says
        # "band = meaning" and carries the real number of rows in brackets, counted from what
        # the Status cells show.
        in_column = Counter(self._status_shown(f, keys[id(f)]) for f in self.findings)
        entries = [
            f"[{self.BAND_STYLE[band]}]{band}[/{self.BAND_STYLE[band]}] = {text} ({in_column[band]})"
            for band, text in self.band_legend if in_column[band]
        ]
        if in_column["unknown"]:
            entries.append(f"[dim]UNKNOWN = not measured ({in_column['unknown']})[/dim]")
        if in_column["not_applicable"]:
            entries.append(f"[dim]{self.domain.lower} = {self.domain.legend} ({in_column['not_applicable']})[/dim]")
        # Packed a whole entry at a time, so a narrow terminal never ends one line with a
        # band number and starts the next with its meaning.
        key_lines = ["[dim]Status key, endpoints in brackets:[/dim]"]
        for position, entry in enumerate(entries):
            joined = f"{key_lines[-1]}{'  ' if position else ' '}{entry}"
            if position and Text.from_markup(joined).cell_len > width:
                key_lines.append(entry)
            else:
                key_lines[-1] = joined
        console.print(
            "\n".join(key_lines)
            + f"\n[dim]{rule_files.risk_score_legend()}[/dim]"
        )
        if any(
            f.service == "ipsec" and any(item.startswith("ike_peer_authentication") for item in f.rule_findings)
            for f in self.findings
        ):
            # Why that column is empty on an IKE row: the scan does not see who the gateway is.
            console.print(
                "[dim]IKE rows: no Auth risk. Peer authentication is not observed, "
                "it needs credentials.[/dim]"
            )
        if compact:
            console.print("[dim]Narrow terminal: columns hidden. Use --wide or a wider window.[/dim]")

        if self.engine is not None:
            every = consolidate(self.findings, self.engine)
            # Five, beside the advice the profile puts first. Counting that too would hide one.
            actions = every[:5 + sum(action.leads for action in every)]
            if actions:
                console.print()
                # A recommendation without the endpoint it applies to is not actionable:
                # an estate can hold several VPNs and a dozen SSH hosts, and "12 hosts" does
                # not tell anyone which box to log into. Every row names its endpoints, and
                # each endpoint names its service.
                action_table = Table(
                    box=box.SIMPLE, header_style="bold", title_justify="left",
                    title="[bold]Recommendations[/bold]",
                    expand=True, pad_edge=False,
                )
                action_table.add_column("#", justify="right", no_wrap=True, min_width=2)
                action_table.add_column("Effort", no_wrap=True, min_width=11)
                action_table.add_column("Do this", overflow="ellipsis", no_wrap=True, ratio=2)
                # Folded, not truncated. "cloudflare.com:44..." names no endpoint at all,
                # and the whole point of the column is that the reader can act on it.
                action_table.add_column("Applies to", overflow="fold", ratio=1, min_width=22)
                for index, action in enumerate(actions, start=1):
                    style = "bold red" if action.priority == 1 else "yellow" if action.priority <= 3 else "dim"
                    # Every endpoint, not a sample. "+2 more" hides exactly the VPN or the
                    # SSH host the reader is trying to find, which is the whole point of the
                    # column. The cap is only there to stop a fleet-wide action filling the
                    # screen; the HTML report always lists all of them.
                    endpoints = action.hosts[:12]
                    extra = len(action.hosts) - len(endpoints)
                    applies = ", ".join(endpoints) + (f" +{extra} more in the report" if extra else "")
                    action_table.add_row(
                        str(index), action.effort, f"[{style}]{action.brief}[/{style}]", applies,
                    )
                console.print(action_table)
                console.print(
                    "[dim]Every affected endpoint, per recommendation, is in the HTML report (-o DIR).[/dim]"
                )

        # Errors live below the table. Inline, a single long error exploded the row height and
        # made the borders interleave with wrapped text.
        issues = [f for f in self.findings if f.handshake_errors]
        if issues:
            console.print()
            issue_table = Table(box=box.SIMPLE, header_style="bold", title_justify="left",
                                title="[bold]Issues[/bold]")
            issue_table.add_column("Host", no_wrap=True, overflow="ellipsis", max_width=34)
            issue_table.add_column("Detail", overflow="fold")
            for finding in issues:
                issue_table.add_row(
                    f"{finding.target.hostname}:{finding.target.port}",
                    "\n".join(finding.handshake_errors),
                )
            console.print(issue_table)

        if self.explain:
            console.print("\n[bold]Score Explanations[/bold]")
            for finding in self.findings:
                console.print(Panel(
                    f"[bold]{finding.target.hostname}:{finding.target.port}[/bold]\n"
                    f"Confidentiality:\n{finding.confidentiality_explanation or 'n/a'}\n\n"
                    f"Authentication:\n{finding.authentication_explanation or 'n/a'}",
                    title="Host Details",
                ))


    def write_csv(self, filepath: str) -> None:
        """One row per endpoint, for a spreadsheet or a ticketing import."""
        columns = ["Endpoint", "Service", "Version", "Group", "PQ State", "Findings",
                   "Conf score", "Auth score", "Chain class", "Errors"]
        with open(filepath, "w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(columns)
            for finding in self.findings:
                version = finding.version or finding.tls_version or (
                    finding.max_supported_tls if finding.obsolete_tls_only else "None"
                )
                group = "Obsolete TLS" if finding.obsolete_tls_only else finding.negotiated_group
                chain = (
                    f"{finding.chain_classification} ({finding.chain_classification_reason})"
                    if finding.chain_classification else "None"
                )
                writer.writerow([
                    f"{finding.target.hostname}:{finding.target.port}",
                    finding.service,
                    version,
                    group,
                    finding.pq_status,
                    # The same list the table and the HTML report show, so the three exports
                    # of one scan cannot disagree about what was found.
                    ", ".join(_display_findings(finding)) or "None",
                    finding.confidentiality_score,
                    finding.authentication_score,
                    chain,
                    "; ".join(finding.handshake_errors) or "None",
                ])

    @classmethod
    def _band_color(cls, score):
        if score is None:
            return cls.STATUS["muted"]
        return cls.STATUS[_risk_band(score)[3]]

    def _html_context(self) -> dict:
        total = len(self.findings)
        conf_scored = sum(f.confidentiality_score is not None for f in self.findings)
        auth_scored = sum(f.authentication_score is not None for f in self.findings)
        conf, conf_partly = self._observed_scores("confidentiality")
        auth, auth_partly = self._observed_scores("authentication")

        keys = {id(f): self._readiness_key(f) for f in self.findings}
        # A domain row has no key exchange, so it is neither in the readiness mix nor in the
        # number the mix is a percentage of. Dividing by every row understated "% using PQ",
        # which is exactly the figure a published benchmark leads with.
        domain_rows = sum(k == "not_applicable" for k in keys.values())
        pq_total = total - domain_rows
        readiness_rows = []
        for key, (label, status) in self.readiness_html.items():
            if key == "not_applicable":
                continue
            count = sum(k == key for k in keys.values())
            readiness_rows.append({
                "key": key, "label": label, "color": self.STATUS[status], "count": count,
                "pct": round(count / pq_total * 100) if pq_total else 0,
            })

        def buckets(scores):
            widest = 0
            out = []
            for _, label, _, status in RISK_BANDS:
                count = sum(_risk_band(score)[1] == label for score in scores)
                widest = max(widest, count)
                out.append({"label": label, "count": count, "color": self.STATUS[status]})
            for bucket in out:
                bucket["pct"] = round(bucket["count"] / widest * 100) if widest else 0
            return out

        # Over fully observed rows only; the partly observed ones are named and left out.
        distributions = [
            {"title": title, "buckets": buckets(scores),
             "average": f"{sum(scores) / len(scores):.1f}" if scores else "n/a",
             "over": rule_files.partly_observed_words("over", len(scores)),
             "partly": rule_files.partly_observed_words("partly", partly) if partly else ""}
            for title, scores, partly in (("Confidentiality risk", conf, conf_partly),
                                          ("Authentication risk", auth, auth_partly))
        ]

        order = {key: index for index, key in enumerate(self.readiness_order)}
        ordered = sorted(
            self.findings,
            key=lambda f: (order.get(keys[id(f)], 9), -(f.confidentiality_score or -1)),
        )
        rows = []
        for finding in ordered:
            key = keys[id(finding)]
            label, status = self.readiness_html[key]
            color = self.STATUS[status]
            host = f"{finding.target.hostname}:{finding.target.port}"
            if key == "not_applicable":
                label, band = self._email_web_result(finding)
                color = self.STATUS[band[3]] if band else color
                host = finding.target.hostname
            items = _display_findings(finding)
            rows.append({
                "host": host,
                "service": finding.service,
                "anchor": _anchor(finding),
                "tls": finding.version or finding.tls_version or (finding.max_supported_tls if finding.obsolete_tls_only else "n/a"),
                "group": "obsolete TLS" if finding.obsolete_tls_only else finding.negotiated_group,
                "capability": finding.best_supported_group if finding.capability_exceeds_default else None,
                "readiness_key": key, "readiness_label": label, "readiness_color": color,
                "conf": finding.confidentiality_score if finding.confidentiality_score is not None else "n/a",
                "auth": finding.authentication_score if finding.authentication_score is not None else "n/a",
                "conf_color": self._band_color(finding.confidentiality_score),
                "auth_color": self._band_color(finding.authentication_score),
                "findings": items,
                "conf_explanation": finding.confidentiality_explanation,
                "auth_explanation": finding.authentication_explanation,
                "actions": [
                    {"effort": item.effort, "action": item.action, "why": item.why}
                    for item in (actions_for(finding, self.engine) if self.engine else [])
                ],
            })

        issues = [
            {"host": f"{f.target.hostname}:{f.target.port}", "detail": "; ".join(f.handshake_errors)}
            for f in self.findings if f.handshake_errors
        ]
        anchor_by_label = {endpoint_label(f): _anchor(f) for f in self.findings}
        offered = sorted({group for f in self.findings for group in (f.pq_groups_offered or [])})
        return {
            "profile_name": self.profile_name,
            "rules_version": self.metadata.get("rules_version"),
            "text": self.text,
            "risk_score_legend": rule_files.risk_score_legend(),
            # Checks the scanner has that this profile leaves off. Listed so that a
            # requirement nobody looked at is never read as one that was met.
            "checks_off": self.checks_off,
            # Requirements of the standard no scan can see, with the reason for each.
            "not_observable": self.not_observable,
            "meta": {
                "operator": self.metadata.get("operator"),
                "engagement": self.metadata.get("engagement"),
                "scan_time": self.metadata.get("scan_time"),
                "tool_version": self.metadata.get("tool_version"),
                "authorised": self.metadata.get("authorised", "unknown"),
                "scope_file": self.metadata.get("scope_file"),
                "probe_method": self.metadata.get("probe_method", "native"),
                "openssl_version": self.metadata.get("openssl_version"),
                "groups_offered": offered,
                # The hosts --revocation contacted. Absent where it was not asked for.
                **(
                    {"revocation_hosts": self.metadata["revocation_hosts"]}
                    if "revocation_hosts" in self.metadata else {}
                ),
            },
            "summary": {
                "total": total,
                "pq_total": pq_total,
                "domain_rows": domain_rows,
                # How a domain row is named, and what it checked, for this profile.
                "domain_name": self.domain.lower,
                "domain_checked": self.domain.checked,
                "conf_measured": conf_scored,
                "auth_measured": auth_scored,
                "readiness": {row["key"]: row["count"] for row in readiness_rows},
                "readiness_rows": readiness_rows,
                # One summary tile per state the profile declares, in its order.
                "readiness_tiles": [
                    {**tile, "note": self._tile_note(tile, keys), "count": sum(k == tile["key"] for k in keys.values())}
                    for tile in self.readiness_tiles
                ],
                "distributions": distributions,
            },
            "rows": rows,
            "issues": issues,
            "actions": [
                {
                    "priority": action.priority, "effort": action.effort, "action": action.action,
                    "priority_color": self.STATUS["critical"] if action.priority == 1
                    else self.STATUS["warning"] if action.priority <= 3 else self.STATUS["muted"],
                    "why": action.why,
                    # Each affected endpoint links to its own row, so a reader can go from
                    # "do this" to the evidence for the exact service it applies to.
                    "hosts": [
                        {"label": label, "anchor": anchor_by_label.get(label)}
                        for label in action.hosts
                    ],
                }
                for action in (consolidate(self.findings, self.engine) if self.engine else [])
            ],
            "certs": sorted(self.certs.values(), key=lambda c: (c.subject_cn or "").lower()),
        }

    def write_html(self, filepath: str) -> None:
        with open(filepath, "w") as handle:
            handle.write(_template().render(**self._html_context()))

