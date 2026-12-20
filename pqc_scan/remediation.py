"""Turn findings into what to actually do about them.

A score tells someone how bad it is. An action tells them what to change. The advice lives in
the rule profile next to the classifications, so it stays with the control it came from and can
be edited without touching code.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from pqc_scan import schema
from pqc_scan.models import HostFinding
from pqc_scan.parsers import RuleEngine

# How many suites a terminal table names before it counts the rest. Reports name them all.
NAMED_IN_BRIEF = 3

EFFORT_ORDER = {"config": 0, "certificate": 1, "vendor": 2, "design": 3}


@dataclass
class Action:
    priority: int
    effort: str
    action: str
    why: str
    trigger: str
    hosts: list[str] = field(default_factory=list)
    leads: bool = False
    # The profile's text with {suites} still in it, and the suites that go there. Empty for
    # advice that names none.
    template: str = ""
    suites: list[str] = field(default_factory=list)

    @property
    def same_as(self) -> tuple[str, str]:
        """What makes two actions one. Advice that names suites is one action per finding,
        whatever suites each host has: two findings may share their wording and not their suites."""
        finding = next((key for key in schema.SUITE_FINDINGS if self.trigger.startswith(key)), "")
        return (self.template, finding) if self.template else (self.action, "")

    @property
    def sort_key(self) -> tuple:
        # Advice the profile puts first leads. Then most urgent first, then the change that fixes the most hosts, then the easiest.
        return (not self.leads, self.priority, -len(self.hosts), EFFORT_ORDER.get(self.effort, 9))

    @property
    def brief(self) -> str:
        """The action for a narrow table: a long list of suites is cut and counted."""
        return _with_suites(self.template, self.suites, NAMED_IN_BRIEF) if self.template else self.action


def _with_suites(template: str, suites: list[str], limit: int | None = None) -> str:
    shown = suites[:limit]
    more = len(suites) - len(shown)
    names = ", ".join(shown) + (f" and {more} more" if more else "")
    return template.replace("{suites}", names or "the cipher suites this finding counts")


def endpoint_label(finding: HostFinding) -> str:
    """How an endpoint is named in advice.

    An estate can hold three VPN concentrators and a dozen SSH hosts. "12 hosts need a
    config change" tells the reader nothing they can act on, so every action carries the
    endpoints it applies to, and each one says which service it means.
    """
    if finding.service == "domain" or finding.target.port == 0:
        return f"{finding.target.hostname} (domain)"
    # A STARTTLS port names its upgrade: "starttls:smtp" tells an administrator which
    # daemon's configuration to open, where a bare "tls" does not.
    protocol = finding.target.protocol or ""
    service = protocol if protocol.startswith("starttls:") else finding.service
    return f"{finding.target.hostname}:{finding.target.port} ({service})"


def _match(name: str, table: dict) -> dict | None:
    """Longest key first, so NOT_APPROVED_AFTER_2030 never falls through to NOT_APPROVED."""
    for key in sorted(table, key=len, reverse=True):
        if name.startswith(key):
            return table[key]
    return None


def actions_for(finding: HostFinding, engine: RuleEngine) -> list[Action]:
    """The actions this one endpoint needs, most urgent first."""
    rules = engine.rules.get("remediation", {})
    finding_table = rules.get("findings", {})
    readiness_table = rules.get("readiness", {})
    host = endpoint_label(finding)

    actions: list[Action] = []
    seen: set[str] = set()

    if finding.not_testable_reason:
        return actions

    finding_entries = [
        (name, _match(name, finding_table)) for name in finding.rule_findings
    ]
    replaces_readiness = any(
        entry and entry.get("replaces_readiness", False)
        for _, entry in finding_entries
    )

    readiness = readiness_table.get(finding.pq_readiness)
    if readiness and not replaces_readiness:
        actions.append(Action(
            priority=readiness.get("priority", 3), effort=readiness.get("effort", "design"),
            action=readiness["action"], why=readiness.get("why", ""),
            trigger=finding.pq_readiness, hosts=[host],
        ))
        # A finding whose advice is the same as the state's is not shown a second time.
        seen.add(readiness["action"])

    for name, entry in finding_entries:
        if not entry or entry["action"] in seen:
            continue
        template = entry["action"] if "{suites}" in entry["action"] else ""
        if not template:
            seen.add(entry["action"])
        suites: list[str] = []
        if template:
            barred = engine.at(finding.target.classification).barred_accepted_suites(finding)
            suites = next((names for key, names in barred.items() if name.startswith(key)), [])
        actions.append(Action(
            priority=entry.get("priority", 3), effort=entry.get("effort", "config"),
            action=_with_suites(entry["action"], suites), why=entry.get("why", ""), trigger=name, hosts=[host],
            leads=entry.get("leads", False), template=template, suites=suites,
        ))

    return sorted(actions, key=lambda item: item.sort_key)


def consolidate(findings: list[HostFinding], engine: RuleEngine) -> list[Action]:
    """The same advice grouped across the estate.

    One configuration change usually fixes many endpoints, so the useful order is by how many
    hosts an action clears, not by walking the host list.
    """
    merged: dict[tuple[str, str], Action] = {}
    for finding in findings:
        for action in actions_for(finding, engine):
            # Two hosts that accept different suites still need one change, so they share an
            # action, and it names the suites of both.
            existing = merged.get(action.same_as)
            if existing:
                existing.hosts.extend(action.hosts)
                if existing.template:
                    existing.suites = sorted({*existing.suites, *action.suites})
                    existing.action = _with_suites(existing.template, existing.suites)
            else:
                merged[action.same_as] = action
    for action in merged.values():
        action.hosts = sorted(set(action.hosts))
    return sorted(merged.values(), key=lambda item: item.sort_key)
