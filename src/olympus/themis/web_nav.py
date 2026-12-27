"""Primary navigation of the Themis web UI, grouped by task (WEB-11).

One table drives the menu, its permission filter and the current-page marker, so a
new page cannot appear in one and be missing from another. Hiding an entry is a
convenience: every page still checks its own scope on the server.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass


@dataclass(frozen=True)
class NavEntry:
    """One page: its address, its name, what it is for and the scope it needs."""

    href: str
    label: str
    scope: str
    hint: str = ""


@dataclass(frozen=True)
class NavGroup:
    """A first-level menu item. A group with no label of its own page opens a panel."""

    label: str
    entries: tuple[NavEntry, ...]


#: First-level items. The first group holds one page and is shown as a plain link.
NAV_GROUPS: tuple[NavGroup, ...] = (
    NavGroup("Overview", (NavEntry("/", "Overview", "jobs:read"),)),
    NavGroup(
        "Assessments",
        (
            NavEntry(
                "/assessments/new", "New assessment", "jobs:write", "Choose one tool and a target"
            ),
            NavEntry(
                "/assessments/smart",
                "Smart Scan",
                "jobs:write",
                "Get a proposed sequence of tools",
            ),
            NavEntry("/jobs", "Jobs", "jobs:read", "Follow running and finished scans"),
            NavEntry("/engagements", "Engagements", "engagements:read", "Authorized work"),
            NavEntry("/athena", "Athena", "athena:read", "Plan a multi-step assessment"),
        ),
    ),
    NavGroup(
        "Results",
        (
            NavEntry("/findings", "Findings", "findings:read", "Review and triage"),
            NavEntry("/findings/diff", "Scan diff", "findings:read", "What changed between scans"),
            NavEntry("/findings/attack", "ATT&CK", "findings:read", "Related attack techniques"),
            NavEntry("/correlations", "Correlations", "findings:read", "Findings that go together"),
            NavEntry("/explain", "Explain", "findings:read", "Why a finding matters"),
            NavEntry("/incidents", "Incidents", "incidents:read", "Recorded incidents"),
        ),
    ),
    NavGroup(
        "Analysis",
        (
            NavEntry("/argus", "Argus", "argus:read", "Subdomains from certificates"),
            NavEntry("/artemis", "Artemis", "artemis:read", "Web server fingerprint"),
            NavEntry("/helios", "Helios", "helios:read", "Service identification"),
            NavEntry("/hermes", "Hermes", "hermes:read", "Secrets in text"),
            NavEntry("/apollo", "Apollo", "apollo:read", "Detection rules on logs"),
            NavEntry("/metis", "Metis", "metis:read", "Indicators from reports"),
            NavEntry("/minerva", "Minerva", "minerva:read", "Evidence integrity"),
            NavEntry("/proteus", "Proteus", "proteus:read", "Awareness campaigns"),
        ),
    ),
    NavGroup(
        "Administration",
        (
            NavEntry("/tools", "Tools", "capabilities:read", "Which engines are ready"),
            NavEntry("/advanced", "Advanced", "capabilities:read", "Tools and permissions"),
        ),
    ),
)

NAV_ENTRIES: tuple[NavEntry, ...] = tuple(entry for group in NAV_GROUPS for entry in group.entries)


def visible_groups(scopes: Collection[str]) -> tuple[NavGroup, ...]:
    """Return the groups an identity can use, without entries it would be refused."""
    groups = (
        NavGroup(group.label, tuple(entry for entry in group.entries if entry.scope in scopes))
        for group in NAV_GROUPS
    )
    return tuple(group for group in groups if group.entries)


def active_href(path: str) -> str:
    """Return the ``href`` of the entry that owns ``path``, or ``""``.

    A detail page such as ``/jobs/<id>`` keeps its section current, and the longest
    match wins so ``/findings/diff`` marks "Scan diff" rather than "Findings".
    ``/`` matches only the overview itself.
    """
    if path == "/":
        return "/"
    owners = [
        entry.href
        for entry in NAV_ENTRIES
        if entry.href != "/" and (path == entry.href or path.startswith(entry.href + "/"))
    ]
    return max(owners, key=len, default="")
