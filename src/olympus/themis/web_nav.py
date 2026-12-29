"""Primary navigation of the Themis web UI, grouped by task (WEB-11).

One table drives the menu, its permission filter and the current-page marker, so a
new page cannot appear in one and be missing from another. Hiding an entry is a
convenience: every page still checks its own scope on the server.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from olympus.core.i18n import msg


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
    NavGroup(msg("Overview"), (NavEntry("/", msg("Overview"), "jobs:read"),)),
    NavGroup(
        msg("Assessments"),
        (
            NavEntry(
                "/assessments/new",
                msg("New assessment"),
                "jobs:write",
                msg("Choose one tool and a target"),
            ),
            NavEntry(
                "/assessments/smart",
                msg("Smart Scan"),
                "jobs:write",
                msg("Get a proposed sequence of tools"),
            ),
            NavEntry("/jobs", msg("Jobs"), "jobs:read", msg("Follow running and finished scans")),
            NavEntry(
                "/schedules",
                msg("Schedules"),
                "jobs:read",
                msg("Repeat scans and see what changed"),
            ),
            NavEntry(
                "/engagements", msg("Engagements"), "engagements:read", msg("Authorized work")
            ),
            NavEntry("/athena", msg("Athena"), "athena:read", msg("Plan a multi-step assessment")),
            NavEntry(
                "/ai", msg("AI console"), "athena:read", msg("Inspect a recorded AI workflow")
            ),
        ),
    ),
    NavGroup(
        msg("Results"),
        (
            NavEntry("/findings", msg("Findings"), "findings:read", msg("Review and triage")),
            NavEntry(
                "/findings/diff",
                msg("Scan diff"),
                "findings:read",
                msg("What changed between scans"),
            ),
            NavEntry(
                "/findings/attack", msg("ATT&CK"), "findings:read", msg("Related attack techniques")
            ),
            NavEntry(
                "/correlations",
                msg("Correlations"),
                "findings:read",
                msg("Findings that go together"),
            ),
            NavEntry("/explain", msg("Explain"), "findings:read", msg("Why a finding matters")),
            NavEntry("/incidents", msg("Incidents"), "incidents:read", msg("Recorded incidents")),
        ),
    ),
    NavGroup(
        msg("Analysis"),
        (
            NavEntry("/argus", msg("Argus"), "argus:read", msg("Subdomains from certificates")),
            NavEntry("/artemis", msg("Artemis"), "artemis:read", msg("Web server fingerprint")),
            NavEntry("/helios", msg("Helios"), "helios:read", msg("Service identification")),
            NavEntry("/hermes", msg("Hermes"), "hermes:read", msg("Secrets in text")),
            NavEntry("/apollo", msg("Apollo"), "apollo:read", msg("Detection rules on logs")),
            NavEntry("/metis", msg("Metis"), "metis:read", msg("Indicators from reports")),
            NavEntry("/minerva", msg("Minerva"), "minerva:read", msg("Evidence integrity")),
            NavEntry("/proteus", msg("Proteus"), "proteus:read", msg("Awareness campaigns")),
        ),
    ),
    NavGroup(
        msg("Administration"),
        (
            NavEntry("/tools", msg("Tools"), "capabilities:read", msg("Which engines are ready")),
            NavEntry(
                "/advanced", msg("Advanced"), "capabilities:read", msg("Tools and permissions")
            ),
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
