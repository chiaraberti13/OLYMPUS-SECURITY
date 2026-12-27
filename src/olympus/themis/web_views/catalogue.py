"""Read-only access to the configured findings and incidents."""

from __future__ import annotations

from pathlib import Path

from olympus.core.i18n import msg
from olympus.core.models import Finding, Incident
from olympus.findings.store import SqliteFindingTransitionStore
from olympus.minerva.triage import load_incidents
from olympus.themis.web_context import safe
from olympus.vulcan.aggregate import AggregationError, load_findings


class FindingsUnavailable(Exception):
    """A findings bundle could not be read; the detail is already a safe string."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


def load_findings_from(directory: Path) -> list[Finding]:
    """Load every ``*.json`` finding bundle in ``directory``, bounded.

    The bundles are the same read-only producer artifacts the CLI consumes
    (``olympus vulcan findings``), loaded through the identical strict,
    bounded :func:`load_findings`. A bundle that cannot be read or parsed
    raises :class:`FindingsUnavailable` so the page is honest about a broken
    input rather than silently showing fewer findings than exist.
    """
    try:
        root = directory.resolve()
        if not root.is_dir():
            raise FindingsUnavailable(msg("the findings directory is unavailable"))
        paths = sorted(path for path in root.glob("*.json") if path.is_file())
    except FindingsUnavailable:
        raise
    except (OSError, RuntimeError) as exc:
        raise FindingsUnavailable(msg("the findings directory is unavailable")) from exc
    if not paths:
        return []
    try:
        return load_findings(paths)
    except AggregationError as exc:
        raise FindingsUnavailable(safe(str(exc))) from exc
    except OSError as exc:
        raise FindingsUnavailable(msg("a findings bundle could not be read")) from exc


def load_incidents_catalogue(incidents_directory: Path) -> list[Incident] | None:
    """Load the configured incident directory, or ``None`` when unreadable.

    Each file is a read-only ``olympus.incident`` document produced by
    ``olympus minerva triage`` (:func:`load_incidents`). A missing, broken or
    malformed directory returns ``None`` so the dashboard and catalogue can
    display an explicit unavailable state rather than inventing a count.
    """
    try:
        root = incidents_directory.resolve()
        if not root.is_dir():
            return None
        paths = sorted(path for path in root.glob("*.json") if path.is_file())
        return load_incidents(paths)
    except (OSError, RuntimeError, ValueError):
        return None


def open_transition_store(findings_database: Path | None) -> SqliteFindingTransitionStore | None:
    """Open the append-only lifecycle store, or ``None`` when not configured."""
    if findings_database is None:
        return None
    return SqliteFindingTransitionStore(findings_database)


def effective_finding(finding: Finding, store: SqliteFindingTransitionStore | None) -> Finding:
    """Return ``finding`` with its *current* status folded from recorded history.

    The bundle carries the status at production time; the durable lifecycle
    lives in the append-only transition store. The latest recorded transition
    is the finding's effective status, so a triage decision made in the
    browser is reflected everywhere the finding is shown — without ever
    rewriting the immutable producer artifact.
    """
    if store is None:
        return finding
    history = store.history(finding.finding_id)
    if not history:
        return finding
    return finding.model_copy(update={"status": history[-1].to_status})
