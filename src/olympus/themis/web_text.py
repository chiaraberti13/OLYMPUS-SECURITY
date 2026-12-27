"""Reader-facing wording of the Themis web UI."""

from __future__ import annotations

from olympus.core.i18n import msg

#: Codes whose plain reading would mislead or keep an acronym in the wrong case.
_LABELS = {
    "cli": msg("Command line"),
    "cve": msg("CVE"),
    "host": msg("Host or IP address"),
    "sha256": msg("SHA-256"),
    "succeeded": msg("Completed"),
    "partial": msg("Partial coverage"),
    "timed_out": msg("Timed out"),
    "policy_denied": msg("Blocked by policy"),
    "url": msg("Web address (URL)"),
}


def human_label(code: object) -> str:
    """Turn an internal code such as ``timed_out`` into words a reader expects."""
    text = str(code)
    known = _LABELS.get(text)
    if known is not None:
        return known
    words = text.replace("_", " ").replace("-", " ").strip()
    return words[:1].upper() + words[1:]
