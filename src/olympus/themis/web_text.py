"""Reader-facing wording of the Themis web UI."""

from __future__ import annotations

#: Codes whose plain reading would mislead or keep an acronym in the wrong case.
_LABELS = {
    "cli": "Command line",
    "cve": "CVE",
    "host": "Host or IP address",
    "sha256": "SHA-256",
    "succeeded": "Completed",
    "partial": "Partial coverage",
    "timed_out": "Timed out",
    "policy_denied": "Blocked by policy",
    "url": "Web address (URL)",
}


def human_label(code: object) -> str:
    """Turn an internal code such as ``timed_out`` into words a reader expects."""
    text = str(code)
    known = _LABELS.get(text)
    if known is not None:
        return known
    words = text.replace("_", " ").replace("-", " ").strip()
    return words[:1].upper() + words[1:]
