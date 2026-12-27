"""What several Themis command areas share."""

from __future__ import annotations

import json

import typer

from olympus.core.coverage import RunStatus, classify_run_status, exit_code_for
from olympus.core.exit_codes import ExitCode
from olympus.core.paths import audit_log_path
from olympus.integrations.diagnostics import Check, Report

#: Themis writes this audit log whether or not the operator asked for it, so it
#: defaults to the per-user state directory rather than the working directory.
DEFAULT_THEMIS_AUDIT_LOG = str(audit_log_path("themis-audit.ndjson"))


def read_api_key(api_key_env: str) -> str:
    """Read the API key, falling back from the canonical name to the legacy one.

    The default env var was renamed ``OLYMPUS_AEGIS_API_KEY`` ->
    ``OLYMPUS_THEMIS_API_KEY`` (ROADMAP ``DEV-I``). When the caller keeps the new
    default and only the legacy variable is set, the legacy value is still used.
    """
    import os

    value = os.environ.get(api_key_env, "")
    if not value and api_key_env == "OLYMPUS_THEMIS_API_KEY":
        value = os.environ.get("OLYMPUS_AEGIS_API_KEY", "")
    return value


def emit_report(report: Report) -> None:
    typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))


def job_exit_code(job: object) -> ExitCode:
    """Reduce a Themis job state to the canonical process contract."""
    state = getattr(getattr(job, "state", None), "value", None)
    if state == "partial":
        return exit_code_for(RunStatus.PARTIAL)
    if state in {"failed", "timed_out"}:
        return exit_code_for(RunStatus.FAILED)
    if state == "cancelled":
        return exit_code_for(RunStatus.CANCELLED)
    if state == "policy_denied":
        return ExitCode.NOT_AUTHORIZED
    if state == "succeeded":
        result = getattr(job, "result", None)
        findings = result.get("finding_count", 0) if isinstance(result, dict) else 0
        count = findings if isinstance(findings, int) and not isinstance(findings, bool) else 0
        return exit_code_for(classify_run_status(count))
    return ExitCode.OK


def report_flag(name: str, ok: bool, detail: str) -> Check:
    """Build an optional diagnostics :class:`Check` for a boolean condition."""
    return Check(name, ok, detail, optional=True)
