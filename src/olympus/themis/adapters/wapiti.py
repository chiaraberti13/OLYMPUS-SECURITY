"""Real wapiti adapter: parses wapiti's JSON web-vulnerability report.

wapiti writes a JSON report (``-f json``) whose ``vulnerabilities`` map holds one
list of findings per category (Cross Site Scripting, SQL Injection, ...). The
report is emitted to ``/dev/stdout`` so it reaches the adapter through the same
bounded stdout channel every other adapter uses; wapiti's own progress banner is
plain text with no ``{``, so the JSON object is located from the first brace
(the same technique the testssl adapter uses for its preamble).
"""

from __future__ import annotations

import json

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ParseError, ScannerAdapter, check_json_depth
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: wapiti severity levels (1..4) mapped onto the shared Severity scale.
_LEVEL = {4: Severity.CRITICAL, 3: Severity.HIGH, 2: Severity.MEDIUM, 1: Severity.LOW}


def _level_value(raw: object) -> int | None:
    """Coerce a wapiti severity ``level`` to an int, or ``None`` when it is not one.

    wapiti emits an integer 1..4, but a malformed report may carry the level as a
    string, list or object. ``int()`` on a list/dict raises ``TypeError`` — which
    is *not* a ``ValueError`` and would escape the adapter boundary and crash the
    run instead of failing closed (TOOLS-4.4). A non-numeric level must instead
    fall through to the INFO default, exactly like any unrecognised numeric level,
    so one bad field never voids an otherwise valid report. ``bool`` is rejected
    even though it subclasses ``int``: a JSON ``true``/``false`` level is garbage,
    not level 1/0.
    """
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int | float):
        return int(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.lstrip("-").isdigit():
            return int(stripped)
    return None


class WapitiAdapter(ScannerAdapter):
    name = "wapiti"
    binary = "wapiti"
    version_expected = "3.x"

    #: Report records the last :meth:`parse` call had to discard (a category whose
    #: value is not a list, or a non-object finding). Per-run state, reset on every
    #: parse; :meth:`coverage_loss` reports it as partial (TOOLS-4.4).
    _skipped_records: int = 0

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.WEB_SERVER,
            hostname=host,
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        url = request.target if request.target_kind == "url" else f"http://{host}"
        # Bounded crawl+attack; JSON to stdout so the runner captures it. The
        # overall scan time is capped from the request's own timeout budget.
        budget = int(max(request.timeout_seconds - 5, 30))
        return [
            self.binary,
            "-u",
            url,
            "-d",
            "1",
            "--max-scan-time",
            str(budget),
            "--flush-session",
            "--no-bugreport",
            "--verify-ssl",
            "0",
            "-v",
            "0",
            "-f",
            "json",
            "-o",
            "/dev/stdout",
        ]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        text = output.stdout
        start = text.find("{")
        if start == -1:
            raise ParseError("wapiti produced no JSON report")
        check_json_depth(text[start:], scanner="wapiti")
        try:
            # wapiti appends a line ("A report has been generated in ...") after the
            # JSON object on stdout; decode just the object and ignore the trailer.
            report, _ = json.JSONDecoder().raw_decode(text[start:])
        except json.JSONDecodeError as exc:
            raise ParseError(f"wapiti JSON unparseable: {exc.msg}") from exc
        vulnerabilities = report.get("vulnerabilities")
        if not isinstance(vulnerabilities, dict):
            raise ParseError("wapiti report has no 'vulnerabilities' object")

        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        skipped = 0
        self._skipped_records = 0
        for category, items in vulnerabilities.items():
            if not isinstance(items, list):
                # a category whose value is not a list of findings is unexpected
                # grammar; count it rather than drop it silently (TOOLS-4.4)
                skipped += 1
                continue
            for item in items:
                if not isinstance(item, dict):
                    skipped += 1
                    continue
                level = _level_value(item.get("level", 1))
                severity = Severity.INFO if level is None else _LEVEL.get(level, Severity.INFO)
                method = str(item.get("method", ""))
                path = str(item.get("path", ""))
                parameter = str(item.get("parameter", ""))
                info = str(item.get("info", "")).strip()
                evidence = [f"category={category}", f"location={method} {path}".strip()]
                if parameter:
                    evidence.append(f"parameter={parameter}")
                self.add_finding(
                    findings,
                    Finding(
                        asset_id=asset_id,
                        source=Source.THEMIS,
                        title=f"wapiti: {category}"
                        + (f" in parameter {parameter}" if parameter else ""),
                        description=info or f"wapiti reported a {category} issue.",
                        severity=severity,
                        evidence=evidence,
                        remediation="Validate and encode the affected input; retest.",
                    ),
                    request,
                )
        self._skipped_records = skipped
        return findings

    def coverage_loss(self, output: CommandOutput, request: ScanRequest) -> str | None:
        """Report discarded report records: part of the report could not be parsed."""
        if self._skipped_records:
            return (
                f"{self._skipped_records} wapiti report record(s) could not be parsed and "
                "were skipped; findings are not exhaustive"
            )
        return None
