"""Real ghauri adapter: parses ghauri's injectable-parameter confirmation stream.

ghauri (an sqlmap-style SQL-injection detection and exploitation tool) has no
machine-readable stdout: it is a coloured console tool. Its console, however,
states each confirmed injection point in a release-stable sentence, logged at
NOTICE level and rendered by ghauri's own formatter as::

    [12:00:00] [INFO] GET parameter 'id' appears to be 'boolean-based blind' injectable
    [12:00:00] [INFO] (custom) POST parameter 'id' appears to be 'time-based blind' injectable

(the ``(custom)`` prefix and the trailing ``(with --code=...)`` / ``(with
--string="...")`` qualifier are optional). ghauri always colourises its output —
there is no ``--no-color`` flag — so each line is stripped of ANSI escapes before
matching, exactly like the xsstrike adapter. A confirmed SQL injection is about
as serious as a web finding gets, so each distinct (parameter, technique) pair
becomes one CRITICAL finding. The technique name is reported, but ghauri's
payloads are never shipped as evidence: the finding — "parameter X is injectable"
— stands on its own without handing over a working exploit string.

``--batch`` is mandatory, not a convenience: ghauri is interactive by default
(it prompts ``[Y/n]`` to pick the back-end DBMS) and would block forever under
the sandbox, which has no interactive user. ``--flush-session`` keeps a run
reproducible instead of resuming a stored one, mirroring the sqlmap adapter.
"""

from __future__ import annotations

import re

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ParseError, ScannerAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: ghauri colourises every line; strip CSI colour codes before matching.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

#: "[INFO] GET parameter 'id' appears to be 'boolean-based blind' injectable ..."
#: The GET/POST/URI/(custom) prefix and the trailing (with --code=.../--string=...)
#: qualifier vary and are not captured; the parameter and technique are.
_INJECTABLE = re.compile(
    r"parameter\s+'(?P<param>[^']+)'\s+appears to be\s+'(?P<technique>[^']+)'\s+injectable",
    re.IGNORECASE,
)

#: ghauri logs a connection failure against the target at CRITICAL: the target was
#: never actually tested, so zero findings must not read as "no SQL injection". Its
#: *other* CRITICAL line — "all tested parameters do not appear to be injectable" —
#: is a legitimate clean outcome and is deliberately NOT matched here, so a safe
#: target is never turned into a false failure (TOOLS-4.4), exactly as for sqlmap.
_CONNECT_ERROR = re.compile(
    r"connection attempt to the target URL was (?:aborted|refused|reset) by the peer",
    re.IGNORECASE,
)


class GhauriAdapter(ScannerAdapter):
    name = "ghauri"
    binary = "ghauri"
    version_expected = "1.x"

    #: Why a parsed run may be incomplete (a CRITICAL connection error logged while
    #: some findings were still produced). Per-run state, reset on every parse;
    #: :meth:`coverage_loss` reports it as partial (TOOLS-4.4).
    _coverage_reason: str | None = None

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.URL,
            hostname=host,
            ip_addresses=list(request.resolved_addresses),
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        # ghauri needs a URL with a parameter; derive one from a url target.
        url = request.target if "://" in request.target else f"http://{request.target}"
        return [
            self.binary,
            "-u",
            url,
            "--batch",  # never prompt; the sandbox has no interactive user
            "--flush-session",  # a reproducible run, not a resumed one
        ]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        self._coverage_reason = None
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        # ghauri repeats the injectable line for each confirming request; one
        # finding per (parameter, technique) pair is enough.
        seen: set[tuple[str, str]] = set()

        for raw in output.stdout.splitlines():
            line = _ANSI.sub("", raw)
            match = _INJECTABLE.search(line)
            if match is None:
                continue
            param = match.group("param")
            technique = match.group("technique").strip().lower()
            key = (param, technique)
            if key in seen:
                continue
            seen.add(key)
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title=f"SQL injection in parameter '{param}'",
                    description=(
                        f"ghauri confirmed parameter {param!r} is injectable via the "
                        f"{technique} technique. This allows an attacker to influence the "
                        "SQL queries the application runs."
                    ),
                    severity=Severity.CRITICAL,
                    cwe=["CWE-89"],
                    evidence=[f"parameter={param}", f"technique={technique}", "tool=ghauri"],
                    remediation="Use parameterized queries / prepared statements.",
                ),
                request,
            )

        # A fatal connection error means ghauri never actually tested the target,
        # so zero findings is NOT "no SQL injection": with nothing found it is a
        # failed scan, and with findings its coverage is not guaranteed (TOOLS-4.4).
        # "No injectable parameter" without such an error stays a valid clean outcome.
        if _CONNECT_ERROR.search(output.stdout):
            if not findings:
                raise ParseError(
                    "ghauri logged a connection error to the target and found nothing; "
                    "the target was not conclusively tested, so this is not a clean result"
                )
            self._coverage_reason = (
                "ghauri logged a connection error to the target; scan coverage is not guaranteed"
            )
        return findings

    def coverage_loss(self, output: CommandOutput, request: ScanRequest) -> str | None:
        """Report a connection error logged alongside findings (partial run)."""
        return self._coverage_reason
