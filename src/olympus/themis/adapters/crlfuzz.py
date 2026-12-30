"""Real crlfuzz adapter: parses crlfuzz's vulnerable-URL confirmation stream.

`crlfuzz <https://github.com/dwisiswant0/crlfuzz>`_ is dwisiswant0's Go scanner
for CRLF injection / HTTP response splitting. Pointed at a single URL (``-u``)
it injects CRLF payloads and, for each URL it confirms vulnerable, prints one
line to stdout (``internal/runner/runner.go`` at v1.4.1)::

    [VLN] http://target/%0d%0aSet-Cookie:crlf=injection

The ``VLN`` tag and the URL are both wrapped in ANSI green by ``aurora``, so each
line is stripped of colour before matching (mirroring the xsstrike/ghauri
adapters). A non-vulnerable target prints nothing, so an empty stream is a clean
result, never a parse error. Each confirmed URL becomes one HIGH ``CWE-93``
finding: CRLF injection lets an attacker inject headers (cache poisoning,
session fixation, header-based XSS), but is not, on its own, remote code
execution, so it sits below the CRITICAL reserved for injection that reaches the
back end.

``crlfuzz`` is run without ``--silent`` on purpose: silent mode prints the bare
URL with no ``[VLN]`` tag, which is indistinguishable from any other line, so the
tagged form is the reliable machine signal.
"""

from __future__ import annotations

import re

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ScannerAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: crlfuzz colourises its output with aurora; strip CSI colour codes per line.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

#: "[VLN] <url>" — crlfuzz's per-URL vulnerable marker (colour already stripped).
_VLN = re.compile(r"\[VLN\]\s+(?P<url>\S+)")

#: A confirmed URL is bounded so a hostile echo cannot grow a finding without end.
_MAX_URL = 2048


class CrlfuzzAdapter(ScannerAdapter):
    name = "crlfuzz"
    binary = "crlfuzz"
    version_expected = "1.x"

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
        url = request.target if "://" in request.target else f"http://{request.target}"
        # Single-URL mode; the URL is one atomic token, never a shell string.
        return [self.binary, "-u", url]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        seen: set[str] = set()

        for raw in output.stdout.splitlines():
            line = _ANSI.sub("", raw).strip()
            match = _VLN.search(line)
            if match is None:
                continue
            url = match.group("url")[:_MAX_URL]
            if url in seen:
                continue
            seen.add(url)
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title="CRLF injection (HTTP response splitting)",
                    description=(
                        "crlfuzz confirmed the URL reflects injected CRLF sequences into the "
                        "HTTP response, letting an attacker inject or split response headers "
                        "(e.g. cache poisoning, session fixation, header-based XSS)."
                    ),
                    severity=Severity.HIGH,
                    cwe=["CWE-93"],
                    evidence=[f"url={url}", "tool=crlfuzz"],
                    remediation=(
                        "Reject or percent-encode CR (%0d) and LF (%0a) in any value that "
                        "reaches a response header; do not build headers from raw user input."
                    ),
                ),
                request,
            )
        return findings
