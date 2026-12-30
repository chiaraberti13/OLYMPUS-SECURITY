"""Real kiterunner adapter: parses kiterunner's content-/route-discovery stream.

`kiterunner <https://github.com/assetnote/kiterunner>`_ (binary ``kr``, here the
``go install .../cmd/kiterunner`` binary name ``kiterunner``) is assetnote's Go
route brute-forcer. It needs a wordlist to have anything to probe, so Olympus
ships a small, versioned default route list next to this engine
(``routes.txt``) and always points ``-w`` at it — an operator can supply a
larger wordlist out of band, but the governed default is reproducible and needs
no network fetch (the assetnote wordlist host is not reachable from the isolated
runner).

Pointed at a single target in ``brute`` mode with text output, kiterunner prints
one line per route it confirms (``pkg/kiterunner/result.go`` ``AppendBytes`` at
v1.0.2, ``// <METHOD> <STATUSCODE> <URL> ...``)::

    GET     200 [    1234,   56,    7] http://target/api/v1/users srcid

The sizes triple ``[bytes,words,lines]`` and a trailing source id follow the
URL. Default ``pretty`` output colours the line, so each line is stripped of
ANSI before matching (as the crlfuzz/ghauri adapters do) even though ``-o text``
is requested. A discovered route is attack surface to review, not a proven
weakness, so each becomes one ``LOW`` finding — reconnaissance, below the
HIGH/CRITICAL reserved for confirmed exploitation. A target with nothing found
prints no matching line, so an empty result is a clean run, never a parse error.
"""

from __future__ import annotations

import re

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.engines.loader import ENGINES_ROOT
from olympus.themis.base import ScannerAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: kiterunner colourises results by status code; strip CSI colour codes per line.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

#: One confirmed route: "<METHOD> <STATUS> [<bytes>,<words>,<lines>] <url> ...".
_HIT = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<status>\d{3})\s+\[[\s\d,]+\]\s+(?P<url>https?://\S+)")

#: The governed, versioned default wordlist shipped beside this engine.
_WORDLIST = ENGINES_ROOT / "kiterunner" / "routes.txt"

#: A confirmed URL is bounded so a hostile echo cannot grow a finding without end.
_MAX_URL = 2048


class KiterunnerAdapter(ScannerAdapter):
    name = "kiterunner"
    binary = "kiterunner"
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
        # brute mode, single atomic target token, governed default wordlist, stable
        # text output, quiet banner. The target is never a shell string.
        return [self.binary, "brute", url, "-w", str(_WORDLIST), "-o", "text", "-q"]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        for raw in output.stdout.splitlines():
            line = _ANSI.sub("", raw).strip()
            match = _HIT.match(line)
            if match is None:
                continue
            method = match.group("method")
            status = match.group("status")
            url = match.group("url")[:_MAX_URL]
            key = (method, url)
            if key in seen:
                continue
            seen.add(key)
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title="Discovered route / endpoint",
                    description=(
                        "kiterunner confirmed a reachable route by brute-forcing the governed "
                        "default wordlist. A discovered endpoint widens the attack surface and "
                        "should be reviewed for authentication, exposure and sensitive data."
                    ),
                    severity=Severity.LOW,
                    evidence=[
                        f"method={method}",
                        f"status={status}",
                        f"url={url}",
                        "tool=kiterunner",
                    ],
                    remediation=(
                        "Confirm the endpoint is meant to be exposed; require authentication and "
                        "authorization on non-public routes, and remove or protect debug, admin "
                        "and metadata paths."
                    ),
                ),
                request,
            )
        return findings
