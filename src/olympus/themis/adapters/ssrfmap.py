"""Real SSRFmap adapter: the first request-file engine on the Themis contract.

`SSRFmap <https://github.com/swisskyrepo/SSRFmap>`_ is swisskyrepo's SSRF
exploitation tool. Unlike every other Themis engine it has **no URL mode**: it
reads a saved raw HTTP request (``-r``) and fuzzes one named parameter (``-p``)
through a chosen module (``-m``). That is why this adapter sets
:attr:`uses_request_file`: the runner materializes :meth:`build_request_file`
into a private temp file and hands its path back on the request for
:meth:`build_argv` to reference, so the host still travels atomically (inside the
request body) and no shell string is ever built.

SSRFmap prints nothing machine-readable; it signals a *successful* exploitation
effect by wrapping a label in ANSI green via its logger (``modules/*.py``), e.g.::

    [INFO]:Module 'portscan' launched !
    [INFO]:  127.0.0.1  80  \x1b[32mopen     \x1b[0m

The green span is SSRFmap's own universal "this worked" marker. This parser maps
the recognized labels to a concrete SSRF effect and emits one HIGH/CRITICAL
``CWE-918`` finding per distinct effect. A green span it does not recognize (for
example the Redis module wraps the *retrieved credential value* in green) is
still reported as a confirmed SSRF, but its text is **never** echoed into the
finding, so a secret SSRFmap pulled back never leaks into evidence.

The default module is ``portscan``: the least-intrusive confirmation (it proves
the target reaches internal hosts) rather than a data-exfiltration or RCE module.
Live runs remain authorization- and scope-gated by the shared ``run`` path.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ScannerAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: SSRFmap colourises a successful effect; capture the first green span per line.
_GREEN = re.compile(r"\x1b\[32m(?P<label>.*?)\x1b\[0m")

#: Recognized success labels → (effect description, severity). A write or a shell
#: is CRITICAL; reads and disclosures are HIGH. Labels are matched case-folded and
#: whitespace-trimmed (portscan pads ``open`` to ``open     ``).
_EFFECTS: dict[str, tuple[str, Severity]] = {
    "reading file": ("SSRF arbitrary file read", Severity.HIGH),
    "writing file": ("SSRF arbitrary file write", Severity.CRITICAL),
    "subdomain found": ("SSRF internal DNS zone transfer (AXFR) disclosure", Severity.HIGH),
    "sending unc path": ("SSRF forces outbound UNC/NTLM authentication", Severity.HIGH),
    "command": ("SSRF leads to command execution", Severity.CRITICAL),
    "id": ("SSRF retrieves internal service data", Severity.HIGH),
    "name": ("SSRF retrieves internal service data", Severity.HIGH),
    "open": ("SSRF reaches internal services (port scan)", Severity.HIGH),
}

_GENERIC = ("SSRF exploitation confirmed (retrieved data not recorded)", Severity.HIGH)


class SsrfmapAdapter(ScannerAdapter):
    name = "ssrfmap"
    binary = "ssrfmap"
    version_expected = "0.x"
    uses_request_file = True

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.URL,
            hostname=host,
            ip_addresses=list(request.resolved_addresses),
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def _parts(self, request: ScanRequest) -> tuple[str, str, str]:
        """Return ``(netloc, path_with_query, first_param)`` from the target URL."""
        target = request.target if "://" in request.target else f"http://{request.target}"
        parsed = urlparse(target)
        netloc = parsed.netloc or parsed.path
        path = parsed.path or "/"
        path_query = f"{path}?{parsed.query}" if parsed.query else path
        param = ""
        if parsed.query:
            # The first query key is the parameter SSRFmap will inject into.
            param = parsed.query.split("&", 1)[0].split("=", 1)[0]
        return netloc, path_query, param

    def build_request_file(self, host: str, request: ScanRequest) -> str:
        """Return a raw HTTP/1.1 GET request for the scoped target (read by ``-r``)."""
        netloc, path_query, _param = self._parts(request)
        # A minimal, well-formed request; CRLF line endings as the HTTP wire format
        # (and as SSRFmap's own parser expects). The host has passed the scope check.
        lines = [
            f"GET {path_query} HTTP/1.1",
            f"Host: {netloc}",
            "User-Agent: olympus-themis",
            "Accept: */*",
            "Connection: close",
            "",
            "",
        ]
        return "\r\n".join(lines)

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        if request.request_file is None:
            raise ValueError("ssrfmap needs a materialized request_file (set by the runner)")
        _netloc, _path_query, param = self._parts(request)
        if not param:
            raise ValueError(
                "ssrfmap needs a URL with a query parameter to inject (e.g. http://host/?url=…)"
            )
        return [
            self.binary,
            "-r",
            request.request_file,
            "-p",
            param,
            "-m",
            "portscan",  # least-intrusive SSRF confirmation module
        ]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        seen: set[str] = set()

        for raw in output.stdout.splitlines():
            match = _GREEN.search(raw)
            if match is None:
                continue
            label = re.sub(r"\s+", " ", match.group("label")).strip().lower()
            effect, severity = _EFFECTS.get(label, _GENERIC)
            if effect in seen:
                continue
            seen.add(effect)
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title="Server-Side Request Forgery (SSRF)",
                    description=(
                        f"ssrfmap confirmed a server-side request forgery weakness: {effect}. "
                        "The server can be coerced into making requests to attacker-chosen "
                        "destinations."
                    ),
                    severity=severity,
                    cwe=["CWE-918"],
                    # Only the mapped effect is recorded; a green span SSRFmap used to
                    # echo retrieved data (e.g. credentials) is never copied verbatim.
                    evidence=[f"effect={effect}", "tool=ssrfmap"],
                    remediation=(
                        "Validate and allowlist outbound request destinations; block requests to "
                        "internal/link-local ranges and cloud metadata endpoints."
                    ),
                ),
                request,
            )
        return findings
