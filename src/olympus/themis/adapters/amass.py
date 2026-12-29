"""Real amass adapter: parses OWASP Amass passive subdomain enumeration.

`amass <https://github.com/owasp-amass/amass>`_ is OWASP's asset-discovery tool.
Run in passive mode (``enum -passive``) it enumerates subdomains of a domain
from public sources without sending traffic to the target. With ``-json`` it
emits one JSON object per discovered asset (``{"name": "www.example.com",
"domain": "example.com", ...}``); the plain ``-o`` output prints one hostname
per line. This parser accepts **both** shapes so a version/flag difference never
reads as "no subdomains" (TOOLS-4.4: complete coverage, never a silently clean
read).

Each discovered subdomain becomes an INFO disclosure finding — passive recon
surfaces attack surface, it does not assert a vulnerability. Discovery is
**scope-gated defensively** (defense in depth): a public source can return a
look-alike host that is not actually under the authorized domain, so a result
is kept only when it is the queried domain itself or a true subdomain of it. The
domain is carried into ``-d`` as a single atomic argv token; no value is ever
assembled into a shell string.
"""

from __future__ import annotations

import json

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ScannerAdapter, check_json_depth
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: A single discovered host may not exceed this; amass output is otherwise
#: unbounded and a hostile source could pad a line to exhaust memory.
_MAX_HOST = 253


def _under_domain(host: str, domain: str) -> bool:
    """Whether ``host`` is ``domain`` itself or a genuine subdomain of it."""
    host = host.rstrip(".").lower()
    domain = domain.rstrip(".").lower()
    return host == domain or host.endswith(f".{domain}")


class AmassAdapter(ScannerAdapter):
    name = "amass"
    binary = "amass"
    version_expected = "4.x"

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.DOMAIN,
            hostname=host,
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        # Passive only: ``enum -passive`` never connects to the target. ``-d``
        # scopes it to the authorized domain (a single atomic token), ``-json -``
        # writes JSON lines to stdout, ``-nocolor`` keeps the output parseable.
        return [self.binary, "enum", "-passive", "-d", host, "-json", "-", "-nocolor"]

    def _host_of(self, line: str) -> str | None:
        """Extract a hostname from one output line (JSON object or bare host)."""
        stripped = line.strip()
        if not stripped:
            return None
        if stripped.startswith("{"):
            check_json_depth(stripped, scanner=self.name)
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                return None
            if not isinstance(record, dict):
                return None
            value = record.get("name")
            return value if isinstance(value, str) else None
        # Plain output mode (``-o``): a lone hostname per line. Reject anything
        # that is not a bare host token so a stray banner or progress line is
        # never mistaken for a subdomain.
        if " " in stripped or "\t" in stripped or "/" in stripped:
            return None
        return stripped

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        text = output.stdout
        if not text.strip():
            # amass legitimately prints nothing for a domain with no passively
            # discoverable subdomains. On a successful run that is a genuine
            # zero-finding result, not a parse failure.
            return []
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in text.splitlines():
            discovered = self._host_of(line)
            if discovered is None:
                continue
            discovered = discovered.rstrip(".").lower()
            if not discovered or len(discovered) > _MAX_HOST or discovered in seen:
                continue
            # Defense in depth: only accept hosts genuinely under the scoped domain.
            if not _under_domain(discovered, host):
                continue
            seen.add(discovered)
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title=f"Subdomain discovered: {discovered}",
                    description=(
                        f"amass enumerated {discovered} from passive public sources "
                        f"as a subdomain of {host}."
                    ),
                    severity=Severity.INFO,
                    evidence=[discovered],
                    tags=["themis", self.name, "subdomain"],
                ),
                request,
            )
        return findings
