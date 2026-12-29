"""Real dnsx adapter: parses dnsx DNS resolution of an authorized host.

`dnsx <https://github.com/projectdiscovery/dnsx>`_ is ProjectDiscovery's fast
DNS toolkit. Pointed at an authorized host (``-d``) it resolves the host's DNS
records; run with ``-json`` it emits one JSON object per name
(``{"host": "www.example.com", "a": ["192.0.2.10"], "aaaa": [...]}``). The plain
``-silent`` output prints ``host [192.0.2.10]`` per line. This parser accepts
**both** shapes so a version/flag difference never reads as "nothing resolved"
(TOOLS-4.4: complete coverage, never a silently clean read).

Each resolved name becomes an INFO disclosure finding carrying the resolved
addresses as evidence — DNS resolution surfaces attack surface, it does not
assert a vulnerability. Resolution is **scope-gated defensively** (defense in
depth): a name is kept only when it is the authorized host itself or a true
subdomain of it, so a CNAME chain that leaves the scope is never reported as an
in-scope asset. The host is carried into ``-d`` as a single atomic argv token;
no value is ever assembled into a shell string.
"""

from __future__ import annotations

import json

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ScannerAdapter, check_json_depth
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: A single resolved host may not exceed this; dnsx output is otherwise unbounded
#: and a hostile resolver could pad a line to exhaust memory.
_MAX_HOST = 253
#: Cap the resolved addresses carried as evidence per host, so a record set
#: padded by a hostile resolver cannot grow a finding without bound.
_MAX_ADDRESSES = 64


def _under_domain(host: str, domain: str) -> bool:
    """Whether ``host`` is ``domain`` itself or a genuine subdomain of it."""
    host = host.rstrip(".").lower()
    domain = domain.rstrip(".").lower()
    return host == domain or host.endswith(f".{domain}")


class DnsxAdapter(ScannerAdapter):
    name = "dnsx"
    binary = "dnsx"
    version_expected = "1.x"

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.DOMAIN,
            hostname=host,
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        # Resolve the authorized host's records. ``-d`` is a single atomic token,
        # ``-json`` requests JSON lines on stdout, ``-silent`` drops the banner,
        # ``-nc`` disables colour, and the record flags request A/AAAA/CNAME.
        return [self.binary, "-d", host, "-a", "-aaaa", "-cname", "-json", "-silent", "-nc"]

    def _addresses(self, record: dict[str, object]) -> list[str]:
        values: list[str] = []
        for key in ("a", "aaaa", "cname"):
            entry = record.get(key)
            if isinstance(entry, list):
                values.extend(item for item in entry if isinstance(item, str))
        return values[:_MAX_ADDRESSES]

    def _parse_json(self, line: str) -> tuple[str, list[str]] | None:
        check_json_depth(line, scanner=self.name)
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(record, dict):
            return None
        host = record.get("host")
        if not isinstance(host, str):
            return None
        return host, self._addresses(record)

    def _parse_plain(self, line: str) -> tuple[str, list[str]] | None:
        # ``host [192.0.2.10]`` or a lone ``host``. The first token is the name;
        # any bracketed values after it are the resolved addresses.
        tokens = line.split()
        if not tokens or "/" in tokens[0]:
            return None
        host = tokens[0]
        addresses = [token.strip("[],") for token in tokens[1:] if token.strip("[],")]
        return host, addresses[:_MAX_ADDRESSES]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        text = output.stdout
        if not text.strip():
            # dnsx legitimately prints nothing when a name does not resolve. On a
            # successful run that is a genuine zero-finding result, not a failure.
            return []
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            parsed = (
                self._parse_json(stripped)
                if stripped.startswith("{")
                else self._parse_plain(stripped)
            )
            if parsed is None:
                continue
            resolved, addresses = parsed
            resolved = resolved.rstrip(".").lower()
            if not resolved or len(resolved) > _MAX_HOST or resolved in seen:
                continue
            # Defense in depth: only accept names genuinely under the scoped host.
            if not _under_domain(resolved, host):
                continue
            seen.add(resolved)
            evidence = [resolved, *addresses] if addresses else [resolved]
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title=f"DNS resolution: {resolved}",
                    description=(
                        f"dnsx resolved {resolved} under {host}"
                        + (f" to {', '.join(addresses)}." if addresses else ".")
                    ),
                    severity=Severity.INFO,
                    evidence=evidence,
                    tags=["themis", self.name, "dns"],
                ),
                request,
            )
        return findings
