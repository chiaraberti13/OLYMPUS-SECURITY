"""Real naabu adapter: parses naabu TCP port discovery of an authorized host.

`naabu <https://github.com/projectdiscovery/naabu>`_ is ProjectDiscovery's fast
port scanner. Pointed at an authorized host (``-host``) it reports open TCP
ports; run with ``-json`` it emits one JSON object per open port
(``{"ip": "192.0.2.10", "port": 80, "host": "example.com"}``). The plain
``-silent`` output prints ``host:port`` (or ``ip:port``) per line. This parser
accepts **both** shapes so a version/flag difference never reads as "no open
ports" (TOOLS-4.4: complete coverage, never a silently clean read).

Each open port becomes an INFO disclosure finding — an exposed service is attack
surface, not in itself a vulnerability. Discovery is **scope-gated defensively**
(defense in depth): when a result carries a hostname it is kept only if it is the
authorized host or a true subdomain of it, so a resolver that answers with an
off-scope name is never reported. The host is carried into ``-host`` as a single
atomic argv token; no value is ever assembled into a shell string.
"""

from __future__ import annotations

import json

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ScannerAdapter, check_json_depth
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: A single host token may not exceed this; naabu output is otherwise unbounded
#: and a hostile target could pad a line to exhaust memory.
_MAX_HOST = 253


def _under_domain(host: str, domain: str) -> bool:
    """Whether ``host`` is ``domain`` itself or a genuine subdomain of it."""
    host = host.rstrip(".").lower()
    domain = domain.rstrip(".").lower()
    return host == domain or host.endswith(f".{domain}")


def _valid_port(value: object) -> int | None:
    """Return a TCP port in 1..65535, or ``None`` for anything else."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= 65535 else None


class NaabuAdapter(ScannerAdapter):
    name = "naabu"
    binary = "naabu"
    version_expected = "2.x"

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.HOST,
            hostname=host,
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        # ``-host`` is a single atomic token, ``-json`` requests JSON lines on
        # stdout, ``-silent`` drops the banner, ``-nc`` disables colour. The scan
        # type is left to the engagement profile; nothing is assembled from input.
        return [self.binary, "-host", host, "-json", "-silent", "-nc"]

    def _parse_json(self, line: str) -> tuple[str | None, str | None, int] | None:
        check_json_depth(line, scanner=self.name)
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(record, dict):
            return None
        port = _valid_port(record.get("port"))
        if port is None:
            return None
        host = record.get("host")
        ip = record.get("ip")
        return (
            host if isinstance(host, str) else None,
            ip if isinstance(ip, str) else None,
            port,
        )

    def _parse_plain(self, line: str) -> tuple[str | None, str | None, int] | None:
        # ``host:port`` or ``ip:port``. Split on the last colon so IPv6 literals
        # (which contain colons) keep their address intact.
        if ":" not in line or "/" in line or " " in line:
            return None
        address, _, port_text = line.rpartition(":")
        if not address or not port_text.isdigit():
            return None
        port = _valid_port(int(port_text))
        if port is None:
            return None
        return address, address, port

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        text = output.stdout
        if not text.strip():
            # naabu legitimately prints nothing when no scanned port is open. On a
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
            record_host, ip, port = parsed
            # Defense in depth: when a hostname is present it must be in scope.
            if record_host is not None:
                record_host = record_host.rstrip(".").lower()
                if len(record_host) > _MAX_HOST or not _under_domain(record_host, host):
                    continue
            located = record_host or ip or host
            key = f"{located}:{port}"
            if key in seen:
                continue
            seen.add(key)
            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title=f"Open port: {located}:{port}",
                    description=f"naabu found TCP port {port} open on {located} (under {host}).",
                    severity=Severity.INFO,
                    evidence=[key],
                    tags=["themis", self.name, "port"],
                ),
                request,
            )
        return findings
