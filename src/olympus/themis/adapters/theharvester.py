"""Real theHarvester adapter: parses theHarvester's passive-OSINT report.

`theHarvester <https://github.com/laramies/theHarvester>`_ gathers an
organization's public footprint — subdomains, hosts and exposed e-mail addresses
— from passive sources (Certificate Transparency, passive-DNS and search
aggregators). It never touches the target itself. Its stdout report is a series
of sections headed ``[*] <Label> found: N`` followed by a dashed rule and one
item per line until a blank line, e.g.::

    [*] Emails found: 1
    ----------------------
    admin@example.com

    [*] Hosts found: 2
    ---------------------
    www.example.com:93.184.216.34
    mail.example.com

Each host becomes a subdomain-discovery finding and each e-mail an exposed-
address finding — passive recon surfaces attack surface, it does not assert a
vulnerability, so every finding is INFO. Discovery is **scope-gated
defensively**: a host is kept only when it is the scoped domain or a genuine
subdomain of it, and an e-mail only when its domain part is in scope, so a
look-alike or unrelated result returned by a public source is dropped. The
domain is carried into ``-d`` as a single atomic argv token; no value is ever
assembled into a shell string.
"""

from __future__ import annotations

import re

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.themis.base import ParseError, ScannerAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: Bound a single harvested token so a hostile source cannot pad a line.
_MAX_TOKEN = 320
#: Passive sources only — never a source that actively probes the target.
_SOURCES = "crtsh,hackertarget,rapiddns,anubis"
_SECTION = re.compile(r"^\[\*\]\s*(emails|hosts)\s+found", re.IGNORECASE)
_DASHES = re.compile(r"^[-=]+$")
_EMAIL = re.compile(r"^[^@\s]+@([^@\s]+)$")


def _under_domain(host: str, domain: str) -> bool:
    """Whether ``host`` is ``domain`` itself or a genuine subdomain of it."""
    host = host.rstrip(".").lower()
    domain = domain.rstrip(".").lower()
    return host == domain or host.endswith(f".{domain}")


class TheharvesterAdapter(ScannerAdapter):
    name = "theharvester"
    binary = "theHarvester"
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
        # Passive only: ``-b`` restricts theHarvester to passive data sources; the
        # domain is a single atomic token, never concatenated into a flag.
        return [self.binary, "-d", host, "-b", _SOURCES]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        text = output.stdout
        if not text.strip():
            raise ParseError("theHarvester produced no output")
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        section: str | None = None
        for raw in text.splitlines():
            line = raw.strip()
            header = _SECTION.match(line)
            if header is not None:
                section = header.group(1).lower()
                continue
            if not line or _DASHES.match(line) or line.startswith("[*]"):
                # A blank line, the dashed rule or the next banner ends the section.
                if not line or line.startswith("[*]"):
                    section = None
                continue
            if section is None or len(line) > _MAX_TOKEN:
                continue
            if section == "hosts":
                self._host_finding(findings, seen, line, host, asset_id, request)
            elif section == "emails":
                self._email_finding(findings, seen, line, host, asset_id, request)
        return findings

    def _host_finding(
        self,
        findings: list[Finding],
        seen: set[tuple[str, str]],
        line: str,
        host: str,
        asset_id: str,
        request: ScanRequest,
    ) -> None:
        # theHarvester renders a host as "name" or "name:ip"; keep only the name.
        name = line.split(":", 1)[0].strip().rstrip(".").lower()
        key = ("host", name)
        if not name or key in seen or not _under_domain(name, host):
            return
        seen.add(key)
        self.add_finding(
            findings,
            Finding(
                asset_id=asset_id,
                source=Source.THEMIS,
                title=f"Subdomain discovered: {name}",
                description=(
                    f"theHarvester found {name} from passive public sources as a host of {host}."
                ),
                severity=Severity.INFO,
                evidence=[name],
                tags=["themis", self.name, "subdomain"],
            ),
            request,
        )

    def _email_finding(
        self,
        findings: list[Finding],
        seen: set[tuple[str, str]],
        line: str,
        host: str,
        asset_id: str,
        request: ScanRequest,
    ) -> None:
        match = _EMAIL.match(line)
        if match is None:
            return
        address = line.lower()
        domain = match.group(1).rstrip(".").lower()
        key = ("email", address)
        if key in seen or not _under_domain(domain, host):
            return
        seen.add(key)
        self.add_finding(
            findings,
            Finding(
                asset_id=asset_id,
                source=Source.THEMIS,
                title=f"Exposed e-mail address: {address}",
                description=(
                    f"theHarvester found the e-mail {address} published for {host} "
                    f"from passive public sources (phishing/OSINT surface)."
                ),
                severity=Severity.INFO,
                evidence=[address],
                tags=["themis", self.name, "email"],
            ),
            request,
        )
