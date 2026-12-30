"""Registry of the 31 Themis (vendored VAP) scanner integrations.

This is the Olympus-native source of truth for *what each scanner needs to run
for real*: its external executable (or API), licence, whether it is
redistributable/installable automatically, how to install it, and whether the
scanner-enabled container image bundles it. It drives ``olympus themis
scanners``, ``olympus themis deps``, and the ``doctor`` diagnostics.

Important honesty note: the vendored platform ships each scanner with a
**simulated** default mode (hard-coded educational findings) that is used unless
``VAP_ENABLE_LIVE_SCANS=true`` AND the scanner's binary/API is available. Live
execution is therefore gated on (1) explicit opt-in, (2) the dependency below
being present, and (3) authorization/scope. Simulated output is never counted
here as a working live scan.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from olympus.core.i18n import msg


def _is_python_script(path: str) -> bool:
    """Tell the Python HTTP library's ``httpx`` command from the scanner, a compiled program."""
    try:
        with Path(path).open("rb") as program:
            start = program.read(256)
    except OSError:
        return False
    return start.startswith(b"#!") and b"python" in start


@dataclass(frozen=True)
class ScannerSpec:
    """Everything Olympus needs to know to run one vendored scanner for real."""

    name: str
    purpose: str
    category: str
    #: External executable checked with ``shutil.which``; ``None`` for API/daemon engines.
    binary: str | None
    licence: str
    #: True if the tool can be redistributed / installed automatically (OSS);
    #: ``"conditional"`` when redistribution is allowed only under extra terms
    #: (e.g. the Nmap Public Source License), so whoever publishes an image must
    #: review them first; False when it cannot be redistributed at all.
    redistributable: bool | Literal["conditional"]
    #: How to install it in a reproducible environment.
    install: str
    #: Whether docker/Dockerfile.scanners bundles it by default.
    in_scanner_image: bool

    def available(self) -> bool:
        """Return True if the scanner's binary is on PATH (API engines: unknown → False)."""
        path = shutil.which(self.binary) if self.binary else None
        return path is not None and not (self.binary == "httpx" and _is_python_script(path))

    @property
    def redistribution(self) -> str:
        """``free``, ``conditional`` or ``no`` - the three-state view of ``redistributable``."""
        if self.redistributable == "conditional":
            return "conditional"
        return "free" if self.redistributable else "no"

    @property
    def kind(self) -> str:
        """Deployment/licensing class (see ``KIND``)."""
        return KIND[self.name]


# Deployment/licensing class per scanner. ZAP and OpenVAS/GVM are open source
# and must not be grouped with the commercial engines.
KIND: dict[str, str] = {
    # local OSS CLI binaries
    "nmap": "local-oss-binary",
    "nikto": "local-oss-binary",
    "whatweb": "local-oss-binary",
    "wafw00f": "local-oss-binary",
    "sqlmap": "local-oss-binary",
    "ghauri": "local-oss-binary",
    "crlfuzz": "local-oss-binary",
    "ssrfmap": "local-oss-binary",
    "kiterunner": "local-oss-binary",
    "arjun": "local-oss-binary",
    "wapiti": "local-oss-binary",
    "commix": "local-oss-binary",
    "xsstrike": "local-oss-binary",
    "dirsearch": "local-oss-binary",
    "nosqlmap": "local-oss-binary",
    "nuclei": "local-oss-binary",
    "httpx": "local-oss-binary",
    "katana": "local-oss-binary",
    "subfinder": "local-oss-binary",
    "dnsx": "local-oss-binary",
    "naabu": "local-oss-binary",
    "amass": "local-oss-binary",
    "dalfox": "local-oss-binary",
    "testssl": "local-oss-binary",
    "theharvester": "local-oss-binary",
    # source-available (non-OSI) local binary; free with a token for the vuln DB
    "wpscan": "local-oss-binary",
    # OSS engines that run as a long-lived service / daemon with an API
    "zap": "containerised-oss-service",
    "openvas": "containerised-oss-service",
    # proprietary, licensed engines exposed via API/app
    "nessus": "proprietary-remote-api",
    "acunetix": "proprietary-remote-api",
    "burp": "proprietary-local",
}


# The complete catalogue — all 27 integrations. Binary names match the vendored
# scanners' shutil.which(...) / settings.*_path defaults.
_CATALOGUE: tuple[ScannerSpec, ...] = (
    ScannerSpec(
        "nmap",
        msg("Network port & service enumeration"),
        "network",
        "nmap",
        "Nmap Public Source License 0.95 (non-OSI)",
        "conditional",
        "apt-get install nmap",
        True,
    ),
    ScannerSpec(
        "nikto",
        msg("Web server misconfiguration scan"),
        "web",
        "nikto",
        "GPL-3.0 (databases not GPL)",
        "conditional",
        "apt-get install nikto",
        True,
    ),
    ScannerSpec(
        "whatweb",
        msg("Web technology fingerprinting"),
        "web",
        "whatweb",
        "GPL-2.0",
        True,
        "apt-get install whatweb",
        True,
    ),
    ScannerSpec(
        "wafw00f",
        msg("WAF detection"),
        "web",
        "wafw00f",
        "BSD-3-Clause",
        True,
        "pip install wafw00f",
        True,
    ),
    ScannerSpec(
        "sqlmap",
        msg("SQL injection detection/exploitation"),
        "web",
        "sqlmap",
        "GPL-2.0",
        True,
        "pip install sqlmap (VAP_SQLMAP_PATH)",
        True,
    ),
    ScannerSpec(
        "ghauri",
        msg("SQL injection detection/exploitation"),
        "web",
        "ghauri",
        "MIT",
        True,
        "git: r0oth3x49/ghauri (pin in engine.toml)",
        False,
    ),
    ScannerSpec(
        "crlfuzz",
        msg("CRLF injection / HTTP response splitting scan"),
        "web",
        "crlfuzz",
        "MIT",
        True,
        "go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz",
        False,
    ),
    ScannerSpec(
        "ssrfmap",
        msg("Server-Side Request Forgery (SSRF) exploitation"),
        "web",
        "ssrfmap",
        "MIT",
        True,
        "git: swisskyrepo/SSRFmap (pin in engine.toml)",
        False,
    ),
    ScannerSpec(
        "kiterunner",
        msg("Content and API route discovery (brute-force)"),
        "web",
        "kiterunner",
        "AGPL-3.0",
        True,
        "go install github.com/assetnote/kiterunner/cmd/kiterunner@v1.0.2",
        False,
    ),
    ScannerSpec(
        "arjun",
        msg("HTTP parameter discovery"),
        "web",
        "arjun",
        "AGPL-3.0",
        True,
        "pip install arjun",
        True,
    ),
    ScannerSpec(
        "wapiti",
        msg("Web application vulnerability scan"),
        "web",
        "wapiti",
        "GPL-2.0",
        True,
        "pip install wapiti3 (VAP_WAPITI_PATH)",
        True,
    ),
    ScannerSpec(
        "commix",
        msg("Command-injection detection"),
        "web",
        "commix",
        "GPL-3.0",
        True,
        "git: commixproject/commix (pin in engine.toml; NON la PyPI 'commix')",
        True,
    ),
    ScannerSpec(
        "xsstrike",
        msg("XSS detection"),
        "web",
        "xsstrike",
        "GPL-3.0",
        True,
        "git clone XSStrike (VAP_XSSTRIKE_PATH)",
        True,
    ),
    ScannerSpec(
        "dirsearch",
        msg("Content/path discovery"),
        "web",
        "dirsearch",
        "GPL-2.0",
        True,
        "pip install dirsearch (VAP_DIRSEARCH_PATH)",
        True,
    ),
    ScannerSpec(
        "nosqlmap",
        msg("NoSQL injection detection"),
        "web",
        "nosqlmap",
        "GPL-3.0",
        True,
        "git clone NoSQLMap",
        False,
    ),
    ScannerSpec(
        "nuclei",
        msg("Template-based vulnerability scan"),
        "web",
        "nuclei",
        "MIT",
        True,
        "go install github.com/projectdiscovery/nuclei",
        True,
    ),
    ScannerSpec(
        "httpx",
        msg("Fast HTTP probing/toolkit"),
        "web",
        "httpx",
        "MIT",
        True,
        "go install github.com/projectdiscovery/httpx",
        True,
    ),
    ScannerSpec(
        "katana",
        msg("Crawling / endpoint discovery"),
        "web",
        "katana",
        "MIT",
        True,
        "go install github.com/projectdiscovery/katana",
        True,
    ),
    ScannerSpec(
        "subfinder",
        msg("Passive subdomain enumeration"),
        "dns",
        "subfinder",
        "MIT",
        True,
        "go install github.com/projectdiscovery/subfinder",
        True,
    ),
    ScannerSpec(
        "dalfox",
        msg("XSS scanning/parameter analysis"),
        "web",
        "dalfox",
        "MIT",
        True,
        "go install github.com/hahwul/dalfox",
        True,
    ),
    ScannerSpec(
        "testssl",
        msg("TLS/SSL configuration analysis"),
        "tls",
        "testssl.sh",
        "GPL-2.0",
        True,
        "git clone testssl.sh",
        True,
    ),
    ScannerSpec(
        "theharvester",
        msg("OSINT email/subdomain harvesting"),
        "dns",
        "theHarvester",
        "GPL-2.0",
        True,
        "git: laramies/theHarvester (pin in engine.toml; NON la PyPI 'theHarvester')",
        False,
    ),
    ScannerSpec(
        "dnsx",
        msg("DNS resolution & record probing"),
        "dns",
        "dnsx",
        "MIT",
        True,
        "go install github.com/projectdiscovery/dnsx",
        False,
    ),
    ScannerSpec(
        "naabu",
        msg("Fast TCP port discovery"),
        "network",
        "naabu",
        "MIT",
        True,
        "go install github.com/projectdiscovery/naabu",
        False,
    ),
    ScannerSpec(
        "amass",
        msg("Passive subdomain enumeration (OWASP Amass)"),
        "dns",
        "amass",
        "Apache-2.0",
        True,
        "go install github.com/owasp-amass/amass",
        False,
    ),
    ScannerSpec(
        "wpscan",
        msg("WordPress vulnerability scan"),
        "web",
        "wpscan",
        "WPScan Public Source (non-OSI)",
        False,
        "gem install wpscan (free token required for the vuln DB)",
        True,
    ),
    ScannerSpec(
        "zap",
        msg("OWASP ZAP DAST (API/daemon)"),
        "web",
        None,
        "Apache-2.0",
        True,
        "OWASP ZAP daemon / docker image (API-driven)",
        False,
    ),
    ScannerSpec(
        "openvas",
        msg("OpenVAS/GVM network vulnerability scan"),
        "vuln",
        None,
        "GPL-2.0",
        True,
        "Greenbone GVM stack (heavy; docker/manual, API-driven)",
        False,
    ),
    ScannerSpec(
        "nessus",
        msg("Tenable Nessus vulnerability scan"),
        "vuln",
        None,
        "Commercial (Tenable)",
        False,
        "Manual install + licence (API-driven)",
        False,
    ),
    ScannerSpec(
        "burp",
        msg("PortSwigger Burp Suite (Pro API)"),
        "web",
        None,
        "Commercial (PortSwigger)",
        False,
        "Manual install + licence (API-driven)",
        False,
    ),
    ScannerSpec(
        "acunetix",
        msg("Invicti/Acunetix DAST"),
        "web",
        None,
        "Commercial (Invicti)",
        False,
        "Manual install + licence (API-driven)",
        False,
    ),
)


def _with_pinned_install(spec: ScannerSpec) -> ScannerSpec:
    """Return ``spec`` with its install hint replaced by the pinned manifest command.

    The catalogue's hand-written hints could suggest an unpinned or outright wrong
    package — e.g. ``pip install commix`` / ``pip install theHarvester``, where the PyPI
    name is a different, third-party project than the ``git`` upstream the manifest pins
    (see ``olympus.engines.schema.NOT_UPSTREAM_ON_PYPI``). Deriving the hint from
    ``engine.toml`` (:func:`olympus.engines.loader.install_hint`) makes the single source
    of truth the pinned manifest, exactly as for ``ScannerAdapter.install``. The original
    string is kept only for an engine with no installable manifest (api/commercial).
    """
    from olympus.engines.loader import install_hint

    pinned = install_hint(spec.name)
    return replace(spec, install=pinned) if pinned else spec


#: Public catalogue: the hand-written specs with install hints pinned from the manifests.
REGISTRY: tuple[ScannerSpec, ...] = tuple(_with_pinned_install(spec) for spec in _CATALOGUE)

#: The number of scanner integrations Themis ships (all present in REGISTRY).
SCANNER_COUNT = 31


def by_name(name: str) -> ScannerSpec | None:
    """Return the spec for ``name``, or ``None`` if unknown."""
    for spec in REGISTRY:
        if spec.name == name:
            return spec
    return None


def names() -> list[str]:
    """Return every scanner name, sorted."""
    return sorted(spec.name for spec in REGISTRY)
