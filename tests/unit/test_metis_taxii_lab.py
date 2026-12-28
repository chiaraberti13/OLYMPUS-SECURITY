"""The BLUE-3 TAXII live lab drives the real client safely and proves its invariant.

``labs/metis/taxii_lab.sh`` runs ``olympus metis taxii poll`` against a separate,
standards-faithful TAXII 2.1 server process over the pinned HTTPS stack, and checks
that the live poll yields exactly the IOCs an offline ``metis case stix-import`` of
the same bundle does. This test pins the harness contract so an edit cannot quietly
turn the live round-trip into a no-op, drop the SSRF/lab-policy guard, or leak a
secret.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "labs" / "metis" / "taxii_lab.sh"
_SERVER = _ROOT / "labs" / "metis" / "taxii" / "server.py"


def _script() -> str:
    return _SCRIPT.read_text(encoding="utf-8")


def test_files_exist() -> None:
    assert _SCRIPT.is_file(), "labs/metis/taxii_lab.sh is missing"
    assert _SERVER.is_file(), "labs/metis/taxii/server.py is missing"


def test_script_is_valid_bash() -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present in CI and dev images
        pytest.skip("bash is not available to syntax-check the script")
    result = subprocess.run([bash, "-n", str(_SCRIPT)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, f"bash syntax error: {result.stderr}"


def test_it_is_a_real_network_round_trip_to_the_client() -> None:
    text = _script()
    assert "olympus metis taxii poll" in text, "must drive the real TAXII client"
    assert "--ca-file" in text, "the client must verify the server's TLS certificate"


def test_the_private_lab_address_needs_a_declared_policy() -> None:
    text = _script()
    # The pinned client reaches a private address only via a lab policy that declares
    # its range (same SSRF/DNS-rebinding guard as the live-scan gate).
    assert "OLYMPUS_POLICY=" in text
    assert "[lab]" in text and "allowed_networks" in text
    # A private range, never loopback/public.
    assert "172.31.0.0/24" in text


def test_the_live_poll_is_checked_against_the_offline_import() -> None:
    text = _script()
    assert "metis case stix-import" in text, "must compare live poll with offline import"
    assert 'poll["indicators"] == imported["imported"]' in text
    assert "pages_fetched" in text and ">= 2" in text, "must assert real pagination"


def test_no_secret_is_baked_in() -> None:
    text = _script()
    # The TLS material is generated at run time; no token is used at all.
    assert "openssl req -x509" in text
    assert "--token-env" not in text, "the lab uses no bearer token, so none is configured"


def test_server_is_read_only_stdlib() -> None:
    server = _SERVER.read_text(encoding="utf-8")
    assert "application/taxii+json;version=2.1" in server, "must speak the TAXII 2.1 media type"
    assert "X-TAXII-Date-Added-Last" in server, "must drive the incremental cursor"
    assert "do_GET" in server and "do_POST" not in server, "the lab server is read-only"
