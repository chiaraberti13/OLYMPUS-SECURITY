"""The BLUE-3 MISP live lab drives the real client safely and proves its invariant.

``labs/metis/misp_lab.sh`` runs ``olympus metis misp pull`` against a separate,
standards-faithful MISP ``/events/restSearch`` server process over the pinned HTTPS
stack, and checks that the live pull yields exactly the IOCs an offline
``metis case misp-import`` of the same event does. This test pins the harness contract
so an edit cannot quietly turn the live round-trip into a no-op, drop the fail-closed
auth or the SSRF/lab-policy guard, or leak a secret.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "labs" / "metis" / "misp_lab.sh"
_SERVER = _ROOT / "labs" / "metis" / "misp" / "server.py"


def _script() -> str:
    return _SCRIPT.read_text(encoding="utf-8")


def test_files_exist() -> None:
    assert _SCRIPT.is_file(), "labs/metis/misp_lab.sh is missing"
    assert _SERVER.is_file(), "labs/metis/misp/server.py is missing"


def test_script_is_valid_bash() -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present in CI and dev images
        pytest.skip("bash is not available to syntax-check the script")
    result = subprocess.run([bash, "-n", str(_SCRIPT)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, f"bash syntax error: {result.stderr}"


def test_it_is_a_real_network_round_trip_to_the_client() -> None:
    text = _script()
    assert "olympus metis misp pull" in text, "must drive the real MISP client"
    assert "--ca-file" in text, "the client must verify the server's TLS certificate"


def test_the_private_lab_address_needs_a_declared_policy() -> None:
    text = _script()
    assert "OLYMPUS_POLICY=" in text
    assert "[lab]" in text and "allowed_networks" in text
    assert "172.31.0.0/24" in text


def test_auth_is_fail_closed() -> None:
    text = _script()
    # The key is generated at run time, passed to the client only via the env var it
    # names with --token-env, and a run WITHOUT it must be rejected.
    assert "openssl rand" in text, "the API key must be generated at run time"
    assert "--token-env" in text
    assert "negative control" in text and "noauth_rc != 0" in text


def test_the_live_pull_is_checked_against_the_offline_import() -> None:
    text = _script()
    assert "metis case misp-import" in text, "must compare live pull with offline import"
    assert 'pull["indicators"] == imported["imported"]' in text
    assert "pages_fetched" in text and ">= 2" in text, "must assert real pagination"


def test_server_requires_the_key_and_is_read_only() -> None:
    server = _SERVER.read_text(encoding="utf-8")
    assert "/events/restSearch" in server, "must expose the MISP restSearch endpoint"
    assert "Authentication failed." in server and "401" in server, "must fail closed without key"
    assert "do_POST" in server and "do_GET" not in server, "restSearch is a POST-only endpoint"
