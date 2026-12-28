"""API/daemon lab (ZAP): the lab scripts are sound and the signed proof holds.

Olympus reaches ZAP over its REST API (``distribution = "api"``). This lab proves
the daemon/API path end to end against the L3 target; the committed record is a
signed proof that ZAP was reached over its API and really found the planted
weaknesses.
"""

from __future__ import annotations

import json
import py_compile
import shutil
import subprocess
from pathlib import Path

import pytest

from olympus.core.signing import verify

_ROOT = Path(__file__).resolve().parents[2]
_LAB = _ROOT / "labs" / "api" / "zap_lab.sh"
_DRIVER = _ROOT / "labs" / "api" / "zap_scan.py"
_EVIDENCE = _ROOT / "docs" / "verify" / "2026-12-28-api-zap"


def test_zap_lab_script_is_valid_bash() -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present in CI and dev images
        pytest.skip("bash is not available")
    result = subprocess.run([bash, "-n", str(_LAB)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    body = _LAB.read_text(encoding="utf-8")
    assert "--internal" in body  # the daemon runs on a scope-only network
    assert "api.addrs.addr(0)" in body  # callers must be permitted explicitly
    assert "PRIVATE KEY" not in body


def test_zap_driver_compiles_and_speaks_the_manifest_contract() -> None:
    py_compile.compile(str(_DRIVER), doraise=True)
    body = _DRIVER.read_text(encoding="utf-8")
    # The driver uses only the stdlib HTTP client, the same URL + API-key contract
    # the manifest declares (THEMIS_ZAP_URL / THEMIS_ZAP_API_KEY) for a future adapter.
    assert "urllib.request" in body
    assert "import requests" not in body


def test_committed_zap_proof_is_signed_and_shows_a_real_scan() -> None:
    data = (_EVIDENCE / "zap-proof.json").read_bytes()
    signature = (_EVIDENCE / "zap-proof.json.sig").read_text(encoding="utf-8")
    public_pem = (_EVIDENCE / "evidence_pub.pem").read_text(encoding="utf-8")
    assert verify(data, signature, public_pem=public_pem) is True

    record = json.loads(data)
    assert record["schema_name"] == "olympus.lab-zap-proof"
    assert record["engine_reached_over_api"] is True
    assert record["found_xss"] is True
    assert record["alert_count"] > 0
    names = " | ".join(record["alert_names"])
    assert "SQL Injection" in names and "Cross Site Scripting" in names
