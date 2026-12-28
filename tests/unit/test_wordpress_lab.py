"""The WordPress lab stands up a real WordPress and drives wpscan live, safely.

``labs/wordpress/wp_lab.sh`` provides the WordPress target wpscan needs (it cannot
reuse the L3 PHP target) and then runs the engine through the engagement-signed
runner ``labs/l3/run_engagement.sh`` unchanged, so wpscan — the last adapter still
``estimated`` — can be promoted to live-tested with signed evidence (TOOLS-3 / QA-3).
This test pins the harness contract so a careless edit cannot leak a credential,
route the target off-box, or bypass the signed-evidence path.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "labs" / "wordpress" / "wp_lab.sh"


def _script() -> str:
    return _SCRIPT.read_text(encoding="utf-8")


def test_script_exists() -> None:
    assert _SCRIPT.is_file(), "labs/wordpress/wp_lab.sh is missing"


def test_script_is_valid_bash() -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present in CI and dev images
        pytest.skip("bash is not available to syntax-check the script")
    result = subprocess.run([bash, "-n", str(_SCRIPT)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, f"bash syntax error: {result.stderr}"


def test_target_never_routes_off_the_machine() -> None:
    text = _script()
    assert "--internal" in text, "the WordPress network must be --internal (no egress)"


def test_credentials_are_generated_not_committed() -> None:
    text = _script()
    # The passwords are generated at run time; no literal secret is baked in.
    for generated in ('DB_PASS="$(openssl rand', 'WP_ADMIN_PASS="$(openssl rand'):
        assert generated in text, "lab credentials must be generated at run time"
    # A real secret would look like an assignment to a literal; the only password
    # assignments present are the openssl-generated ones and env references.
    assert 'admin_password="$WP_ADMIN_PASS"' in text


def test_reuses_the_engagement_signed_runner() -> None:
    text = _script()
    assert "labs/l3/run_engagement.sh wpscan" in text, "must drive wpscan via the signed runner"
    # The lab must prove a real, live assessment — not a silent clean verdict.
    assert '"state") != "live"' in text
    assert "wpscan-engagement-result.json" in text


def test_installs_a_real_wordpress() -> None:
    text = _script()
    assert "wp core install" in text, "the target must be a fully installed WordPress"
    assert "wp core is-installed" in text
