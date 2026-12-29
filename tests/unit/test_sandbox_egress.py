"""SEC-3 — scanner egress posture: kernel-route parsing, doctor check, lab proof.

The parser reads ``/proc/net/route`` (little-endian hex) the way the kernel renders
it; the doctor check reports the posture without ever gating; and the committed lab
record is a signed proof that in a closed lab the hardened scanner container reaches
the in-scope target yet cannot egress to any off-scope host.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from olympus.core.signing import verify
from olympus.integrations.themis_cli.environment import egress_check
from olympus.themis.sandbox import (
    EgressAllowlistError,
    EgressPosture,
    _parse_proc_net_route,
    build_egress_allowlist,
    inspect_egress,
)

_HEADER = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT"
_ROOT = Path(__file__).resolve().parents[2]
_EVIDENCE = _ROOT / "docs" / "verify" / "2026-12-28-l3-egress"
_PROBE = _ROOT / "labs" / "l3" / "egress_probe.sh"


def test_egress_probe_script_is_valid_bash() -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present in CI and dev images
        pytest.skip("bash is not available")
    result = subprocess.run([bash, "-n", str(_PROBE)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    body = _PROBE.read_text(encoding="utf-8")
    assert "--internal" in body  # the scope network must never route off the host
    assert "PRIVATE KEY" not in body


def test_a_closed_lab_route_table_has_no_default_route() -> None:
    # One on-link /24 and nothing else: egress cannot leave the local subnet.
    table = f"{_HEADER}\neth0\t0000FEA9\t00000000\t0001\t0\t0\t0\tFFFFFF00\t0\t0\t0"
    posture = _parse_proc_net_route(table)
    assert posture == EgressPosture(has_default_route=False, gateway_count=0)
    assert posture.local_only is True


def test_a_default_route_marks_unconfined_egress() -> None:
    table = (
        f"{_HEADER}\n"
        "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0"
    )
    posture = _parse_proc_net_route(table)
    assert posture is not None
    assert posture.has_default_route is True
    assert posture.gateway_count == 1
    assert posture.local_only is False


def test_an_unreadable_route_table_is_unknown_not_confined() -> None:
    assert _parse_proc_net_route("") is None


def test_inspect_egress_is_none_when_the_route_file_is_absent(tmp_path: Path) -> None:
    assert inspect_egress(tmp_path / "missing") is None


def test_inspect_egress_reads_a_route_file(tmp_path: Path) -> None:
    route = tmp_path / "route"
    route.write_text(f"{_HEADER}\neth0\t0000FEA9\t00000000\t0001\t0\t0\t0\tFFFFFF00\t0\t0\t0\n")
    posture = inspect_egress(route)
    assert posture is not None and posture.local_only is True


def test_egress_check_reports_posture_and_never_fails() -> None:
    # Advisory by design: an external engagement legitimately routes out, so the
    # check reports the posture (ok=True) rather than failing the environment.
    check = egress_check()
    assert check.name == "sandbox:egress"
    assert check.ok is True
    assert check.optional is True
    assert ("confined" in check.detail) or ("beyond the local network" in check.detail)


def test_committed_lab_proof_is_signed_and_shows_egress_confined_to_scope() -> None:
    record_bytes = (_EVIDENCE / "egress-proof.json").read_bytes()
    signature = (_EVIDENCE / "egress-proof.json.sig").read_text(encoding="utf-8")
    public_pem = (_EVIDENCE / "evidence_pub.pem").read_text(encoding="utf-8")
    assert verify(record_bytes, signature, public_pem=public_pem) is True

    record = json.loads(record_bytes)
    assert record["schema_name"] == "olympus.lab-egress-proof"
    assert record["egress_confined_to_scope"] is True
    assert record["has_default_route"] is False
    assert record["in_scope"]["reached"] is True
    assert record["off_scope_public"]["reached"] is False
    assert record["off_scope_private"]["reached"] is False


# --- SEC-3 residue: per-engagement egress allowlist generator (nftables) ---


def test_egress_allowlist_compiles_scope_to_default_drop_nftables() -> None:
    allowlist = build_egress_allowlist(
        destinations=["192.0.2.10", "198.51.100.0/24", "2001:db8::5"],
        ports=[443, 80],
        resolvers=["192.0.2.53", "2001:db8::53"],
    )
    ruleset = allowlist.to_nftables()
    assert "type filter hook output priority 0; policy drop;" in ruleset  # fail-closed
    assert 'oif "lo" accept' in ruleset
    assert "ct state established,related accept" in ruleset
    # DNS only to the authorized resolvers, both families, udp and tcp.
    assert "ip daddr 192.0.2.53 udp dport 53 accept" in ruleset
    assert "ip daddr 192.0.2.53 tcp dport 53 accept" in ruleset
    assert "ip6 daddr 2001:db8::53 udp dport 53 accept" in ruleset
    # In-scope destinations on authorized ports; a single host has no /32 suffix.
    assert "ip daddr 192.0.2.10 tcp dport { 80, 443 } accept" in ruleset
    assert "ip daddr 198.51.100.0/24 tcp dport { 80, 443 } accept" in ruleset
    assert "ip6 daddr 2001:db8::5 tcp dport { 80, 443 } accept" in ruleset


def test_egress_allowlist_is_deterministic_and_order_independent() -> None:
    a = build_egress_allowlist(destinations=["198.51.100.0/24", "192.0.2.10"], ports=[443, 80, 443])
    b = build_egress_allowlist(destinations=["192.0.2.10", "198.51.100.0/24"], ports=[80, 443])
    assert a == b
    assert a.to_nftables() == b.to_nftables()
    # Ports are sorted and de-duplicated.
    assert a.ports == (80, 443)


def test_empty_scope_yields_a_ruleset_that_permits_no_egress() -> None:
    allowlist = build_egress_allowlist(destinations=[], ports=[443])
    assert allowlist.is_empty is True
    ruleset = allowlist.to_nftables()
    assert "policy drop;" in ruleset
    assert "tcp dport" not in ruleset  # no destination accept lines at all


def test_egress_allowlist_rejects_hostnames_and_bad_values() -> None:
    with pytest.raises(EgressAllowlistError):
        build_egress_allowlist(destinations=["example.com"], ports=[443])
    with pytest.raises(EgressAllowlistError):
        build_egress_allowlist(destinations=["192.0.2.10"], ports=[0])
    with pytest.raises(EgressAllowlistError):
        build_egress_allowlist(destinations=["192.0.2.10"], ports=[70000])
    with pytest.raises(EgressAllowlistError):
        build_egress_allowlist(destinations=["192.0.2.10"], ports=[True])  # bool is not a port
    # A destination with no authorized port is fail-closed, not a wide-open allow.
    with pytest.raises(EgressAllowlistError):
        build_egress_allowlist(destinations=["192.0.2.10"], ports=[])
    # Resolvers must be single addresses, never CIDRs.
    with pytest.raises(EgressAllowlistError):
        build_egress_allowlist(destinations=["192.0.2.10"], ports=[443], resolvers=["192.0.2.0/24"])


# --- SEC-3: `olympus themis egress-allowlist` CLI ---


def _write_scope(tmp_path: Path, **fields: object) -> Path:
    document = {"schema_name": "olympus.themis-scope", "schema_version": "1.0.0", **fields}
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_cli_egress_allowlist_emits_ruleset_from_scope(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from olympus.integrations.themis_cli.environment import app

    scope = _write_scope(tmp_path, allowed_hosts=["192.0.2.10"], allowed_cidrs=["198.51.100.0/24"])
    result = CliRunner().invoke(
        app, ["egress-allowlist", "--scope", str(scope), "--port", "443", "--port", "80"]
    )
    assert result.exit_code == 0, result.output
    assert "policy drop;" in result.output
    assert "ip daddr 192.0.2.10 tcp dport { 80, 443 } accept" in result.output
    assert "ip daddr 198.51.100.0/24 tcp dport { 80, 443 } accept" in result.output


def test_cli_egress_allowlist_writes_output_file(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from olympus.integrations.themis_cli.environment import app

    scope = _write_scope(tmp_path, allowed_cidrs=["198.51.100.0/24"])
    out = tmp_path / "egress.nft"
    result = CliRunner().invoke(
        app,
        ["egress-allowlist", "--scope", str(scope), "--port", "443", "--output", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "policy drop;" in out.read_text(encoding="utf-8")


def test_cli_egress_allowlist_rejects_invalid_scope(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from olympus.integrations.themis_cli.environment import app

    result = CliRunner().invoke(
        app, ["egress-allowlist", "--scope", str(tmp_path / "missing.json"), "--port", "443"]
    )
    assert result.exit_code == 2


def test_cli_egress_allowlist_domain_only_scope_permits_no_egress(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from olympus.integrations.themis_cli.environment import app

    scope = _write_scope(tmp_path, allowed_domains=["example.com"])
    result = CliRunner().invoke(app, ["egress-allowlist", "--scope", str(scope), "--port", "443"])
    assert result.exit_code == 0, result.output
    assert "policy drop;" in result.output
    assert "tcp dport {" not in result.output  # no destination accept lines
