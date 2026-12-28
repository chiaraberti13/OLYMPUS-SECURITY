"""Drive an OWASP ZAP daemon through its REST API against the L3 lab target.

ZAP is an API/daemon engine (``distribution = "api"`` in its manifest): Olympus
reaches it over HTTP at ``THEMIS_ZAP_URL`` with ``THEMIS_ZAP_API_KEY`` instead of
spawning a binary. This driver uses only the standard library, so it is the exact
contract a future ZAP adapter will speak. It spiders the target, runs a short
active scan, reads the alerts, and writes a signed evidence record.

Run inside a container on the scope-only lab network; see labs/api/zap_lab.sh.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path


class ZapError(RuntimeError):
    """A ZAP API call failed or a scan did not finish in time."""


def _call(base: str, api_key: str, path: str, **params: str) -> dict[str, object]:
    params = {"apikey": api_key, **params}
    url = f"{base}{path}?{urllib.parse.urlencode(params)}"
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - fixed lab host
        payload = response.read().decode("utf-8")
    return json.loads(payload)


def _await(
    base: str,
    key: str,
    view: str,
    *,
    field: str = "status",
    want: str,
    deadline: float,
    **params: str,
) -> None:
    last = ""
    while time.monotonic() < deadline:
        last = str(_call(base, key, view, **params).get(field, ""))
        if last == want or (want == "0" and last.isdigit() and int(last) == 0):
            return
        time.sleep(3)
    raise ZapError(f"{view} ({field}={last!r}) did not reach {want} before the deadline")


def main() -> None:
    base = os.environ["ZAP_URL"].rstrip("/")
    key = os.environ["ZAP_API_KEY"]
    target = os.environ["TARGET"]
    out = Path(os.environ.get("OUT", "/out"))

    version = str(_call(base, key, "/JSON/core/view/version/")["version"])

    # Spider the target so ZAP learns its endpoints; passive rules fire as it goes.
    spider_id = str(_call(base, key, "/JSON/spider/action/scan/", url=target)["scan"])
    _await(
        base,
        key,
        "/JSON/spider/view/status/",
        want="100",
        deadline=time.monotonic() + 180,
        scanId=spider_id,
    )
    _await(
        base,
        key,
        "/JSON/pscan/view/recordsToScan/",
        field="recordsToScan",
        want="0",
        deadline=time.monotonic() + 180,
    )

    # A short active scan reaches the reflected-input endpoints so ZAP confirms the
    # injected weaknesses, not only passive header findings.
    ascan_id = str(_call(base, key, "/JSON/ascan/action/scan/", url=target, recurse="true")["scan"])
    _await(
        base,
        key,
        "/JSON/ascan/view/status/",
        want="100",
        deadline=time.monotonic() + 600,
        scanId=ascan_id,
    )

    alerts_raw = _call(base, key, "/JSON/core/view/alerts/", baseurl=target)
    alerts = alerts_raw.get("alerts", []) if isinstance(alerts_raw, dict) else []
    names = sorted({str(a.get("alert", "")) for a in alerts})
    record = {
        "schema_name": "olympus.lab-zap-proof",
        "schema_version": "1.0.0",
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "zap_version": version,
        "target": target,
        "network": "scope-only --internal Docker network (ZAP has no egress)",
        "alert_count": len(alerts),
        "alert_names": names,
        "found_xss": any("Cross Site Scripting" in n for n in names),
    }
    record["engine_reached_over_api"] = len(alerts) > 0

    payload = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
    out.mkdir(parents=True, exist_ok=True)
    (out / "zap-proof.json").write_bytes(payload)
    key_file = os.environ.get("OLYMPUS_EVIDENCE_SIGNING_KEY_FILE")
    if key_file:
        from olympus.core.signing import sign

        (out / "zap-proof.json.sig").write_text(
            sign(payload, Path(key_file).read_text(encoding="utf-8")), encoding="utf-8"
        )
    print(json.dumps(record, indent=2, sort_keys=True))
    if not record["engine_reached_over_api"]:
        raise ZapError("ZAP returned no alerts; the API path did not produce a finding")


if __name__ == "__main__":
    main()
