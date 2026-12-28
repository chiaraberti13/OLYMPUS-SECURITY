"""A standards-faithful, read-only OpenCTI GraphQL endpoint for the lab.

This is a *separate* HTTPS server process (not a mock injected into the client): it
answers ``POST /graphql`` the way an OpenCTI instance does for the client's
``indicators`` query — it **requires** the API token in the ``Authorization: Bearer``
header (401 without it), orders indicators by ``updated_at`` ascending, applies the
``updated_at >= since`` FilterGroup, pages with Relay ``first``/``after`` and
``pageInfo {hasNextPage endCursor}``, and returns each node's STIX ``pattern`` — exactly
what ``olympus metis opencti pull`` consumes. One seeded indicator is ``revoked`` so
the client's "never import a revoked IOC" rule can be proven. It exists only to
validate the live OpenCTI client (BLUE-3); it is not the OpenCTI application. Pure
stdlib, no network egress of its own.

Usage:  python server.py <bind-ip> <port> <cert.pem> <key.pem> <api-token>
"""

from __future__ import annotations

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

#: Seeded indicator nodes, ordered by ``updated_at`` ascending. One is revoked (and is
#: deliberately NOT the newest, so the incremental cursor lands on a live indicator).
_NODES: tuple[dict[str, Any], ...] = (
    {
        "pattern": "[domain-name:value = 'evil.lab.invalid']",
        "pattern_type": "stix",
        "revoked": False,
        "updated_at": "2026-12-28T00:00:01.000Z",
    },
    {
        "pattern": "[ipv4-addr:value = '203.0.113.7']",
        "pattern_type": "stix",
        "revoked": False,
        "updated_at": "2026-12-28T00:00:02.000Z",
    },
    {
        "pattern": "[url:value = 'http://bad.lab.invalid/x']",
        "pattern_type": "stix",
        "revoked": False,
        "updated_at": "2026-12-28T00:00:03.000Z",
    },
    {
        "pattern": "[domain-name:value = 'revoked.lab.invalid']",
        "pattern_type": "stix",
        "revoked": True,
        "updated_at": "2026-12-28T00:00:04.000Z",
    },
    {
        "pattern": "[email-addr:value = 'phish@evil.lab.invalid']",
        "pattern_type": "stix",
        "revoked": False,
        "updated_at": "2026-12-28T00:00:05.000Z",
    },
)


def _since(variables: dict[str, Any]) -> str | None:
    group = variables.get("filters")
    if not isinstance(group, dict):
        return None
    for entry in group.get("filters", []):
        if isinstance(entry, dict) and entry.get("key") == "updated_at":
            values = entry.get("values")
            if isinstance(values, list) and values:
                return str(values[0])
    return None


def _build_handler(api_token: str) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            """Stay quiet; the lab captures its own evidence."""

        def _json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if not self.path.rstrip("/").endswith("/graphql"):
                self._json(404, {"errors": [{"message": "not found"}]})
                return
            if self.headers.get("Authorization", "") != f"Bearer {api_token}":
                self._json(401, {"errors": [{"message": "You are not authenticated."}]})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                request = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"errors": [{"message": "bad request"}]})
                return
            variables = request.get("variables", {}) if isinstance(request, dict) else {}
            since = _since(variables)
            matched = [n for n in _NODES if since is None or n["updated_at"] >= since]
            first = int(variables.get("first", 100) or 100)
            after = variables.get("after")
            start = int(after) if isinstance(after, str) and after.isdigit() else 0
            window = matched[start : start + first]
            end = start + len(window)
            edges = [{"node": node} for node in window]
            page_info = {"hasNextPage": end < len(matched), "endCursor": str(end)}
            self._json(200, {"data": {"indicators": {"edges": edges, "pageInfo": page_info}}})

    return _Handler


def main(argv: list[str]) -> int:
    if len(argv) != 6:
        print("usage: server.py <bind-ip> <port> <cert.pem> <key.pem> <api-token>", file=sys.stderr)
        return 2
    bind_ip, port, cert, key, api_token = argv[1], int(argv[2]), argv[3], argv[4], argv[5]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = ThreadingHTTPServer((bind_ip, port), _build_handler(api_token))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"OpenCTI lab endpoint on https://{bind_ip}:{port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
