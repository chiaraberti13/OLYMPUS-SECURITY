"""A standards-faithful, read-only MISP ``/events/restSearch`` endpoint for the lab.

This is a *separate* HTTPS server process (not a mock injected into the client): it
answers ``POST /events/restSearch`` the way a MISP instance does — it **requires** the
raw API key in the ``Authorization`` header (401 without it), honours the JSON
``limit``/``page`` paging, the ``timestamp`` floor and the ``published`` filter, and
returns events under ``{"response": [{"Event": {...}}, ...]}`` — exactly what
``olympus metis misp pull`` consumes. It exists only to validate the live MISP client
(BLUE-3) end to end over the pinned HTTPS stack; it is not the MISP application. Pure
stdlib, no network egress of its own.

Usage:  python server.py <bind-ip> <port> <cert.pem> <key.pem> <api-key>
"""

from __future__ import annotations

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

#: Seeded MISP events, each with the instant it was last changed (MISP ``timestamp``,
#: unix seconds) and a few attributes of the types the offline parser maps.
_EVENTS: tuple[dict[str, Any], ...] = (
    {
        "timestamp": "1000",
        "published": True,
        "Attribute": [
            {"type": "domain", "value": "evil.lab.invalid"},
            {"type": "ip-dst", "value": "203.0.113.7"},
        ],
    },
    {
        "timestamp": "1001",
        "published": True,
        "Attribute": [{"type": "url", "value": "http://bad.lab.invalid/x"}],
    },
    {
        "timestamp": "1002",
        "published": True,
        "Attribute": [
            {"type": "sha256", "value": "a" * 64},
            {"type": "md5", "value": "b" * 32},
        ],
    },
    {
        "timestamp": "1003",
        "published": True,
        "Attribute": [{"type": "email-src", "value": "phish@evil.lab.invalid"}],
    },
)


def _build_handler(api_key: str) -> type[BaseHTTPRequestHandler]:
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
            if not self.path.rstrip("/").endswith("/events/restSearch"):
                self._json(404, {"message": "not found"})
                return
            # MISP rejects an unauthenticated or wrong-key request outright.
            if self.headers.get("Authorization", "") != api_key:
                self._json(401, {"message": "Authentication failed."})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                query = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"message": "bad request"})
                return
            floor = int(query.get("timestamp", 0) or 0)
            published_only = bool(query.get("published", False))
            limit = int(query.get("limit", 100))
            page = int(query.get("page", 1))
            matched = [
                event
                for event in _EVENTS
                if int(event["timestamp"]) >= floor and (not published_only or event["published"])
            ]
            start = (page - 1) * limit
            window = matched[start : start + limit]
            self._json(200, {"response": [{"Event": event} for event in window]})

    return _Handler


def main(argv: list[str]) -> int:
    if len(argv) != 6:
        print("usage: server.py <bind-ip> <port> <cert.pem> <key.pem> <api-key>", file=sys.stderr)
        return 2
    bind_ip, port, cert, key, api_key = argv[1], int(argv[2]), argv[3], argv[4], argv[5]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = ThreadingHTTPServer((bind_ip, port), _build_handler(api_key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"MISP lab endpoint on https://{bind_ip}:{port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
