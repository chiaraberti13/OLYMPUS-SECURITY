"""A standards-faithful, read-only TAXII 2.1 ``objects`` endpoint for the lab.

This is a *separate* HTTPS server process (not a mock injected into the client): it
serves a seeded set of STIX 2.1 indicator objects on
``/{api-root}/collections/{id}/objects/`` with the TAXII 2.1 media type, honours the
``limit``/``next`` paging and the ``added_after`` incremental cursor, and sets
``X-TAXII-Date-Added-Last`` — exactly what ``olympus metis taxii poll`` consumes. It
exists only to validate the live TAXII client (BLUE-3) end to end over the pinned
HTTPS stack; it is not a production server. Pure stdlib, no network egress of its own.

Usage:  python server.py <bind-ip> <port> <cert.pem> <key.pem>
"""

from __future__ import annotations

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"

#: Seeded STIX 2.1 indicators — one per simple-equality IOC type the offline parser
#: maps (domain, IPv4, URL, IPv6, e-mail). Each carries the instant it was "added" to
#: the collection, which drives both the ``added_after`` cursor and the response header.
_PATTERNS = (
    "[domain-name:value = 'evil.lab.invalid']",
    "[ipv4-addr:value = '203.0.113.7']",
    "[url:value = 'http://bad.lab.invalid/x']",
    "[ipv6-addr:value = '2001:db8::bad']",
    "[email-addr:value = 'phish@evil.lab.invalid']",
)
_ADDED = tuple(f"2026-12-28T00:00:0{i + 1}.000000Z" for i in range(len(_PATTERNS)))
_OBJECTS = tuple(
    {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--0000000{i}-0000-4000-8000-00000000000{i}",
        "created": _ADDED[i],
        "modified": _ADDED[i],
        "pattern_type": "stix",
        "pattern": pattern,
        "valid_from": _ADDED[i],
    }
    for i, pattern in enumerate(_PATTERNS)
)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        """Stay quiet; the lab captures its own evidence."""

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if not parts.path.rstrip("/").endswith("/objects"):
            self.send_response(404)
            self.end_headers()
            return
        query = parse_qs(parts.query)
        after = query.get("added_after", [None])[0]
        catalogue = zip(_OBJECTS, _ADDED, strict=True)
        pairs = [(o, a) for o, a in catalogue if after is None or a > after]
        start = int(query.get("next", ["0"])[0])
        limit = int(query.get("limit", ["100"])[0])
        window = pairs[start : start + limit]
        end = start + len(window)
        envelope: dict[str, object] = {"objects": [o for o, _ in window]}
        if end < len(pairs):
            envelope["more"] = True
            envelope["next"] = str(end)
        else:
            envelope["more"] = False
        body = json.dumps(envelope).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", TAXII_MEDIA_TYPE)
        if window:
            self.send_header("X-TAXII-Date-Added-Last", window[-1][1])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print("usage: server.py <bind-ip> <port> <cert.pem> <key.pem>", file=sys.stderr)
        return 2
    bind_ip, port, cert, key = argv[1], int(argv[2]), argv[3], argv[4]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = ThreadingHTTPServer((bind_ip, port), _Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"TAXII 2.1 lab endpoint on https://{bind_ip}:{port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
