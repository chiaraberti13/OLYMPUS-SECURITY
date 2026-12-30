"""Default bounded HTTP transport for API engines (standard library only).

Kept deliberately tiny: a single GET that reads at most ``max_bytes`` and never
follows the response into unbounded memory. A non-2xx response is returned, not
raised, so the engine classifies it; a connection-level failure (DNS, refused,
TLS, timeout) raises :class:`ApiEngineUnavailable` so the engine reports the
daemon as unreachable rather than inventing a result.
"""

from __future__ import annotations

import urllib.error
import urllib.request

from olympus.themis.api_engines.ports import ApiEngineUnavailable, HttpResponse


class UrllibTransport:
    """A minimal, bounded ``urllib`` client implementing ``HttpRequester``.

    ``get`` is the GET-only contract the ZAP engine uses; ``send`` adds request
    headers and an optional body for daemons like OpenVAS whose REST API needs an
    ``X-API-KEY`` header and POST bodies. Both share one bounded, non-following
    read path.
    """

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
        return self.send("GET", url, headers={}, body=None, timeout=timeout, max_bytes=max_bytes)

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        max_bytes: int,
    ) -> HttpResponse:
        request = urllib.request.Request(  # noqa: S310 - fixed http(s) daemon URL
            url, data=body, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                raw = response.read(max_bytes + 1)
                status = int(getattr(response, "status", 0) or 0)
                response_headers = {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as exc:  # a response with a non-2xx status
            raw = exc.read(max_bytes + 1) if hasattr(exc, "read") else b""
            status = int(exc.code)
            response_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiEngineUnavailable(str(exc)) from exc
        if len(raw) > max_bytes:
            raise ApiEngineUnavailable(f"response exceeded the {max_bytes}-byte limit")
        return HttpResponse(
            status=status, body=raw.decode("utf-8", "replace"), headers=response_headers
        )


__all__ = ["UrllibTransport"]
