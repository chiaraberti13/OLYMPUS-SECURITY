# BLUE-3 — live MISP pull against a real server — 2026-12-28

Goal: promote the MISP slice of BLUE-3 (CTI live in Metis) from *code-complete,
offline-tested* to *validated live* — the olympus client (`olympus metis misp pull`)
pulling from a **separate, running MISP REST endpoint process** over its pinned HTTPS
stack, with the mandatory API key, not an in-process transport double.

## Harness

`labs/metis/misp_lab.sh` + `labs/metis/misp/server.py`:

- `server.py` is a standards-faithful, read-only MISP `/events/restSearch` endpoint
  (pure stdlib): it **requires** the raw API key in the `Authorization` header (401
  without it), honours the JSON `limit`/`page` paging, the `timestamp` floor and the
  `published` filter, and returns events under `{"response": [{"Event": {...}}, ...]}`.
  It is a separate HTTPS process on a private lab IP, behind a run-time self-signed
  certificate; it is not the MISP application.
- The lab runs it in an isolated Docker network at a fixed private IP, generates the
  API key at run time (never committed), writes a lab policy declaring the private
  range, and drives the real client against it.

## Result (reproduced in this environment)

```
live pull : source=misp://172.31.0.11  events_fetched=4  pages_fetched=3  indicators=6  skipped=0  next_since=1004
offline   : metis case misp-import of the same event → imported=6 inserted=6 skipped=0
incremental: re-pull with --since <next_since> → events_fetched=0
no-key    : pull without the API key → non-zero exit (fail-closed auth)
```

Checks (all green):

- the live pull reached the server (real network round-trip, not a double);
- **real pagination** — 4 events over 3 pages at `--page-limit 2` (MISP ends on a
  short page);
- **provenance** `misp://172.31.0.11`;
- **live pull == offline import** — the live pull yields exactly the IOCs a later
  `metis case misp-import` of the same written event produces;
- **incremental cursor** — a re-pull after the returned `next_since` returns nothing;
- **fail-closed auth** — a pull without the API key is refused (the server answers
  401 and the client exits non-zero).

The private lab address is reachable only because the lab policy declares its range;
with the policy removed the pinned client refuses it (a private address resolves to a
non-global address), exactly as shown for the TAXII lab
(`docs/verify/2026-12-28-blue3-taxii-live.md`). TLS is verified against the pinned
certificate; the client refuses any HTTP proxy; the raw key travels only in the
`Authorization` header, read from the named environment variable.

## Status

- MISP connector: **validated live** over the pinned HTTPS stack against a real MISP
  REST endpoint, with the live-vs-offline IOC invariant and fail-closed auth proven.
  Pinned by `tests/unit/test_metis_misp_lab.py`.
- TAXII 2.1 was validated live on 2026-12-28 (same approach). OpenCTI remains
  code-complete and offline-tested; it is reachable via its native TAXII 2.1
  collections (the already-validated path) or its GraphQL client. Tracked under
  BLUE-3.
