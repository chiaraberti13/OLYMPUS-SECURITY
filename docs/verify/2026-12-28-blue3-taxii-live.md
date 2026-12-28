# BLUE-3 — live TAXII 2.1 poll against a real server — 2026-12-28

Goal: promote the TAXII 2.1 slice of BLUE-3 (CTI live in Metis) from *code-complete,
offline-tested* to *validated live* — the olympus client (`olympus metis taxii poll`)
polling a **separate, running TAXII 2.1 server process** over its pinned HTTPS stack,
not an in-process transport double.

## Harness

`labs/metis/taxii_lab.sh` + `labs/metis/taxii/server.py`:

- `server.py` is a standards-faithful, read-only TAXII 2.1 `objects` endpoint (pure
  stdlib): it serves seeded STIX 2.1 indicators on
  `/{api-root}/collections/{id}/objects/` with the `application/taxii+json;version=2.1`
  media type, honours `limit`/`next` paging and the `added_after` incremental cursor,
  and sets `X-TAXII-Date-Added-Last`. It is a separate HTTPS process on a private lab
  IP, behind a run-time self-signed certificate; it is not production software.
- The lab runs it in an isolated Docker network at a fixed private IP, writes a lab
  policy that declares that private range, and drives the real client against it.

## Result (reproduced in this environment)

```
live poll : source=taxii://172.31.0.10/c1  objects_fetched=5  pages_fetched=3  indicators=5  skipped=0
offline   : metis case stix-import of the same bundle → imported=5 inserted=5 skipped=0
incremental: re-poll with --added-after <last cursor> → objects_fetched=0
```

Checks (all green):

- the live poll reached the server (real network round-trip, not a double);
- **real pagination** — 5 objects over 3 pages at `--page-limit 2`, following
  `more`/`next`;
- **provenance** `taxii://172.31.0.10/c1`;
- **live poll == offline import** — the live poll yields exactly the IOCs a later
  `metis case stix-import` of the same bundle produces (the client's stated invariant);
- nothing skipped;
- **incremental cursor** — a re-poll after the last `added_after` returns no new
  objects.

## Negative control (the SSRF / lab-policy guard holds)

With the lab policy removed, the same poll is **refused** before any request leaves:

```
TAXII request ... failed: address policy refused 172.31.0.10:
host 172.31.0.10 resolves to non-global address 172.31.0.10
```

So the private lab address is reachable **only** because a lab policy declares its
range — the same pinned, SSRF/DNS-rebinding-closed egress gate used for live scans.
TLS is verified against the pinned certificate; the client refuses any HTTP proxy.

## Status

- TAXII 2.1 connector: **validated live** over the pinned HTTPS stack against a real
  TAXII 2.1 server, with the live-vs-offline IOC invariant proven. Pinned by
  `tests/unit/test_metis_taxii_lab.py`.
- MISP and OpenCTI connectors remain code-complete and offline-tested; their live
  validation needs real MISP/OpenCTI servers (OpenCTI is also reachable via its
  native TAXII 2.1 collections, i.e. this same path). Tracked under BLUE-3.
