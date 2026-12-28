# BLUE-3 — live OpenCTI pull against a real server — 2026-12-28

Goal: promote the OpenCTI slice of BLUE-3 from *code-complete, offline-tested* to
*validated live* — the olympus client (`olympus metis opencti pull`) pulling from a
**separate, running OpenCTI GraphQL endpoint process** over its pinned HTTPS stack,
with the mandatory Bearer token, not an in-process transport double. With this, all
three CTI connectors (TAXII 2.1, MISP, OpenCTI) are validated live.

## Harness

`labs/metis/opencti_lab.sh` + `labs/metis/opencti/server.py`:

- `server.py` is a standards-faithful, read-only OpenCTI GraphQL endpoint (pure
  stdlib): it answers `POST /graphql` for the client's `indicators` query, **requires**
  the token in the `Authorization: Bearer` header (401 without it), orders indicators
  by `updated_at`, applies the `updated_at >= since` FilterGroup, pages with Relay
  `first`/`after` and `pageInfo {hasNextPage endCursor}`, and returns each node's STIX
  `pattern`. One seeded indicator is **revoked**. It is a separate HTTPS process on a
  private lab IP; it is not the OpenCTI application.
- The lab runs it in an isolated Docker network at a fixed private IP, generates the
  token at run time (never committed), writes a lab policy declaring the private
  range, and drives the real client against it.

## Result (reproduced in this environment)

```
live pull : source=opencti://172.31.0.12  indicators_fetched=5  pages_fetched=3  indicators=4  next_since=2026-12-28T00:00:05.000Z
offline   : metis case stix-import of the same bundle → imported=4 inserted=4 skipped=0
incremental: re-pull with --since <next_since> → indicators_fetched=1 indicators=1
no-token  : pull without the Bearer token → non-zero exit (fail-closed auth)
```

Checks (all green):

- the live pull reached the server (real network round-trip, not a double);
- **real Relay pagination** — 5 nodes over 3 pages at `--page-size 2`;
- **provenance** `opencti://172.31.0.12`;
- **live pull == offline import** — the live pull yields exactly the IOCs a later
  `metis case stix-import` of the same bundle produces;
- **revoked indicator excluded** — `revoked.lab.invalid` is fetched as a node but
  never mapped to an IOC, so `indicators_fetched` (5) > `indicators` (4);
- **incremental cursor** — a re-pull with the returned `next_since` narrows to the
  newest indicator(s) only (OpenCTI's `updated_at >= since` overlaps the boundary by
  one), fewer than the full first pull;
- **fail-closed auth** — a pull without the Bearer token is refused (the server
  answers 401 and the client exits non-zero).

The private lab address is reachable only because the lab policy declares its range;
with the policy removed the pinned client refuses it, as for the TAXII/MISP labs. TLS
is verified against the pinned certificate; the client refuses any HTTP proxy; the
token travels only in the `Authorization: Bearer` header, read from the named env var.

## Status — BLUE-3 CTI connectors all validated live

| Connector | Live validation | Evidence |
|---|---|---|
| TAXII 2.1 | ✅ | `docs/verify/2026-12-28-blue3-taxii-live.md` |
| MISP | ✅ | `docs/verify/2026-12-28-blue3-misp-live.md` |
| OpenCTI | ✅ | this document |

Pinned by `tests/unit/test_metis_opencti_lab.py`. What remains for BLUE-3 is promotion
against full production CTI deployments in an authorized lab; the client behaviour
(pinned egress, paging, incremental cursor, provenance, auth, revoked exclusion, and
the live-vs-offline IOC invariant) is proven live for all three.
