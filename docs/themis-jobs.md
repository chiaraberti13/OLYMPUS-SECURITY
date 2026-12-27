# Themis durable job plane

`olympus.themis.jobs` is the control plane for queued scans: SQLite owns the
lifecycle, and the canonical application service remains the only path that may
execute an adapter, so queued work cannot bypass authorization, scope, SSRF
validation, deadlines, output limits or redacted audit.

Implemented in `src/olympus/themis/jobs.py`; exposed by `olympus themis jobs …`
and the native API (`src/olympus/themis/api.py`); tested in
`tests/unit/test_themis_jobs.py` e nella suite di fault injection
`tests/integration/test_themis_resilience.py`; la cancellazione di un processo
reale è verificata dalla suite POSIX.

## Job states

A terminal state answers "what happened", not just "did it work".

| State | Meaning |
| --- | --- |
| `queued` | Waiting for a worker — including a job serving its retry backoff |
| `running` | Leased by a worker that is renewing its heartbeat |
| `succeeded` | The scanner ran and produced a result |
| `partial` | Nothing ran, and that is not a failure: the scanner binary is missing, or live scanning is switched off |
| `failed` | The scanner ran and failed, or the worker raised |
| `timed_out` | A timeout or deadline stopped the work |
| `cancelled` | Cancellation was requested and honoured |
| `policy_denied` | Authorization, scope or SSRF policy refused the work before any traffic |

`olympus themis jobs work` and `workers --once` use canonical exit codes:
`0` empty/clean, `1` findings, `4` policy denied, `5` partial coverage,
`6` failed/timed out and `7` cancelled. The continuous `workers` service
keeps consuming after a job outcome and stops cooperatively on SIGINT/SIGTERM;
see [`themis-runtime.md`](themis-runtime.md) for deployment and migration.

## Leases, heartbeats and orphan recovery

A claim is a **lease**, not a permanent assignment:

1. `claim_next(worker_id)` marks the job `running`, records the owner,
   increments `attempts` and sets `lease_expires_at`.
2. While the scan runs, the worker renews the lease in the background
   (`THEMIS_… heartbeat`, default every 60s against a 300s lease).
3. Every state transition — heartbeat, finish, fail, cancel — is conditional on
   `worker_id` still matching. A worker that lost its lease gets
   `LeaseLostError` and reports the job as its **new** owner left it, instead of
   overwriting the recovery.
4. `recover_expired_leases()` (run automatically before every claim, and
   available as `olympus themis jobs recover`) requeues jobs whose lease expired
   while attempts remain, and fails them when the budget is spent. A job can no
   longer sit in `running` forever because a worker was killed.

When a lease is lost mid-scan, the heartbeat marks the run cancelled through the
same cooperative token used for operator cancellation, so the abandoned worker
stops scanning rather than racing its replacement.

## Checkpoints: what an interruption means

Each attempt records how far it got **before** taking the next step:

| Checkpoint | Meaning | If the worker disappears |
| --- | --- | --- |
| `checking` | Authorization, tools and evidence settings are being verified | The attempt is given back: the target never heard from this worker |
| `scanning` | The scan is about to start or is running | The attempt counts: the target may have been contacted |

Without this distinction a job with the default single attempt was lost whenever a worker was
restarted during the checks. Attempts are given back up to the absolute limit of 10, so a job
that keeps killing its worker still ends as `failed`. Recording `scanning` also requires the
lease: a worker that stalled and lost its job stops there and never contacts the target.

Olympus does not resume a scanner halfway. The tools it runs offer no common way to do it, so
a new attempt starts the scan again.

## A full queue

At most `THEMIS_MAX_QUEUED_JOBS` jobs may wait (default 1000, 1–100000). Past the limit a new
job is refused and nothing is stored: the API and the Web answer **503** with `Retry-After`,
the CLI exits with code 6. Running jobs do not count, and resubmitting an existing
`idempotency_key` still returns its job. `olympus themis jobs health` reports `queue_limit`
and `queue_full`. Set the same value for every service that shares the database.

## Engine profile and longest run

`--engine-profile` and `--timeout` (API: `engine_profile`, `timeout_seconds`) travel with the
job. A profile must be declared in the engine manifest and the timeout cannot exceed 3600
seconds; both are checked on submission and again by the worker. See
[`engines/RESOURCES.md`](engines/RESOURCES.md).

## Retries, backoff and idempotency

- `max_attempts` (1–10, default **1**) bounds executions of one job. The default
  means "run once": retries are opt-in.
- Only transient outcomes are retried — currently `timed_out` and an expired
  lease. A policy refusal, a cancellation, or a scanner that ran and failed will
  behave identically on a second run; retrying it only re-sends traffic.
- A retried job returns to `queued` with `available_at` set to now plus an
  exponential backoff (`5s × 2^(attempts-1)`, capped at 300s) with up to 25%
  jitter, so a fleet of workers does not retry in lockstep. A claim never takes
  a job before its `available_at`.
- `idempotency_key` (1–128 characters) makes resubmission safe: the same key
  returns the job that already exists rather than queueing a second scan of the
  same target. Reusing a key for a *different* request is refused —
  `IdempotencyConflict`, surfaced as HTTP **409**.

```bash
olympus themis jobs submit nmap --target 10.0.0.1 --scope ./scope.json \
  --signed-manifest ./signed-manifest.json \
  --manifest-public-key ./approver-public.pem \
  --engagement-storage .olympus/engagements \
  --idempotency-key ticket-4711 --max-attempts 3 --i-am-authorized
olympus themis jobs work --worker-id scanner-pod-3
olympus themis jobs recover
```

The CLI refuses a boolean confirmation by itself. Before queueing, it verifies
the manifest signature and digest against the pinned Ed25519 public key, then
checks the current time, exact target and scanner against the signed bounds.
The signed document is retained in the engagement store and its digest is bound
to the job, so a manifest-aware worker can reload it and recheck revocation and
expiry immediately before execution.

## Schema versioning, migration and durability

- The SQLite layout carries `PRAGMA user_version`; the current version is **4**.
- `initialize()` migrates forward: a fresh file gets the current schema, and a
  pre-versioning database is altered in place (leases, attempt budget,
  availability and idempotency columns are added, `available_at` is backfilled
  from `created_at`) without losing queued jobs.
- Schema inspection remains read-only on a current database. When migration is
  necessary, all DDL and the `user_version` bump run in one `BEGIN IMMEDIATE`
  transaction; an interruption rolls back columns, indexes and version together,
  and a later startup can retry safely. DDL is executed statement by statement
  because Python's `executescript()` would commit a pending transaction first.
- A database written by a **newer** release is refused with `SchemaVersionError`
  rather than being silently misread.
- Connections use WAL journalling with `synchronous = FULL` and a 10s busy
  timeout, so a status query is not locked out by a worker's write transaction
  and a committed transition is on disk before the caller is told it happened.
- Concurrent writers wait for the SQLite lock instead of losing a claim;
  concurrent resubmissions with the same idempotency key converge on exactly one
  persisted job. Restart recovery preserves a completed terminal state and never
  manufactures a second job.

## What the store publishes

Persisted and published text is treated as attacker-influenced and
operator-visible at the same time:

- **Errors** are redacted before they are stored: URL query secrets via the
  shared `redact_text`, and absolute filesystem paths reduced to
  `[path]/<name>` — an error message must not describe the server's layout.
- **`scope_path` is server-side state.** The `olympus.themis-job` document
  (`4.0.0`) publishes `scope_name` only; workers read the real path through
  `execution_record()`, which no API surfaces.
- **`manifest_sha256` binds authorization provenance.** New jobs may persist
  the lowercase SHA-256 digest of their signed engagement manifest. Legacy jobs
  migrate with `null`; Olympus never fabricates authorization provenance. A
  manifest-aware worker records a redacted `themis.manifest-authorization`
  event immediately after revalidation (or on refusal), and correlates the
  subsequent `themis.native-scan` event with the same job ID and digest. The
  persisted `olympus.themis-result` 1.2.0 document repeats that job ID and
  digest, so downstream evidence and report builders can join the result to the
  authorization decision without unredacted target text or the signed document. The
  signed document itself is not copied into either record.
- **Targets** are published through `redact_url`, so a credential someone put
  in a URL query does not come back out of the job list. The scanner is still
  run against the target exactly as submitted.
- **Worker identity** is an opaque `themis-<random>` by default, so the default
  deployment does not publish hostnames or PIDs. An operator who sets
  `--worker-id` chooses what to reveal.

## Retention

`olympus themis jobs prune --older-than-days N` removes terminal jobs past the
retention window; queued and running work is never pruned. See
[`retention.md`](retention.md) for what the store does with the deleted content
and for artefact and log retention.
