# HTTP API reference

Every versioned Olympus HTTP endpoint, generated from the live OpenAPI schema of
the Themis application (`olympus.themis.api:create_app`) — the single source of
truth, so this page cannot drift from the real API. Each operation names the
versioned request/response contract it accepts and returns. Authentication uses
an API key or bearer token that holds the scope named here. The same surface, with
the Web pages bound to each operation, is published as data in
`docs/api-surface.json`. Do not edit the generated block by hand; run
`python scripts/generate_api_reference.py` (or `--check` in CI) instead.

<!-- GENERATED:api-reference START -->
### `POST /api/v1/apollo/evaluate`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| apollo | `apollo:run` | `ApolloEvaluationRequest` | `olympus.apollo-evaluation` `1.0.0` |

### `GET /api/v1/apollo/rules`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| apollo | `apollo:read` | — | `olympus.apollo-rule-list` `1.1.0` |

### `POST /api/v1/argus/ct-subdomains`

Extract in-domain subdomains from a Certificate Transparency export, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| argus | `argus:read` | `ArgusCtRequest` | `olympus.argus-ct-subdomains` `1.0.0` |

### `POST /api/v1/artemis/fingerprint`

Fingerprint a captured HTTP response against the curated signatures, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| artemis | `artemis:read` | `ArtemisFingerprintRequest` | `olympus.artemis-fingerprint` `1.0.0` |

### `POST /api/v1/athena/plan`

Build a validated, signable assessment plan from a named profile, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| athena | `athena:read` | `AthenaPlanRequest` | `olympus.athena-plan` `1.0.0` |

### `GET /api/v1/athena/profiles`

List the named, target-free scan profiles Athena can build plans from.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| athena | `athena:read` | — | `olympus.athena-profile-list` `1.0.0` |

### `GET /api/v1/capabilities`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| capabilities | `capabilities:read` | — | — |

### `GET /api/v1/engagements`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| engagements | `engagements:read` | — | `olympus.themis-engagement-list` `1.0.0` |

### `GET /api/v1/engagements/{engagement_id}`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| engagements | `engagements:read` | — | `olympus.engagement` `1.0.0` |

### `GET /api/v1/engines/preflight`

Report engine readiness for a prospective live scan, offline (TOOLS-4.1).

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| capabilities | `capabilities:read` | — | `olympus.engine-preflight` `1.1.0` |

### `POST /api/v1/helios/identify-service`

Identify a service passively from a captured banner and/or port, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| helios | `helios:read` | `HeliosIdentifyRequest` | `olympus.helios-service-identification` `1.0.0` |

### `POST /api/v1/hermes/scan-text`

Scan submitted text for secrets offline, returning only masked findings.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| hermes | `hermes:read` | `HermesScanRequest` | `olympus.hermes-secret-scan` `1.0.0` |

### `GET /api/v1/jobs`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| jobs | `jobs:read` | — | `olympus.themis-job-list` `4.0.0` |

### `POST /api/v1/jobs`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| jobs | `jobs:write` | `JobSubmission` | `olympus.themis-job` `4.0.0` |

### `GET /api/v1/jobs/{job_id}`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| jobs | `jobs:read` | — | `olympus.themis-job` `4.0.0` |

### `POST /api/v1/jobs/{job_id}/cancel`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| jobs | `jobs:cancel` | — | `olympus.themis-job` `4.0.0` |

### `GET /api/v1/jobs/{job_id}/evidence`

Return a job's latest-attempt evidence only after pinned-key verification.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| jobs | `jobs:read` | — | `olympus.engine-run-evidence-verification` `1.0.0` |

### `GET /api/v1/jobs/{job_id}/findings/{finding_id}/explanation`

Explain one finding of a job, with the engine run that reported it.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| jobs | `findings:read` | — | `olympus.finding-explanation` `1.2.0` |

### `POST /api/v1/metis/extract`

Extract IOCs from free text, a STIX bundle or a MISP event, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| metis | `metis:read` | `MetisExtractionRequest` | `olympus.metis-extraction` `1.0.0` |

### `POST /api/v1/minerva/verify-ledger`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| minerva | `minerva:read` | `MinervaLedgerVerificationRequest` | `olympus.minerva-ledger-verification` `1.0.0` |

### `POST /api/v1/proteus/validate-campaign`

Validate and normalize awareness-campaign metadata, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| proteus | `proteus:read` | `ProteusCampaignValidationRequest` | `olympus.proteus-campaign-validation` `1.0.0` |

### `GET /api/v1/schedules`

List the recurring scans.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| schedules | `jobs:read` | — | `olympus.scan-schedule-list` `1.0.0` |

### `POST /api/v1/schedules`

Repeat authorized jobs that share target, scope and signed manifest.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| schedules | `jobs:write` | `ScheduleRequest` | `olympus.scan-schedule` `1.0.0` |

### `DELETE /api/v1/schedules/{schedule_id}`

Delete a recurring scan; its jobs and their evidence stay.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| schedules | `jobs:write` | — | — |

### `GET /api/v1/schedules/{schedule_id}`

Return one recurring scan.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| schedules | `jobs:read` | — | `olympus.scan-schedule` `1.0.0` |

### `POST /api/v1/schedules/{schedule_id}/pause`

Stop queueing new runs; jobs already queued are not cancelled.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| schedules | `jobs:write` | — | `olympus.scan-schedule` `1.0.0` |

### `POST /api/v1/schedules/{schedule_id}/resume`

Queue runs again, from the next one due.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| schedules | `jobs:write` | — | `olympus.scan-schedule` `1.0.0` |

### `POST /api/v1/vulcan/correlate`

Correlate findings — and optionally Metis IOCs against Apollo events — offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| vulcan | `findings:read` | `VulcanCorrelateRequest` | `olympus.correlations` `1.0.0` |

### `POST /api/v1/vulcan/explain`

Explain one finding with the shared ``EXPL-1`` contract, offline.

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| vulcan | `findings:read` | `olympus.finding` `1.0.0` | `olympus.finding-explanation` `1.2.0` |

### `GET /health`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| operations | — | — | — |

### `GET /ready`

| Tags | Scope | Request contract | Response contract |
| --- | --- | --- | --- |
| operations | `capabilities:read` | — | — |
<!-- GENERATED:api-reference END -->
