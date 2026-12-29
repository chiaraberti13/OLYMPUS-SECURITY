# CLI reference

Every `olympus` command and its options, generated from the Typer command tree
(`olympus.cli:app`) — the single source of truth, so this page cannot drift from
the real CLI. Do not edit the generated block by hand; run
`python scripts/generate_cli_reference.py` (or `--check` in CI) instead.

<!-- GENERATED:cli-reference START -->
### `olympus aegis`

[DEPRECATED] Alias for 'olympus themis' — forwards all arguments.

### `olympus apollo attack-layer`

Emit a MITRE ATT&CK Navigator layer of the techniques the rules cover.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--rules` | option | no | — | Directory of YAML rules. |
| `--output` | option | yes | — | ATT&CK Navigator layer JSON output. |
| `--name` | option | no | `Olympus Apollo coverage` | — |
| `--max-rules` | option | no | `1000` | — |
| `--max-rule-bytes` | option | no | `1000000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus apollo coverage`

Report ATT&CK detection coverage against the telemetry actually available.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--rules` | option | no | — | Directory of YAML rules. |
| `--events` | option | no | — | NDJSON telemetry whose event types are taken as the data actually ingested. |
| `--telemetry` | option | no | — | Event type available as telemetry (repeatable); union-ed with --events. |
| `--format` | option | no | `table` | Render as table (human) or json (machine). |
| `--strict` | option | no | `False` | Exit non-zero when a technique has a rule but no telemetry (a hard blind spot). |
| `--max-rules` | option | no | `1000` | — |
| `--max-rule-bytes` | option | no | `1000000` | — |
| `--max-stream-bytes` | option | no | `100000000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus apollo coverage-trend`

Show ATT&CK detection coverage across an ordered series of telemetry snapshots (`VAL-3`).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--rules` | option | no | — | Directory of YAML rules (held fixed across snapshots). |
| `--snapshot` | option | yes | — | NDJSON telemetry file for one run, oldest first (repeatable, min 2). Each snapshot's available event types are measured against the same rule set. |
| `--format` | option | no | `table` | Render as table (human) or json (machine). |
| `--strict` | option | no | `False` | Exit non-zero when coverage regressed (a reopened blind spot or a drop). |
| `--max-rules` | option | no | `1000` | — |
| `--max-rule-bytes` | option | no | `1000000` | — |
| `--max-stream-bytes` | option | no | `100000000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus apollo honeytoken-gen`

Generate a defensive honeytoken and (optionally) record it in a registry.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `label` | argument | yes | — | Where the token is planted, e.g. 'wiki admin page'. |
| `--type` | option | no | `web_beacon` | web_beacon \| dns_canary \| document. |
| `--base-domain` | option | yes | — | A canary hostname you control (no scheme or path). |
| `--engagement` | option | no | — | Engagement id to scope to. |
| `--notes` | option | no | — | Optional free-text note. |
| `--registry` | option | no | — | If set, append the token to this registry file (0600). |

### `olympus apollo honeytoken-scan`

Correlate collected logs against a honeytoken registry and report triggers.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--registry` | option | yes | — | Honeytoken registry to correlate. |
| `--input` | option | yes | — | Collected text (web/DNS logs) to scan for token hits. |
| `--max-bytes` | option | no | `50000000` | — |

### `olympus apollo ingest`

Normalize real telemetry into ``core.Event`` NDJSON for the detection engine.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input` | option | yes | — | Telemetry source file (e.g. an HTTP access log). |
| `--output` | option | yes | — | NDJSON of core.Event, ready for `apollo run --events`. |
| `--format` | option | no | `access-log` | Telemetry format. Supported: access-log, zeek-json, windows-json. |
| `--source` | option | no | `manual` | Source tag for the emitted events (an olympus source). |
| `--max-bytes` | option | no | `100000000` | — |
| `--max-line-bytes` | option | no | `1000000` | — |
| `--max-lines` | option | no | `1000000` | — |
| `--max-skip-details` | option | no | `20` | — |

### `olympus apollo rules`

Load, bound and validate a non-empty rule directory.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--rules` | option | no | — | Directory of YAML rules. |
| `--format` | option | no | `table` | Render as table (human) or json (machine). |
| `--max-rules` | option | no | `1000` | — |
| `--max-rule-bytes` | option | no | `1000000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus apollo run`

Evaluate a bounded rule set against a strict streaming NDJSON event source.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--rules` | option | no | — | Directory of YAML rules. |
| `--events` | option | yes | — | NDJSON file: one core.Event per line. |
| `--output` | option | no | — | Alerts JSON output. |
| `--ecs` | option | no | — | Also write alerts as newline-delimited ECS JSON for a SIEM. |
| `--ocsf` | option | no | — | Also write alerts as newline-delimited OCSF Detection Findings. |
| `--hec` | option | no | — | Also write alerts as newline-delimited Splunk HEC event envelopes. |
| `--elastic-bulk` | option | no | — | Also write alerts as an Elasticsearch _bulk request body (ECS documents). |
| `--elastic-index` | option | no | `olympus-apollo` | Index/data-stream for --elastic-bulk. |
| `--sentinel` | option | no | — | Also write alerts as Azure Monitor DCR JSON array (offline). |
| `--max-rules` | option | no | `1000` | — |
| `--max-rule-bytes` | option | no | `1000000` | — |
| `--max-event-bytes` | option | no | `1000000` | — |
| `--max-events` | option | no | `100000` | — |
| `--max-stream-bytes` | option | no | `100000000` | — |
| `--max-evaluations` | option | no | `1000000` | — |
| `--max-alerts` | option | no | `100000` | — |
| `--max-input-error-details` | option | no | `100` | — |
| `--deadline` | option | no | `600.0` | — |

### `olympus apollo sigma-import`

Convert a Sigma rule (faithful exact-match subset) into an Apollo rule.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `sigma` | argument | yes | — | Sigma rule YAML file to convert. |
| `--output` | option | yes | — | Apollo rule JSON output path. |
| `--max-bytes` | option | no | `1000000` | — |

### `olympus apollo test`

Evaluate one rule against one strict, normalized Event fixture.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `rule` | argument | yes | — | — |
| `event` | argument | yes | — | — |
| `--output` | option | no | — | — |
| `--ecs` | option | no | — | Also write alerts as newline-delimited ECS JSON for a SIEM. |
| `--ocsf` | option | no | — | Also write alerts as newline-delimited OCSF Detection Findings. |
| `--hec` | option | no | — | Also write alerts as newline-delimited Splunk HEC event envelopes. |
| `--elastic-bulk` | option | no | — | Also write alerts as an Elasticsearch _bulk request body (ECS documents). |
| `--elastic-index` | option | no | `olympus-apollo` | Index/data-stream for --elastic-bulk. |
| `--sentinel` | option | no | — | Also write alerts as Azure Monitor DCR JSON array (offline). |
| `--max-rule-bytes` | option | no | `1000000` | — |
| `--max-event-bytes` | option | no | `1000000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus argus accounts`

Enumerate in-scope handle(s) across a curated list of public sites.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--username` | option | no | — | Handle to enumerate across sites. |
| `--input` | option | no | — | File with one handle per line (batch mode). |
| `--scope` | option | no | — | JSON allowlist of authorized handles. |
| `--log` | option | no | — | Out-of-scope audit log. |
| `--sites` | option | no | — | JSON site registry to check. |
| `--metadata` | option | no | `False` | Also extract public profile metadata (needs --i-am-authorized). |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for metadata scraping. |
| `--concurrency` | option | no | `8` | Parallel site checks per handle. |
| `--rate` | option | no | `0.0` | Minimum seconds between requests (politeness rate limit). |
| `--output` | option | no | — | If set, export the account-intel bundle(s) as JSON to this path. |

### `olympus argus archive`

Recover a domain's historical URLs from the web archive passively (offline/live).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--domain` | option | yes | — | In-scope domain to recover archived URLs. |
| `--input` | option | no | — | Parse a saved Wayback CDX JSON response offline (no network). |
| `--fetch` | option | no | `False` | Fetch archived URLs live from the Wayback CDX API (passive, network). |
| `--scope` | option | no | — | JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the owner-only archive-intel bundle as JSON here. |

### `olympus argus asn`

Map an ASN to its announced IP prefixes passively (offline parse or live fetch).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--asn` | option | yes | — | Autonomous system number, e.g. AS13335. |
| `--input` | option | no | — | Parse a saved RIPEstat announced-prefixes JSON payload offline (no network). |
| `--fetch` | option | no | `False` | Fetch announced prefixes live from RIPEstat (passive, network). |
| `--holder` | option | no | — | Optional AS holder/organisation label. |
| `--scope` | option | no | — | JSON scope file whose ASN allowlist authorizes this lookup. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the owner-only ASN-intel bundle as JSON here. |

### `olympus argus breach`

Assess a subject's data-breach exposure passively (metadata only, never secrets).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--subject` | option | yes | — | In-scope domain or e-mail to assess. |
| `--input` | option | no | — | Parse a saved HIBP-style breach JSON response offline (no network). |
| `--fetch` | option | no | `False` | Query Have I Been Pwned live (key-gated, network). |
| `--scope` | option | no | — | JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the owner-only breach-intel bundle as JSON here. |

### `olympus argus correlate`

Analyze an investigation graph: clusters, pivot hubs and value correlations.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `investigation` | argument | yes | — | Investigation JSON from `argus investigate`. |
| `--seed` | option | no | — | Entity id to expand neighbors from (e.g. 'ip:203.0.113.9'). |
| `--hops` | option | no | `1` | Neighbor expansion depth for --seed. |
| `--limit` | option | no | `10` | Top-N pivots to report. |
| `--max-bytes` | option | no | `20000000` | — |

### `olympus argus devices`

Enumerate an authorized organization's exposed devices (Shodan/Censys-style).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--scope` | option | yes | — | Authorized device-scope JSON file. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization to enumerate this organization's exposure. |
| `--api-key` | option | no | — | API key for the host-search provider (never hard-code it). |
| `--provider-url` | option | no | — | Host-search endpoint (Shodan-compatible). |

### `olympus argus diff`

Compare two Argus asset snapshots without performing network activity.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `before` | argument | yes | — | — |
| `after` | argument | yes | — | — |

### `olympus argus dns`

Enumerate DNS records for an in-scope domain over DNS-over-HTTPS.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--domain` | option | yes | — | Domain to enumerate DNS records for. |
| `--types` | option | no | — | Comma-separated record types (default: A,AAAA,MX,TXT,NS,CNAME,SOA). |
| `--scope` | option | no | — | JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the DNS report as JSON to this path. |

### `olympus argus doctor`

Diagnose Argus: required libraries and optional enrichment API keys.

### `olympus argus email`

Analyze an email address offline; optionally run passive live enrichment.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--email` | option | yes | — | Email address to analyze. |
| `--enrich` | option | no | `False` | Run passive live MX + Gravatar checks (network, opt-in). |
| `--scope` | option | no | — | JSON scope file (domain must be in scope to enrich). |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--i-am-authorized` | option | no | `False` | Confirm authorization for the live enrichment. |
| `--output` | option | no | — | If set, export the email-intel bundle as JSON to this path. |

### `olympus argus fronting`

Passively check whether an in-scope domain is CDN/WAF-fronted and leaks its origin IP.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--domain` | option | yes | — | Domain to assess for CDN/WAF fronting. |
| `--scope` | option | no | — | JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--asset-id` | option | no | `AST-ARGUS-FRONT-1` | core.Asset id to attach findings to. |
| `--output` | option | no | — | Fronting report JSON. |

### `olympus argus investigate`

Build an OSINT investigation graph by pivoting from a seed entity (flowsint-style).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--seed-type` | option | yes | — | Seed entity type (domain/host/ip/email/phone/username). |
| `--seed-value` | option | yes | — | Seed entity value. |
| `--name` | option | no | `investigation` | Investigation name. |
| `--depth` | option | no | `1` | How many pivot hops to expand. |
| `--sites` | option | no | — | Site registry for username transforms. |
| `--domain-scope` | option | no | — | JSON scope for domain/host DNS and Certificate Transparency pivots. |
| `--ip-scope` | option | no | — | JSON CIDR scope for optional IP geolocation pivots. |
| `--account-scope` | option | no | — | JSON handle scope for public-account pivots. |
| `--geo` | option | no | `False` | Enable IP geolocation/ASN (third-party). |
| `--log` | option | no | — | Investigation audit log. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for the fan-out. |
| `--output` | option | no | — | Graph JSON output. |
| `--mermaid` | option | no | — | If set, also write a Mermaid diagram of the graph. |
| `--dot` | option | no | — | If set, also write a Graphviz DOT graph. |
| `--graphml` | option | no | — | If set, also write a GraphML graph (Gephi/Neo4j/yEd). |
| `--maltego` | option | no | — | If set, also write a Maltego connectivity CSV. |

### `olympus argus ip`

Profile in-scope IP address(es): offline classification + opt-in geolocation.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--ip` | option | no | — | IPv4/IPv6 address to profile. |
| `--input` | option | no | — | File with one IP per line (batch mode). |
| `--scope` | option | no | — | JSON scope file of authorized CIDR networks. |
| `--log` | option | no | — | Out-of-scope audit log. |
| `--geo` | option | no | `False` | Geolocation/ASN via encrypted ipwho.is (third-party, keyless). |
| `--i-am-authorized` | option | no | `False` | Confirm authorization for the third-party geo lookup. |
| `--output` | option | no | — | If set, export the IP-intel bundle(s) as JSON to this path. |

### `olympus argus mac`

Classify a MAC address offline; optionally resolve its vendor from the OUI registry.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--mac` | option | yes | — | MAC address to classify. |
| `--vendor` | option | no | `False` | Resolve the OUI to a vendor via macvendors.com (network). |
| `--scope` | option | no | — | JSON scope file whose OUI allowlist authorizes the vendor lookup. |
| `--log` | option | no | — | Path to the out-of-scope MAC audit log. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for the live vendor lookup. |
| `--output` | option | no | — | If set, export the MAC-intel bundle as JSON to this path. |

### `olympus argus metadata`

Extract published-file metadata (EXIF/PDF/OOXML) passively and entirely offline.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--file` | option | yes | — | Local file to inspect (PNG/JPEG/PDF/OOXML). |
| `--source-url` | option | no | — | Where the file was published; its host is checked against --scope when given. |
| `--scope` | option | no | — | JSON scope file; enforced on the --source-url host when one is supplied. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the owner-only metadata bundle as JSON to this path. |

### `olympus argus myip`

Discover this machine's own public IP address (and optionally geolocate it).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--geo` | option | no | `False` | Classify and geolocate the discovered public IP (network). |
| `--output` | option | no | — | If set, export the result as JSON to this path. |

### `olympus argus phone`

Profile in-scope phone number(s): offline parsing + opt-in real lookups.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--number` | option | no | — | E.164 (e.g. +14155550123) or national with --region. |
| `--input` | option | no | — | File with one number per line (batch mode). |
| `--region` | option | no | — | ISO region (e.g. US, IT) for national-format numbers. |
| `--scope` | option | no | — | JSON scope file of authorized E.164 prefixes. |
| `--log` | option | no | — | Out-of-scope audit log. |
| `--enrich` | option | no | `False` | Carrier/line-type via Numverify (needs OLYMPUS_NUMVERIFY_KEY). |
| `--breach` | option | no | `False` | Breach-intelligence exposure lookup (keyless third-party API). |
| `--messaging` | option | no | `False` | Messaging-platform presence (needs OLYMPUS_RAPIDAPI_KEY). |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for real lookups. |
| `--output` | option | no | — | If set, export the phone-intel bundle(s) as JSON to this path. |

### `olympus argus pipeline`

Run the bounded offline event/preset reconnaissance pipeline.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--preset` | option | yes | — | Versioned Argus pipeline preset JSON. |
| `--output` | option | no | — | Owner-only result JSON path. |
| `--audit` | option | no | — | Owner-only structured audit path. |

### `olympus argus reputation`

Enrich an IP with third-party reputation as a derived hypothesis (offline/live).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--ip` | option | yes | — | IP address to enrich with reputation signals. |
| `--greynoise` | option | no | — | Parse a saved GreyNoise Community JSON response offline. |
| `--abuseipdb` | option | no | — | Parse a saved AbuseIPDB /check JSON response offline. |
| `--fetch` | option | no | `False` | Query reputation sources live (network; AbuseIPDB key-gated). |
| `--output` | option | no | — | If set, export the owner-only reputation-intel bundle as JSON here. |

### `olympus argus scan`

Run passive DNS/MX/SPF/DMARC recon against a single in-scope domain.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--domain` | option | yes | — | Domain to run passive DNS recon against. |
| `--scope` | option | no | — | Path to the JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | Path for the core.Asset-compatible JSON export. |

### `olympus argus web`

Fetch an in-scope URL once and report its passive HTTP security posture.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | Target URL or host for passive HTTP recon. |
| `--scope` | option | no | — | JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the web-intel bundle as JSON to this path. |

### `olympus argus whois`

Query registration data (registrar, dates, name servers) for an in-scope domain via RDAP.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--domain` | option | yes | — | Domain to query registration data for. |
| `--scope` | option | no | — | JSON scope file listing authorized domains. |
| `--log` | option | no | — | Path to the out-of-scope audit log. |
| `--output` | option | no | — | If set, export the WHOIS report as JSON to this path. |

### `olympus artemis check-scope`

Validate URL authorization without performing a network request.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | — |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |

### `olympus artemis content`

Discover existing paths/files under an authorized base URL (real dirbusting).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | Authorized base URL to discover paths under. |
| `--wordlist` | option | yes | — | Newline-delimited candidate paths. |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--timeout` | option | no | `5.0` | — |
| `--max-bytes` | option | no | `1000000` | — |
| `--rate` | option | no | `0.0` | Minimum seconds between requests (politeness throttle). |
| `--jitter` | option | no | `0.2` | Fraction of --rate to randomize each wait by (0 disables), so pacing is not a metronome. |
| `--deadline` | option | no | — | Overall budget for the whole run, in seconds. |
| `--asset-id` | option | no | `AST-ARTEMIS-CONTENT-1` | core.Asset id to attach findings to. |
| `--i-am-authorized` | option | no | `False` | Confirm you are authorized to test this target. |
| `--output` | option | no | — | Export findings JSON to this path. |

### `olympus artemis fetch`

Perform one bounded, scope-safe GET flow and print metadata only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | — |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--timeout` | option | no | `5.0` | — |
| `--max-bytes` | option | no | `1000000` | — |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for this live fetch. |

### `olympus artemis fingerprint`

Identify the technology stack from one scope-safe GET (passive, no extra requests).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | Base URL to fetch once and fingerprint. |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--timeout` | option | no | `5.0` | — |
| `--max-bytes` | option | no | `1000000` | — |
| `--asset-id` | option | no | `AST-ARTEMIS-FP-1` | core.Asset id to attach findings to. |
| `--i-am-authorized` | option | no | `False` | Confirm you are authorized to test this target. |
| `--advisories` | option | no | — | Operator-provided CMS advisory feed (JSON). When set, detected CMS versions are matched against it and version-based advisory findings are added. |
| `--output` | option | no | — | Export findings JSON to this path. |

### `olympus artemis metabase`

Non-exploitatively check a Metabase instance for CVE-2026-72898 exposure.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | Base URL of the Metabase instance to fingerprint. |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--i-am-authorized` | option | no | `False` | Confirm you are authorized to test this target. |
| `--output` | option | no | — | Export findings JSON to this path. |

### `olympus artemis snapshot`

Screenshot in-scope web services for visual perimeter triage (headless Chromium).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | no | — | A target URL to screenshot (repeatable). |
| `--targets` | option | no | — | A file of target URLs, one per line. |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--output-dir` | option | no | — | — |
| `--timeout` | option | no | `20.0` | — |
| `--max-targets` | option | no | `50` | — |
| `--viewport-width` | option | no | `1280` | — |
| `--viewport-height` | option | no | `800` | — |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for this live capture. |

### `olympus artemis xss`

Non-destructively test URL parameters for reflected XSS (marker reflection only).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--url` | option | yes | — | URL to probe (with query params to test). |
| `--param` | option | no | — | Parameter to test; if omitted, every query parameter is tested. |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--i-am-authorized` | option | no | `False` | Confirm you are authorized to test this target. |
| `--output` | option | no | — | Export findings JSON to this path. |

### `olympus athena adapters`

List the assessment adapters available in the closed registry.

### `olympus athena cancel`

Cancel a persisted, non-terminal assessment and its open jobs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `assessment_id` | argument | yes | — | Assessment ID to cancel. |
| `--storage` | option | yes | — | Directory for the Athena database. |

### `olympus athena plan from-profile`

Generate a validated assessment plan from a named scan profile.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `profile` | argument | yes | — | Profile id: 'light' or 'deep'. |
| `--engagement` | option | yes | — | Engagement id; must match the authorization. |
| `--approval` | option | yes | — | Authorization/approval reference (never a secret). |
| `--target` | option | yes | — | Target as kind:value (domain:example.com or url:https://host/app). Repeatable. |
| `--allowed-domain` | option | yes | — | A domain the engagement authorizes. Repeatable. |
| `--name` | option | no | — | Plan name; defaults to the profile title. |
| `--confirm` | option | no | `False` | Assert authorization is confirmed for this engagement. Required: a profile never self-authorizes a run. |
| `--report-format` | option | no | — | Report format(s): json, markdown, html, pdf. Repeatable. |
| `--output` | option | no | — | Write the plan JSON here instead of to stdout. |

### `olympus athena plan validate`

Validate a plan file against the Athena contract and adapter registry.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | argument | yes | — | Path to the assessment plan JSON file. |

### `olympus athena profiles`

List the named scan profiles and the adapters each one runs.

### `olympus athena purple`

Purple-team detection exercise: did the detections catch the attack (`PURPLE-1`)?

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--events` | option | yes | — | Attack telemetry NDJSON to replay (olympus.event records). Scope-safe: it is replayed through the detections, nothing is executed against a target. |
| `--technique` | option | yes | — | An ATT&CK technique the attack exercised (repeatable, min 1) — the red-team plan the detection outcome is scored against, e.g. T1059 or T1562.001. |
| `--rules` | option | no | — | Directory of YAML detection rules. |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--strict` | option | no | `False` | Exit non-zero when any planned technique was missed (a gap). |
| `--deadline` | option | no | `600.0` | — |

### `olympus athena recover`

Settle assessments left running after a crash (interrupted jobs fail closed).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--storage` | option | yes | — | Directory for the Athena database. |

### `olympus athena run`

Execute an assessment plan end to end and persist its results.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | argument | yes | — | Path to the assessment plan JSON file. |
| `--storage` | option | yes | — | Directory for the Athena database. |
| `--report` | option | no | `False` | Write a findings report into the storage directory. |
| `--enrich-kev` | option | no | — | Local CISA KEV catalogue JSON: overlay known-exploited status on findings (offline). |
| `--enrich-epss` | option | no | — | Local FIRST EPSS response JSON: overlay exploit-probability on findings (offline). |
| `--evidence-dir` | option | no | — | Write immutable signed evidence for every Athena Themis attempt; requires OLYMPUS_EVIDENCE_SIGNING_KEY_FILE. |

### `olympus athena status`

Print the persisted state of an assessment and its jobs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `assessment_id` | argument | yes | — | Assessment ID to inspect. |
| `--storage` | option | yes | — | Directory for the Athena database. |

### `olympus athena store backup`

Create an atomic, verified snapshot of athena.db only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--storage` | option | yes | — | Directory holding athena.db. |
| `--output` | option | yes | — | Snapshot destination. |

### `olympus athena store restore-backup`

Restore athena.db to an absent destination; stop writers before cutover.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified Athena snapshot. |
| `--storage` | option | yes | — | New empty storage directory. |

### `olympus athena store verify-backup`

Verify one Athena snapshot, including stored plan/result contracts.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Snapshot file to verify. |

### `olympus catalog`

Show which integrated-toolkit capabilities Olympus delivers.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--format` | option | no | `json` | Output format: 'json' (default) or 'table'. |

### `olympus config validate`

Validate configuration and print only redacted effective values.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--file` | option | no | — | Validate this TOML file instead of automatic discovery. |

### `olympus core audit-backup`

Back up, verify or restore the structured audit log (WEB-J-01).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `action` | argument | yes | — | backup \| verify \| restore |
| `--source` | option | yes | — | Audit log (backup) or snapshot. |
| `--destination` | option | no | — | New path for backup/restore (must not exist). |

### `olympus core backup-manifest`

Create or verify a manifest binding per-store snapshots (WEB-J-01).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--directory` | option | yes | — | Directory with store snapshots. |
| `--component` | option | no | — | NAME=FILE snapshot to bind (repeatable); omit with --verify. |
| `--verify` | option | no | `False` | Verify an existing manifest instead. |

### `olympus core export-schemas`

Print the legacy bundle, or publish the versioned JSON Schema catalog.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `output_dir` | argument | no | — | Optional directory for the versioned catalog; prints the legacy bundle when omitted. |

### `olympus core keygen`

Generate an Ed25519 keypair for signing artifacts (provenance).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--private` | option | yes | — | Owner-only Ed25519 private key output. |
| `--public` | option | yes | — | Ed25519 public key output (distributable). |

### `olympus core lock`

Emit a hash-pinned ``pip --require-hashes`` constraints file.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--output`, `-o` | option | no | — | Write the constraints here instead of stdout. |
| `--extra` | option | no | — | Include an optional-dependency extra (e.g. --extra themis). Repeatable. |

### `olympus core migrations`

Print every explicit persisted-contract migration edge.

### `olympus core restore-drill`

Run an offline backup/restore drill on synthetic data and print RTO (WEB-J-01).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--workdir` | option | yes | — | New directory for the drill. |
| `--engagements` | option | no | `100` | — |
| `--ledger-entries` | option | no | `50` | — |
| `--post-snapshot` | option | no | `5` | — |
| `--identities` | option | no | `10` | — |
| `--audit-records` | option | no | `50` | — |
| `--jobs` | option | no | `20` | — |
| `--assessments` | option | no | `5` | — |
| `--transitions` | option | no | `20` | — |

### `olympus core sbom`

Emit a CycloneDX SBOM of the installed Olympus runtime closure.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--output`, `-o` | option | no | — | Write the SBOM here instead of stdout. |
| `--extra` | option | no | — | Include an optional-dependency extra (e.g. --extra themis). Repeatable. |
| `--reproducible` | option | no | `False` | Omit the timestamp and serial number for a byte-stable document. |
| `--engines` | option | no | `False` | Also list the external engines and data dependencies pinned in engine.toml. |

### `olympus core sign`

Produce a detached Ed25519 signature so a third party can verify provenance.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `artifact` | argument | yes | — | File to sign (ledger, evidence, SBOM, report...). |
| `--key` | option | yes | — | Ed25519 private key PEM. |
| `--output`, `-o` | option | yes | — | Signature envelope output (owner-only). |
| `--max-bytes` | option | no | `500000000` | — |

### `olympus core verify`

Verify a detached Ed25519 signature against a trusted public key.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `artifact` | argument | yes | — | File whose signature to check. |
| `signature` | argument | yes | — | Signature envelope from `core sign`. |
| `--pubkey` | option | yes | — | TRUSTED Ed25519 public key PEM to pin. |
| `--max-bytes` | option | no | `500000000` | — |

### `olympus doctor`

Diagnose the Olympus environment (binaries, services, deps).

### `olympus engagement backup`

Create an atomic, verified snapshot of engagements.db only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--storage` | option | yes | — | Directory holding engagements.db. |
| `--output` | option | yes | — | Snapshot destination. |

### `olympus engagement create`

Create and persist a new engagement; print its id, scope and digest.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--name` | option | yes | — | Human-readable engagement name. |
| `--include` | option | yes | — | Authorized in-scope target (repeatable). |
| `--exclude` | option | no | — | Explicitly out-of-scope target (repeatable). |
| `--client` | option | no | — | Client or owner name. |
| `--authorization-reference` | option | no | — | Contract/approval id (never a secret). |
| `--status` | option | no | `active` | Engagement lifecycle status. |
| `--storage` | option | yes | — | Directory for the engagements database. |

### `olympus engagement export`

Export engagements to portable, versioned NDJSON (one per line, sorted by id).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--storage` | option | yes | — | Directory for the engagements database. |
| `--output`, `-o` | option | yes | — | NDJSON file to write. |
| `--id` | option | no | — | Export only this engagement id (repeatable); default: all. |

### `olympus engagement import`

Import engagements from portable NDJSON into the store (upsert by id).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--storage` | option | yes | — | Directory for the engagements database. |
| `--input`, `-i` | option | yes | — | NDJSON file to import. |

### `olympus engagement list`

List every stored engagement (most recent first).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--storage` | option | yes | — | Directory for the engagements database. |

### `olympus engagement restore-backup`

Restore to an absent engagements.db; stop services before switching config.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified engagements snapshot. |
| `--storage` | option | yes | — | New empty storage directory. |

### `olympus engagement show`

Print the full stored engagement document, or fail if it does not exist.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `engagement_id` | argument | yes | — | Engagement id to display. |
| `--storage` | option | yes | — | Directory for the engagements database. |

### `olympus engagement verify-backup`

Verify one engagements database snapshot.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Snapshot file to verify. |

### `olympus engines check-updates`

Compare every pin with its upstream (GitHub, PyPI, RubyGems).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--engine` | option | no | — | Check only this pin. Repeatable. |
| `--format` | option | no | `table` | table or json. |

### `olympus engines doctor`

Check the host against the manifests; print the exact install command for any gap.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--engine` | option | no | — | Check only this engine. Repeatable. |
| `--strict` | option | no | `False` | Also require every engine the scanner image ships, not only the mandatory ones. |
| `--format` | option | no | `table` | table or json. |

### `olympus engines list`

List every engine Olympus knows: maturity, pin, whether it must be present.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--format` | option | no | `table` | table or json. |

### `olympus engines preflight`

Fail-closed readiness gate for a planned scan (no network, no target).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--engine` | option | no | — | Also require this engine (repeatable), beyond the mandatory set. |
| `--command` | option | no | — | Also require every engine this command needs (e.g. 'themis.run'); unknown → exit 2. |
| `--allow-missing-engines` | option | no | `False` | Tolerate a missing OPTIONAL engine (degraded, exit 5); mandatory still blocks. |
| `--format` | option | no | `table` | table or json. |

### `olympus engines update`

Prepare a new pin in a source checkout: manifest and scanner image, as one diff.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `name` | argument | yes | — | Engine or data dependency, e.g. httpx. |
| `--to` | option | yes | — | Exact release to pin, e.g. v1.13.1. |
| `--apply` | option | no | `False` | Write the files. Default: show the diff. |
| `--beyond-policy` | option | no | `False` | Accept a jump larger than the update policy of the engine allows. |
| `--repository` | option | no | — | Olympus source checkout to change. |

### `olympus engines verify-evidence`

Verify signed run evidence with the single pinned-key verifier.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | argument | yes | — | Signed engine-run evidence JSON to verify. |
| `--public-key` | option | yes | — | Pinned Ed25519 public key used to verify the signature. |
| `--format` | option | no | `table` | table or json. |

### `olympus helios attack-path`

Analyse an authorized Active Directory snapshot for attack paths (BloodHound-style).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input` | option | yes | — | Collected directory snapshot JSON (SharpHound-style). |
| `--scope` | option | no | — | Authorized AD attack-path scope JSON file. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization to analyse this directory. |
| `--output` | option | no | — | Write the path manifest to this file (0600). |

### `olympus helios scan`

Perform bounded TCP discovery only after scope authorization.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `target` | argument | yes | — | — |
| `--ports` | option | no | `80,443` | — |
| `--scope` | option | no | — | — |
| `--log` | option | no | — | — |
| `--asset-id` | option | no | `AST-HELIOS-00001` | core.Asset id to attach findings to. |
| `--output` | option | no | — | — |
| `--timeout` | option | no | `1.0` | Per-port TCP connect timeout. |
| `--deadline` | option | no | — | Overall budget for the whole scan, in seconds. |
| `--concurrency` | option | no | `1` | How many ports to probe in parallel (1-64). |
| `--banner` | option | no | `False` | Read (never send) the greeting of services that speak first, to identify them. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for this live scan. |

### `olympus hermes exposure`

Assess an authorized organization's public exposure (code search, open buckets).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--scope` | option | yes | — | Authorized exposure-scope JSON file. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization to assess this organization's exposure. |
| `--github-token` | option | no | — | Token for GitHub code search (required by GitHub; never hard-code it). |
| `--no-code` | option | no | `False` | Skip public code search. |
| `--no-buckets` | option | no | `False` | Skip open-bucket listing. |

### `olympus hermes pre-commit`

Scan staged (or given) files and block the commit on any finding.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `paths` | argument | no | — | Files to scan; when omitted, the Git-staged files are scanned. |
| `--entropy-threshold` | option | no | `4.5` | — |
| `--baseline` | option | no | — | — |
| `--allowlist` | option | no | — | — |
| `--max-file-bytes` | option | no | `10000000` | — |
| `--max-files` | option | no | `10000` | — |

### `olympus hermes scan`

Scan a path and optionally its Git history, emitting masked SARIF.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `paths` | argument | yes | — | — |
| `--output` | option | no | — | — |
| `--entropy-threshold` | option | no | `4.5` | — |
| `--history` | option | no | `False` | — |
| `--baseline` | option | no | — | JSON baseline of accepted fingerprints to ignore. |
| `--allowlist` | option | no | — | JSON allowlist of path globs / value regexes to suppress by shape. |
| `--write-baseline` | option | no | — | Write current findings' fingerprints as a baseline. |
| `--timeout` | option | no | `30.0` | Per-Git-process timeout in seconds. |
| `--deadline` | option | no | `600.0` | Overall scan deadline in seconds. |
| `--max-file-bytes` | option | no | `10000000` | — |
| `--max-files` | option | no | `10000` | — |
| `--max-history-bytes` | option | no | `20000000` | — |
| `--max-commits` | option | no | `1000` | — |

### `olympus metis capabilities`

List the independently implemented Olympus capability catalog.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--json` | option | no | `False` | Emit the strict catalog as JSON. |

### `olympus metis case backup`

Write a verified, atomically published owner-only snapshot of the case store.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | Live SQLite case database. |
| `output` | argument | yes | — | Owner-only snapshot destination. |
| `--encrypt` | option | no | `False` | Encrypt the snapshot under OLYMPUS_METIS_KEY (authenticated). |

### `olympus metis case create`

Create a new CTI case and print its stable identifier.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `title` | argument | yes | — | — |

### `olympus metis case decrypt`

Decrypt a case document produced by ``export-encrypted`` back to JSON.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `encrypted` | argument | yes | — | Encrypted case document to decrypt. |
| `output` | argument | yes | — | Decrypted JSON output (owner-only). |
| `--max-bytes` | option | no | `50000000` | — |

### `olympus metis case export-encrypted`

Export a case as an authenticated-encrypted document (sensitive CTI at rest).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `output` | argument | yes | — | Encrypted case document output (owner-only). |

### `olympus metis case finding`

Record a sourced analytic finding and optional IOC links.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `--title` | option | yes | — | — |
| `--assessment` | option | yes | — | — |
| `--source` | option | yes | — | — |
| `--confidence` | option | yes | — | — |
| `--indicator` | option | no | — | Linked IOC ID; repeatable. |

### `olympus metis case ingest`

Extract normalized indicators from one bounded local evidence file.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `evidence` | argument | yes | — | — |
| `--source` | option | yes | — | Analyst-visible evidence provenance. |
| `--confidence` | option | no | `50` | — |

### `olympus metis case init`

Initialize or verify an owner-only case database.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | SQLite case database. |

### `olympus metis case misp-export`

Export a case's indicators as a conservative (org-only) MISP event.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `output` | argument | yes | — | MISP event JSON output path (owner-only). |

### `olympus metis case misp-import`

Import the mappable IOCs from a MISP event into a case.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `event` | argument | yes | — | MISP event JSON to import. |
| `--source` | option | yes | — | Analyst-visible provenance for imported IOCs. |
| `--confidence` | option | no | `50` | — |
| `--max-bytes` | option | no | `50000000` | — |

### `olympus metis case report`

Export an owner-only CTI case report.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `output` | argument | yes | — | — |
| `--format` | option | no | `markdown` | markdown or json. |

### `olympus metis case restore`

Restore a verified snapshot into an offline destination database.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `backup` | argument | yes | — | Snapshot file to restore from (plain or encrypted). |
| `database` | argument | yes | — | Destination database (contents replaced). |
| `--max-bytes` | option | no | `500000000` | — |

### `olympus metis case show`

Print one strict, portable CTI case document.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |

### `olympus metis case stix-export`

Export a case's indicators as a deterministic STIX 2.1 bundle.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `output` | argument | yes | — | STIX 2.1 bundle output path (owner-only). |

### `olympus metis case stix-import`

Import the faithful (simple-equality) IOCs from a STIX 2.1 bundle into a case.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `bundle` | argument | yes | — | STIX 2.1 bundle JSON to import. |
| `--source` | option | yes | — | Analyst-visible provenance for imported IOCs. |
| `--confidence` | option | no | `50` | — |
| `--max-bytes` | option | no | `50000000` | — |

### `olympus metis case sweep`

Sweep a local artifact for a case's known IOCs (offline threat-intel match).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `observations` | argument | yes | — | Local artifact/log to sweep for the case's known IOCs. |
| `--source` | option | no | `sweep` | Provenance label for the swept observables. |

### `olympus metis case threatfox-import`

Import the faithful IOCs from an abuse.ch ThreatFox export into a case.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `export` | argument | yes | — | ThreatFox get_iocs JSON export to import. |
| `--source` | option | no | `abuse.ch ThreatFox` | Analyst-visible provenance. |
| `--confidence` | option | no | `50` | — |
| `--max-bytes` | option | no | `50000000` | — |

### `olympus metis case urlhaus-import`

Import the malicious URLs from an abuse.ch URLhaus export into a case.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `database` | argument | yes | — | — |
| `case_id` | argument | yes | — | — |
| `export` | argument | yes | — | URLhaus JSON export (malicious URLs) to import. |
| `--source` | option | no | `abuse.ch URLhaus` | Analyst-visible provenance. |
| `--confidence` | option | no | `50` | — |
| `--max-bytes` | option | no | `50000000` | — |

### `olympus metis case verify-backup`

Confirm a snapshot is a real Metis store and print its row counts.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `backup` | argument | yes | — | Snapshot file to validate. |

### `olympus metis labs`

List safe guided labs built from native Olympus capabilities.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--level` | option | no | — | foundation, beginner, intermediate or advanced. |
| `--json` | option | no | `False` | — |

### `olympus metis misp pull`

Pull MISP events over pinned HTTPS and normalize their attributes to IOCs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `base_url` | argument | yes | — | MISP instance base URL (https:// only). |
| `--token-env` | option | yes | — | Name of the environment variable holding the MISP API key (never the key). |
| `--output` | option | no | — | Write the pulled MISP event (merged attributes) here (owner-only). |
| `--since` | option | no | — | Only events with timestamp >= this (unix seconds or e.g. '1d'). |
| `--tag` | option | no | — | Restrict to events with this tag. |
| `--include-unpublished` | option | no | `False` | Also pull unpublished events (default: published only). |
| `--page-limit` | option | no | `100` | — |
| `--max-events` | option | no | `10000` | — |
| `--max-pages` | option | no | `100` | — |
| `--timeout` | option | no | `30.0` | — |
| `--ca-file` | option | no | — | Custom CA bundle for TLS. |
| `--into-case` | option | no | — | Import the pulled IOCs directly into this Metis case database. |
| `--case-id` | option | no | — | Case id to import into (required with --into-case). |
| `--confidence` | option | no | `50` | Confidence for IOCs imported with --into-case. |

### `olympus metis opencti pull`

Pull OpenCTI indicators over pinned HTTPS (GraphQL) and normalize to IOCs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `base_url` | argument | yes | — | OpenCTI instance base URL (https:// only). |
| `--token-env` | option | yes | — | Name of the environment variable holding the OpenCTI API token (never the token). |
| `--output` | option | no | — | Write the collected STIX 2.1 bundle here (owner-only). |
| `--since` | option | no | — | Only indicators updated at/after this ISO timestamp (incremental). |
| `--page-size` | option | no | `100` | — |
| `--max-indicators` | option | no | `10000` | — |
| `--max-pages` | option | no | `100` | — |
| `--timeout` | option | no | `30.0` | — |
| `--ca-file` | option | no | — | Custom CA bundle for TLS. |
| `--into-case` | option | no | — | Import the pulled IOCs directly into this Metis case database. |
| `--case-id` | option | no | — | Case id to import into (required with --into-case). |
| `--confidence` | option | no | `50` | Confidence for IOCs imported with --into-case. |

### `olympus metis plan`

Build a safe, non-executing engagement plan.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `objective` | argument | yes | — | Security objective to plan. |
| `--scope` | option | no | — | Authorized scope entry; repeatable. |
| `--include-active` | option | no | `False` | Include active capabilities in the plan. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for the supplied scope. |
| `--output` | option | no | — | Owner-only JSON output path. |

### `olympus metis recommend`

Route an objective to the best matching local capabilities.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `task` | argument | yes | — | Free-form security objective. |
| `--limit` | option | no | `5` | — |
| `--advisory-only` | option | no | `False` | Exclude active-execution capabilities. |

### `olympus metis screen`

Screen a subject against an open sanctions dataset for engagement due-diligence.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `subject` | argument | yes | — | Organization name or domain to screen. |
| `--input` | option | no | — | Screen against a saved OpenSanctions dataset (JSON/NDJSON) offline (no network). |
| `--fetch` | option | no | `False` | Query the OpenSanctions search API live (network, key-gated). |
| `--output` | option | no | — | If set, write the owner-only screening report JSON here. |
| `--max-bytes` | option | no | `200000000` | — |

### `olympus metis taxii poll`

Poll a TAXII 2.1 collection over pinned HTTPS and normalize STIX to IOCs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `api_root` | argument | yes | — | TAXII 2.1 API Root URL (https:// only). |
| `collection_id` | argument | yes | — | Collection id under the API Root. |
| `--output` | option | no | — | Write the collected STIX 2.1 bundle here (owner-only). |
| `--added-after` | option | no | — | Only fetch objects added after this cursor (incremental). |
| `--token-env` | option | no | — | Name of the environment variable holding the bearer token (never the token). |
| `--page-limit` | option | no | `1000` | — |
| `--max-objects` | option | no | `10000` | — |
| `--max-pages` | option | no | `100` | — |
| `--timeout` | option | no | `30.0` | — |
| `--ca-file` | option | no | — | Custom CA bundle for TLS. |
| `--into-case` | option | no | — | Import the pulled IOCs directly into this Metis case database. |
| `--case-id` | option | no | — | Case id to import into (required with --into-case). |
| `--confidence` | option | no | `50` | Confidence for IOCs imported with --into-case. |

### `olympus minerva capture`

Hash a local artifact and write an evidence reference anchored to its bytes.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `artifact` | argument | yes | — | — |
| `output` | argument | yes | — | — |
| `--type` | option | yes | — | e.g. memory-image, pcap, disk-image. |
| `--uri` | option | no | — | Provenance URI; defaults to the artifact's file:// path. |
| `--max-bytes` | option | no | `268435456` | — |
| `--force` | option | no | `False` | Overwrite an existing evidence file (default: refuse). |

### `olympus minerva governance-apply`

Apply the class's retention rule to a directory (DATA-3).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `data_class` | argument | yes | — | Data class (see governance-policy). |
| `directory` | argument | yes | — | Directory of that class's artefacts. |
| `--dry-run` | option | no | `False` | Report what would be removed only. |

### `olympus minerva governance-policy`

Print the system data retention/privacy policy (DATA-3) as JSON.

### `olympus minerva governance-verify-custody`

Verify the custody chain that historicises evidence (DATA-3).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `ledger` | argument | yes | — | Signed custody ledger to verify. |

### `olympus minerva ledger-backup`

Snapshot a verified custody ledger byte-for-byte (create-only, owner-only).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--ledger` | option | no | — | — |
| `--destination` | option | yes | — | New snapshot path. |
| `--max-ledger-bytes` | option | no | `50000000` | — |

### `olympus minerva ledger-restore`

Restore a snapshot to a new path; never overwrites an existing ledger.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified ledger snapshot. |
| `--destination` | option | yes | — | New, absent ledger path. |
| `--max-ledger-bytes` | option | no | `50000000` | — |

### `olympus minerva ledger-verify-backup`

Verify a snapshot's hash chain; exit non-zero if a signature is unverified.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Ledger snapshot to verify. |
| `--max-ledger-bytes` | option | no | `50000000` | — |

### `olympus minerva protect`

Encrypt a local evidence artifact with a runtime-provided secret.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `artifact` | argument | yes | — | — |
| `output` | argument | yes | — | — |
| `--type` | option | yes | — | — |
| `--uri` | option | no | — | — |
| `--max-bytes` | option | no | `268435456` | — |
| `--delete-source` | option | no | `False` | — |
| `--receipt` | option | no | — | — |
| `--force` | option | no | `False` | — |

### `olympus minerva record`

Append an evidence-digest-anchored event after verifying the complete chain.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `evidence` | argument | yes | — | — |
| `ledger` | argument | yes | — | — |
| `--actor` | option | yes | — | — |
| `--action` | option | yes | — | — |
| `--max-evidence-bytes` | option | no | `1000000` | — |
| `--max-ledger-bytes` | option | no | `50000000` | — |
| `--max-entries` | option | no | `100000` | — |
| `--provenance` | option | no | — | Strict acquisition JSON; required for the first/collected custody event. |
| `--max-provenance-bytes` | option | no | `1000000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus minerva restore`

Authenticate, decrypt and restore a protected evidence artifact.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `protected` | argument | yes | — | — |
| `output` | argument | yes | — | — |
| `--max-bytes` | option | no | `419430400` | — |
| `--force` | option | no | `False` | — |

### `olympus minerva timeline`

Print a verified custody timeline, including evidence digest provenance.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `ledger` | argument | yes | — | — |
| `--format` | option | no | `table` | Render as table (human) or json (machine). |
| `--export` | option | no | — | Write the verified timeline as a canonical JSON artifact. |
| `--sign-key` | option | no | — | Ed25519 private key PEM: also write a detached signature of the export (requires --export), verifiable with `olympus core verify`. |
| `--max-ledger-bytes` | option | no | `50000000` | — |
| `--max-entries` | option | no | `100000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus minerva triage`

Create a stable Incident from one strict, bounded Apollo alert export.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `alerts` | argument | yes | — | — |
| `--output` | option | no | — | — |
| `--title` | option | yes | — | — |
| `--owner` | option | no | — | — |
| `--max-alert-bytes` | option | no | `50000000` | — |
| `--max-alerts` | option | no | `100000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus minerva verify`

Verify every hash, digest, state, timestamp and (if signed) the signature.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `ledger` | argument | yes | — | — |
| `--max-ledger-bytes` | option | no | `50000000` | — |
| `--max-entries` | option | no | `100000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus nemesis audit`

Audit credentials offline for weak, default and reused secrets (secrets masked).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `input_path` | argument | yes | — | Credentials to audit: NDJSON {account,secret} or 'account:secret' lines. |
| `--wordlist` | option | no | — | Local weak/default/breached-password list (one per line). |
| `--min-length` | option | no | `12` | — |
| `--max-length` | option | no | `128` | — |
| `--require-upper` | option | no | `True` | — |
| `--require-lower` | option | no | `True` | — |
| `--require-digit` | option | no | `True` | — |
| `--require-symbol` | option | no | `True` | — |
| `--min-entropy-bits` | option | no | `0.0` | Estimated-bits floor (0 disables). |
| `--format` | option | no | `table` | table or json. |
| `--output` | option | no | — | Write the masked JSON report to this owner-only (0600) file. |
| `--i-am-authorized` | option | no | `False` | Confirm you are authorized to audit these credentials. |
| `--approval-reference` | option | no | — | Engagement/approval reference for the audit record. |

### `olympus policy diff`

Show only the bounds this policy changes, and which layer changed them.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--profile` | option | no | `default` | Bounds profile to resolve; named profiles overlay [bounds.default]. |
| `--file` | option | no | — | Use this policy file instead of automatic discovery. |

### `olympus policy edit`

Create the policy file from a commented template, then open it.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--file` | option | no | — | Use this policy file instead of automatic discovery. |
| `--open` | option | no | `True` | Launch $VISUAL/$EDITOR after ensuring the file exists. |

### `olympus policy show`

Print the effective, redacted policy for one profile as JSON.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--profile` | option | no | `default` | Bounds profile to resolve; named profiles overlay [bounds.default]. |
| `--file` | option | no | — | Use this policy file instead of automatic discovery. |

### `olympus policy validate`

Validate the policy document and every bound it resolves.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--profile` | option | no | `default` | Bounds profile to resolve; named profiles overlay [bounds.default]. |
| `--file` | option | no | — | Use this policy file instead of automatic discovery. |

### `olympus proteus campaign`

Build an authorized simulation campaign (unique token per in-scope target).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement` | option | yes | — | Engagement name. |
| `--targets` | option | yes | — | File with one recipient email per line. |
| `--landing-url` | option | yes | — | Base URL of the training page. |
| `--subject` | option | no | `Action required: confirm your account` | Lure email subject. |
| `--sender` | option | no | `it-support@example.com` | Lure sender address. |
| `--scope` | option | no | — | Authorized email-domain allowlist. |
| `--log` | option | no | — | Out-of-scope audit log. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for the engagement. |
| `--output` | option | no | — | Campaign JSON output. |

### `olympus proteus email`

Render the simulated lure email for one target token.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--campaign` | option | yes | — | Campaign JSON from `proteus campaign`. |
| `--token` | option | yes | — | Target token to render the lure email for. |

### `olympus proteus page`

Render the training/awareness page a clicker lands on (captures nothing).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement` | option | yes | — | Engagement name for the page. |
| `--output` | option | no | — | Training-page HTML output. |

### `olympus proteus report`

Summarize campaign click-through (a training metric, never secrets).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--campaign` | option | yes | — | Campaign JSON from `proteus campaign`. |
| `--clicked` | option | no | — | Token(s) recorded as clicked (repeatable). |

### `olympus scope init`

Write a scope file for one module.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `module` | argument | yes | — | Module the file is for; see 'olympus scope list'. |
| `--allow`, `-a` | option | no | — | Target you are authorized to test; repeatable. |
| `--exclude`, `-x` | option | no | — | Target to leave out even if allowed; repeatable. |
| `--port` | option | no | — | Port Helios may probe; repeatable. |
| `--engagement`, `-e` | option | no | — | Name of the engagement (default: today's date). |
| `--output`, `-o` | option | no | — | — |
| `--force` | option | no | `False` | Replace an existing file. |

### `olympus scope list`

Show which file each module needs, with a working example.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--format` | option | no | `table` | — |

### `olympus scope validate`

Check a scope file offline, using the same reader that enforces it.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `file` | argument | yes | — | Scope file to check. |
| `--for` | option | no | — | Check it for this module; otherwise find which modules accept it. |
| `--format` | option | no | `table` | — |

### `olympus themis api`

Serve the authenticated native Themis API.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |
| `--scope-directory` | option | no | — | — |
| `--host` | option | no | `127.0.0.1` | — |
| `--port` | option | no | `8443` | — |
| `--max-concurrent-requests` | option | no | `64` | — |
| `--api-key-env` | option | no | `OLYMPUS_THEMIS_API_KEY` | — |
| `--api-key-scopes` | option | no | `capabilities:read` | Comma-separated permissions for the shared API key (default: capabilities:read). |
| `--identities` | option | no | — | Identity register with scoped, revocable credentials. |
| `--oidc-issuer` | option | no | — | Pinned HTTPS OIDC issuer. |
| `--oidc-audience` | option | no | — | Required OIDC audience. |
| `--oidc-jwks` | option | no | — | Pinned local JWKS file; discovery is disabled. |
| `--audit` | option | no | — | Redacted per-request audit log. |
| `--engagement-storage` | option | no | — | Directory holding the shared engagements database; enables the engagement read endpoints and engagement-derived scope enforcement. |
| `--apollo-rules` | option | no | — | Server-owned Apollo rule directory; enables versioned rule-list and offline evaluation API endpoints. |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 approver public key; requires --engagement-storage and signed manifests on API job submissions. |
| `--evidence-directory` | option | no | — | Worker evidence directory exposed read-only through verified job evidence endpoints. |
| `--evidence-public-key` | option | no | — | Pinned Ed25519 public key for --evidence-directory; never a private key. |
| `--minerva-custody-public-key` | option | no | — | File holding a hex-encoded Ed25519 custody verification public key (not a secret); enables Minerva ledger signature verification over the API. |
| `--cors-allow-origin` | option | no | — | Exact browser Origin (scheme://host[:port]) allowed to call the API cross-origin; repeatable. Empty (default) emits no CORS headers; the wildcard '*' is rejected. |
| `--ssl-certfile` | option | no | — | — |
| `--ssl-keyfile` | option | no | — | — |

### `olympus themis api-scan`

Scan an authorized target through an API/daemon engine, with explicit states.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `scanner` | argument | no | — | API engine name, e.g. 'zap' (see 'olympus themis api-scan --list'). |
| `--target` | option | no | — | Authorized target URL to scan. |
| `--scope` | option | no | — | Versioned Themis scope JSON file. |
| `--daemon-url` | option | no | — | Engine daemon base URL. Default: THEMIS_<ENGINE>_URL. |
| `--active` | option | no | `True` | Run an active scan after the spider (attack payloads). |
| `--timeout` | option | no | `300.0` | Per-request timeout in seconds. |
| `--deadline` | option | no | `900.0` | Overall scan deadline in seconds. |
| `--max-findings` | option | no | `10000` | — |
| `--output` | option | no | — | Optional private result JSON path. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for a real scan. |
| `--simulate` | option | no | `False` | Explicitly produce ILLUSTRATIVE output (never a real scan). |
| `--list` | option | no | `False` | List implemented API engines and exit. |

### `olympus themis capabilities`

Report what Themis can actually execute, and how far each engine is proven.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--strict` | option | no | `False` | Exit non-zero when no scanner integration is ready for a live job. |
| `--min-maturity` | option | no | — | Exit non-zero unless at least --count integrations reach this stage: catalog-only \| adapter-ready \| offline-tested \| live-tested \| production-ready |
| `--count` | option | no | `1` | How many integrations must reach --min-maturity. |

### `olympus themis deps`

Report Themis runtime dependencies: web stack, services, and scanner binaries.

### `olympus themis doctor`

Diagnose the Themis runtime, or one scanner with ``--scanner``.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--scanner` | option | no | — | Diagnose one scanner (binary/version/deps, adapter, maturity, readiness), or 'all' for every catalogued engine, instead of the runtime. |

### `olympus themis egress-allowlist`

Compile an engagement scope into a fail-closed nftables egress ruleset (SEC-3).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--scope` | option | yes | — | Valid Themis engagement scope file. |
| `--port` | option | yes | — | Authorized TCP destination port (repeatable). |
| `--resolver` | option | no | — | DNS resolver IP that egress is allowed to reach (repeatable). |
| `--output` | option | no | — | Write the ruleset to this path (0600) instead of stdout. |

### `olympus themis identities add`

Add one scoped identity and print its secret exactly once.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `identity_id` | argument | yes | — | Identity name, e.g. 'ops-console'. |
| `--scopes` | option | no | `jobs:read` | Comma-separated scopes granted to this identity. |
| `--rate-limit` | option | no | `120` | — |
| `--expires-in-days` | option | no | `90` | Mandatory lifetime of the newly issued credential. |
| `--file`, `-f` | option | no | — | — |
| `--audit` | option | no | — | — |

### `olympus themis identities backup`

Snapshot the identity register (credential hashes) create-only, owner-only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--destination` | option | yes | — | New snapshot path. |
| `--file`, `-f` | option | no | — | — |

### `olympus themis identities init`

Create an empty identity register (owner-only).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--file`, `-f` | option | no | — | — |

### `olympus themis identities list`

List identities, their scopes and status.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--file`, `-f` | option | no | — | — |

### `olympus themis identities restore`

Restore a snapshot to a new path; stop services before switching config.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified identity snapshot. |
| `--destination` | option | yes | — | New, absent register path. |

### `olympus themis identities revoke`

Revoke an identity immediately, including any secret still rotating.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `identity_id` | argument | yes | — | — |
| `--file`, `-f` | option | no | — | — |
| `--audit` | option | no | — | — |

### `olympus themis identities rotate`

Issue a new secret, keeping the old one valid for a bounded overlap.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `identity_id` | argument | yes | — | — |
| `--overlap-seconds` | option | no | `300` | How long the previous secret keeps working; 0 revokes it immediately. |
| `--expires-in-days` | option | no | `90` | Mandatory lifetime of the replacement credential. |
| `--file`, `-f` | option | no | — | — |
| `--audit` | option | no | — | — |

### `olympus themis identities verify-backup`

Verify an identity snapshot's contract, scopes and fingerprint.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Identity snapshot to validate. |

### `olympus themis info`

Show where Themis lives and whether its stack is importable.

### `olympus themis jobs backup`

Create a verified snapshot of the Themis jobs database only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--destination` | option | yes | — | Snapshot output path. |
| `--database`, `-d` | option | no | — | — |

### `olympus themis jobs cancel`

Cancel queued work or request cooperative cancellation of running work.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `job_id` | argument | yes | — | — |
| `--database`, `-d` | option | no | — | — |

### `olympus themis jobs health`

Read-only operational health of the execution engine (ARCH-3).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |

### `olympus themis jobs init`

Initialize the private native job database.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |

### `olympus themis jobs list`

List durable jobs, optionally filtered by lifecycle state.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |
| `--state` | option | no | — | — |
| `--limit` | option | no | `100` | — |

### `olympus themis jobs prune`

Delete finished jobs past the retention window; queued/running work is kept.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--older-than-days` | option | no | `30` | Keep finished jobs for this long. |
| `--database`, `-d` | option | no | — | — |
| `--dry-run` | option | no | `False` | Report what would be deleted. |

### `olympus themis jobs recover`

Requeue (or fail) jobs whose worker stopped renewing its lease.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |

### `olympus themis jobs restore`

Restore a jobs snapshot to a new path; stop services before switching config.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified jobs snapshot to restore. |
| `--destination` | option | yes | — | New, absent SQLite path. |

### `olympus themis jobs status`

Return one durable job and its normalized result when complete.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `job_id` | argument | yes | — | — |
| `--database`, `-d` | option | no | — | — |
| `--format` | option | no | `json` | Output format: json (full contract) or table (human outcome summary). |

### `olympus themis jobs submit`

Persist one manifest-authorized scan job without executing it.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `scanner` | argument | yes | — | — |
| `--target` | option | yes | — | — |
| `--kind` | option | no | `host` | — |
| `--scope` | option | yes | — | — |
| `--database`, `-d` | option | no | — | — |
| `--idempotency-key` | option | no | — | Resubmitting the same key returns the existing job instead of queueing a second. |
| `--max-attempts` | option | no | `1` | Execution attempts before the job is failed. |
| `--engine-profile` | option | no | — | Named engine profile from its manifest, e.g. nuclei 'quick'. Default: the full run. |
| `--timeout` | option | no | — | Longest run in seconds. Default: the engine's. |
| `--signed-manifest` | option | no | — | Signed engagement manifest authorizing this exact target and scanner. |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 approver public key used to verify the manifest. |
| `--engagement-storage` | option | no | — | Directory holding the durable signed-manifest and revocation store. |
| `--i-am-authorized` | option | no | `False` | — |

### `olympus themis jobs verify-backup`

Verify a Themis jobs snapshot's schema, SQLite integrity, and fingerprint.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Themis jobs snapshot to validate. |

### `olympus themis jobs work`

Claim and execute at most one job; safe for cron/systemd/container loops.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |
| `--audit` | option | no | — | — |
| `--evidence-dir` | option | no | — | Write immutable signed evidence per attempt; requires OLYMPUS_EVIDENCE_SIGNING_KEY_FILE. |
| `--worker-id` | option | no | — | Stable identity for this worker's leases. |

### `olympus themis legacy-approve`

Approve selected legacy records for later historical import; create no jobs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--source` | option | yes | — | Archived VAP SQLite database. |
| `--backup` | option | yes | — | Verified snapshot SQLite backup. |
| `--manifest`, `-m` | option | yes | — | Verified snapshot manifest. |
| `--plan` | option | yes | — | Verified create-only conversion plan. |
| `--signed-manifest` | option | yes | — | Current signed engagement manifest. |
| `--manifest-public-key` | option | yes | — | Pinned Ed25519 approver public key. |
| `--migration-key` | option | yes | — | Reviewed terminal record to approve; repeat as needed. |
| `--revoked` | option | no | — | Revoked manifest identifier; repeat as needed. |
| `--output`, `-o` | option | yes | — | Create-only approval receipt. |

### `olympus themis legacy-import`

Import approved terminal history; never queue or execute a scanner.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--source` | option | yes | — | Archived VAP SQLite database. |
| `--backup` | option | yes | — | Verified snapshot SQLite backup. |
| `--manifest`, `-m` | option | yes | — | Verified snapshot manifest. |
| `--plan` | option | yes | — | Verified conversion plan. |
| `--approval` | option | yes | — | Signed-scope import approval receipt. |
| `--signed-manifest` | option | yes | — | Current signed engagement manifest. |
| `--manifest-public-key` | option | yes | — | Pinned Ed25519 approver public key. |
| `--database`, `-d` | option | no | — | Native Themis job database. |
| `--revoked` | option | no | — | Revoked manifest identifier; repeat as needed. |
| `--output`, `-o` | option | yes | — | Create-only import receipt. |

### `olympus themis legacy-plan`

Plan a reviewed legacy conversion without creating executable jobs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--source` | option | yes | — | Archived VAP SQLite database. |
| `--backup` | option | yes | — | Verified snapshot SQLite backup. |
| `--manifest`, `-m` | option | yes | — | Verified snapshot manifest. |
| `--output`, `-o` | option | yes | — | Create-only review plan. |

### `olympus themis legacy-snapshot`

Inventory a legacy VAP database without creating executable jobs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--source` | option | yes | — | Read-only archived VAP SQLite database. |
| `--backup` | option | yes | — | Create-only consistent SQLite backup. |
| `--output`, `-o` | option | yes | — | Create-only migration manifest. |

### `olympus themis legacy-verify`

Verify all legacy snapshot artifacts without modifying or importing them.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--source` | option | yes | — | Archived VAP SQLite database. |
| `--backup` | option | yes | — | Snapshot SQLite backup. |
| `--manifest`, `-m` | option | yes | — | Snapshot manifest. |

### `olympus themis matrix`

Render the scanner matrix from the registry, or check/rewrite the doc.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--check` | option | no | `False` | Exit non-zero if docs/scanner-matrix.md differs from the generated output. |
| `--write` | option | no | `False` | Rewrite docs/scanner-matrix.md in place instead of printing it. |

### `olympus themis maturity`

Render the maturity status block from the ledger, or check/rewrite the doc.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--check` | option | no | `False` | Exit non-zero if the maturity status block in docs/scanner-maturity.md differs from the generated output. |
| `--write` | option | no | `False` | Rewrite the generated maturity status block in docs/scanner-maturity.md in place. |

### `olympus themis migrate`

Create or upgrade the native SQLite job schema without losing jobs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |

### `olympus themis preview`

Show the safety preview of a single planned scan.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `scanner` | argument | yes | — | Scanner to preview, e.g. nmap, nuclei, sqlmap. |
| `--target` | option | yes | — | The target the scanner would run against. |
| `--kind` | option | no | `host` | Target kind: host, domain or url. |
| `--scope` | option | yes | — | Themis scope file authorizing the target. |
| `--simulate` | option | no | `False` | Preview a simulated run (no live traffic, no authorization). |
| `--i-am-authorized` | option | no | `False` | Reflect that live authorization would be asserted. |
| `--require-engine` | option | no | `False` | Exit 8 (engine missing) if the scanner's engine is not ready — binary, version/commit and pinned data (e.g. nuclei templates) all checked — so automation can gate a scan on readiness. Runs the engine's version probe. Off by default: a plain preview launches nothing. |
| `--engine-profile` | option | no | — | Named engine profile from its manifest, e.g. nuclei 'quick'. Default: the full run. |
| `--timeout` | option | no | — | Per-process timeout. Omit it to preview the reviewed engine default. |
| `--deadline` | option | no | — | Overall deadline. Omit it to preview the shared derived deadline. |
| `--output`, `-o` | option | no | — | Where a result would be written. |
| `--audit` | option | no | — | Where the redacted audit entry would go. |
| `--format` | option | no | `table` | Output format: table (human) or json (machine). |

### `olympus themis retention prune`

Enforce an age/count/size budget over an artefact directory.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `directory` | argument | yes | — | Directory of artefacts to bound. |
| `--pattern` | option | no | `*` | Filename glob within that directory. |
| `--older-than-days` | option | no | — | Delete artefacts older than this. |
| `--max-files` | option | no | — | Keep at most this many, oldest deleted. |
| `--max-bytes` | option | no | — | Keep at most this many bytes, oldest deleted. |
| `--no-overwrite` | option | no | `False` | Unlink without overwriting the contents first. |
| `--dry-run` | option | no | `False` | — |

### `olympus themis retention rotate-log`

Roll an audit log once it passes a size budget, securely dropping the oldest.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | argument | yes | — | Append-only log to roll over. |
| `--max-bytes` | option | no | `50000000` | — |
| `--keep` | option | no | `5` | Generations to retain. |
| `--no-overwrite` | option | no | `False` | — |

### `olympus themis run`

Run a real scanner with explicit execution states (never implicit simulation).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `scanner` | argument | yes | — | Scanner name (see 'olympus themis run --list'). |
| `--target` | option | no | — | Authorized target (host/url/domain). |
| `--kind` | option | no | `host` | Target kind: host, url, or domain. |
| `--scope` | option | no | — | Versioned Themis scope JSON file. |
| `--engine-profile` | option | no | — | Named engine profile from its manifest, e.g. nuclei 'quick'. Default: the full run. |
| `--timeout` | option | no | — | Per-process timeout in seconds. Default 300, or the engine's measured value when its manifest is reviewed (nuclei: 1200). |
| `--deadline` | option | no | — | Overall scan deadline in seconds (default 600, or timeout+300). |
| `--max-scope-bytes` | option | no | `1000000` | — |
| `--max-output-bytes` | option | no | `5000000` | — |
| `--max-findings` | option | no | `10000` | — |
| `--output` | option | no | — | Optional private versioned result JSON. |
| `--audit` | option | no | — | Redacted structured audit log. |
| `--signed-manifest` | option | no | — | Signed engagement manifest required for direct live execution. |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 approver public key required for direct live execution. |
| `--engagement-storage` | option | no | — | Directory holding the durable signed-manifest and revocation store. |
| `--lab-policy` | option | no | — | Explicit signed policy file for a direct live scan limited to declared lab CIDRs. |
| `--evidence` | option | no | — | Write a signed evidence manifest for this run (and PATH.sig). Needs OLYMPUS_EVIDENCE_SIGNING_KEY_FILE to name an Ed25519 private key; without it the run is refused before it starts. |
| `--i-am-authorized` | option | no | `False` | Confirm documented authorization for a real scan. |
| `--simulate` | option | no | `False` | Explicitly produce ILLUSTRATIVE output (never a real scan). |
| `--list` | option | no | `False` | List scanners with a native execution adapter and exit. |

### `olympus themis scan`

Submit authorized work to the native Themis API.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--target` | option | yes | — | Authorized target to scan. |
| `--scanner` | option | yes | — | Ready specialist engine. |
| `--scope-id` | option | yes | — | Server-registered scope identifier. |
| `--kind` | option | no | `host` | Target kind: host, domain or url. |
| `--url` | option | no | — | Base URL of the native Themis API. |
| `--api-key-env` | option | no | `OLYMPUS_THEMIS_API_KEY` | — |
| `--i-am-authorized` | option | no | `False` | — |

### `olympus themis scanners`

List the complete Themis scanner catalogue (all 27 integrations).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--check` | option | no | `False` | Also report whether each scanner's binary is available. |

### `olympus themis schedules add`

Repeat one or more jobs until a date.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--job` | option | yes | — | Job to repeat (repeatable). All must share target, scope and manifest. |
| `--name` | option | yes | — | Short name shown in lists. |
| `--every-hours` | option | yes | — | Hours between two runs, e.g. 24 or 168. |
| `--until` | option | yes | — | End date (UTC), at most one year away. |
| `--start` | option | no | — | First run (UTC). Default: one interval from now. |
| `--database`, `-d` | option | no | — | — |
| `--i-am-authorized` | option | no | `False` | — |

### `olympus themis schedules changes`

Compare the complete runs: new, persistent, reappeared and resolved findings.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `schedule_id` | argument | yes | — | Schedule id (SCHED-...). |
| `--database`, `-d` | option | no | — | — |
| `--format` | option | no | `markdown` | markdown or json. |
| `--output`, `-o` | option | no | — | Write to a file instead. |

### `olympus themis schedules delete`

Delete a schedule.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `schedule_id` | argument | yes | — | Schedule id (SCHED-...). |
| `--database`, `-d` | option | no | — | — |

### `olympus themis schedules list`

List every schedule.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |

### `olympus themis schedules pause`

Stop queueing new runs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `schedule_id` | argument | yes | — | Schedule id (SCHED-...). |
| `--database`, `-d` | option | no | — | — |

### `olympus themis schedules resume`

Queue runs again, from the next one due.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `schedule_id` | argument | yes | — | Schedule id (SCHED-...). |
| `--database`, `-d` | option | no | — | — |

### `olympus themis scope backup`

Snapshot a validated scope file create-only, owner-only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--scope` | option | yes | — | Valid Themis scope file. |
| `--destination` | option | yes | — | New snapshot path. |

### `olympus themis scope restore`

Restore a snapshot to a new path; review the perimeter before using it.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified scope snapshot. |
| `--destination` | option | yes | — | New, absent scope path. |

### `olympus themis scope verify-backup`

Verify a scope snapshot with the scan-time loader and fingerprint it.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Scope snapshot to validate. |

### `olympus themis serve`

Serve the native Themis web control plane (browser UI over the same core).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |
| `--scope-directory` | option | no | — | — |
| `--host` | option | no | `127.0.0.1` | — |
| `--port` | option | no | `8600` | — |
| `--max-concurrent-requests` | option | no | `64` | — |
| `--api-key-env` | option | no | `OLYMPUS_THEMIS_API_KEY` | — |
| `--api-key-scopes` | option | no | `capabilities:read` | Comma-separated permissions for the shared API key (default: capabilities:read). |
| `--identities` | option | no | — | Identity register with scoped, revocable credentials. |
| `--oidc-issuer` | option | no | — | Pinned HTTPS OIDC issuer. |
| `--oidc-audience` | option | no | — | Required OIDC audience. |
| `--oidc-jwks` | option | no | — | Pinned local JWKS file; discovery is disabled. |
| `--audit` | option | no | — | Redacted per-request audit log. |
| `--engagement-storage` | option | no | — | Directory holding the shared engagements database; enables the engagement pages and engagement-derived scope enforcement. |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 approver public key; requires --engagement-storage and makes every Web job require a signed manifest. |
| `--evidence-directory` | option | no | — | Worker evidence directory shown read-only after pinned-key verification. |
| `--evidence-public-key` | option | no | — | Pinned Ed25519 public key for --evidence-directory; never a private key. |
| `--findings-directory` | option | no | — | Directory of core.Finding JSON bundles to review in the browser; enables the Findings pages (read-only producer artifacts). |
| `--findings-storage` | option | no | — | Append-only SQLite finding-lifecycle store; enables recording triage decisions (status transitions) from the browser. |
| `--baseline-directory` | option | no | — | Directory of core.Finding JSON bundles from an earlier run; enables the Scan diff page (new/resolved/persistent vs the current findings). |
| `--incidents-directory` | option | no | — | Directory of core.Incident JSON documents (olympus minerva triage output); enables the dashboard incidents-by-status widget for an incidents:read identity (read-only producer artifacts). |
| `--apollo-rules` | option | no | — | Server-owned Apollo rule directory; enables the authenticated detection workbench. |
| `--minerva-custody-public-key` | option | no | — | File holding a hex-encoded Ed25519 custody verification public key (not a secret); enables Minerva ledger signature verification in the Web UI. |
| `--trusted-proxy` | option | no | — | IP or CIDR of a reverse proxy in front of the Web UI; repeatable. Its X-Forwarded-For then identifies who is signing in. Without it, everyone behind the proxy shares one sign-in limit. |
| `--ssl-certfile` | option | no | — | — |
| `--ssl-keyfile` | option | no | — | — |

### `olympus themis smart-scan`

Propose a deterministic, scope- and policy-aware scan pipeline.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--objective` | option | yes | — | What to achieve: recon \| web-app \| network \| full. Each expands to a reviewed, ordered pipeline of native activities. |
| `--target` | option | yes | — | The target to plan against. |
| `--target-kind` | option | no | `host` | Target kind: host, domain or url. |
| `--max-risk` | option | no | `active` | Risk ceiling: passive \| active \| intrusive. A scanner louder than the ceiling is dropped with a reason; intrusive is never planned unless selected here explicitly. |
| `--engagement-storage` | option | no | — | Directory holding the shared engagements database; enables engagement scope enforcement on the proposal. |
| `--engagement` | option | no | — | Engagement id (ENG-YYYY-NNNNN); the target must fall inside its scope or the plan proposes nothing. |
| `--format` | option | no | `table` | Output format: table (human) or json (machine). |

### `olympus themis web`

Serve the native Themis web control plane (browser UI over the same core).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |
| `--scope-directory` | option | no | — | — |
| `--host` | option | no | `127.0.0.1` | — |
| `--port` | option | no | `8600` | — |
| `--max-concurrent-requests` | option | no | `64` | — |
| `--api-key-env` | option | no | `OLYMPUS_THEMIS_API_KEY` | — |
| `--api-key-scopes` | option | no | `capabilities:read` | Comma-separated permissions for the shared API key (default: capabilities:read). |
| `--identities` | option | no | — | Identity register with scoped, revocable credentials. |
| `--oidc-issuer` | option | no | — | Pinned HTTPS OIDC issuer. |
| `--oidc-audience` | option | no | — | Required OIDC audience. |
| `--oidc-jwks` | option | no | — | Pinned local JWKS file; discovery is disabled. |
| `--audit` | option | no | — | Redacted per-request audit log. |
| `--engagement-storage` | option | no | — | Directory holding the shared engagements database; enables the engagement pages and engagement-derived scope enforcement. |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 approver public key; requires --engagement-storage and makes every Web job require a signed manifest. |
| `--evidence-directory` | option | no | — | Worker evidence directory shown read-only after pinned-key verification. |
| `--evidence-public-key` | option | no | — | Pinned Ed25519 public key for --evidence-directory; never a private key. |
| `--findings-directory` | option | no | — | Directory of core.Finding JSON bundles to review in the browser; enables the Findings pages (read-only producer artifacts). |
| `--findings-storage` | option | no | — | Append-only SQLite finding-lifecycle store; enables recording triage decisions (status transitions) from the browser. |
| `--baseline-directory` | option | no | — | Directory of core.Finding JSON bundles from an earlier run; enables the Scan diff page (new/resolved/persistent vs the current findings). |
| `--incidents-directory` | option | no | — | Directory of core.Incident JSON documents (olympus minerva triage output); enables the dashboard incidents-by-status widget for an incidents:read identity (read-only producer artifacts). |
| `--apollo-rules` | option | no | — | Server-owned Apollo rule directory; enables the authenticated detection workbench. |
| `--minerva-custody-public-key` | option | no | — | File holding a hex-encoded Ed25519 custody verification public key (not a secret); enables Minerva ledger signature verification in the Web UI. |
| `--trusted-proxy` | option | no | — | IP or CIDR of a reverse proxy in front of the Web UI; repeatable. Its X-Forwarded-For then identifies who is signing in. Without it, everyone behind the proxy shares one sign-in limit. |
| `--ssl-certfile` | option | no | — | — |
| `--ssl-keyfile` | option | no | — | — |

### `olympus themis workers`

Run the native worker; SIGINT/SIGTERM cancel the active scan and stop.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database`, `-d` | option | no | — | — |
| `--audit` | option | no | — | — |
| `--evidence-dir` | option | no | — | Write one immutable signed run-evidence pair per job attempt here (<job_id>.attempt-N.json + .sig). Needs OLYMPUS_EVIDENCE_SIGNING_KEY_FILE to name an Ed25519 private key; without it the worker refuses to start. |
| `--engagement-storage` | option | no | — | Directory holding signed manifests and their revocation register. |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 approver public key used to revalidate bound manifests. |
| `--worker-id` | option | no | — | Stable lease owner. |
| `--max-concurrent-jobs` | option | no | `1` | Shared cap for running jobs across workers using this database. |
| `--poll-interval` | option | no | `1.0` | — |
| `--once` | option | no | `False` | Process at most one job and exit. |
| `--notify-webhook` | option | no | — | Emit a redacted notification to this webhook (http/https) when a job finishes. Off by default — nothing leaves the host without it. |
| `--notify-email-to` | option | no | — | Notification e-mail recipient(s) (repeatable). |
| `--notify-email-from` | option | no | — | Notification e-mail sender address. |
| `--notify-smtp-host` | option | no | — | SMTP host for job notifications. |
| `--notify-smtp-port` | option | no | `25` | SMTP port. |
| `--notify-finding-severity` | option | no | — | Also emit one notification per finding at or above this severity (bounded). Omit to notify only on job completion. |

### `olympus ui`

Open the keyboard-first interface for every Olympus tool.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--language` | option | no | `en` | Interface language: en or it. |

### `olympus vap`

[DEPRECATED] Alias for 'olympus themis' — forwards all arguments.

### `olympus version`

Print the Olympus version.

### `olympus vulcan asset-diff`

Compare two asset snapshots: how the attack surface changed (`VAL-1`).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--baseline` | option | yes | — | Earlier-snapshot core.Asset JSON file(s) (repeatable). |
| `--current` | option | yes | — | Later-snapshot core.Asset JSON file(s) (repeatable). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan attack`

Map offensive findings to MITRE ATT&CK techniques (OPS-RED).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--findings` | option | yes | — | core.Finding JSON file(s) to map to ATT&CK (repeatable). |
| `--reviews` | option | no | — | Optional human-review JSON ({finding_id: [{technique,name,tactic,confidence,rationale}]}); reviewed associations override the automatic mapping. |
| `--output` | option | no | — | Overlay JSON output. |
| `--navigator` | option | no | — | Also write an ATT&CK Navigator layer of the techniques these findings cover. |
| `--format` | option | no | `table` | Render the associations as table or json. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan comparative-report`

Build a comparative report across an ordered assessment history (`VAL-1`).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--snapshot` | option | yes | — | A core.Finding JSON bundle for one run, oldest first (repeatable, min 2). |
| `--asset-baseline` | option | no | — | Earlier-snapshot core.Asset JSON file(s) for the attack-surface diff (repeatable); pair with --asset-current. |
| `--asset-current` | option | no | — | Later-snapshot core.Asset JSON file(s) for the attack-surface diff (repeatable); pair with --asset-baseline. |
| `--engagement` | option | no | — | Engagement name shown in the report header. |
| `--format` | option | no | `markdown` | Render as 'markdown' (human report) or 'json' (machine document). |
| `--output` | option | no | — | If set, write the report to this path instead of stdout. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan correlate`

Correlate across the shared contracts (`CORR-1`): what relates to what.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--findings` | option | no | — | core.Finding JSON file(s) to correlate (repeatable). |
| `--case` | option | no | — | Metis olympus.metis-case document; its indicators are correlated against --events (ioc-event). Requires --events. |
| `--events` | option | no | — | Apollo core.Event JSON bundle(s) for ioc-event (repeatable). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan decrypt-bundle`

Decrypt a bundle envelope produced by ``encrypt-bundle`` (SEC-E).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input`, `-i` | option | yes | — | Encrypted envelope file to decrypt. |
| `--output`, `-o` | option | yes | — | Plaintext JSON bundle to write. |

### `olympus vulcan diff`

Compare two assessment runs: what is new, resolved and still persistent.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--baseline` | option | yes | — | Earlier-run core.Finding JSON file(s) (repeatable). |
| `--current` | option | yes | — | Later-run core.Finding JSON file(s) (repeatable). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan encrypt-bundle`

Encrypt a finding/asset JSON bundle at rest with the findings key (SEC-E).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input`, `-i` | option | yes | — | Plaintext core.* JSON bundle to protect at rest. |
| `--output`, `-o` | option | yes | — | Encrypted envelope file to write. |

### `olympus vulcan enrich`

Overlay CVE risk (CISA KEV + FIRST EPSS) onto findings and rank by urgency.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--findings` | option | yes | — | core.Finding JSON file(s) to enrich (repeatable). |
| `--kev` | option | no | — | Local CISA KEV catalogue JSON (offline enrichment). |
| `--epss` | option | no | — | Local FIRST EPSS API JSON response (offline enrichment). |
| `--fetch` | option | no | `False` | Fetch KEV and EPSS live instead of reading local files. |
| `--output` | option | no | — | Overlay JSON output. |
| `--format` | option | no | `table` | Render the ranked view as table or json. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |
| `--max-feed-bytes` | option | no | `50000000` | — |

### `olympus vulcan explain`

Explain why each finding is reported, how risky it is, and how sure we are.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input`, `-i` | option | yes | — | core.Finding JSON bundle(s) to explain (repeatable). |
| `--engine-evidence` | option | no | — | Signed evidence of the run that produced the input, a Themis result. |
| `--evidence-public-key` | option | no | — | Trusted Ed25519 key that verifies the evidence. |
| `--format` | option | no | `table` | Render as a text block (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan export`

Export findings or assets to portable, versioned NDJSON (one record per line).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--kind` | option | yes | — | What to export: 'findings' or 'assets'. |
| `--input`, `-i` | option | yes | — | core.Finding/Asset JSON bundle(s) to read (repeatable). |
| `--output`, `-o` | option | yes | — | Portable NDJSON file to write. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan findings evidence`

Browse one finding's evidence, resolved against Minerva's chain of custody.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `finding_id` | argument | yes | — | The finding_id whose evidence to browse. |
| `--findings` | option | yes | — | core.Finding JSON file(s) to search (repeatable). |
| `--ledger` | option | no | — | Minerva custody ledger JSON: resolves the chain of custody for structured EVD-* evidence (verified; HMAC checked when the key is set). |
| `--evidence` | option | no | — | core.Evidence JSON file(s) to resolve type/URI/digest (repeatable). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |
| `--max-ledger-bytes` | option | no | `50000000` | — |
| `--max-entries` | option | no | `100000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus vulcan findings list`

List findings, filtered and ordered by descending risk.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--findings` | option | yes | — | core.Finding JSON file(s) to view (repeatable). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--status` | option | no | — | Keep only findings in these statuses (repeatable). |
| `--source` | option | no | — | Keep only findings from these sources (repeatable). |
| `--min-severity` | option | no | — | Keep only findings at or above this severity. |
| `--engagement` | option | no | — | Keep only findings linked to this engagement id. |
| `--kev-only` | option | no | `False` | Keep only CISA KEV-listed findings. |
| `--has-cve` | option | no | — | Keep only findings that have (or lack) any CVE. |
| `--tag` | option | no | — | Require ALL of these tags, case-insensitive (repeatable). |
| `--text` | option | no | — | Case-insensitive substring across finding fields. |
| `--min-risk` | option | no | — | Keep only findings with risk score >= this. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan findings show`

Show one finding's full view, with every column and absent data as ``—``.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `finding_id` | argument | yes | — | The finding_id to inspect. |
| `--findings` | option | yes | — | core.Finding JSON file(s) to search (repeatable). |
| `--format` | option | no | `table` | Render as a field table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan findings transitions backup`

Create an atomic snapshot of the lifecycle database only.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--database` | option | yes | — | Finding-lifecycle SQLite database. |
| `--output` | option | yes | — | Snapshot destination. |

### `olympus vulcan findings transitions restore-backup`

Restore to a new path; restore the encryption key separately if used.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Verified lifecycle snapshot. |
| `--database` | option | yes | — | New empty database path. |

### `olympus vulcan findings transitions verify-backup`

Verify schema and SQLite integrity without decrypting transition rows.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--backup` | option | yes | — | Snapshot file to verify. |

### `olympus vulcan import`

Import findings or assets from portable NDJSON into a JSON bundle.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--kind` | option | yes | — | What to import: 'findings' or 'assets'. |
| `--input`, `-i` | option | yes | — | Portable NDJSON file to read. |
| `--output`, `-o` | option | yes | — | core.* JSON bundle to write. |

### `olympus vulcan lifecycle`

Classify the latest run's findings against the whole assessment history.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--snapshot` | option | yes | — | A core.Finding JSON bundle for one run, oldest first (repeatable, min 1). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan notify`

Build redacted notifications from findings and optionally deliver them.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--findings` | option | yes | — | core.Finding JSON file(s) to announce (repeatable). |
| `--webhook` | option | no | — | Operator webhook URL (http/https). Omit to preview only — notifications are OFF by default and nothing leaves the host without it. |
| `--email-to` | option | no | — | E-mail recipient(s) (repeatable). Requires --email-from/--smtp-host. |
| `--email-from` | option | no | — | E-mail sender address. |
| `--smtp-host` | option | no | — | SMTP server host. |
| `--smtp-port` | option | no | `25` | SMTP server port. |
| `--min-severity` | option | no | `medium` | Announce only findings at or above this severity. |
| `--format` | option | no | `table` | Render the notifications as table or json. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan rank`

Load strict findings and print exact-ID-deduplicated severity ranking.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--findings` | option | yes | — | core.Finding JSON file(s) to rank (repeatable). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--min-severity` | option | no | — | Keep only findings at or above this severity. |
| `--status` | option | no | — | Keep only findings in this lifecycle status. |
| `--source` | option | no | — | Keep only findings from this producing module. |
| `--asset` | option | no | — | Keep only findings on this exact asset id (case-insensitive). |
| `--kev-only` | option | no | `False` | Keep only findings flagged in the CISA KEV catalogue. |
| `--has-cve` | option | no | `False` | Keep only findings that carry at least one CVE. |
| `--tag` | option | no | — | Keep only findings carrying ALL given tags (repeatable). |
| `--text` | option | no | — | Case-insensitive substring across title, asset, CVE/CWE, tags. |
| `--min-risk` | option | no | — | Keep only findings at/above this risk score. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-total-input-bytes` | option | no | `200000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |
| `--deadline` | option | no | `60.0` | — |

### `olympus vulcan report`

Aggregate strict inputs into consistent JSON, Markdown, HTML and PDF views.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--engagement` | option | yes | — | Engagement name for the report. |
| `--assets` | option | no | — | core.Asset JSON file(s) to include (repeatable). |
| `--findings` | option | no | — | core.Finding JSON file(s) to include (repeatable). |
| `--alerts` | option | no | — | core.Alert JSON file(s) to include (repeatable). |
| `--themis-result` | option | no | — | Manifest-bound olympus.themis-result 1.2.0 or 1.3.0 file(s) (repeatable). |
| `--signed-manifest` | option | no | — | Signed engagement manifest file(s) matching the Themis results (repeatable). |
| `--manifest-public-key` | option | no | — | Pinned Ed25519 public key used to verify report authorization provenance. |
| `--manifest` | option | no | — | Engagement manifest (signed or plain) whose scope, methodology and disclaimer populate the reusable Markdown/HTML report sections. |
| `--output` | option | no | — | JSON report output path. |
| `--markdown` | option | no | — | If set, also write a Markdown report to this path. |
| `--html` | option | no | — | If set, also write a self-contained HTML report to this path. |
| `--csv` | option | no | — | If set, also write a spreadsheet-safe CSV of the ranked findings to this path (cells neutralised against formula injection). |
| `--pdf` | option | no | — | If set, also write a formatted PDF report (needs the 'report' extra). |
| `--explanations` | option | no | — | If set, also write a companion olympus.finding-explanations JSON with the shared EXPL-1 explanation of each reported finding (same core as the CLI and the API). |
| `--correlations` | option | no | — | If set, also write a companion olympus.correlations JSON with the CORR-1 relationships between the reported findings (same core as the CLI and the API). |
| `--compare-baseline` | option | no | — | Earlier-run core.Finding JSON file(s) to compare the report's findings against (repeatable); requires --compare-output. |
| `--compare-output` | option | no | — | If set, also write a companion scan-diff JSON (VAL-1) classifying the reported findings as new/resolved/persistent against --compare-baseline (same core as `vulcan diff`). |
| `--kev` | option | no | — | Local CISA KEV catalogue JSON: adds KEV flags to the PDF (offline). |
| `--epss` | option | no | — | Local FIRST EPSS response JSON: adds EPSS scores to the PDF (offline). |
| `--min-severity` | option | no | — | Only include findings at or above this severity. |
| `--section` | option | no | `full` | Markdown/HTML report scope: 'full' (every section) or 'executive' (summary + severity table + compact finding overview). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-total-input-bytes` | option | no | `200000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |
| `--max-output-bytes` | option | no | `100000000` | — |
| `--deadline` | option | no | `120.0` | — |

### `olympus vulcan sarif-export`

Export findings as a SARIF 2.1.0 document for any SARIF consumer.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input`, `-i` | option | yes | — | core.Finding JSON bundle(s) to export (repeatable). |
| `--output`, `-o` | option | yes | — | SARIF 2.1.0 JSON file to write. |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan sarif-import`

Import a third-party SARIF 2.1.0 report as a core.Finding JSON bundle.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--input`, `-i` | option | yes | — | SARIF 2.1.0 JSON file to import. |
| `--output`, `-o` | option | yes | — | core.Finding JSON bundle to write. |
| `--asset-id` | option | yes | — | Olympus asset id these SARIF results pertain to. |
| `--source` | option | no | `manual` | Provenance stamped on the imported findings. |

### `olympus vulcan transition`

Record an audited finding lifecycle transition (CLI parity with the Web UI).

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--finding-id` | option | yes | — | The finding to move, e.g. FND-2026-00001. |
| `--to-status` | option | yes | — | Target lifecycle status (triaged, confirmed, closed, ...). |
| `--findings` | option | yes | — | core.Finding JSON bundle(s) that contain the finding (repeatable). |
| `--database` | option | yes | — | Append-only finding-lifecycle SQLite store to record into. |
| `--reason` | option | no | — | Why the finding is moved; required for an accepted-risk or false-positive move. |
| `--retest-evidence` | option | no | — | Required to move a finding to 'closed': the retest evidence reference (an olympus.evidence custody id EVD-YYYY-NNNNN or a SHA-256 digest). A finding is never closed without proof a retest no longer reproduces it. |
| `--actor` | option | no | `cli` | Who is recording the transition (captured in the audit record). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |

### `olympus vulcan trend`

Show the finding severity trend across an ordered series of runs.

| Name | Kind | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--snapshot` | option | yes | — | A core.Finding JSON bundle for one run, oldest first (repeatable, min 2). |
| `--format` | option | no | `table` | Render as a table (human) or json (machine). |
| `--max-files` | option | no | `100` | — |
| `--max-input-bytes` | option | no | `50000000` | — |
| `--max-items-per-file` | option | no | `100000` | — |
| `--max-total-items` | option | no | `200000` | — |
<!-- GENERATED:cli-reference END -->
