# Olympus configuration

[Italiano](configuration.it.md)

Olympus resolves every value in this order, highest precedence first:

1. an option passed explicitly by the CLI or the caller;
2. the `OLYMPUS_<SECTION>_<KEY>` variable;
3. the value in the selected TOML file;
4. the built-in default.

For example, `OLYMPUS_HTTP_TIMEOUT` overrides `[http].timeout`. An option of the
command itself prevails over both.

`OLYMPUS_LANGUAGE=it` puts the help and the messages of the commands, and the terminal
interface, in Italian. JSON output and exit codes do not change.

The file is looked up in this order:

1. the path given by `OLYMPUS_CONFIG`;
2. `./olympus.toml`;
3. `~/.olympus.toml`.

If `OLYMPUS_CONFIG` names a missing or invalid file, Olympus stops: it never falls back
silently to another file or to the defaults.

## Validation

```bash
olympus config validate
olympus config validate --file /path/to/olympus.toml
```

The command returns a JSON document with the source, the names of the active
environment overrides and the effective configuration. Values of sensitive keys
(`token`, `password`, `secret`, `api_key` and similar) are always replaced with
`[REDACTED]`.

Environment overrides are converted to the expected type and validated against the same
limits as the TOML file. A value that cannot be parsed or is out of range exits with
code `2`.

The recognised HTTP options are `timeout`, `deadline`, `retries`, `backoff`, `jitter`,
`rate`, `max_response_bytes`, `max_response_headers`, `max_response_header_bytes`,
`max_redirects`, `max_decompressed_bytes` and `max_expansion_ratio`.

The `[observability]` table is optional and follows the same precedence. Its options are
`backend` (`none`, `prometheus`, `otlp`), `cardinality_limit` (8–256), `service_name`,
`otlp_endpoint` and `prometheus_textfile`. The default, `none`, loads no dependency,
sends no data and opens no listener. Backends, metrics and redaction boundaries are
described in [Observability / Osservabilità](observability.md).

## Two files, two purposes

`olympus.toml` (this document) configures the shared **HTTP client** and the optional
**operational observability**. The **execution bounds** — timeout, deadline, concurrency,
retries, backoff, minimum interval, jitter — and the `lab` profile live in a separate
file, `olympus.policy.toml`, with its own lookup order (`OLYMPUS_POLICY` →
`./olympus.policy.toml` → `~/.olympus/policy.toml`) and its own commands,
`olympus policy show|validate|diff|edit`.

The separation is deliberate: one file says *how to speak HTTP*, the other says *how much
work is authorised in this engagement and against which perimeter*. See the
[editable execution policy](policy.md), in Italian.

## Secrets and credentials (`SecretProvider`, `SEC-D`)

Runtime secrets (OSINT API keys, service tokens) are not read from `os.environ` at each
call site. They go through one injectable port, `olympus.core.secrets.SecretProvider`, so
an installation can keep environment variables as a **local fallback** or connect a
stronger backend without changing the callers.

- `EnvSecretProvider` (default) reads the **live** environment variables of the process.
  A missing, empty or blank value counts as not set. A `.env` file is **never** loaded
  automatically.
- `KeyringSecretProvider` reads the operating system keyring. It is **optional**: the
  `keyring` import is isolated and, if the package is not installed, the constructor
  raises `SecretProviderUnavailable` (the core does not depend on `keyring`). Install it
  separately to enable it.
- `ChainSecretProvider((keyring, env))` tries the providers in order and returns the first
  secret found, typically the keyring with the environment as a fallback.

The resolved value is a `pydantic.SecretStr`: it stays masked in `repr`, logs and
tracebacks, and is extracted with `.get_secret_value()` only where it is used. For
example, the Argus OSINT clients (`NumverifyClient.from_env`,
`RapidApiMessagingClient.from_env`) accept an optional `secrets: SecretProvider` and by
default resolve `OLYMPUS_NUMVERIFY_KEY` / `OLYMPUS_RAPIDAPI_KEY` from the environment.

### Offline-first multi-user OIDC

Themis can accept an OIDC bearer token alongside API keys without contacting the provider
during requests. The operator pins the HTTPS issuer, the audience and a local JWKS:

```console
olympus themis api --identities .olympus/identities.json \
  --oidc-issuer https://identity.example.test \
  --oidc-audience olympus-control-plane \
  --oidc-jwks /etc/olympus/issuer.jwks.json
```

Discovery and remote JWKS download are disabled. Only asymmetric RS256, ES256 or EdDSA
signatures are accepted, with a unique `kid` and a token lifetime of at most one hour.
The `sub` claim identifies an entry in the local register: action scopes, expiry, rate
limit and revocation always come from that register, and a revocation takes effect without
a restart. The bearer token is never written to the audit log. Uniform credential rotation
remains tracked in [`ROADMAP.md`](ROADMAP.md) under `SEC-D`.
