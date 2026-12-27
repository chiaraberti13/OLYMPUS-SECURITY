# Run the control plane

[Italiano](control-plane.it.md)

The control plane is made of the API, the web interface and the workers that run the queued
scans. The processes share one SQLite database: no Redis or Celery. This page gives the
commands; the [runtime reference](themis-runtime.md) covers identities, keys, rotation and
rollback, and the [web user guide](web-guide.md) explains the interface.

## 1. Prepare

```bash
python -m pip install -e ".[themis,report]"
mkdir -p .olympus/scopes
olympus themis migrate --database .olympus/themis-jobs.sqlite3
olympus themis doctor
```

Put one scope file for each customer in `.olympus/scopes`: its file name, without `.json`,
is the scope that a job names. `olympus scope init themis` writes one. Then set the
credential, at least 32 random characters:

```bash
export OLYMPUS_THEMIS_API_KEY='<at least 32 random characters>'
```

This shared key can only read the capabilities. To submit jobs or read findings, give each
person an entry in the [identity register](themis-api-identities.md). With several users, the
API also accepts OIDC tokens verified offline (`--oidc-issuer`, `--oidc-audience`,
`--oidc-jwks`); the identity register still decides what each one may do.

## 2. Start

Browser sessions need HTTPS, also on this computer. `serve` and `web` are the same command.

```bash
olympus themis serve --scope-directory .olympus/scopes \
  --ssl-certfile cert.pem --ssl-keyfile key.pem \
  --engagement-storage .olympus/engagements \
  --manifest-public-key approver-ed25519-public.pem \
  --findings-directory .olympus/findings \
  --findings-storage .olympus/finding-transitions.sqlite3
```

In a second terminal, start a worker:

```bash
olympus themis workers --database .olympus/themis-jobs.sqlite3 \
  --engagement-storage .olympus/engagements \
  --manifest-public-key approver-ed25519-public.pem
```

`olympus themis api` starts the API alone, with the same options.

- **Authorization.** With `--engagement-storage` and `--manifest-public-key` every submission
  needs a signed manifest. The worker needs the same two options: it verifies the signature,
  the expiry and the revocations again immediately before the scan, and refuses a job without
  a manifest.
- **Real scans** are off until you set `THEMIS_ENABLE_LIVE_SCANS=true`.
- **Parallel jobs.** All the workers on one database share one limit, by default a single
  running job. To raise it, give every worker the same `--max-concurrent-jobs`.
- **Findings.** `--findings-directory` fills the findings catalogue and `--findings-storage`
  keeps the decisions taken on them, in an append-only record.

Stop each process with Ctrl-C: a worker cancels the running scan before it ends. With
`workers --once` a worker processes one job and returns its [exit code](run-status.md).

## 3. Submit from the command line

```bash
olympus themis jobs submit nmap --target example.com --scope themis-scope.json \
  --signed-manifest signed-manifest.json --manifest-public-key approver-public.pem \
  --engagement-storage .olympus/engagements --i-am-authorized
olympus themis jobs work
```

The command line always requires the signed manifest. A lab that you control directly can use
`--lab-policy` with `olympus themis run` instead: see the [execution policy](policy.md).

## 4. Docker

Prepare scopes, identities and TLS files first, as described in the
[runtime reference](themis-runtime.md).

```bash
docker compose up --build
```

To add the open-source scanners to the worker image:

```bash
docker compose -f docker-compose.yml -f docker-compose.scanners.yml up --build
```

| Aspect | Deployment |
| --- | --- |
| Services | `themis-migrate`, `themis-api`, `themis-app`, `themis-worker` |
| Addresses | API `https://localhost:8443`, web `https://localhost:8600`, only from this computer |
| Data | Volume `themis-data`; `docker compose down -v` deletes it |
| Protection | Identities and TLS mandatory, unprivileged user, read-only file system, real scans off |
| Scanners | Only in the worker; a missing one gives partial coverage, stated in the result |
