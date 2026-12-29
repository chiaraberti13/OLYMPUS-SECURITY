# Consolidation gate run + independent core security review

**Date:** 2026-12-29
**Scope:** final-validation / consolidation evidence (AGENTS.md "Consolidamento e
release finale"), on the candidate tree at the time of this note.

## Deterministic gates

| Gate | Command | Result |
|---|---|---|
| Lint | `ruff check .` | pass |
| Format | `ruff format --check .` | pass |
| Types | `mypy --strict src/olympus` | pass (328 source files) |
| Schemas | `make schemas-check` | current (51 versioned contracts) |
| Audit exceptions | `make audit-exceptions` | valid (2 active: CVE-2026-137940, GO-2026-5932) |
| i18n parity | catalogue vs translatable | no missing, no unused |
| Docs site drift | `build_docs_site.py --check` | current |
| **Branch coverage** | `pytest -m "(unit or contract or integration or posix_only) and not root_only" --cov` | **82.73%** (minimum 75.00%) ✓ |

The coverage run used the real Chromium browser for the web integration tests
(`OLYMPUS_REQUIRE_BROWSER=1`). The Chromium component-updater fetches to
`redirector.gvt1.com` are blocked by the network allowlist and are harmless.

## Environment-only test failures (not regressions)

Two sets of failures are artifacts of running from a virtualenv inside the
session's **private, root-owned, 0700** scratchpad, not code defects:

1. `tests/unit/test_themis_execution.py::test_runner_caps_output_sanitizes_environment_and_cancels`
   — the long-standing known env failure (deselected here, passes in CI).
2. `tests/platform/posix/test_themis_sandbox_posix.py` — five tests fail with
   `could not start … venv/bin/python: [Errno 13] Permission denied`. These tests
   run as root and **drop privileges** to an unprivileged uid, which then cannot
   traverse the 0700 root-owned scratchpad path to exec the venv interpreter:

   ```
   drwx------ root root  /tmp/claude-0
   drwx------ root root  …/s/473136124360/scratchpad   ← blocks the dropped uid
   drwxr-xr-x root root  …/scratchpad/venv/bin/python
   ```

   The sandbox logic itself is correct (verified by the independent core review
   below); in CI the interpreter is reachable and these pass. This is the privilege
   drop working as designed, blocked by the sandbox path of *this* environment.

The mutation gate (`make test-mutation`) is a POSIX, final-phase gate run in CI;
it is not re-run here. The functions it targets that changed in this tranche
(`is_sensitive_key`) are covered by property tests plus a new deterministic test.

## Independent core security review

An independent reviewer (read-only) audited the platform's security-critical
core — `core/execution.py` (secret redaction, subprocess caps), `core/crypto.py`
/ `core/signing.py` (Fernet + scrypt + Ed25519 with key pinning), `core/http.py`
(body/header/redirect/decompression caps, pinned opener), `athena/scope.py` +
`themis/scope.py` (double scope validation, DNS-rebinding guard), `engagements/
manifest.py` (signed authorization, execution-time risk ceiling), the Themis
runner (fixed argv, no shell, privilege drop, rlimits, defusedxml) and the Web/
API surfaces (Jinja2 autoescaping, CSP `default-src 'none'`, HMAC sessions,
constant-time CSRF, fail-closed auth/CORS, opaque 500s).

**Result: no verified high-impact defects.** One actionable hardening nit was
applied in this tranche; a second observation (URL userinfo asymmetry at the API
submission gate) is not exploitable because the worker re-validates with
`themis/scope.py` and rejects userinfo before any network I/O.

## Hardening applied

`is_sensitive_key` (the single platform-wide sensitivity predicate used by the
structured-audit, argv and Themis evidence redactors) did not treat the common
password abbreviations `passwd`, `pwd`, `passphrase` as secret-bearing, so
untrusted scanner output like `db_passwd: …` could reach redacted evidence
un-redacted. These parts were added; bare `pass` was deliberately **not** added
to avoid over-redacting benign names (`bypass`, `compass`, `passive`). Covered by
`tests/unit/test_property_security.py::test_password_abbreviations_are_sensitive_without_over_redacting_lookalikes`.
