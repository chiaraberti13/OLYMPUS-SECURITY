# Owner go-live runbook (wave 5)

Everything the autonomous team could do offline is done and verified; the
remaining Definition-of-Done items need an action, access or authorization only
the repository owner (or a person/lab) can provide. This runbook lists exactly
those, in order, with the verification to run after each. It does not repeat the
detailed procedures already in [`release.md`](release.md) and
[`deploy-split.md`](deploy-split.md) — it points to them.

Nothing here asks you to paste a secret to anyone: releases and image signing
use keyless OIDC, and branch protection is a GitHub setting.

## 0. Preconditions (already true)

- `main` builds and the deterministic gates are green: `ruff`, `ruff format`,
  `mypy --strict`, schema catalog, audit exceptions, i18n parity, docs-site
  drift, and branch coverage **82.73% ≥ 75%**. See
  [`verify/2026-12-29-consolidation-gate.md`](verify/2026-12-29-consolidation-gate.md).
- Install from a clean checkout works
  ([`verify/2026-12-29-clean-checkout-install.md`](verify/2026-12-29-clean-checkout-install.md)).
- The signed, keyless release pipeline is implemented and was proven end-to-end
  (`SEC-4.5`); PyPI publishing is intentionally **off** until step 2.

## 1. Re-activate `main` branch protection (`SEC-4.1`)

During intensive development the `main` ruleset was deliberately relaxed so the
team could publish verified tranches directly (this is why `post-merge-verification`
shows red — it correctly reports the missing rules, not a code defect). Before
the release, restore it:

- GitHub → *Settings* → *Rules* → *Rulesets* → enable the **`main protection`**
  ruleset (it already exists; it requires a pull request, conversation
  resolution, an up-to-date branch and the 16 required status checks, and blocks
  force-push and deletion, with an empty bypass list).
- **Verify:** a direct push to `main` is rejected; a merge with a missing/red
  required check is rejected. `scripts/audit_required_checks.py` must pass on the
  candidate SHA (16/16), and `post-merge-verification` must go green on the next
  merge. From then on, changes reach `main` only through a reviewed PR — the
  team's direct-push workflow ends here.

## 2. Turn on the PyPI release (`CICD-3`)

Follow **"Owner setup"** in [`release.md`](release.md): create the protected
`release` environment with yourself as required reviewer, register the GitHub
Actions **Trusted Publisher** on PyPI for `chiaraberti13/OLYMPUS-SECURITY` /
`release.yml` / environment `release`, and set the repo variable
`PYPI_PUBLISH=true`.

- **Cut the release** with a signed tag (see "Cutting a release" in
  `release.md`): `git tag -s vX.Y.Z` then push the tag. The pipeline builds,
  SBOM-s and signs, then **pauses for your approval** before the PyPI step.
- **Verify:** approve the run; confirm the wheel/sdist, CycloneDX SBOM, SLSA
  provenance and Cosign bundle are attached to the GitHub Release, and that the
  version appears on PyPI. `pip install olympus-security==X.Y.Z` in a clean venv
  then closes the remaining half of `REL-1` (upgrade/rollback across published
  versions).

## 3. Licensing sign-off (`TOOLS-4.6`)

The SBOM, dependency lock and license audit are produced automatically, but the
**legal opinion** on third-party licenses is a human decision. Review the
generated SBOM/license report and record the decision; this is a sign-off, not a
code change.

## 4. Backend host for the live demo (`DEPLOY-2` / `DEPLOY-3` / `DEMO-3`)

The static frontend and the read-only BFF proxy are ready; going live needs a
hosted Execution backend. Follow **"Owner steps to go live"** in
[`deploy-split.md`](deploy-split.md) (provision the container backend, set its
URL for the BFF, keep dangerous capabilities isolated). **Verify** the public
demo still serves and the BFF only forwards the allow-listed routes.

## 5. Authorized lab for live validations (`SEC-3`, `QA-3`, `TOOLS-3/5` wpscan, `RED-2`, `PURPLE-1`, `VAL-2`, `VAL-3`, `BLUE-3`)

These promotions need real traffic against **authorized, isolated** targets with
synthetic data — not available in the cloud dev container (no Docker; egress is
allow-listed). Once a lab is authorized, the team can run the opt-in suites
(`make test-live-lab` with `OLYMPUS_LIVE_LAB_AUTHORIZATION=I_HAVE_AUTHORIZATION`,
the container tests, and the scanner-image gate for `wpscan` whose image needs
`deb.debian.org`). **Do not** authorize a lab for any target you are not
permitted to test. Record signed evidence per promotion.

## 6. Person-gated checks

- **`QA-7`** — a real screen-reader pass (NVDA/VoiceOver) over the Web UI in both
  languages. The automated a11y gates (axe, zoom, spacing, contrast, keyboard,
  reflow) already pass; this is the one that needs a human.
- **`BLUE-2-check-3`** — ingest from a real Azure Sentinel environment (needs an
  Azure tenant within the €0 spend limit).

## 7. Deferred by roadmap sequence (not blockers now)

Cycle H (`AI-*`), Cycle I (`FUT-*`) and the remaining Cycle J (`REDK-*`,
`OSINT-6`) are intentionally scheduled **after** the stable release, and
`OSINT-6` additionally needs a legal/ethical decision (people-search / biometric,
GDPR art. 9) that is the owner's to make. Do not start them to fill time.

## After wave 5

With steps 1–2 done and the final CI gates green on the release SHA, the project
meets the publishable Definition of Done. Steps 3–6 close the remaining tracked
verifications; step 7 opens the next roadmap wave.
