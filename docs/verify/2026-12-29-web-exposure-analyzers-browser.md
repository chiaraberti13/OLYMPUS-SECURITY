# Web UI — real-browser validation of the offline exposure analyzers — 2026-12-29

Goal: validate, in a **real browser** (not only via the ASGI `TestClient`), that the
offline, scope-gated exposure analyzers added to the Themis control plane are genuine
operational forms — a reader pastes a recorded response, submits, and sees a rendered,
accessible result — with no fake or non-operational button:

- `POST /hermes/exposure` — Hermes public-exposure analysis (EXPO-1).
- `POST /argus/device-exposure` — Argus exposed-device analysis (OSINT-7).

## Harness

`tests/integration/test_web_store_states_browser.py::test_offline_exposure_analyzers_render_and_are_accessible`
drives the committed browser harness already used for the control plane:

- `uvicorn` serves the real `create_web_app` over HTTPS on **loopback only**, an
  ephemeral port, with **synthetic data** and **no network egress**; the analyzers are
  offline by construction (they parse a pasted recorded response).
- A real Chromium (`OLYMPUS_CHROMIUM`, `--no-sandbox`) signs in, fills the scope and the
  recorded response, submits, and asserts the rendered result table.
- The locked `axe-core` engine audits the **populated result state** against
  WCAG 2.0/2.1/2.2 A and AA, and page reflow is checked at 320 px and 1280 px.

The recorded responses are synthetic and format-faithful (no real data): a GitHub
code-search hit whose fragment carries a **synthetic JWT** (a detection fixture, never a
real credential) and a Shodan-style host-search match exposing telnet (port 23).

## Result (reproduced in this environment)

```
test_offline_exposure_analyzers_render_and_are_accessible[mobile]  PASSED
test_offline_exposure_analyzers_render_and_are_accessible[desktop] PASSED
```

Validated in the browser:

- Hermes: the result group **Code exposures** renders the in-scope repository
  (`acmecorp/app`); the secret appears **only masked** (the `…` form) — the raw secret
  string never reaches the rendered result. (The submitted payload is echoed back into
  the form textarea by design, so the security property is asserted against the result
  group alone, not the whole page.)
- Argus: the result group **Exposed devices** renders the in-scope host
  (`192.0.2.10`, `23/tcp`) flagged high-risk; only exposure metadata is shown — **no
  device content/banner**.
- Both populated result states pass the axe-core A/AA audit and do not overflow at
  320 px or 1280 px.

## Defect found and fixed during validation

The real browser immediately surfaced two **test-selector** defects (not app defects):
`get_by_label("Source")` collided with the scan form's "Label (shown as the source
path)" control (fixed with `exact=True`), and a result assertion matched the echoed
payload textarea as well as the result cell (fixed by scoping to the result `group`).
The application rendered correctly throughout.

## Reproduce

```bash
npm ci --prefix tests/browser   # locked axe-core
OLYMPUS_REQUIRE_BROWSER=1 \
OLYMPUS_CHROMIUM=/path/to/chromium \
OLYMPUS_CHROMIUM_NO_SANDBOX=1 \
python -m pytest tests/integration/test_web_store_states_browser.py
```

The whole control-plane browser suite (`test_web_store_states_browser.py` and
`test_web_language.py`) was re-run green in real Chromium alongside this addition.
