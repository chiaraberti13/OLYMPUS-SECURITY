# WordPress lab for the `wpscan` engine — 2026-12-28

Goal: promote `wpscan` — the last of the 16 adapters still `estimated` — to
*live-tested* with committed signed evidence, the same bar `whatweb`, `wapiti` and
`testssl` met via `labs/l3/`.

## What was built

`labs/wordpress/wp_lab.sh` stands up a **real, freshly-installed WordPress** (MariaDB
+ `wordpress:php8.3-apache`, installed with `wp-cli`) on an `--internal` Docker
network, then drives `wpscan` against it through the existing engagement-signed
runner `labs/l3/run_engagement.sh` **unchanged** — so the run is authorized by a
signed engagement manifest, scope- and SSRF-guarded, isolated in the hardened
scanner container, and produces signed evidence. wpscan needs a WordPress target and
cannot reuse the L3 PHP app, so the harness supplies only that target; every security
control comes from the shared runner. Credentials are generated at run time and never
committed; the database is reachable only on the internal network and destroyed on
exit. Pinned by `tests/unit/test_wordpress_lab.py`.

The adapter path was exercised end to end here against the live WordPress: the signed
engagement manifest was accepted, scope validated, and the run reached the engine
preflight — authorization, scoping and signing all functioned. It stopped only at the
engine-readiness check, for the reason below.

## Finding: the local scanner image is stale; `wpscan` needs Ruby ≥ 3.3

The on-disk `olympus-scanners` image ships Ruby 3.2.3 and **no** wpscan gem: its
launcher wrapper points at `/opt/gems/wpscan/bin/wpscan`, which does not exist
(`LoadError`), so the preflight correctly reports `wpscan (unusable)`. The pinned
`wpscan 4.2.1` **requires Ruby >= 3.3** (`gem install` refuses it on 3.2.11), so the
gem cannot be built or run on a Ruby-3.2 image.

The committed `docker/Dockerfile.scanners` is **correct**: its pinned base
(`python:3.12-slim`, Debian *trixie*) provides Ruby 3.3, on which `gem_lock wpscan`
succeeds. This is confirmed independently: the `docker-build.yml` CI job builds the
scanner image and runs `scripts/smoke_scanner_image.py`, which executes each engine's
`presence_probe` (`["wpscan", "--version"]`) inside the freshly built image and
requires a clean exit. That job is **green on the current `main` (24d0db2)** — so
wpscan is present and runnable in the canonical image. The local image is simply a
stale build predating the base bump to a Ruby-3.3 Debian.

## Environment blocker (not a code defect)

The signed *live-tested* evidence run cannot be reproduced in this cloud session: the
Debian scanner image cannot be rebuilt here because `apt-get` targets
`deb.debian.org`, which is not in the session's network allowlist (`Could not resolve
'deb.debian.org'`). Alternatives attempted and why they fell short:

- install the wpscan gem into the existing image — fails: the slim runtime has no C
  compiler for `yajl-ruby`'s native extension;
- build the gem home in the official `ruby:3.2` image — fails: wpscan 4.2.1 requires
  Ruby ≥ 3.3 (image is 3.2.11), and its runtime ABI would not match anyway;
- mount the proxy CA so `ruby:3.2`'s `curl` trusts the gem mirror — succeeds for the
  download/compile of every other gem, but the Ruby-version floor still blocks wpscan.

**Unblock condition:** run `bash labs/wordpress/wp_lab.sh` against the canonical
scanner image (in CI, or any environment where the image is built/pulled with wpscan
present), **or** allowlist `deb.debian.org` for the image build. Either produces the
signed `.olympus/out/wpscan-engagement-evidence.json` that the other engines carry.

## Status

- `wpscan` is **functional in the canonical scanner image** (CI smoke green on HEAD).
- Reusable, isolated, secret-free WordPress harness committed (`labs/wordpress/`).
- The signed *live-tested* promotion of `wpscan` remains open, blocked by the session
  network policy above — tracked in `TOOLS-3`, `TOOLS-4.3`, `TOOLS-5`, `QA-3`.
