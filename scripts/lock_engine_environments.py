"""Lock every dependency of the Python and Ruby engines in the scanner image, by hash.

    python scripts/lock_engine_environments.py            # rewrite docker/locks/
    python scripts/lock_engine_environments.py wapiti     # only one engine

The pin of each engine comes from its ``engine.toml``. This script works out the rest of its
environment and writes ``docker/locks/<engine>.txt``: a pip ``--require-hashes`` file for a
Python engine, or ``name version platform sha256`` lines for a Ruby one. The image installs
nothing outside those files, so a dependency cannot change without a reviewed diff.

Needs the network, ``uv`` for the Python engines, and Ruby 3.3 (as in the image) for the gems.
``tests/unit/test_engine_locks.py`` checks offline that the files match the manifests.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from olympus.engines.loader import load_all
from olympus.engines.schema import EngineManifest
from olympus.integrations.scanners import by_name

LOCKS = Path(__file__).resolve().parents[1] / "docker" / "locks"
#: Python of the scanner image (docker/Dockerfile.scanners).
IMAGE_PYTHON = "3.12"
#: Dependencies the engine pins to a release with published vulnerabilities, moved to a fixed
#: one. The image installs the lock as it is, and the image checks prove that it still runs.
SECURITY_OVERRIDES = {"dirsearch": ["cryptography>=50.0.0"], "wpscan": ["uri==0.13.3"]}
_GEM = re.compile(r"^\s*([A-Za-z0-9._-]+?)-(\d[0-9A-Za-z.]*?)(?:-(?:x86|aarch|java|arm).*)?$")
_PLATFORMS = ("ruby", "x86_64-linux", "x86_64-linux-gnu", "aarch64-linux", "aarch64-linux-gnu")


def requirements(manifest: EngineManifest) -> tuple[str, list[str]] | None:
    """The ecosystem and the direct pins of an engine, or ``None`` when it has none to lock."""
    engine, source = manifest.engine, manifest.engine.source
    if engine.distribution == "pip":
        return "pip", [f"{source.package}=={engine.pinned_version}"]
    if engine.distribution == "gem":
        return "gem", [f"{source.package}=={engine.pinned_version}"]
    if source.runtime_packages:
        return ("gem" if source.runtime == "ruby" else "pip"), list(source.runtime_packages)
    return None


def lock_pip(pins: list[str], overrides: list[str]) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as override:
        override.write("\n".join(overrides) + "\n")
        override.flush()
        return _compile(pins, override.name)


def _compile(pins: list[str], override: str) -> str:
    completed = subprocess.run(  # noqa: S603
        [
            *("uv", "pip", "compile", "-", "--generate-hashes", "--no-header", "--no-annotate"),
            *("--universal", "--python-version", IMAGE_PYTHON, "--quiet", "--override", override),
        ],
        input="\n".join(pins) + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout


def lock_gem(pins: list[str], overrides: list[str]) -> str:
    moved = dict(override.split("==") for override in overrides)
    lines: set[str] = set()
    with tempfile.TemporaryDirectory() as empty:
        # An empty gem home: what is installed on this machine must not shape the lock.
        env = {**os.environ, "GEM_HOME": empty, "GEM_PATH": empty}
        for pin in pins:
            package, _, version = pin.partition("==")
            explained = subprocess.run(  # noqa: S603
                ["gem", "install", package, "-v", version, "--explain", "--no-document"],  # noqa: S607
                capture_output=True,
                text=True,
                check=True,
                env=env,
            ).stdout
            for line in explained.splitlines():
                match = _GEM.fullmatch(line)
                if match is not None:
                    lines.update(_gem_files(match[1], moved.get(match[1], match[2])))
    return "\n".join(sorted(lines)) + "\n"


def _gem_files(name: str, version: str) -> list[str]:
    url = f"https://rubygems.org/api/v1/versions/{name}.json"
    with urllib.request.urlopen(url, timeout=30) as response:
        published = json.load(response)
    files = {
        item["platform"]: item["sha"]
        for item in published
        if item["number"] == version and item["platform"] in _PLATFORMS
    }
    if not files:
        raise SystemExit(f"{name} {version}: no file for this image on RubyGems")
    # A precompiled gem for both architectures makes the source build unnecessary.
    if any("x86_64" in item for item in files) and any("aarch64" in item for item in files):
        files.pop("ruby", None)
    return [f"{name} {version} {platform} {sha}" for platform, sha in files.items()]


def main() -> None:
    wanted = set(sys.argv[1:])
    LOCKS.mkdir(exist_ok=True)
    for name, manifest in sorted(load_all().items()):
        spec, needed = by_name(name), requirements(manifest)
        if needed is None or spec is None or not spec.in_scanner_image:
            continue
        if wanted and name not in wanted:
            continue
        kind, pins = needed
        lock = lock_pip if kind == "pip" else lock_gem
        body = lock(pins, SECURITY_OVERRIDES.get(name, []))
        header = f"# {kind} environment of {name}; written by scripts/lock_engine_environments.py\n"
        (LOCKS / f"{name}.txt").write_text(header + body, encoding="utf-8")
        print(f"{name}: {body.count('sha256:') or len(body.splitlines())} hashes")


if __name__ == "__main__":
    main()
