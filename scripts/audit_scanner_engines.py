"""Look for known vulnerabilities in the Ruby and Go engines of the scanner image.

    python scripts/audit_scanner_engines.py ruby
        The gem locks in docker/locks, with ``bundler-audit`` (the Ruby advisory database).
    python scripts/audit_scanner_engines.py go DIRECTORY
        Every Go program in DIRECTORY, with ``govulncheck`` (the Go vulnerability database).
        Only vulnerable code that the program really contains counts.

The Python engines are covered by ``pip-audit``. All three honour the same time-boxed
waivers (.github/audit-exceptions.toml). The exit code is 1 when a vulnerability is not
waived; a tool that fails or finds nothing to examine is an error, never a clean result.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from check_audit_exceptions import active_ignores  # noqa: E402

LOCKS = ROOT / "docker" / "locks"


class AuditError(RuntimeError):
    """The audit could not be completed, so it says nothing about the engines."""


def _run(argv: list[str], *, accept: tuple[int, ...] = (0,)) -> str:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=600, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError(f"{argv[0]} could not run: {exc}") from exc
    if done.returncode not in accept:
        raise AuditError(f"{argv[0]} failed ({done.returncode}): {done.stderr.strip()[-500:]}")
    return done.stdout


def gemfile_lock(lock: str) -> str:
    """Write one of our gem locks in the format Bundler tools read."""
    gems: dict[str, str] = {}
    for line in lock.splitlines():
        if line and not line.startswith("#"):
            name, version = line.split()[:2]
            gems[name] = version
    specs = "".join(f"    {name} ({version})\n" for name, version in sorted(gems.items()))
    wanted = "".join(f"  {name}\n" for name in sorted(gems))
    return (
        f"GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\n"
        f"PLATFORMS\n  ruby\n\nDEPENDENCIES\n{wanted}"
    )


def ruby_findings(report: str) -> dict[str, str]:
    """Map each advisory of a ``bundler-audit`` JSON report to a readable line."""
    found: dict[str, str] = {}
    for result in json.loads(report)["results"]:
        advisory = result.get("advisory")
        if advisory is None:  # an insecure source: impossible here, the source is ours
            raise AuditError(f"unexpected bundler-audit result: {result.get('type')}")
        gem = result["gem"]
        fixed = ", ".join(advisory.get("patched_versions") or []) or "no fixed version"
        found[advisory["id"]] = f"{gem['name']} {gem['version']}: {advisory['title']} ({fixed})"
    return found


def go_findings(report: str) -> dict[str, str]:
    """Map each vulnerability whose code is in the program to a readable line.

    ``govulncheck`` emits a stream of JSON objects. A finding whose first trace entry names
    a function is a vulnerable symbol; the others only say that a module is a dependency.
    """
    decoder = json.JSONDecoder()
    found: dict[str, str] = {}
    examined = False
    rest = report.strip()
    while rest:
        message, end = decoder.raw_decode(rest)
        rest = rest[end:].lstrip()
        examined = examined or "SBOM" in message
        finding = message.get("finding")
        if finding and finding["trace"][0].get("function"):
            source = finding["trace"][0]
            fixed = finding.get("fixed_version") or "no fixed version"
            found[finding["osv"]] = f"{source['module']} {source['version']} (fixed: {fixed})"
    if not examined:
        raise AuditError("govulncheck examined no program")
    return found


def audit_ruby() -> dict[str, dict[str, str]]:
    results: dict[str, dict[str, str]] = {}
    _run(["bundler-audit", "update", "--quiet"])
    for path in sorted(LOCKS.glob("*.txt")):
        text = path.read_text(encoding="utf-8")
        if not text.startswith("# gem "):
            continue
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "Gemfile.lock").write_text(gemfile_lock(text), encoding="utf-8")
            report = _run(["bundler-audit", "check", "--format", "json", directory], accept=(0, 1))
        results[path.stem] = ruby_findings(report)
    return results


def audit_go(directory: Path) -> dict[str, dict[str, str]]:
    return {
        path.name: go_findings(_run(["govulncheck", "-mode=binary", "-format=json", str(path)]))
        for path in sorted(directory.iterdir())
        if path.is_file()
    }


def main(argv: list[str]) -> int:
    if argv == ["ruby"]:
        audit = audit_ruby
    elif len(argv) == 2 and argv[0] == "go":

        def audit() -> dict[str, dict[str, str]]:
            return audit_go(Path(argv[1]))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        results = audit()
        if not results:
            raise AuditError("there was nothing to examine")
    except (AuditError, OSError, KeyError, ValueError) as exc:
        print(f"The audit is incomplete: {exc}", file=sys.stderr)
        return 1
    waived = set(active_ignores(ROOT / ".github" / "audit-exceptions.toml"))
    blocking = 0
    for engine, found in results.items():
        print(f"{engine}: {len(found)} known vulnerabilities")
        for identifier, detail in sorted(found.items()):
            state = "waived" if identifier in waived else "BLOCKING"
            blocking += state == "BLOCKING"
            print(f"  {state} {identifier} — {detail}")
    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
