#!/usr/bin/env python3
"""A complete Olympus environment on this computer, for automatic and manual tests (QA-7).

``start`` installs Olympus in its own virtual environment, prepares synthetic data and
serves the Web UI, the API and a worker on loopback until Ctrl-C. ``test`` runs every
automatic suite this computer can run and reports what it could not. ``reset`` deletes
the environment. Everything lives in ``.olympus/local``, which Git ignores.

Only the standard library is needed to launch it. The manual checks are listed in
``docs/manual-testing.md``.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
import venv
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import BinaryIO

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT / ".olympus" / "local"
VENV = HOME / "venv"
DATA = HOME / "data"
LOGS = HOME / "logs"
KEY_FILE = HOME / "sign-in.txt"
CERTIFICATE = HOME / "cert.pem"
PRIVATE_KEY = HOME / "key.pem"
#: Written last, so that an interrupted preparation starts over.
READY = DATA / "ready"
#: The ports last served, so that ``reset`` never deletes data in use.
PORTS = HOME / "ports.json"
BROWSERS = ("chromium", "firefox", "webkit")


def _t(english: str, italian: str) -> str:
    """Return the text in the language chosen with ``OLYMPUS_LANGUAGE``."""
    return italian if os.environ.get("OLYMPUS_LANGUAGE", "").startswith("it") else english


def _python() -> str:
    return str(VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))


def _install(extras: str) -> None:
    """Create the virtual environment and install the checkout, once for each project file."""
    marker = VENV / "installed.json"
    wanted = {"extras": extras, "project": (ROOT / "pyproject.toml").read_text(encoding="utf-8")}
    done = json.loads(marker.read_text(encoding="utf-8")) if marker.is_file() else {}
    if done == wanted or done == {**wanted, "extras": "all"}:
        return
    print(_t("Installing Olympus in .olympus/local…", "Installo Olympus in .olympus/local…"))
    if not Path(_python()).exists():
        venv.create(VENV, with_pip=True)
    names = "api,themis,report,dev,observability,browser-test" if extras == "all" else extras
    subprocess.run(
        [_python(), "-m", "pip", "install", "--quiet", "-e", f"{ROOT}[{names}]"], check=True
    )
    marker.write_text(json.dumps(wanted), encoding="utf-8")


# --------------------------------------------------------------------------- #
# Synthetic data. This part runs inside the virtual environment.
# --------------------------------------------------------------------------- #
def _private(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)


def write_certificate(certificate_path: Path, key_path: Path) -> None:
    """Self-signed and valid for this computer only: Safari keeps no session without HTTPS."""
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Olympus local test")])
    now = datetime.now(UTC)
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    _private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def _seed() -> None:
    """Fill every page of the Web UI. All hosts are documentation addresses (RFC 5737)."""
    from olympus.core.enums import FindingStatus, Severity, Source
    from olympus.core.models import Engagement, EngagementScope, Finding
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME, SqliteEngagementStore
    from olympus.themis.jobs import HistoricalJobImport, JobState, ThemisJobStore
    from olympus.themis.schedules import ScheduleStore

    if DATA.exists():
        shutil.rmtree(DATA)
    for name in ("scopes", "findings", "baseline", "incidents", "rules", "engagements"):
        (DATA / name).mkdir(parents=True)
    scope = DATA / "scopes" / "local-lab.json"
    scope.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_cidrs": ["127.0.0.0/8", "192.0.2.0/24"],
            }
        ),
        encoding="utf-8",
    )

    known = (
        ("Telnet service exposed", Severity.HIGH, 23, "CWE-319", "Replace Telnet with SSH."),
        ("TLS 1.0 accepted", Severity.MEDIUM, 443, "CWE-326", "Allow only TLS 1.2 or later."),
        ("Server version disclosed", Severity.LOW, 80, "CWE-200", "Hide the version."),
        ("Administration page open", Severity.CRITICAL, 8080, "CWE-306", "Require a sign-in."),
    )
    telnet, tls, banner, admin = (
        Finding(
            finding_id=f"FND-2026-{number:05d}",
            title=title,
            asset_id="AST-2026-00001",
            severity=severity,
            source=Source.THEMIS,
            status=FindingStatus.NEW,
            description=f"Synthetic result on 192.0.2.10:{port}.",
            evidence=[f"tcp://192.0.2.10:{port}"],
            remediation=advice,
            cwe=[cwe],
        )
        for number, (title, severity, port, cwe, advice) in enumerate(known, start=1)
    )
    # Between the two runs one finding is solved, two persist and one is new.
    for folder, found in (("baseline", (telnet, tls, banner)), ("findings", (tls, admin, banner))):
        bundle = {
            "schema_name": "olympus.helios-findings",  # the plain bundle of findings
            "schema_version": "1.0.0",
            "findings": [item.model_dump(mode="json") for item in found],
        }
        (DATA / folder / "scan.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    examples = ROOT / "examples"
    shutil.copy(examples / "output/minerva-incident.json", DATA / "incidents")
    for rule in [examples / "input/apollo-rule.yaml", *examples.glob("input/apollo-blueteam/*")]:
        shutil.copy(rule, DATA / "rules")

    with_scope = EngagementScope(included=("192.0.2.0/24",))
    engagements = SqliteEngagementStore(DATA / "engagements" / ENGAGEMENTS_DB_NAME)
    try:
        engagements.save(
            Engagement(engagement_id="ENG-2026-00001", name="Local lab", scope=with_scope)
        )
    finally:
        engagements.close()

    now = datetime.now(UTC)
    jobs = ThemisJobStore(DATA / "themis-jobs.sqlite3")
    results: tuple[tuple[str, JobState, dict[str, object]], ...] = (
        ("complete", JobState.SUCCEEDED, {"partial": False}),
        (
            "partial",
            JobState.PARTIAL,
            {"partial": True, "partial_reason": "The time limit ended the scan early"},
        ),
    )
    jobs.import_historical_terminal(
        [
            HistoricalJobImport(
                idempotency_key=f"local-{name}",
                scanner="nmap",
                target="192.0.2.10",
                target_kind="host",
                scope_path=scope,
                state=state,
                created_at=now - timedelta(days=age, minutes=5),
                finished_at=now - timedelta(days=age),
                result={
                    **result,
                    "finding_count": 3,
                    "findings": [item.model_dump(mode="json") for item in (tls, admin, banner)],
                },
            )
            for age, (name, state, result) in enumerate(results, start=1)
        ]
    )
    job = jobs.submit(
        scanner="nmap", target="127.0.0.1", target_kind="host", scope_path=scope, authorized=True
    )
    jobs.cancel(job.job_id)
    ScheduleStore(jobs).create(
        [job.job_id],
        name="Weekly check",
        every_hours=168,
        starts_at=now + timedelta(days=1),
        ends_at=now + timedelta(days=60),
    )
    write_certificate(CERTIFICATE, PRIVATE_KEY)
    _private(KEY_FILE, secrets.token_urlsafe(32).encode("ascii"))
    READY.touch()


# --------------------------------------------------------------------------- #
# start
# --------------------------------------------------------------------------- #
def _free(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) != 0


def _answers(url: str) -> bool:
    trusted = ssl.create_default_context(cafile=str(CERTIFICATE))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=trusted)
    )
    try:
        with opener.open(url, timeout=2):
            return True
    except urllib.error.HTTPError as exc:
        exc.close()
        return True
    except OSError:
        return False


def start(web_port: int, api_port: int, *, check: bool) -> int:
    """Serve the environment until Ctrl-C, or only until it answers with ``check``."""
    for port in (web_port, api_port):
        if not _free(port):
            print(
                _t(
                    f"Port {port} is in use. Choose another with --web-port or --api-port.",
                    f"La porta {port} è occupata. Scegline un'altra con --web-port o --api-port.",
                )
            )
            return 2
    _install("api,themis,report")
    if not READY.exists():
        print(_t("Preparing synthetic data…", "Preparo i dati sintetici…"))
        subprocess.run([_python(), __file__, "seed"], check=True)
    LOGS.mkdir(exist_ok=True)
    key = KEY_FILE.read_text(encoding="ascii")
    environment = {**os.environ, "OLYMPUS_THEMIS_API_KEY": key}
    scopes = subprocess.run(
        [_python(), "-c", "from olympus.themis.identity import SCOPES; print(','.join(SCOPES))"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    database = ["--database", str(DATA / "themis-jobs.sqlite3")]
    audit = ["--audit", str(DATA / "audit.ndjson")]
    served = [
        *("--scope-directory", str(DATA / "scopes"), "--api-key-scopes", scopes),
        *("--engagement-storage", str(DATA / "engagements"), "--apollo-rules", str(DATA / "rules")),
        *("--ssl-certfile", str(CERTIFICATE), "--ssl-keyfile", str(PRIVATE_KEY)),
    ]
    web = [
        *("--findings-directory", str(DATA / "findings")),
        *("--findings-storage", str(DATA / "triage.sqlite3")),
        *("--baseline-directory", str(DATA / "baseline")),
        *("--incidents-directory", str(DATA / "incidents")),
    ]
    commands = {
        "web": ["serve", "--port", str(web_port), *served, *web],
        "api": ["api", "--port", str(api_port), *served],
        "worker": ["workers"],
    }
    running: dict[str, subprocess.Popen[bytes]] = {}
    PORTS.write_text(json.dumps([web_port, api_port]), encoding="utf-8")
    for request in (signal.SIGINT, signal.SIGTERM):
        signal.signal(request, signal.default_int_handler)
    try:
        for name, command in commands.items():
            with (LOGS / f"{name}.log").open("wb") as log:
                running[name] = subprocess.Popen(
                    [_python(), "-m", "olympus.cli", "themis", *command, *database, *audit],
                    env=environment,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
        address = f"https://localhost:{web_port}"
        waiting = {address, f"https://localhost:{api_port}/api/v1/health"}
        deadline = time.monotonic() + 60
        while waiting and time.monotonic() < deadline and not _stopped(running):
            waiting = {url for url in waiting if not _answers(url)}
            time.sleep(0.2)
        if waiting:
            print(_t(f"Olympus did not start: see {LOGS}", f"Olympus non parte: vedi {LOGS}"))
            for name in filter(None, _stopped(running).split(", ")):
                written = (LOGS / f"{name}.log").read_text(encoding="utf-8", errors="replace")
                print(f"{name}: {written.strip()[-500:]}")
            return 1
        print(
            _t(
                f"\nWeb UI      {address}\nAPI         https://localhost:{api_port}/api/v1\n"
                f"Sign-in key {key}\nLogs        {LOGS}\n\n"
                "The browser warns once: the certificate is made here, for this computer only.\n"
                "Manual checks: docs/manual-testing.md. Stop with Ctrl-C.",
                f"\nInterfaccia web {address}\n"
                f"API             https://localhost:{api_port}/api/v1\n"
                f"Chiave d'accesso {key}\nLog             {LOGS}\n\n"
                "Il browser avvisa una volta: il certificato è creato qui, solo per questo "
                "computer.\n"
                "Prove manuali: docs/manual-testing.it.md. Ferma tutto con Ctrl-C.",
            ),
            flush=True,
        )
        while not check:
            if stopped := _stopped(running):
                print(_t(f"{stopped} stopped: see {LOGS}", f"{stopped} si è fermato: vedi {LOGS}"))
                return 1
            time.sleep(1)
        return 0
    except KeyboardInterrupt:
        print(_t("\nStopped.", "\nFermato."))
        return 0
    finally:
        for process in running.values():
            process.terminate()
        for process in running.values():
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()


def _stopped(running: dict[str, subprocess.Popen[bytes]]) -> str:
    return ", ".join(name for name, process in running.items() if process.poll() is not None)


# --------------------------------------------------------------------------- #
# test
# --------------------------------------------------------------------------- #
@dataclass
class Check:
    """One suite: its commands run in order and stop at the first failure."""

    name: str
    commands: list[list[str]]
    environment: dict[str, str] = field(default_factory=dict)
    #: Downloads what the suite needs; without it the suite is reported as not run.
    prepare: list[str] = field(default_factory=list)
    #: Why this computer cannot run it; empty when it can.
    missing: str = ""


def _checks(everything: bool) -> tuple[list[Check], list[Check]]:
    """Return the checks that may overlap and those that need the computer for themselves."""
    python = _python()
    pytest = [python, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    parallel = [
        Check(
            "lint · format · types · links",
            [
                [python, "-m", "ruff", "check", "."],
                [python, "-m", "ruff", "format", "--check", "."],
                [python, "-m", "mypy", "--strict", "src/olympus"],
                [python, "scripts/check_doc_links.py"],
                [python, "scripts/export_schema_catalog.py", "--check"],
                [python, "scripts/check_audit_exceptions.py", ".github/audit-exceptions.toml"],
            ],
        ),
        Check("unit", [[*pytest, "-m", "unit and not posix_only"]]),
        Check(
            "contract · integration",
            [
                [
                    *(*pytest, "-m", "(contract or integration) and not posix_only"),
                    "--ignore=tests/integration/test_web_store_states_browser.py",
                    "--ignore=tests/integration/test_static_site_browser.py",
                ]
            ],
        ),
    ]
    npm = shutil.which("npm")
    chromium = os.environ.get("OLYMPUS_CHROMIUM")
    for browser in BROWSERS:
        files = ["tests/integration/test_web_store_states_browser.py"]
        if browser == "chromium":
            files.append("tests/integration/test_static_site_browser.py")
        ready = browser == "chromium" and chromium
        parallel.append(
            Check(
                f"web UI · {browser}",
                [[*pytest, *files]],
                {"OLYMPUS_REQUIRE_BROWSER": "1", "OLYMPUS_BROWSER": browser},
                [] if ready else [python, "-m", "playwright", "install", browser],
                "" if npm else _t("npm (Node.js) is not installed", "npm (Node.js) non c'è"),
            )
        )
    windows = _t("needs Linux or macOS", "richiede Linux o macOS") if os.name == "nt" else ""
    # Real processes, signals and time limits: other suites running beside them would interfere.
    alone = [
        Check("process sandbox", [[*pytest, "-m", "posix_only and not root_only"]], missing=windows)
    ]
    if everything:
        make = "" if shutil.which("make") else _t("make is not installed", "make non c'è")
        docker = "" if shutil.which("docker") else _t("Docker is not installed", "Docker non c'è")
        path = f"{Path(python).parent}{os.pathsep}{os.environ.get('PATH', '')}"
        alone += [
            Check(
                "branch coverage",
                [["make", "test-coverage", f"PYTHON={python}"]],
                {"PATH": path},
                missing=windows or make,
            ),
            Check(
                "mutation",
                [["make", "test-mutation", f"PYTHON={python}"]],
                {"PATH": path},
                missing=windows or make,
            ),
            Check(
                "performance",
                [[python, "scripts/benchmark_hot_paths.py", "--profile", "quick"]],
            ),
            Check(
                "containers",
                [[*pytest, "-m", "container"]],
                {"OLYMPUS_RUN_CONTAINER_TESTS": "1"},
                missing=docker,
            ),
        ]
    return parallel, alone


def _execute(command: list[str], check: Check, log: BinaryIO) -> bool:
    return (
        subprocess.run(
            command,
            cwd=ROOT,
            env={**os.environ, "OLYMPUS_LANGUAGE": "en", **check.environment},
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


def _run(check: Check) -> str:
    """Run one check, print its result and return ``ok``, ``failed`` or ``missing``."""
    began = time.monotonic()
    log = LOGS / f"test-{check.name.replace(' · ', '-').replace(' ', '-')}.log"
    if check.missing:
        outcome, detail = "missing", check.missing
    else:
        with log.open("wb") as stream:
            if check.prepare and not _execute(check.prepare, check, stream):
                outcome = "missing"
                detail = _t(f"download failed: see {log}", f"scaricamento non riuscito: vedi {log}")
            elif all(_execute(command, check, stream) for command in check.commands):
                outcome, detail = "ok", ""
            else:
                outcome, detail = "failed", _t(f"see {log}", f"vedi {log}")
    label = {
        "ok": _t("passed", "superata"),
        "failed": _t("FAILED", "FALLITA"),
        "missing": _t("not run", "non eseguita"),
    }[outcome]
    spent = time.monotonic() - began
    print(f"[{spent:4.0f}s] {check.name}: {label}{f' ({detail})' if detail else ''}", flush=True)
    return outcome


def test(everything: bool, only: list[str]) -> int:
    """Run the suites and return 0, 1 for a failure or 5 when something could not run."""
    _install("all")
    LOGS.mkdir(exist_ok=True)
    parallel, alone = _checks(everything)
    if only:
        parallel = [check for check in parallel if any(word in check.name for word in only)]
        alone = [check for check in alone if any(word in check.name for word in only)]
    if not parallel and not alone:
        print(_t("No check has this name.", "Nessuna prova ha questo nome."))
        return 2
    npm = shutil.which("npm")
    if npm and any(check.name.startswith("web UI") for check in parallel):
        options = ["--ignore-scripts", "--no-audit", "--no-fund"]
        subprocess.run([npm, "ci", "--prefix", "tests/browser", *options], cwd=ROOT, check=True)
    with ThreadPoolExecutor(max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
        outcomes = list(pool.map(_run, parallel))
    outcomes += [_run(check) for check in alone]
    failed, missing = outcomes.count("failed"), outcomes.count("missing")
    print(
        _t(
            f"\n{outcomes.count('ok')} passed, {failed} failed, {missing} not run here.",
            f"\n{outcomes.count('ok')} superate, {failed} fallite, {missing} non eseguite qui.",
        )
    )
    return 1 if failed else 5 if missing else 0


def reset(everything: bool) -> int:
    """Delete the data, or with ``everything`` the installed programs too."""
    ports = json.loads(PORTS.read_text(encoding="utf-8")) if PORTS.is_file() else []
    if not all(_free(port) for port in ports):
        print(
            _t(
                "The environment is running: stop it first with Ctrl-C.",
                "L'ambiente è in funzione: prima fermalo con Ctrl-C.",
            )
        )
        return 2
    for path in (HOME,) if everything else (DATA, KEY_FILE, CERTIFICATE, PRIVATE_KEY):
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    print(_t("Local environment deleted.", "Ambiente locale cancellato."))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    starting = commands.add_parser("start", help="prepare the environment and serve it")
    starting.add_argument("--web-port", type=int, default=8600)
    starting.add_argument("--api-port", type=int, default=8443)
    starting.add_argument("--check", action="store_true", help="stop as soon as it answers")
    testing = commands.add_parser("test", help="run every automatic suite")
    testing.add_argument(
        "--all", action="store_true", help="also coverage, mutation, performance and containers"
    )
    testing.add_argument("only", nargs="*", help="run only the checks whose name contains this")
    resetting = commands.add_parser("reset", help="delete the synthetic data")
    resetting.add_argument("--all", action="store_true", help="also the virtual environment")
    commands.add_parser("seed")
    options = parser.parse_args()
    if options.command == "start":
        return start(options.web_port, options.api_port, check=options.check)
    if options.command == "test":
        return test(options.all, options.only)
    if options.command == "reset":
        return reset(options.all)
    _seed()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
