"""The doctor: a clean host, a healthy host, and every way an engine can be wrong."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.exit_codes import ExitCode
from olympus.engines import cli as engines_cli
from olympus.engines.doctor import (
    EngineDoctorReport,
    EngineState,
    EngineStatus,
    Environment,
    HostFacts,
    Level,
    _installed_cli_version,
    adapter_for,
    check_all,
    inspect_engine,
    verdict,
)
from olympus.engines.loader import ENGINES_ROOT, load_all, load_all_data, parse_manifest
from olympus.themis.base import version_line

pytestmark = pytest.mark.unit

NUCLEI_BANNER = "[INF] Nuclei Engine Version: v3.11.1"
VERSIONS = {
    "nmap": "Nmap version 7.992 ( https://nmap.org )",
    "nuclei": f"{NUCLEI_BANNER}\n[INF] Nuclei Config Directory: /x",
    "httpx": "  __ __\n[INF] Current Version: v1.13.1",
    "xsstrike": "XSStrike v3.1.5",
}
MANDATORY = ("nmap", "nuclei", "httpx")
API_ENGINES = {"zap", "openvas", "nessus", "burp", "acunetix"}


def _commit(name: str) -> str:
    return str(load_all()[name].engine.source.commit)


def _env(
    present: dict[str, str] | None = None,
    heads: dict[str, str] | None = None,
    environ: dict[str, str] | None = None,
    exits: dict[str, int] | None = None,
) -> Environment:
    present, heads, exits = present or {}, heads or {}, exits or {}

    def which(binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in present else None

    def probe(argv: list[str]) -> tuple[int, str]:
        return exits.get(argv[0], 0), present.get(argv[0], "")

    return Environment(
        which=which, probe=probe, git_head=lambda path: heads.get(path), environ=environ or {}
    )


def _healthy() -> Environment:
    templates = load_all_data()["nuclei-templates"].data.source
    heads = {"/opt/nmap": _commit("nmap"), str(templates.checkout_path): str(templates.commit)}
    return _env(present={name: VERSIONS[name] for name in MANDATORY}, heads=heads)


def _status(name: str, env: Environment) -> EngineStatus:
    return inspect_engine(name, load_all()[name], env)


# --- a clean machine -------------------------------------------------------- #
def test_a_clean_machine_lists_every_mandatory_engine_with_its_exact_install_command() -> None:
    statuses = check_all(_env())
    result = verdict(statuses)
    assert result.exit_code is ExitCode.ENGINE_MISSING
    assert set(result.blocking) == set(MANDATORY)
    by_name = {status.name: status for status in statuses}
    assert by_name["nuclei"].install_command == (
        "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1"
    )
    nmap_install = str(by_name["nmap"].install_command)
    assert "git -C /opt/nmap fetch --depth 1 https://github.com/nmap/nmap " in nmap_install
    assert all(by_name[name].state is EngineState.MISSING for name in result.blocking)
    assert "sqlmap" in result.optional_missing and "sqlmap" not in result.blocking


def test_api_engines_are_reported_as_products_and_never_block() -> None:
    statuses = check_all(_env(environ={"THEMIS_ZAP_URL": "http://z"}))
    by_name = {status.name: status for status in statuses}
    assert by_name["zap"].state is EngineState.REQUIRES_PRODUCT
    assert by_name["zap"].configured is False  # the API key variable is unset
    assert "THEMIS_ZAP_API_KEY" in by_name["zap"].detail
    assert by_name["burp"].install_command is None
    assert not API_ENGINES & set(verdict(statuses, strict=True).blocking)


def test_secret_values_are_never_read_into_the_report() -> None:
    environ = {"THEMIS_ZAP_URL": "http://z", "THEMIS_ZAP_API_KEY": "sup3r-s3cret-value"}
    (status,) = check_all(_env(environ=environ), ("zap",))
    assert status.configured is True
    assert "sup3r-s3cret-value" not in json.dumps(status.to_dict())


# --- a healthy machine ------------------------------------------------------ #
def test_a_healthy_machine_passes_with_the_real_version_and_template_commit() -> None:
    statuses = check_all(_healthy(), MANDATORY)
    assert [status.state for status in statuses] == [EngineState.PRESENT] * 3
    nuclei = next(status for status in statuses if status.name == "nuclei")
    assert nuclei.version_check == "match"
    assert nuclei.detected_version == NUCLEI_BANNER
    assert nuclei.data[0].ok
    assert verdict(statuses).exit_code is ExitCode.OK


def test_distribution_owns_symlinked_cli_in_a_separate_venv(tmp_path: Path) -> None:
    prefix = tmp_path / "venv"
    binary = prefix / "bin/arjun"
    binary.parent.mkdir(parents=True)
    binary.touch()
    (prefix / "pyvenv.cfg").touch()
    link = tmp_path / "arjun"
    link.symlink_to(binary)
    info = prefix / "lib/python3.11/site-packages/arjun-2.2.7.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: arjun\nVersion: 2.2.7\n")
    record = info / "RECORD"
    record.write_text("../../../bin/arjun,,\n")
    assert _installed_cli_version("arjun", str(link)) == "2.2.7"
    record.write_text("../../../bin/other,,\n")
    assert _installed_cli_version("arjun", str(link)) is None


@pytest.mark.parametrize("installed", ["2.2.7", "2.2.6", None])
def test_help_only_pip_probe_uses_installed_package_version(installed: str | None) -> None:
    def version(package: str, executable: str) -> str | None:
        assert (package, executable) == ("arjun", "/usr/bin/arjun")
        return installed

    env = replace(_env({"arjun": "Default is 127.0.0.1:8080."}), installed_cli_version=version)
    status = _status("arjun", env)
    assert status.detected_version == installed
    assert status.ok == (installed == "2.2.7")
    assert verdict([status], strict=True).blocking == (() if status.ok else ("arjun",))


# --- runtime prerequisite commands (TOOLS-4.2) ------------------------------ #
def _testssl_env(*, hexdump: bool, ps: bool = True) -> Environment:
    # testssl is present and pinned; only the auxiliary command varies.
    present = {"testssl.sh": "testssl 3.2.4 from https://testssl.sh/", "bash": ""}
    if ps:
        present["ps"] = "procps"
    if hexdump:
        present["hexdump"] = "hexdump from util-linux"
    return _env(present=present, heads={"/opt/testssl": _commit("testssl")})


def test_a_present_engine_missing_a_runtime_prerequisite_is_not_ready() -> None:
    # testssl.sh shells out to hexdump; without it the engine is present but
    # unusable, which must never read as ready (TOOLS-4.2, fail-closed).
    status = _status("testssl", _testssl_env(hexdump=False))
    assert status.state is EngineState.PREREQUISITE_MISSING
    assert not status.ok
    assert "hexdump" in status.detail
    if status.in_scanner_image:
        # not ok -> blocking under --strict for an engine the image ships
        assert "testssl" in verdict([status], strict=True).blocking


def test_strict_doctor_rejects_missing_ps() -> None:
    status = _status("testssl", _testssl_env(hexdump=True, ps=False))
    assert status.state is EngineState.PREREQUISITE_MISSING
    assert "ps" in status.detail
    assert verdict([status], strict=True).exit_code is ExitCode.ENGINE_MISSING


def test_a_present_engine_with_its_prerequisites_is_ready() -> None:
    status = _status("testssl", _testssl_env(hexdump=True))
    assert status.state is EngineState.PRESENT
    assert status.ok


# --- every way an engine can be wrong --------------------------------------- #
def test_a_different_version_than_the_pin_is_a_mismatch() -> None:
    status = _status("nuclei", _env(present={"nuclei": "[INF] Nuclei Engine Version: v3.9.0"}))
    assert status.state is EngineState.VERSION_MISMATCH and status.version_check == "mismatch"
    assert status.install_command is not None and "v3.11.1" in status.install_command


def test_the_python_httpx_is_not_the_projectdiscovery_probe() -> None:
    wrong = _status("httpx", _env(present={"httpx": "httpx, version 0.28.1"}))
    assert wrong.state is EngineState.WRONG_TOOL
    usage = _env(present={"httpx": "Usage: httpx [OPTIONS] URL"}, exits={"httpx": 2})
    assert _status("httpx", usage).state is EngineState.UNUSABLE


def test_a_probe_that_fails_is_unusable_not_present() -> None:
    status = _status("nmap", _env(present={"nmap": "boom"}, exits={"nmap": 127}))
    assert status.state is EngineState.UNUSABLE and "exited 127" in status.detail


def test_a_git_engine_is_judged_by_its_commit_not_by_the_string_it_prints() -> None:
    printed = {"xsstrike": VERSIONS["xsstrike"]}
    good = _status("xsstrike", _env(present=printed, heads={"/opt/xsstrike": _commit("xsstrike")}))
    assert good.state is EngineState.PRESENT and good.version_check == "reported"  # prints 3.1.5
    stale = _status("xsstrike", _env(present=printed, heads={"/opt/xsstrike": "0" * 40}))
    assert stale.state is EngineState.COMMIT_MISMATCH
    gone = _status("xsstrike", _env(present=printed))
    assert gone.state is EngineState.COMMIT_MISMATCH and "None" in gone.detail


def test_wrong_template_commit_is_a_data_problem_with_the_pinned_install_command() -> None:
    env = _env(present={"nuclei": VERSIONS["nuclei"]}, heads={"/opt/nuclei-templates": "1" * 40})
    status = _status("nuclei", env)
    assert status.state is EngineState.DATA_PROBLEM
    assert "79fb682760ab3d5b0e22afbb44709353cbebf023" in str(status.install_command)


def test_strict_extends_the_requirement_to_every_engine_the_image_ships() -> None:
    statuses = check_all(_healthy())
    assert verdict(statuses).exit_code is ExitCode.OK
    strict = verdict(statuses, strict=True)
    assert strict.exit_code is ExitCode.ENGINE_MISSING and "sqlmap" in strict.blocking
    assert "nosqlmap" not in strict.blocking  # not shipped in the image


def test_an_unknown_engine_is_refused() -> None:
    with pytest.raises(KeyError):
        check_all(_env(), ("nope",))


def test_an_adapter_entrypoint_outside_olympus_is_never_imported() -> None:
    source = (ENGINES_ROOT / "nuclei" / "engine.toml").read_text(encoding="utf-8")
    hostile = parse_manifest(
        source.replace("olympus.themis.adapters.nuclei:NucleiAdapter", "os:system")
    )
    assert adapter_for(load_all()["nuclei"]) is not None
    with pytest.raises(ValueError, match="outside olympus"):
        adapter_for(hostile)


# --- the command ------------------------------------------------------------ #
@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def test_cli_doctor_exits_8_on_a_clean_machine_and_prints_the_install_commands(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engines_cli, "system_environment", lambda: _env())
    result = runner.invoke(app, ["engines", "doctor"])
    assert result.exit_code == ExitCode.ENGINE_MISSING
    nuclei_install = "install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1"
    assert nuclei_install in result.output
    assert "REQUIRED: nmap" in result.output


def test_cli_doctor_exits_0_when_the_mandatory_engines_are_present(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engines_cli, "system_environment", _healthy)
    result = runner.invoke(app, ["engines", "doctor", "--format", "json"])
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["blocking"] == [] and document["exit_code"] == 0
    assert {e["name"]: e["state"] for e in document["engines"]}["nuclei"] == "present"


def test_cli_doctor_json_output_is_a_versioned_contract(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The machine-readable report is a versioned, CI/CD-consumable contract
    # (olympus.engine-doctor), not an ad-hoc dict (TOOLS-4.2).
    monkeypatch.setattr(engines_cli, "system_environment", _healthy)
    result = runner.invoke(app, ["engines", "doctor", "--format", "json"])
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["schema_name"] == "olympus.engine-doctor"
    assert document["schema_version"] == "2.0.0"
    # the published JSON validates straight back into the versioned model
    report = EngineDoctorReport.model_validate(document)
    assert report.exit_code == 0
    assert {engine.name for engine in report.engines} >= set(MANDATORY)


def test_engine_doctor_is_a_published_output_contract() -> None:
    from olympus.schema_catalog import catalog_files

    catalog = json.loads(catalog_files()[Path("catalog.json")])
    entry = next(c for c in catalog["contracts"] if c["name"] == "olympus.engine-doctor")
    assert entry["direction"] == "output"
    assert entry["schema_version"] == "2.0.0"


def test_cli_doctor_strict_single_engine_and_usage(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engines_cli, "system_environment", _healthy)
    strict = runner.invoke(app, ["engines", "doctor", "--strict"])
    assert strict.exit_code == ExitCode.ENGINE_MISSING
    assert runner.invoke(app, ["engines", "doctor", "--engine", "nuclei"]).exit_code == 0
    bogus = runner.invoke(app, ["engines", "doctor", "--engine", "bogus"])
    assert bogus.exit_code == ExitCode.USAGE


def test_cli_list_shows_all_29_engines_in_both_formats(runner: CliRunner) -> None:
    document = json.loads(runner.invoke(app, ["engines", "list", "--format", "json"]).stdout)
    assert document["schema_name"] == "olympus.engine-list"
    assert document["schema_version"] == "1.0.0"
    rows = document["engines"]
    assert len(rows) == 29
    assert {row["engine"] for row in rows if row["mandatory"]} == set(MANDATORY)
    table = runner.invoke(app, ["engines", "list"])
    assert table.exit_code == 0 and "29 engines" in table.output


def test_engine_list_is_a_published_output_contract() -> None:
    from olympus.schema_catalog import catalog_files

    catalog = json.loads(catalog_files()[Path("catalog.json")])
    entry = next(c for c in catalog["contracts"] if c["name"] == "olympus.engine-list")
    assert entry["direction"] == "output"
    assert entry["schema_version"] == "1.0.0"


def test_the_default_environment_uses_the_sandboxed_runner_and_a_safe_git_directory() -> None:
    environment = engines_cli.system_environment()
    assert environment.which("definitely-not-an-installed-engine") is None
    code, _text = environment.probe(["definitely-not-an-installed-engine"])
    assert code != 0
    assert environment.git_head(str(Path("/nonexistent-checkout-dir"))) is None


def test_a_sandbox_memory_limit_below_the_engine_need_is_noted_not_hidden() -> None:

    low = replace(_healthy(), sandbox_memory_bytes=2 * 1024**3)
    (status,) = check_all(low, ("nuclei",))
    assert status.state is EngineState.PRESENT  # works with a small template set
    assert len(status.notes) == 1 and "needs 4 GiB" in status.notes[0]
    assert "THEMIS_SANDBOX_MEMORY_BYTES" in status.notes[0]
    enough = replace(_healthy(), sandbox_memory_bytes=4 * 1024**3)
    assert check_all(enough, ("nuclei",))[0].notes == ()
    assert check_all(low, ("nmap",))[0].notes == ()  # no declared need, nothing to say


@pytest.mark.parametrize("limit, expected", [(2, 8), (4, 0)])
def test_strict_cli_enforces_full_dataset_memory(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, limit: int, expected: int
) -> None:
    env = replace(_healthy(), sandbox_memory_bytes=limit * 1024**3)
    monkeypatch.setattr(engines_cli, "system_environment", lambda: env)
    result = runner.invoke(
        app, ["engines", "doctor", "--strict", "--engine", "nuclei", "--format", "json"]
    )
    assert result.exit_code == expected
    report = EngineDoctorReport.model_validate_json(result.stdout)
    assert report.exit_code == expected
    assert report.blocking == (["nuclei"] if expected else [])
    if expected:
        assert "needs 4 GiB" in report.engines[0].detail


# --- three levels, and the host itself -------------------------------------- #
def _nikto_env(*, module: bool, starts: bool = True) -> Environment:
    def probe(argv: list[str]) -> tuple[int, str]:
        if argv[0] == "perl":
            return (0 if module else 2), ""
        return (0, "Nikto 2.6.1") if starts else (1, "ERROR: Required module not found")

    return Environment(
        which=lambda binary: f"/usr/bin/{binary}",
        probe=probe,
        git_head=lambda path: _commit("nikto") if path == "/opt/nikto" else None,
        environ={},
    )


def test_a_missing_perl_module_is_named() -> None:
    assert _status("nikto", _nikto_env(module=True)).ok
    present = _status("nikto", _nikto_env(module=False))
    assert present.state is EngineState.PREREQUISITE_MISSING
    assert "Perl module XML::Writer" in present.detail
    broken = _status("nikto", _nikto_env(module=False, starts=False))
    assert broken.state is EngineState.UNUSABLE and "XML::Writer" in broken.detail
    assert broken.startup is Level.FAILED


def test_each_level_is_reported_on_its_own() -> None:
    nmap = _status("nmap", _healthy())
    assert (nmap.presence, nmap.startup, nmap.authorized_scan) == (Level.PASSED,) * 3
    assert nmap.scan_document == "docs/verify/2026-11-22-nmap-l3-engagement.md"
    # The proof is about the version, not about this machine.
    absent = _status("nmap", _env())
    assert absent.presence is Level.FAILED and absent.startup is Level.NOT_CHECKED
    assert absent.authorized_scan is Level.PASSED
    # Installed and running never counts as a real scan.
    xsstrike = _env(
        present={"xsstrike": VERSIONS["xsstrike"]}, heads={"/opt/xsstrike": _commit("xsstrike")}
    )
    status = _status("xsstrike", xsstrike)
    assert status.ok and status.authorized_scan is Level.NOT_PROVEN


def test_a_real_scan_by_an_older_version_is_outdated() -> None:
    source = (ENGINES_ROOT / "nmap" / "engine.toml").read_text(encoding="utf-8")
    older = parse_manifest(
        source.replace('version = "v7.992"\ndocument', 'version = "v7.95"\ndocument')
    )
    status = inspect_engine("nmap", older, _healthy())
    assert status.ok and status.authorized_scan is Level.OUTDATED


def test_every_declared_scan_has_signed_evidence_of_that_version() -> None:
    from olympus.engines.evidence import verify_signed

    root = Path(__file__).resolve().parents[2]
    declared = {n: m.engine.authorized_scan for n, m in load_all().items()}
    proven = {name: proof for name, proof in declared.items() if proof is not None}
    assert "nmap" in proven
    for name, proof in proven.items():
        document = root / proof.document
        assert document.is_file(), name
        folder = document.with_suffix("")
        (evidence_file,) = folder.glob(f"{name}-*evidence.json")
        evidence = verify_signed(
            evidence_file, public_pem=(folder / "evidence_pub.pem").read_text(encoding="utf-8")
        )
        assert evidence.engine.name == name and evidence.outcome.state == "live", name
        assert evidence.engine.pinned_version == proof.version, name


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        (HostFacts(system="Windows"), "WSL2"),
        (HostFacts(scratch_writable=False), "TMPDIR"),
        (HostFacts(scratch_free_bytes=1024), "full"),
    ],
)
def test_a_host_where_nothing_can_run_blocks(
    host: HostFacts, reason: str, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    environment = replace(_healthy(), host=host)
    monkeypatch.setattr(engines_cli, "system_environment", lambda: environment)
    result = runner.invoke(app, ["engines", "doctor", "--engine", "nmap"])
    assert result.exit_code == ExitCode.ENGINE_MISSING
    assert reason in result.output
    assert HostFacts().problems() == ()


def test_the_real_host_can_be_described() -> None:
    facts = HostFacts.from_system()
    assert facts.system and facts.machine and facts.scratch_writable


def test_the_version_is_read_past_logos_and_warnings() -> None:
    # Real output of httpx 1.13.1 and nuclei 3.11.1 in the scanner image.
    httpx = (
        "\n    __    __  __       _  __\n   / /_  / /_/ /_____ | |/ /\n\n"
        "\t\tprojectdiscovery.io\n\n[\x1b[34mINF\x1b[0m] Current Version: v1.13.1\n"
    )
    assert version_line(httpx) == "[INF] Current Version: v1.13.1"
    nuclei = (
        "WARNING: sonic/ast only supports (go1.17~1.26 and amd64 CPU), fallback to encoding/json\n"
        "[\x1b[34mINF\x1b[0m] Nuclei Engine Version: v3.11.1\n[INF] PDCP Directory: .pdcp\n"
    )
    assert version_line(nuclei) == "[INF] Nuclei Engine Version: v3.11.1"
    assert version_line("Nmap version 7.992 ( https://nmap.org )") == (
        "Nmap version 7.992 ( https://nmap.org )"
    )
    assert version_line("1.10.12#stable") == "1.10.12#stable"
    assert version_line("no number here") == "no number here"
    assert version_line("") == ""
