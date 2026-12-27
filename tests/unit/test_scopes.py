"""Scope files: creation, checking and exclusions that cannot be ignored (CLI-2, SEC-10)."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.argus.scope import ScopeError as ArgusScopeError
from olympus.argus.scope import load_scope as load_argus_scope
from olympus.artemis.scope import OutOfScopeError as ArtemisOutOfScope
from olympus.artemis.scope import enforce_address_scope
from olympus.artemis.scope import enforce_scope as enforce_artemis
from olympus.cli import app
from olympus.core.exit_codes import ExitCode
from olympus.core.scope_fields import check_scope_fields
from olympus.helios.scope import OutOfScopeError, enforce_scope
from olympus.helios.scope import ScopeError as HeliosScopeError
from olympus.scopes.documents import KINDS, ScopeDocumentError, build, example_command, validate

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()


def _write(path: Path, **document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


# -- Exclusions always win (SEC-10) ----------------------------------------- #


def test_helios_refuses_an_excluded_address_inside_an_allowed_network(tmp_path: Path) -> None:
    scope = _write(
        tmp_path / "s.json",
        allowed_networks=["192.0.2.0/24"],
        excluded_networks=["192.0.2.10/32"],
    )
    log = tmp_path / "audit.log"
    assert str(enforce_scope("192.0.2.11", scope, log)) == "192.0.2.11"
    with pytest.raises(OutOfScopeError):
        enforce_scope("192.0.2.10", scope, log)
    assert "address_excluded" in log.read_text(encoding="utf-8")


def test_artemis_refuses_a_site_that_resolves_to_an_excluded_address(tmp_path: Path) -> None:
    scope = _write(
        tmp_path / "s.json",
        allowed_origins=["https://app.example.com"],
        allowed_ip_networks=["192.0.2.0/24"],
        excluded_networks=["192.0.2.10/32"],
    )
    log = tmp_path / "audit.log"
    url = enforce_artemis("https://app.example.com/", scope, log)
    assert enforce_address_scope(url, ["192.0.2.11"], scope, log) == ("192.0.2.11",)
    with pytest.raises(ArtemisOutOfScope):
        enforce_address_scope(url, ["192.0.2.11", "192.0.2.10"], scope, log)


@pytest.mark.parametrize(
    "field", ["exclude_domains", "excluded_domain", "exluded_domains", "deny_domains"]
)
def test_a_misspelled_exclusion_is_refused_not_ignored(tmp_path: Path, field: str) -> None:
    document = {"engagement": "e", "allowed_domains": ["example.com"], field: ["x.example.com"]}
    with pytest.raises(ArgusScopeError, match=f"unknown field '{field}' would be ignored"):
        load_argus_scope(_write(tmp_path / "s.json", **document))


def test_an_exclusion_written_as_text_is_refused(tmp_path: Path) -> None:
    # A string iterates as single characters, which excluded nothing at all.
    scope = _write(
        tmp_path / "s.json",
        engagement="e",
        allowed_domains=["example.com"],
        excluded_domains="x.example.com",
    )
    with pytest.raises(ArgusScopeError, match="'excluded_domains' must be a list"):
        load_argus_scope(scope)


def test_shared_files_and_descriptive_fields_still_load(tmp_path: Path) -> None:
    scope = _write(
        tmp_path / "s.json",
        engagement="e",
        notes="approved by the client",
        allowed_domains=["example.com"],
        allowed_networks=["192.0.2.0/24"],
        allowed_ports=[443],
    )
    assert load_argus_scope(scope).covers("www.example.com")
    assert enforce_scope("192.0.2.1", scope, tmp_path / "log").permits(443)
    check_scope_fields({"client": "x", "engagement": "y"})


@pytest.mark.parametrize("document", ["[]", "{", "{}", '{"allowed_networks": [1.5]}'])
def test_helios_reports_a_broken_file_as_a_scope_error(tmp_path: Path, document: str) -> None:
    path = tmp_path / "s.json"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(HeliosScopeError):
        enforce_scope("192.0.2.1", path, tmp_path / "log")


# -- Creating and checking files (CLI-2) ------------------------------------ #


@pytest.mark.parametrize("kind", KINDS.values(), ids=lambda kind: kind.name)
def test_the_suggested_command_creates_a_file_its_module_accepts(
    kind, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    created = runner.invoke(app, shlex.split(example_command(kind))[1:])
    assert created.exit_code == 0, created.output
    validate(Path("scope.json"), kind)
    checked = runner.invoke(app, ["scope", "validate", "scope.json", "--format", "json"])
    assert kind.name in json.loads(checked.stdout)["modules"]


@pytest.mark.parametrize(
    "path", sorted((ROOT / "examples/input").glob("*-scope.json")), ids=lambda path: path.name
)
def test_shipped_examples_are_valid(path: Path) -> None:
    name = path.name.removesuffix("-scope.json").replace("artemis-metabase", "artemis")
    validate(path, KINDS[name])


def test_init_writes_exclusions_and_ports(tmp_path: Path) -> None:
    out = tmp_path / "helios.json"
    arguments = "scope init helios -a 192.0.2.0/24 -x 192.0.2.10 --port 443 --port 80 -e acme -o"
    assert runner.invoke(app, [*arguments.split(), str(out)]).exit_code == 0
    assert json.loads(out.read_text(encoding="utf-8")) == {
        "engagement": "acme",
        "allowed_networks": ["192.0.2.0/24"],
        "excluded_networks": ["192.0.2.10/32"],
        "allowed_ports": [80, 443],
    }


def test_themis_name_is_exact_unless_a_wildcard_is_written() -> None:
    values = ["app.example.com", "*.example.org", "192.0.2.7", "192.0.2.0/24"]
    document = json.loads(build(KINDS["themis"], engagement="", allow=values))
    assert document["allowed_hosts"] == ["app.example.com", "192.0.2.7"]
    assert document["allowed_domains"] == ["example.org"]
    assert document["allowed_cidrs"] == ["192.0.2.0/24"]


@pytest.mark.parametrize(
    ("module", "options", "message"),
    [
        ("argus", [], "nothing is authorized yet"),
        ("argus", ["--allow", "https://example.com"], "is not a domain name"),
        ("argus", ["--allow", "192.0.2.1"], "is not a domain name"),
        ("helios", ["--allow", "example.com"], "is not an IP address or network"),
        ("helios", ["--allow", "0.0.0.0/0"], "whole Internet"),
        ("themis", ["--allow", "::/0"], "whole Internet"),
        ("themis", ["--allow", "a.example", "--exclude", "b.example"], "has no exclusions"),
        ("artemis", ["--allow", "https://a.example"], "allowed_ip_networks missing"),
        ("argus", ["--allow", "a.example", "--port", "80"], "only to a helios scope"),
        ("nmap", ["--allow", "a.example"], "unknown module 'nmap'"),
    ],
)
def test_init_explains_the_mistake_and_writes_nothing(
    tmp_path: Path, module: str, options: list[str], message: str
) -> None:
    out = tmp_path / "scope.json"
    result = runner.invoke(app, ["scope", "init", module, *options, "--output", str(out)])
    assert result.exit_code == ExitCode.USAGE
    assert message in result.output
    assert not out.exists()


def test_init_does_not_replace_a_file_without_force(tmp_path: Path) -> None:
    out = tmp_path / "scope.json"
    out.write_text("mine", encoding="utf-8")
    command = ["scope", "init", "argus", "--allow", "example.com", "--output", str(out)]
    assert runner.invoke(app, command).exit_code == ExitCode.USAGE
    assert out.read_text(encoding="utf-8") == "mine"
    assert runner.invoke(app, [*command, "--force"]).exit_code == 0
    validate(out, KINDS["argus"])


def test_validate_names_the_missing_field_and_shows_an_example(tmp_path: Path) -> None:
    scope = _write(tmp_path / "s.json", engagement="e", allowed_domains=["example.com"])
    result = runner.invoke(app, ["scope", "validate", str(scope), "--for", "helios"])
    assert result.exit_code == ExitCode.USAGE
    assert "needs 'allowed_networks'" in result.output
    assert "olympus scope init helios" in result.output
    accepted = runner.invoke(app, ["scope", "validate", str(scope)])
    assert accepted.exit_code == 0
    assert "argus:" in accepted.output


@pytest.mark.parametrize("content", [None, "{", "[]", '{"engagement": "e"}'])
def test_validate_refuses_an_unusable_file(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "s.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    assert runner.invoke(app, ["scope", "validate", str(path)]).exit_code == ExitCode.USAGE


@pytest.mark.parametrize("content", [None, "{", "[]", '{"engagement": "e", "allowed_domains": []}'])
def test_themis_reports_a_bad_scope_as_a_usage_error(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "s.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    command = ["themis", "run", "nmap", "--target", "example.com", "--simulate", "--scope"]
    result = runner.invoke(app, [*command, str(path)])
    assert result.exit_code == ExitCode.USAGE
    assert "olympus scope init themis" in result.output
    assert "extra_forbidden" not in result.output
    assert "{'type'" not in result.output


def test_build_rejects_control_characters() -> None:
    with pytest.raises(ScopeDocumentError):
        build(KINDS["argus"], engagement="e", allow=["a.example\nb.example"])


# -- The READMEs' first commands ------------------------------------------- #


@pytest.mark.parametrize("readme", ["README.md", "README.it.md"])
def test_readme_scope_commands_work_in_an_empty_folder(
    readme: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = (ROOT / readme).read_text(encoding="utf-8")
    commands = re.findall(
        r"^(?:> ?)?olympus (scope (?:init|validate) .*|themis run .* --simulate)$",
        text,
        re.MULTILINE,
    )
    assert len(commands) >= 4
    monkeypatch.chdir(tmp_path)
    for command in commands:
        result = runner.invoke(app, shlex.split(command, comments=True))
        assert result.exit_code == 0, f"{command}: {result.output}"
