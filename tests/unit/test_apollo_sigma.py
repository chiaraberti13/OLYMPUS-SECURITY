"""Faithful-subset Sigma rule import into Apollo (§3.3).

No YAML dependency is added: a small strict indentation parser reads the subset.
These tests confirm a valid rule converts, that everything outside the
exact-match subset is refused with a reason, and the CLI writes an Apollo rule.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.apollo.rules import DetectionRule, load_rule
from olympus.apollo.sigma import SigmaImportError, parse_sigma_yaml, sigma_to_rule
from olympus.cli import app

runner = CliRunner()

_VALID = """title: Suspicious PowerShell
id: 1234abcd-0000-1111-2222-333344445555
status: experimental
level: high
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image: powershell.exe
        User: SYSTEM
    condition: selection
tags:
    - attack.t1059.001
    - attack.execution
"""


def test_valid_sigma_converts_to_an_apollo_rule() -> None:
    rule = sigma_to_rule(_VALID)
    assert isinstance(rule, DetectionRule)
    assert rule.event_type == "windows.process_creation"
    assert rule.severity.value == "high"
    assert rule.conditions == {"Image": "powershell.exe", "User": "SYSTEM"}
    assert rule.mitre_attack == ["T1059.001"]
    assert rule.rule_id.startswith("APL-SIGMA-")


def test_parser_rejects_tabs_and_flow_collections() -> None:
    with pytest.raises(SigmaImportError, match="tabs"):
        parse_sigma_yaml("title:\tx\n")
    with pytest.raises(SigmaImportError, match="unsupported YAML construct"):
        parse_sigma_yaml("detection: {selection: x}\n")


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        CommandLine|contains: whoami\n    condition: selection\n",
            "field modifier not supported",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image:\n            - a.exe\n            - b.exe\n"
            "    condition: selection\n",
            "value list",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image: a.exe\n    filter:\n        User: s\n"
            "    condition: selection and not filter\n",
            "single named selection",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image: '*.exe'\n    condition: selection\n",
            "wildcard",
        ),
        (
            "title: x\ndetection:\n    selection:\n        Image: a.exe\n"
            "    condition: selection\n",
            "logsource",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image:\n            sub: nested\n"
            "    condition: selection\n",
            "nested map",
        ),
    ],
)
def test_unfaithful_sigma_is_refused_with_a_reason(document: str, expected: str) -> None:
    with pytest.raises(SigmaImportError, match=expected):
        sigma_to_rule(document)


def test_cli_sigma_import_writes_a_loadable_apollo_rule(tmp_path: Path) -> None:
    sigma = tmp_path / "rule.yml"
    sigma.write_text(_VALID, encoding="utf-8")
    output = tmp_path / "apollo-rule.json"

    result = runner.invoke(app, ["apollo", "sigma-import", str(sigma), "--output", str(output)])
    assert result.exit_code == 0, result.output

    import stat

    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    # The written rule loads back through Apollo's own strict loader.
    rule = load_rule(output)
    assert rule.conditions == {"Image": "powershell.exe", "User": "SYSTEM"}

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["schema_name"] == "olympus.apollo-rule"


def test_cli_sigma_import_reports_an_unsupported_rule(tmp_path: Path) -> None:
    sigma = tmp_path / "rule.yml"
    sigma.write_text(
        "title: x\nlogsource:\n    product: windows\ndetection:\n"
        "    selection:\n        CommandLine|contains: whoami\n    condition: selection\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        app, ["apollo", "sigma-import", str(sigma), "--output", str(tmp_path / "out.json")]
    )
    assert result.exit_code == 2
    assert "field modifier not supported" in result.output


# A realistic SigmaHQ-style corpus: a mix of rules that fall inside Apollo's
# faithful exact-match subset and rules that use features outside it. The
# importer must convert the faithful ones (with correct event_type, severity
# and ATT&CK technique extraction) and refuse the rest with a specific reason,
# never silently mistranslating a modifier, list, wildcard or compound condition.
_CORPUS_FAITHFUL: list[tuple[str, str, str, list[str]]] = [
    (
        """title: WMI Process Creation
id: aa
level: medium
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        ParentImage: wmiprvse.exe
    condition: selection
tags:
    - attack.t1047
""",
        "windows.process_creation",
        "medium",
        ["T1047"],
    ),
    (
        """title: Linux Shell From Web Server
id: bb
level: critical
logsource:
    product: linux
    service: auditd
detection:
    sel:
        comm: bash
        parent: nginx
    condition: sel
tags:
    - attack.t1059.004
""",
        "linux.auditd",
        "critical",
        ["T1059.004"],
    ),
]

_CORPUS_REFUSED: list[tuple[str, str]] = [
    (
        """title: Contains modifier
logsource:
    product: windows
detection:
    selection:
        CommandLine|contains: mimikatz
    condition: selection
""",
        "modifier not supported",
    ),
    (
        """title: Value list OR
logsource:
    product: windows
detection:
    selection:
        Image:
            - a.exe
            - b.exe
    condition: selection
""",
        "value list",
    ),
    (
        """title: Wildcard value
logsource:
    product: windows
detection:
    selection:
        Image: C:\\\\Users\\\\*\\\\evil.exe
    condition: selection
""",
        "wildcard",
    ),
    (
        """title: Multi selection AND
logsource:
    product: windows
detection:
    selection1:
        Image: a.exe
    selection2:
        User: SYSTEM
    condition: selection1 and selection2
""",
        "single named selection",
    ),
]


@pytest.mark.parametrize(("document", "event_type", "severity", "techniques"), _CORPUS_FAITHFUL)
def test_corpus_faithful_rules_convert(
    document: str, event_type: str, severity: str, techniques: list[str]
) -> None:
    rule = sigma_to_rule(document)
    assert rule.event_type == event_type
    assert rule.severity.value == severity
    assert rule.mitre_attack == techniques


@pytest.mark.parametrize(("document", "reason"), _CORPUS_REFUSED)
def test_corpus_unsupported_rules_are_refused(document: str, reason: str) -> None:
    with pytest.raises(SigmaImportError, match=reason):
        sigma_to_rule(document)


def test_corpus_attack_coverage_is_the_union_of_faithful_rules() -> None:
    covered: set[str] = set()
    for document, _event_type, _severity, _techniques in _CORPUS_FAITHFUL:
        covered.update(sigma_to_rule(document).mitre_attack)
    assert covered == {"T1047", "T1059.004"}
