"""The real local-LLM runtime provider, exercised against a real local process.

The provider under test runs a local inference binary as a fixed-argv,
resource-capped subprocess. These tests do not mock the subprocess: they point
the provider at a **real** executable stand-in on disk that honours the same CLI
contract a llama.cpp-style runtime does (``-m MODEL -n N -p PROMPT`` on stdout),
so the exec path, argument vector, output capture, fail-closed behaviour and
router integration are all driven by a genuine OS process. A production runtime
differs only in the weights behind the binary.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from olympus.ai.local_runtime import LocalRuntimeError, LocalSubprocessProvider
from olympus.ai.router import default_router

pytestmark = [pytest.mark.unit, pytest.mark.posix_only]

ON = {"OLYMPUS_AI_ENABLED": "1"}

# A real model-CLI stand-in: it parses -m/-n/-p like a llama.cpp binary and emits
# a deterministic completion on stdout. It is a genuine executable, not a mock.
_STUB = """#!/usr/bin/env python3
import sys
args = sys.argv[1:]
prompt, n = "", 16
while args:
    flag = args.pop(0)
    if flag == "-p":
        prompt = args.pop(0)
    elif flag == "-n":
        n = int(args.pop(0))
    elif flag == "-m":
        args.pop(0)
    # unknown flags (e.g. --simple-io) are ignored, like a real CLI's extras
words = prompt.split()[:n]
sys.stdout.write("stub-llm reply: " + " ".join(words) + "\\n")
"""

_FAILING_STUB = """#!/usr/bin/env python3
import sys
sys.stderr.write("boom\\n")
sys.exit(3)
"""


def _executable(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _provider(tmp_path: Path, body: str = _STUB, **changes: object) -> LocalSubprocessProvider:
    binary = _executable(tmp_path / "model-cli", body)
    model = tmp_path / "weights.gguf"
    model.write_bytes(b"synthetic weights")
    values: dict[str, object] = {"binary": binary, "model_path": model}
    values.update(changes)
    return LocalSubprocessProvider(**values)  # type: ignore[arg-type]


def test_available_requires_binary_and_weights(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    assert provider.available()
    # Weights missing -> unavailable (fail-closed).
    provider.model_path.unlink()
    assert not provider.available()


def test_generate_runs_the_real_process_and_returns_its_output(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    response = provider.generate("scan the target host now", max_tokens=8)
    assert response.provider == "local-llm"
    assert response.text.startswith("stub-llm reply:")
    assert "scan the target host now" in response.text
    assert response.tokens_used > 0
    assert provider.served == 1


def test_max_tokens_is_bounded_and_passed_through(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    # The stub truncates the prompt to -n words; a 2-token cap proves the flag arrives.
    response = provider.generate("alpha beta gamma delta", max_tokens=2)
    assert response.text == "stub-llm reply: alpha beta"


def test_nonzero_exit_fails_closed(tmp_path: Path) -> None:
    provider = _provider(tmp_path, body=_FAILING_STUB)
    with pytest.raises(LocalRuntimeError):
        provider.generate("anything", max_tokens=8)


def test_missing_binary_is_unavailable_not_a_crash(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    provider.binary.unlink()
    assert not provider.available()
    with pytest.raises(LocalRuntimeError):
        provider.generate("x", max_tokens=4)


def test_router_prefers_the_real_runtime_over_the_deterministic_fallback(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    router = default_router(env=ON, extra_providers=[provider])
    response = router.generate("enumerate the web surface", max_tokens=8)
    assert response.provider == "local-llm"  # not "deterministic-local"
    assert provider.served == 1


def test_router_falls_back_to_deterministic_when_runtime_unavailable(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    provider.binary.unlink()  # runtime no longer available
    router = default_router(env=ON, extra_providers=[provider])
    response = router.generate("enumerate the web surface", max_tokens=8)
    assert response.provider == "deterministic-local"


def test_fixed_argv_is_not_a_shell_so_prompt_metacharacters_are_inert(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    # Shell metacharacters in the prompt are just text in a single argv element.
    marker = tmp_path / "pwned"
    response = provider.generate(f"; touch {marker}; echo", max_tokens=16)
    assert not marker.exists()  # nothing was executed by a shell
    assert "stub-llm reply:" in response.text


def test_argv_is_a_fixed_vector_in_the_expected_order(tmp_path: Path) -> None:
    provider = _provider(tmp_path)
    argv = provider._argv("the prompt", 32)
    assert argv[0] == str(provider.binary)
    assert argv[1:5] == ["-m", str(provider.model_path), "-n", "32"]
    assert argv[-2:] == ["-p", "the prompt"]
    assert "--simple-io" in argv
    assert not any(ch in "".join(argv) for ch in ("|", "&&", ">"))
