"""A real local-LLM runtime provider for the model router (AI-2).

The router (`olympus.ai.router`) defines a :class:`~olympus.ai.router.ModelProvider`
port and ships a :class:`~olympus.ai.router.DeterministicLocalProvider` that is a
reproducible stand-in, *not* a language model. This module is the real local
runtime the port was designed for: a provider that executes a local
``llama.cpp``/Ollama-class inference binary against local weights and returns its
completion. No data leaves the machine — a local model is the privacy-preserving
default of ADR-012.

It carries the project's subprocess security invariants (the same ones Themis's
runner enforces): a **fixed argument vector** (never a shell string assembled
from the prompt), resource limits and a timeout applied in the child before
exec, a bounded amount of captured output, and a minimal environment. The prompt
is passed as a single argv element, so no amount of prompt content can inject an
argument or a shell metacharacter.

It fails closed: :meth:`available` is false unless both the binary and the
weights are present and executable/readable, so the router transparently falls
back to the deterministic provider when no real runtime is installed. A non-zero
exit, a timeout or empty output raises :class:`LocalRuntimeError` rather than
returning a fabricated completion.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from olympus.ai.router import AIRouterError, ModelResponse, _count_tokens

#: Upper bound on tokens requested from the runtime, whatever the caller asks.
MAX_TOKENS_CEILING = 4096
#: Default captured-output cap; a runaway model cannot exhaust memory here.
DEFAULT_MAX_OUTPUT_BYTES = 1_000_000


class LocalRuntimeError(AIRouterError):
    """The local runtime could not produce a completion."""


def _apply_child_limits(cpu_seconds: int, memory_bytes: int, output_bytes: int) -> None:
    """Lower resource limits in the child before exec (POSIX only)."""
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    resource.setrlimit(resource.RLIMIT_FSIZE, (output_bytes, output_bytes))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))


@dataclass
class LocalSubprocessProvider:
    """Run a local llama.cpp/Ollama-class binary as a router provider.

    ``binary`` and ``model_path`` are resolved, existing files. The argv is built
    from the configured flags for a llama.cpp-style CLI; override the flags for
    another runtime that takes a model path, a token count and a prompt. Every
    value in the vector is fixed or a single quoted-by-execv argument — nothing is
    interpolated into a shell.
    """

    binary: Path
    model_path: Path
    name: str = "local-llm"
    local: bool = True
    model_flag: str = "-m"
    tokens_flag: str = "-n"
    prompt_flag: str = "-p"
    extra_args: tuple[str, ...] = ("--no-display-prompt", "--simple-io")
    timeout_seconds: float = 120.0
    cpu_seconds: int = 120
    memory_bytes: int = 4 * 1024 * 1024 * 1024
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    #: Names of the completions served, for inspection in tests and audits.
    served: int = field(default=0, init=False)

    def available(self) -> bool:
        """True only when the binary is executable and the weights are readable."""
        try:
            binary = self.binary
            model = self.model_path
            return (
                binary.is_file()
                and os.access(binary, os.X_OK)
                and model.is_file()
                and os.access(model, os.R_OK)
            )
        except OSError:
            return False

    def _argv(self, prompt: str, max_tokens: int) -> list[str]:
        return [
            str(self.binary),
            self.model_flag,
            str(self.model_path),
            self.tokens_flag,
            str(max_tokens),
            *self.extra_args,
            self.prompt_flag,
            prompt,
        ]

    def generate(self, prompt: str, *, max_tokens: int) -> ModelResponse:
        """Run the runtime once and return its completion, bounded and fail-closed."""
        if not self.available():
            raise LocalRuntimeError(f"local runtime {self.name!r} is not available")
        bounded = max(1, min(max_tokens, MAX_TOKENS_CEILING))
        preexec = None
        if os.name == "posix":

            def preexec() -> None:
                _apply_child_limits(self.cpu_seconds, self.memory_bytes, self.max_output_bytes)

        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, resource-capped
                self._argv(prompt, bounded),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self.timeout_seconds,
                cwd="/",
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                preexec_fn=preexec,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise LocalRuntimeError(
                f"local runtime {self.name!r} timed out after {self.timeout_seconds:g}s"
            ) from exc
        except OSError as exc:
            raise LocalRuntimeError(f"local runtime {self.name!r} could not start: {exc}") from exc
        if completed.returncode != 0:
            raise LocalRuntimeError(f"local runtime {self.name!r} exited {completed.returncode}")
        text = completed.stdout[: self.max_output_bytes].decode("utf-8", "replace").strip()
        if not text:
            raise LocalRuntimeError(f"local runtime {self.name!r} produced no output")
        self.served += 1
        return ModelResponse(text=text, tokens_used=_count_tokens(text), provider=self.name)
