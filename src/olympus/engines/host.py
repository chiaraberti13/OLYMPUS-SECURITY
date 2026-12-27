"""The real host as the engine checks see it: PATH, versions and the sandbox limits."""

from __future__ import annotations

from olympus.engines.doctor import Environment, HostFacts

_PROBE_TIMEOUT = 15.0
_PROBE_BYTES = 65_536


def system_environment() -> Environment:
    """The real host: PATH lookup and the sandboxed runner Themis uses for scanners."""
    from olympus.themis.runner import CommandError, CommandTimeout, run_command, which

    def probe(argv: list[str]) -> tuple[int, str]:
        try:
            output = run_command(argv, timeout=_PROBE_TIMEOUT, max_output_bytes=_PROBE_BYTES)
        except (CommandError, CommandTimeout, OSError) as exc:
            return -1, str(exc)
        return output.exit_code, (output.stdout + "\n" + output.stderr).strip()

    def git_head(directory: str) -> str | None:
        # safe.directory: the checkout belongs to root while the engine may run as another
        # user, and git refuses a checkout it considers foreign.
        code, text = probe(
            ["git", "-c", f"safe.directory={directory}", "-C", directory, "rev-parse", "HEAD"]
        )
        head = text.strip()
        return head if code == 0 and len(head) == 40 else None

    from olympus.themis.sandbox import SandboxError, SandboxPolicy

    try:
        memory = SandboxPolicy.from_environment().memory_bytes
    except (SandboxError, ValueError):
        memory = SandboxPolicy().memory_bytes
    return Environment(
        which=which,
        probe=probe,
        git_head=git_head,
        sandbox_memory_bytes=memory,
        host=HostFacts.from_system(),
    )
