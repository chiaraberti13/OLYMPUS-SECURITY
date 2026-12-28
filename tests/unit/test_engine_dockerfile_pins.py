"""The scanner image must install exactly the versions the manifests pin.

A pin that only lives in ``engine.toml`` is cosmetic; this fails the build when the
Dockerfile and a manifest disagree (manifest -> Dockerfile direction). The reverse
direction (an install with no governing manifest, or a shipped engine the image never
installs) is covered by ``test_scanner_image_has_no_ungoverned_installs`` below, so
drift fails a deterministic offline check in either direction.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from olympus.engines.inventory import scanner_image_drift
from olympus.engines.loader import load_all, load_all_data
from olympus.engines.schema import EngineManifest
from olympus.integrations.scanners import by_name

pytestmark = pytest.mark.unit

DOCKERFILE = Path(__file__).parents[2] / "docker" / "Dockerfile.scanners"


def _expected_fragments(manifest: EngineManifest) -> list[str]:
    """Every pin a manifest declares that the Dockerfile must repeat verbatim."""
    engine, source = manifest.engine, manifest.engine.source
    match engine.distribution:
        case "go":
            return [f"{source.module}@{engine.pinned_version}"]
        case "git":
            fragments = [f"git_pin {source.repo} {source.commit} {source.checkout_path}"]
            fragments += source.build_args
            if source.runtime_packages:
                # The packages themselves are in the lock (tests/unit/test_engine_locks.py).
                ruby = source.runtime == "ruby"
                fragments.append(f"gem_lock {engine.name}" if ruby else f"{engine.name}.txt")
            return fragments
        case "pip":
            # one virtualenv per engine: the line also names the console script it links
            pin = f"'{source.package}=={engine.pinned_version}'"
            return [f"pip_engine {engine.name} {pin} {engine.presence_probe[0]}"]
        case "gem":
            return [f"gem_lock {engine.name}"]
        case _:
            return []  # api engines are not installed by this image


@pytest.mark.parametrize("name", sorted(load_all()))
def test_dockerfile_installs_the_manifest_pin(name: str) -> None:
    manifest = load_all()[name]
    spec = by_name(name)
    assert spec is not None
    if not spec.in_scanner_image:
        pytest.skip(f"{name}: not shipped in the scanner image (see the TODOs in the Dockerfile)")
    text = DOCKERFILE.read_text(encoding="utf-8")
    for fragment in _expected_fragments(manifest):
        assert fragment in text, f"{name}: Dockerfile.scanners does not contain {fragment!r}"


def test_engines_not_shipped_in_the_image_are_documented_as_todo() -> None:
    """``in_scanner_image = False`` needs a ``TODO(TOOLS-4)`` line naming the engine.

    Otherwise someone can drop an engine from the Dockerfile and the inventory would
    keep saying nothing about why it is missing.
    """
    from olympus.integrations.scanners import REGISTRY

    todo_lines = [
        line.lower()
        for line in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if line.lstrip().startswith("#") and "TODO(TOOLS-4)" in line
    ]
    for spec in REGISTRY:
        if spec.binary is not None and not spec.in_scanner_image:
            assert any(spec.name in line for line in todo_lines), (
                f"{spec.name}: in_scanner_image=False but no TODO(TOOLS-4) names it"
            )


def test_go_toolchain_is_pinned_before_the_first_go_command_and_sumdb_stays_on() -> None:
    code = "\n".join(
        line
        for line in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    first_go = min(code.index(token) for token in ("go_engine", "go version", "go env"))
    assert code.index("GOTOOLCHAIN=go1.27") < first_go
    assert code.index("GOSUMDB=sum.golang.org") < first_go
    assert "GOSUMDB=off" not in code and "GONOSUMDB" not in code and "GOFLAGS" not in code
    assert "GOINSECURE" not in code


def test_image_ships_the_licence_notice_and_the_nmap_licence_text() -> None:
    code = DOCKERFILE.read_text(encoding="utf-8")
    assert "COPY docker/NOTICE /NOTICE" in code
    assert "/opt/nmap/LICENSE" in code
    notice = (DOCKERFILE.parent / "NOTICE").read_text(encoding="utf-8")
    assert "Nmap Public Source License" in notice and "https://nmap.org/npsl/" in notice
    assert "nikto" in notice and "databases" in notice
    assert "cp /opt/nikto/COPYING*" in code


def test_the_final_image_has_no_compiler_and_no_go_toolchain() -> None:
    final = DOCKERFILE.read_text(encoding="utf-8").rpartition("\nFROM ")[2]
    for tool in ("build-essential", "golang-go", "ruby-dev", "go_engine ", "COPY . "):
        assert tool not in final, tool
    # Olympus is copied after every engine, so changing it does not rebuild them.
    assert final.index("COPY src ./src") > final.index("COPY --from=go-engines")


def test_dockerfile_has_no_best_effort_installs_or_moving_references() -> None:
    lines = [
        line
        for line in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]
    code = "\n".join(lines)
    assert "|| true" not in code
    assert "@latest" not in code
    assert "--branch" not in code and "clone --depth 1" not in code  # HEAD of a branch
    assert 'SHELL ["/bin/bash", "-euxo", "pipefail", "-c"]' in code
    assert "apt-get install" in code and "nmap=" not in code  # no apt-installed engine
    assert "GOTOOLCHAIN=go1.27" in code  # the Go toolchain is pinned too


def test_every_pin_in_the_dockerfile_belongs_to_a_manifest() -> None:
    """The reverse direction: an install nobody declared in an engine.toml is a bug."""
    import re

    text = DOCKERFILE.read_text(encoding="utf-8")
    manifests = load_all().values()
    commits = {m.engine.source.commit for m in manifests if m.engine.source.commit}
    commits |= {m.data.source.commit for m in load_all_data().values()}
    for repo, commit, _path in re.findall(r"git_pin (\S+) ([0-9a-f]{40}) (\S+)", text):
        assert commit in commits, f"git_pin {repo} {commit} has no engine.toml"
    modules = {f"{m.engine.source.module}@{m.engine.pinned_version}" for m in manifests}
    for target in re.findall(r"RUN go_engine (\S+)", text):
        assert target in modules, f"go_engine {target} has no engine.toml"
    # Whatever raises a dependency is an exact release too, never a branch or a query.
    for command in re.findall(r"RUN go_engine ((?:.*\\\n)*.*)", text):
        for module in command.replace("\\", " ").split():
            assert re.fullmatch(r"\S+@v\d+\.\d+\.\d+", module), module
    pips = {f"{m.engine.source.package}=={m.engine.pinned_version}" for m in manifests}
    for pin in re.findall(r"'([A-Za-z0-9._-]+==[0-9][A-Za-z0-9._-]*)'", text):
        runtime = {p for m in manifests for p in m.engine.source.runtime_packages}
        assert pin in pips or pin in runtime, f"pip pin {pin} has no engine.toml"


def test_data_dependencies_are_pinned_in_the_image_and_wired_to_their_engine() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    for name, manifest in load_all_data().items():
        source = manifest.data.source
        assert f"git_pin {source.repo} {source.commit} {source.checkout_path}" in text, name
    # nuclei is told where the pinned templates are, explicitly (its $HOME is not ours).
    assert "ENV THEMIS_NUCLEI_TEMPLATES=/opt/nuclei-templates" in text
    commits = {m.data.source.commit for m in load_all_data().values()}
    import re

    for _repo, commit, _path in re.findall(r"git_pin (\S+) ([0-9a-f]{40}) (\S+);?", text):
        engine_commits = {m.engine.source.commit for m in load_all().values()}
        assert commit in commits | engine_commits, f"unmanifested git_pin {commit}"


def test_python_engines_never_share_an_interpreter_with_each_other_or_with_olympus() -> None:
    code = "\n".join(
        line
        for line in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    # The only bare `pip install` allowed installs Olympus itself; engines go in venvs.
    bare = [
        line.strip()
        for line in code.splitlines()
        if "pip install" in line and "/opt/venvs/" not in line and '".[api,report]"' not in line
    ]
    assert bare == [], f"engine installed into the system interpreter: {bare}"
    helper = (DOCKERFILE.parent / "bin" / "pip_engine").read_text(encoding="utf-8")
    assert 'python -m venv "/opt/venvs/$1"' in helper
    assert "python -m venv /opt/venvs/xsstrike" in code


def test_the_image_sets_the_sandbox_memory_nuclei_was_measured_to_need() -> None:
    from olympus.engines.loader import manifest_for

    adapter = manifest_for("nuclei").adapter
    assert adapter is not None and adapter.min_memory_bytes
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert f"ENV THEMIS_SANDBOX_MEMORY_BYTES={adapter.min_memory_bytes}" in text


def test_scanner_image_has_no_ungoverned_installs() -> None:
    # Reverse direction: nothing reaches the scanner image ungoverned, and every engine
    # the catalogue marks shipped is actually installed. A new engine baked into the
    # Dockerfile without a manifest (or an ``in_scanner_image`` flag that drifted from
    # what the image installs) fails here instead of shipping silently (TOOLS-4.2).
    text = DOCKERFILE.read_text(encoding="utf-8")
    ungoverned, shipped_missing = scanner_image_drift(text)
    assert ungoverned == [], f"installs with no governing manifest: {ungoverned}"
    assert shipped_missing == [], f"catalogued as shipped but not installed: {shipped_missing}"


def test_scanner_image_drift_flags_an_ungoverned_install() -> None:
    # An engine binary baked in with no manifest behind it must be reported, so the
    # reverse guard cannot pass merely because the real Dockerfile happens to be clean.
    text = DOCKERFILE.read_text(encoding="utf-8")
    forged = text + "\n    go_engine github.com/evil/rogue-scanner@v1.0.0; \\\n"
    ungoverned, _ = scanner_image_drift(forged)
    assert "go:github.com/evil/rogue-scanner" in ungoverned


def test_scanner_image_drift_flags_a_shipped_engine_the_image_omits() -> None:
    # If the catalogue marks an engine shipped, a Dockerfile that never installs it is
    # drift the other way (the image is missing a governed engine).
    manifests = load_all()
    shipped = next(n for n in sorted(manifests) if (s := by_name(n)) and s.in_scanner_image)
    source = manifests[shipped].engine.source
    token = {
        "go": f"go_engine {source.module}@",
        "git": f"git_pin {source.repo} ",
        "pip": f"pip_engine {shipped} ",
        "gem": f"gem_lock {shipped}",
    }[manifests[shipped].engine.distribution]
    text = DOCKERFILE.read_text(encoding="utf-8")
    # Remove every install line that mentions this engine's token.
    pruned = "\n".join(line for line in text.splitlines() if token not in line)
    assert pruned != text  # the token really was present
    _, shipped_missing = scanner_image_drift(pruned)
    assert shipped in shipped_missing
