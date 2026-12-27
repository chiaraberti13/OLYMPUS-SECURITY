"""Real nuclei adapter: parses ProjectDiscovery nuclei's JSONL findings stream.

nuclei emits one JSON object per match with ``-jsonl``, which is the only output
mode worth parsing: the human format is prose and changes between releases.

Three behaviours are deliberate. First, nuclei exits 0 whether or not it matched
anything, so "no findings" and "worked" are the same exit code and the parser
must distinguish them by content, never by status. Second, a template's declared
severity is attacker-supplied in the sense that templates are community content:
it is mapped through a fixed table and anything unrecognised becomes INFO rather
than being trusted verbatim. Third, ``-omit-raw`` is passed because nuclei
otherwise embeds the full request and response of every match in its JSONL, and
that stream becomes the run's raw evidence — response bodies routinely carry
session cookies, tokens and personal data.

nuclei is useless without templates, and it finds them through ``$HOME``. Under
the Themis sandbox the process runs as an unprivileged user with a different
home, so an operator's ``nuclei-templates`` checkout is invisible and the engine
exits non-zero with "no templates provided for scan". The template directory is
therefore named explicitly through ``THEMIS_NUCLEI_TEMPLATES`` (the legacy
``AEGIS_NUCLEI_TEMPLATES`` is still honoured), and its absence produces an error
that says what to set rather than a bare exit status.
"""

from __future__ import annotations

import json

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.models import Asset, Finding
from olympus.engines.argv import ArgvError, build_argv
from olympus.engines.loader import manifest_for
from olympus.themis.base import MAX_JSON_DEPTH, ParseError, ScannerAdapter, check_json_depth
from olympus.themis.config import get as get_env
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

#: nuclei's own severity vocabulary, mapped onto the Olympus scale.
_SEVERITY: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "unknown": Severity.INFO,
}


#: Where the operator keeps their nuclei-templates checkout. Explicit, because
#: the sandbox user's ``$HOME`` is not the operator's.
TEMPLATES_VARIABLE = "THEMIS_NUCLEI_TEMPLATES"

# The process runner caps the whole stream, but the parser is also used directly
# (for example on imported evidence). Bound each record and its structural depth
# before handing untrusted text to Python's recursive JSON decoder.
MAX_NUCLEI_JSONL_LINE_BYTES = 1 * 1024 * 1024
#: Kept as a module alias so existing callers/tests stay valid; the bound itself
#: is the shared one every JSON/JSONL adapter enforces.
MAX_NUCLEI_JSON_DEPTH = MAX_JSON_DEPTH


class NucleiAdapter(ScannerAdapter):
    name = "nuclei"
    binary = "nuclei"
    version_expected = "3.x"

    #: Records the last :meth:`parse` call had to skip. An adapter instance serves one
    #: run (the registry hands out a fresh one), so this is per-run state, reset on
    #: every parse; :meth:`coverage_loss` reports it as a partial result.
    _skipped_records: int = 0

    def templates_path(self) -> str:
        """Return the configured template directory, or an empty string."""
        return get_env(TEMPLATES_VARIABLE, "").strip()

    def build_asset(self, host: str, request: ScanRequest) -> Asset:
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=AssetType.WEB_SERVER,
            hostname=host,
            ip_addresses=list(request.resolved_addresses),
            source=Source.THEMIS,
            tags=["themis", self.name],
        )

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        """Return the command line, built only from the manifest's flag allow-list."""
        target = request.target if request.target_kind == "url" else f"http://{host}"
        values = {"-target": target}
        templates = self.templates_path()
        if templates:
            values["-templates"] = templates
        try:
            return build_argv(manifest_for(self.name), values, profile=request.engine_profile)
        except ArgvError as exc:
            raise ParseError(f"nuclei command refused: {exc}") from exc

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list[Finding]:
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        saw_object = False
        skipped = 0
        self._skipped_records = 0

        for line in output.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            if not line.startswith("{"):
                # nuclei runs with -jsonl -silent, so stdout carries JSONL records only. A
                # non-JSON line is unexpected output — a diagnostic or an error — that must
                # not be dropped silently, or an unknown error printed on stdout could read
                # as a clean run. Count it as a discarded record so the result is partial,
                # never silently clean (TOOLS-4.4); diagnostics proper belong on stderr.
                skipped += 1
                continue
            if len(line) > MAX_NUCLEI_JSONL_LINE_BYTES:
                raise ParseError(
                    f"nuclei JSONL line exceeds the {MAX_NUCLEI_JSONL_LINE_BYTES}-byte limit"
                )
            if len(line.encode("utf-8")) > MAX_NUCLEI_JSONL_LINE_BYTES:
                raise ParseError(
                    f"nuclei JSONL line exceeds the {MAX_NUCLEI_JSONL_LINE_BYTES}-byte limit"
                )
            check_json_depth(line, limit=MAX_NUCLEI_JSON_DEPTH, scanner="nuclei")
            try:
                entry = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                skipped += 1  # a malformed record loses that match, not the whole run
                continue
            if not isinstance(entry, dict):
                skipped += 1
                continue

            template_id = entry.get("template-id")
            info = entry.get("info")
            if not isinstance(template_id, str) or not template_id.strip():
                skipped += 1
                continue
            if not isinstance(info, dict):
                skipped += 1
                continue
            saw_object = True
            template = template_id
            title = str(info.get("name") or template)
            severity = _SEVERITY.get(str(info.get("severity", "")).lower(), Severity.INFO)
            matched = str(entry.get("matched-at") or entry.get("host") or host)
            tags = info.get("tags")
            tags = tags if isinstance(tags, list) else []

            evidence = [f"template={template}", f"matched-at={matched}"]
            if entry.get("type"):
                evidence.append(f"protocol={entry['type']}")
            if tags:
                evidence.append("tags=" + ",".join(str(tag) for tag in tags[:20]))

            self.add_finding(
                findings,
                Finding(
                    asset_id=asset_id,
                    source=Source.THEMIS,
                    title=f"{title} ({template})",
                    description=str(
                        info.get("description")
                        or f"nuclei template {template} matched on {matched}."
                    ),
                    severity=severity,
                    evidence=evidence,
                ),
                request,
            )

        # nuclei exits 0 with empty stdout for a clean target, so silence is a
        # real result. Output that carried no JSON object at all, however, means
        # the stream was something else entirely and must not read as "clean".
        if output.stdout.strip() and not saw_object:
            # Nothing usable at all (plain text, or only malformed records): that is a
            # failed parse, not a partial one, and it must never read as a clean target.
            raise ParseError("nuclei produced output but no JSONL object")
        self._skipped_records = skipped
        return findings

    def coverage_loss(self, output: CommandOutput, request: ScanRequest) -> str | None:
        """Report skipped records: some matches exist that the findings do not show."""
        if self._skipped_records:
            return (
                f"{self._skipped_records} nuclei output record(s) could not be parsed and "
                "were skipped; findings are not exhaustive"
            )
        return None

    def failure_hint(self, output: CommandOutput) -> str | None:
        """Say what to change when nuclei dies for want of templates or memory."""
        text = output.stdout + output.stderr
        if "no templates provided" in text:
            return (
                f"nuclei has no templates. Set {TEMPLATES_VARIABLE} to a nuclei-templates "
                "directory readable by the sandbox user, or run 'nuclei -update-templates' "
                "and point the variable at the result"
            )
        if "out of memory" in text:
            required = manifest_for(self.name).adapter
            need = required.min_memory_bytes if required is not None else None
            gib = f"{need / 1024**3:.0f} GiB" if need else "more"
            return (
                "nuclei ran out of memory under the sandbox address-space limit. The full "
                f"pinned template set needs about {gib}: raise THEMIS_SANDBOX_MEMORY_BYTES, or "
                f"point {TEMPLATES_VARIABLE} at a smaller template directory"
            )
        return None

    def missing_templates_hint(self, output: CommandOutput) -> str | None:
        """Kept for callers of the earlier API; :meth:`failure_hint` is the general hook."""
        return self.failure_hint(output) if "no templates provided" in output.stderr else None
