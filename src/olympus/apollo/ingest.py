"""Ingest real telemetry into normalized ``core.Event`` records for Apollo (Blue).

Apollo's detection engine consumes :class:`olympus.core.models.Event` NDJSON
(``apollo run --events``). This module is the missing front door: it turns a real
telemetry source into that contract so the same rules, ATT&CK mapping and
ECS/OCSF export apply to operational data, not just synthetic events.

Discipline (the same used across Olympus import boundaries):

* **Bounded** — a maximum number of lines and total bytes; nothing unbounded is
  read from a log an attacker may influence.
* **Skip, never guess** — a line that does not match the expected shape is
  recorded in ``skipped`` with a reason instead of being coerced into a bogus
  event.
* **Parsing separated from I/O** — :func:`parse_access_log` is pure and unit
  tested against real captured output; the CLI does the reading and writing.

First format: **HTTP access logs**. It accepts the Apache/nginx *Common* and
*Combined* Log Formats and the Python ``http.server`` / ``BaseHTTPRequestHandler``
variant (same field layout, space between date and time), mapping each request to
``event_type="http.request"`` with string attributes a detection rule can match
(``client_ip``, ``method``, ``path``, ``query``, ``protocol``, ``status``,
``bytes``, and — for Combined — ``referer``, ``user_agent``).

Second format: **Zeek JSON-streaming logs** (:func:`parse_zeek_json`). Each line
is one Zeek record (NDJSON); its ``_path`` selects the log kind. The ``conn``,
``dns``, ``http`` and ``ssl`` kinds map to ``network.connection``, ``dns.query``,
``http.request`` and ``tls.session`` events using documented Zeek fields only
(read as flat ``id.orig_h`` keys or the nested ``{"id": {"orig_h"}}`` form). A
line with no known ``_path`` or no mappable field is skipped, never guessed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from olympus.core.enums import Source
from olympus.core.i18n import msg
from olympus.core.models import Event

#: Access-log record: host ident authuser [ts] "METHOD target proto" status size
#: with an optional Combined suffix of "referer" "user-agent". Tolerant of both
#: the CLF timestamp (``10/Oct/2000:13:55:36 -0700``) and the Python dev-server
#: one (``20/Sep/2026 21:01:13``) — the timestamp is captured opaquely and parsed
#: separately.
_ACCESS_LINE = re.compile(
    r"^(?P<host>\S+)\s+\S+\s+\S+\s+"
    r"\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z][A-Z_-]*)\s+(?P<target>[^"\s]+)(?:\s+(?P<proto>[^"]*))?"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\S+)"
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?\s*$'
)

#: Timestamp layouts tried in order: CLF (with timezone) then the dev-server one.
_TS_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y %H:%M:%S")


class IngestError(ValueError):
    """Raised when a telemetry source is unreadable or the format is unknown."""


@dataclass(frozen=True)
class SkippedLine:
    """A log line that could not be parsed into an event, and why."""

    line: int
    text: str
    reason: str


@dataclass(frozen=True)
class IngestResult:
    """Normalized events plus everything deliberately not ingested."""

    events: tuple[Event, ...]
    skipped: tuple[SkippedLine, ...]


def _parse_timestamp(raw: str) -> datetime | None:
    for fmt in _TS_FORMATS:
        try:
            parsed = datetime.strptime(raw, fmt)
        except ValueError:
            continue
        # A dev-server timestamp is naive; treat it as UTC so events are ordered.
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    return None


def parse_access_log(
    text: str,
    *,
    source: Source = Source.MANUAL,
    max_lines: int = 1_000_000,
) -> IngestResult:
    """Parse HTTP access-log text into ``http.request`` events (skip, never guess).

    Lines that are not access records (e.g. a server's interleaved diagnostic
    lines) are recorded in ``skipped`` rather than turned into events.
    """
    events: list[Event] = []
    skipped: list[SkippedLine] = []
    for item in iter_access_log(text.splitlines(), source=source, max_lines=max_lines):
        if isinstance(item, Event):
            events.append(item)
        else:
            skipped.append(item)
    return IngestResult(events=tuple(events), skipped=tuple(skipped))


def iter_access_log(
    lines: Iterable[str],
    *,
    source: Source = Source.MANUAL,
    max_lines: int = 1_000_000,
) -> Iterator[Event | SkippedLine]:
    """Parse access-log lines lazily, applying backpressure from the consumer."""
    if not 1 <= max_lines <= 10_000_000:
        raise ValueError("max_lines must be between 1 and 10000000")
    for number, line in enumerate(lines, start=1):
        if number > max_lines:
            yield SkippedLine(number, line[:80], msg("line budget exceeded"))
            break
        stripped = line.strip()
        if not stripped:
            continue
        match = _ACCESS_LINE.match(stripped)
        if match is None:
            yield SkippedLine(number, stripped[:80], msg("not an access-log record"))
            continue
        yield _event_from_match(match, source)


def _event_from_match(match: re.Match[str], source: Source) -> Event:
    target = match.group("target")
    route, _, query = target.partition("?")
    attributes = {
        "client_ip": match.group("host"),
        "method": match.group("method"),
        "path": route,
        "protocol": (match.group("proto") or "").strip(),
        "status": match.group("status"),
        "bytes": match.group("size") if match.group("size") != "-" else "0",
    }
    if query:
        attributes["query"] = query
    if match.group("referer"):
        attributes["referer"] = match.group("referer")
    if match.group("agent"):
        attributes["user_agent"] = match.group("agent")
    # Drop empty values so a rule never matches an accidental "".
    attributes = {key: value for key, value in attributes.items() if value}

    observed = _parse_timestamp(match.group("ts"))
    fields: dict[str, object] = {
        "event_type": "http.request",
        "source": source,
        "attributes": attributes,
    }
    if observed is not None:
        fields["observed_at"] = observed
    return Event(**fields)  # type: ignore[arg-type]


#: Zeek ``_path`` (log kind) -> (event_type, {zeek field: event attribute}). Only
#: documented, stable Zeek fields are mapped; anything else is ignored rather than
#: guessed. Field names are read both as Zeek's flat dotted keys (``id.orig_h``)
#: and, as a fallback, as the nested ``{"id": {"orig_h": ...}}`` form, so either
#: JSON logger layout works without inventing data.
_ZEEK_MAP: dict[str, tuple[str, dict[str, str]]] = {
    "conn": (
        "network.connection",
        {
            "id.orig_h": "client_ip",
            "id.orig_p": "src_port",
            "id.resp_h": "dest_ip",
            "id.resp_p": "dest_port",
            "proto": "transport",
            "service": "service",
            "conn_state": "conn_state",
            "orig_bytes": "orig_bytes",
            "resp_bytes": "resp_bytes",
        },
    ),
    "dns": (
        "dns.query",
        {
            "id.orig_h": "client_ip",
            "id.resp_h": "dest_ip",
            "query": "query",
            "qtype_name": "query_type",
            "rcode_name": "response_code",
        },
    ),
    "http": (
        "http.request",
        {
            "id.orig_h": "client_ip",
            "id.resp_h": "dest_ip",
            "method": "method",
            "host": "host",
            "uri": "path",
            "status_code": "status",
            "user_agent": "user_agent",
        },
    ),
    "ssl": (
        "tls.session",
        {
            "id.orig_h": "client_ip",
            "id.resp_h": "dest_ip",
            "server_name": "server_name",
            "version": "tls_version",
            "validation_status": "validation_status",
        },
    ),
}


def _zeek_field(record: dict[str, object], key: str) -> object:
    """Read a Zeek field as a flat dotted key, falling back to the nested form."""
    if key in record:
        return record[key]
    if "." in key:
        head, _, tail = key.partition(".")
        nested = record.get(head)
        if isinstance(nested, dict):
            return nested.get(tail)
    return None


def _stringify(value: object) -> str:
    """Render a scalar Zeek value as an attribute string; empty for None/containers."""
    if value is None or isinstance(value, (dict, list)):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _zeek_timestamp(value: object) -> datetime | None:
    """Convert a Zeek epoch ``ts`` (seconds, int/float/numeric str) to a UTC datetime."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        epoch = float(value)
    except ValueError:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def iter_zeek_json(
    lines: Iterable[str],
    *,
    source: Source = Source.MANUAL,
    max_lines: int = 1_000_000,
) -> Iterator[Event | SkippedLine]:
    """Parse Zeek JSON-streaming log lines lazily into normalized events.

    Each line is one Zeek record (NDJSON). The ``_path`` field selects the log
    kind; only the ``conn``/``dns``/``http``/``ssl`` kinds with documented fields
    are mapped. A line that is not a JSON object, has no known ``_path``, or
    carries no mappable field is recorded as skipped — never coerced into an
    event with invented fields.
    """
    if not 1 <= max_lines <= 10_000_000:
        raise ValueError("max_lines must be between 1 and 10000000")
    for number, line in enumerate(lines, start=1):
        if number > max_lines:
            yield SkippedLine(number, line[:80], msg("line budget exceeded"))
            break
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            yield SkippedLine(number, stripped[:80], msg("not valid JSON"))
            continue
        except RecursionError:
            # A pathologically nested line is skipped honestly, never crashed on.
            yield SkippedLine(number, stripped[:80], msg("JSON nesting too deep"))
            continue
        if not isinstance(record, dict):
            yield SkippedLine(number, stripped[:80], msg("not a JSON object"))
            continue
        path = record.get("_path")
        if not isinstance(path, str) or path not in _ZEEK_MAP:
            yield SkippedLine(number, stripped[:80], msg("unknown or missing Zeek _path"))
            continue
        event_type, field_map = _ZEEK_MAP[path]
        attributes = {
            attribute: _stringify(_zeek_field(record, zeek_key))
            for zeek_key, attribute in field_map.items()
        }
        attributes = {key: value for key, value in attributes.items() if value}
        if not attributes:
            yield SkippedLine(number, stripped[:80], msg("no mappable %(path)s fields", path=path))
            continue
        fields: dict[str, object] = {
            "event_type": event_type,
            "source": source,
            "attributes": attributes,
        }
        observed = _zeek_timestamp(record.get("ts"))
        if observed is not None:
            fields["observed_at"] = observed
        yield Event(**fields)  # type: ignore[arg-type]


def parse_zeek_json(
    text: str,
    *,
    source: Source = Source.MANUAL,
    max_lines: int = 1_000_000,
) -> IngestResult:
    """Parse Zeek JSON-streaming log text into normalized events (skip, never guess)."""
    events: list[Event] = []
    skipped: list[SkippedLine] = []
    for item in iter_zeek_json(text.splitlines(), source=source, max_lines=max_lines):
        if isinstance(item, Event):
            events.append(item)
        else:
            skipped.append(item)
    return IngestResult(events=tuple(events), skipped=tuple(skipped))


#: Windows Event / Sysmon ``EventID`` -> (provider-family substring, event_type,
#: {Windows field: event attribute}). The event_type matches the established
#: detection-rule taxonomy — ``windows.sysmon`` for Sysmon ids and
#: ``windows.security`` for Security-auditing ids — and the ``event_id`` attribute
#: (set below) distinguishes the kind, exactly as the rule corpus expects. Only
#: documented ids with stable fields are mapped, and only when the record's
#: provider/channel matches the expected family, so a different provider that
#: reuses a low EventID is skipped rather than guessed. Fields are read from the
#: ``EventData`` object first (Sysmon layout), then from the flat record.
_WINDOWS_MAP: dict[int, tuple[str, str, dict[str, str]]] = {
    1: (
        "sysmon",
        "windows.sysmon",
        {
            "Image": "image",
            "CommandLine": "command_line",
            "User": "user",
            "ProcessId": "process_id",
            "ParentImage": "parent_image",
            "Hashes": "hashes",
        },
    ),
    2: (
        "sysmon",
        "windows.sysmon",
        {
            "Image": "image",
            "TargetFilename": "target_filename",
            "CreationUtcTime": "creation_time",
            "PreviousCreationUtcTime": "previous_creation_time",
        },
    ),
    3: (
        "sysmon",
        "windows.sysmon",
        {
            "Image": "image",
            "SourceIp": "src_ip",
            "SourcePort": "src_port",
            "DestinationIp": "dest_ip",
            "DestinationPort": "dest_port",
            "Protocol": "protocol",
        },
    ),
    7: (
        "sysmon",
        "windows.sysmon",
        {
            "Image": "image",
            "ImageLoaded": "image_loaded",
            "Signed": "signed",
            "SignatureStatus": "signature_status",
        },
    ),
    8: (
        "sysmon",
        "windows.sysmon",
        {
            "SourceImage": "image",
            "TargetImage": "target_image",
            "StartModule": "start_module",
            "StartFunction": "start_function",
        },
    ),
    10: (
        "sysmon",
        "windows.sysmon",
        {
            "SourceImage": "image",
            "TargetImage": "target_image",
            "GrantedAccess": "granted_access",
            "CallTrace": "call_trace",
        },
    ),
    11: ("sysmon", "windows.sysmon", {"Image": "image", "TargetFilename": "target_filename"}),
    13: (
        "sysmon",
        "windows.sysmon",
        {"Image": "image", "TargetObject": "target_object", "Details": "details"},
    ),
    17: (
        "sysmon",
        "windows.sysmon",
        {"Image": "image", "PipeName": "pipe_name"},
    ),
    18: (
        "sysmon",
        "windows.sysmon",
        {"Image": "image", "PipeName": "pipe_name"},
    ),
    22: (
        "sysmon",
        "windows.sysmon",
        {"Image": "image", "QueryName": "query", "QueryResults": "query_results"},
    ),
    23: (
        "sysmon",
        "windows.sysmon",
        {"Image": "image", "TargetFilename": "target_filename", "Hashes": "hashes"},
    ),
    4624: (
        "security",
        "windows.security",
        {
            "TargetUserName": "user",
            "LogonType": "logon_type",
            "IpAddress": "ip_address",
            "WorkstationName": "workstation",
        },
    ),
    4625: (
        "security",
        "windows.security",
        {
            "TargetUserName": "user",
            "LogonType": "logon_type",
            "IpAddress": "ip_address",
            "WorkstationName": "workstation",
        },
    ),
    4688: (
        "security",
        "windows.security",
        {
            "NewProcessName": "image",
            "CommandLine": "command_line",
            "ParentProcessName": "parent_image",
            "SubjectUserName": "user",
            "TokenElevationType": "token_elevation_type",
        },
    ),
    4697: (
        "security",
        "windows.security",
        {
            "SubjectUserName": "user",
            "ServiceName": "service_name",
            "ServiceFileName": "service_file_name",
            "ServiceType": "service_type",
            "ServiceStartType": "service_start_type",
        },
    ),
    4698: (
        "security",
        "windows.security",
        {
            "SubjectUserName": "user",
            "TaskName": "task_name",
            "TaskContent": "task_content",
        },
    ),
    4720: (
        "security",
        "windows.security",
        {"TargetUserName": "account", "SubjectUserName": "user"},
    ),
}


def _process_name(image: str) -> str:
    """Return the executable basename of a Windows ``Image`` path (``\\`` or ``/``)."""
    return image.replace("\\", "/").rsplit("/", 1)[-1]


def _windows_event_id(record: dict[str, object]) -> int | None:
    """Read the Windows ``EventID`` (or ``Id``) as an int; None when absent/invalid."""
    raw = record.get("EventID", record.get("Id"))
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str) and raw.strip().isdigit():
        return int(raw.strip())
    return None


def _windows_provider(record: dict[str, object]) -> str:
    """Join the provider/channel identifiers as one lowercased string for family gating.

    Real exporters disagree on where the provider lives: ``Get-WinEvent`` emits
    ``Provider``/``ProviderName``, EVTX-to-JSON uses ``Channel``, and NXLog/Winlogbeat
    captures (e.g. the OTRF datasets) carry ``SourceName``. All present values are
    joined so the family check matches whichever field identifies it, while an
    unrelated provider still fails to match.
    """
    parts = (record.get(key) for key in ("Provider", "ProviderName", "SourceName", "Channel"))
    return " ".join(value.lower() for value in parts if isinstance(value, str))


def _windows_field(record: dict[str, object], event_data: dict[str, object], key: str) -> object:
    """Read a field from the Sysmon ``EventData`` object, then the flat record."""
    if key in event_data:
        return event_data[key]
    return record.get(key)


def _windows_timestamp(value: object) -> datetime | None:
    """Convert a Windows ISO-8601 ``TimeCreated`` to a UTC datetime (naive -> UTC)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def iter_windows_json(
    lines: Iterable[str],
    *,
    source: Source = Source.MANUAL,
    max_lines: int = 1_000_000,
) -> Iterator[Event | SkippedLine]:
    """Parse Windows Event / Sysmon JSON lines lazily into normalized events.

    Each line is one Windows event record (NDJSON), as produced by
    ``Get-WinEvent | ConvertTo-Json`` or an EVTX-to-JSON exporter: an ``EventID``,
    a provider/channel and, for Sysmon, an ``EventData`` object of named fields.
    Only documented Sysmon (1/2/3/7/8/10/11/13/17/18/22/23) and Security
    (4624/4625/4688/4697/4698/4720) IDs whose provider matches the expected family
    are mapped; anything else — invalid JSON, a non-object, an unknown or
    provider-mismatched id, or a record with no mappable field — is recorded as
    skipped, never coerced into an invented event.
    """
    if not 1 <= max_lines <= 10_000_000:
        raise ValueError("max_lines must be between 1 and 10000000")
    for number, line in enumerate(lines, start=1):
        if number > max_lines:
            yield SkippedLine(number, line[:80], msg("line budget exceeded"))
            break
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            yield SkippedLine(number, stripped[:80], msg("not valid JSON"))
            continue
        except RecursionError:
            yield SkippedLine(number, stripped[:80], msg("JSON nesting too deep"))
            continue
        if not isinstance(record, dict):
            yield SkippedLine(number, stripped[:80], msg("not a JSON object"))
            continue
        event_id = _windows_event_id(record)
        if event_id is None or event_id not in _WINDOWS_MAP:
            yield SkippedLine(number, stripped[:80], msg("unknown or missing Windows EventID"))
            continue
        family, event_type, field_map = _WINDOWS_MAP[event_id]
        provider = _windows_provider(record)
        if family not in provider:
            yield SkippedLine(
                number,
                stripped[:80],
                msg("provider does not match EventID %(event_id)s", event_id=event_id),
            )
            continue
        raw_data = record.get("EventData")
        event_data = raw_data if isinstance(raw_data, dict) else {}
        attributes = {
            attribute: _stringify(_windows_field(record, event_data, win_key))
            for win_key, attribute in field_map.items()
        }
        attributes = {key: value for key, value in attributes.items() if value}
        if not attributes:
            yield SkippedLine(
                number,
                stripped[:80],
                msg("no mappable fields for EventID %(event_id)s", event_id=event_id),
            )
            continue
        attributes["event_id"] = str(event_id)
        # Detection rules commonly match the executable basename, so expose it
        # alongside the full image path rather than forcing every rule to parse it.
        # The same holds for the target of cross-process events (Sysmon 8/10) and
        # the loaded module (Sysmon 7): a rule can then match ``lsass.exe`` or a
        # DLL name exactly instead of a brittle full path.
        if "image" in attributes:
            attributes["process_name"] = _process_name(attributes["image"])
        if "target_image" in attributes:
            attributes["target_process_name"] = _process_name(attributes["target_image"])
        if "image_loaded" in attributes:
            attributes["loaded_module_name"] = _process_name(attributes["image_loaded"])
        fields: dict[str, object] = {
            "event_type": event_type,
            "source": source,
            "attributes": attributes,
        }
        observed = _windows_timestamp(record.get("TimeCreated", record.get("@timestamp")))
        if observed is not None:
            fields["observed_at"] = observed
        yield Event(**fields)  # type: ignore[arg-type]


def parse_windows_json(
    text: str,
    *,
    source: Source = Source.MANUAL,
    max_lines: int = 1_000_000,
) -> IngestResult:
    """Parse Windows Event / Sysmon JSON text into normalized events (skip, never guess)."""
    events: list[Event] = []
    skipped: list[SkippedLine] = []
    for item in iter_windows_json(text.splitlines(), source=source, max_lines=max_lines):
        if isinstance(item, Event):
            events.append(item)
        else:
            skipped.append(item)
    return IngestResult(events=tuple(events), skipped=tuple(skipped))


def events_to_ndjson(events: Iterable[Event]) -> str:
    """Serialize events as one canonical JSON object per line for ``apollo run``."""
    return "".join(event.model_dump_json() + "\n" for event in events)
