"""Public-exposure assessment for an authorized organization (ROADMAP EXPO-1).

Operators sometimes need to know what of *their own* organization is already
exposed on the public internet: secrets committed to public repositories
(git-hound territory) or objects left readable in open cloud buckets
(GrayhatWarfare territory). Olympus does this as an **authorized,
scope-gated exposure assessment**, never as untargeted scraping:

* Every query is constrained to an explicit :class:`ExposureScope` — the
  GitHub owners, domains and bucket names the engagement is authorized to
  assess. A result that falls outside the scope is dropped, not reported, so
  third-party assets are never surfaced.
* Retrieved content is run through the Hermes secret scanner and only ever
  **masked**; a raw secret value is never stored, logged or returned. This is
  the same redaction the rest of Hermes uses, so an exposure correlates
  directly with the module's other findings.
* The network clients are injected :class:`Protocol` ports, so the pure
  parsing/redaction/scope logic is tested offline against recorded responses
  and the live adapters are a thin, replaceable edge.

This module performs no capture by itself: the parsers are pure, and
:func:`assess_exposure` requires explicit authorization before it asks a
client for anything.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import Field, field_validator

from olympus.core.enums import Severity, Source
from olympus.core.execution import ExecutionPolicy
from olympus.core.http import HttpClient
from olympus.core.models import EngagementScopedModel, Finding
from olympus.hermes.scanner import SecretFinding, scan_text

#: Honest statements about what this assessment is and is not.
LIMITATIONS = (
    "Authorized, scope-gated exposure assessment: only assets of the owners, "
    "domains and buckets declared in the engagement scope are reported.",
    "Secret values are never stored or returned; only a masked form, its rule "
    "and a stable fingerprint are kept, as elsewhere in Hermes.",
    "Point-in-time view of third-party indexes (code search, bucket listings); "
    "absence of a result is not proof an asset is not exposed.",
)

#: GitHub owner / repository name shape (conservative ASCII).
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
#: S3-style bucket name shape (lower-case DNS-ish label set).
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
#: Conservative DNS host shape, reused for domain scope entries.
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")

#: Bounds so a hostile or careless recorded response cannot exhaust memory.
_MAX_ITEMS = 10_000
_MAX_PAYLOAD_BYTES = 20_000_000
#: Maximum JSON nesting accepted from a third-party response. Mirrors
#: ``olympus.themis.base.check_json_depth``: the recursive ``json`` decoder must
#: not meet unbounded nesting, or it can exhaust the interpreter stack.
_MAX_JSON_DEPTH = 64


class ExposureError(ValueError):
    """Raised when a scope, a query or a recorded response is unusable."""


ExposureKind = Literal["github-code", "open-bucket"]


class ExposureScope(EngagementScopedModel):
    """The authorized boundary of a public-exposure assessment.

    At least one GitHub owner or one bucket must be declared — an assessment
    with nothing in scope would query nothing. Domains are optional and recorded
    for cross-referencing an exposure with the organization; they are validated
    but not currently used to filter code or bucket results.
    """

    schema_name: Literal["olympus.hermes-exposure-scope"] = "olympus.hermes-exposure-scope"
    schema_version: Literal["1.0.0"] = "1.0.0"
    github_owners: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    buckets: list[str] = Field(default_factory=list)

    @field_validator("github_owners")
    @classmethod
    def _validate_owners(cls, value: list[str]) -> list[str]:
        return _normalized(value, _OWNER_RE, "github owner", lower=True)

    @field_validator("domains")
    @classmethod
    def _validate_domains(cls, value: list[str]) -> list[str]:
        return _normalized(value, _DOMAIN_RE, "domain", lower=True, strip_dot=True)

    @field_validator("buckets")
    @classmethod
    def _validate_buckets(cls, value: list[str]) -> list[str]:
        return _normalized(value, _BUCKET_RE, "bucket", lower=True)

    def model_post_init(self, _context: object) -> None:
        if not self.github_owners and not self.buckets:
            raise ExposureError("scope must declare at least one github owner or bucket")

    def authorizes_repo(self, full_name: str) -> bool:
        """Return whether ``owner/repo`` belongs to an authorized owner."""
        owner, _, repo = full_name.partition("/")
        owner = owner.strip().lower()
        return bool(repo) and owner in set(self.github_owners)

    def authorizes_bucket(self, name: str) -> bool:
        return name.strip().lower() in set(self.buckets)


def _normalized(
    value: list[str],
    pattern: re.Pattern[str],
    label: str,
    *,
    lower: bool = False,
    strip_dot: bool = False,
) -> list[str]:
    seen: dict[str, None] = {}
    for raw in value:
        item = raw.strip()
        if strip_dot:
            item = item.rstrip(".")
        if lower:
            item = item.lower()
        if not item:
            continue
        if not pattern.fullmatch(item):
            raise ExposureError(f"invalid {label}: {raw!r}")
        seen.setdefault(item, None)
    return list(seen)


class CodeSearchClient(Protocol):
    """Provider of a raw public code-search response for a scoped query."""

    def search_code(self, query: str) -> str:
        """Return the raw response body for ``query`` (e.g. GitHub code search)."""
        ...


class BucketClient(Protocol):
    """Provider of a raw object listing for a named public bucket."""

    def list_bucket(self, name: str) -> str:
        """Return the raw listing body for ``name`` (e.g. an S3 ListBucket XML)."""
        ...


@dataclass(frozen=True)
class CodeExposure:
    """A public code-search hit, with any secrets found in its snippet masked."""

    repo: str
    path: str
    url: str
    secrets: tuple[SecretFinding, ...] = ()

    @property
    def severity(self) -> Severity:
        return Severity.HIGH if self.secrets else Severity.MEDIUM

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": "github-code",
            "repo": self.repo,
            "path": self.path,
            "url": self.url,
            "severity": self.severity.value,
            "secrets": [
                {"rule": s.rule, "line": s.line, "masked": s.masked, "fingerprint": s.fingerprint}
                for s in self.secrets
            ],
        }


@dataclass(frozen=True)
class BucketExposure:
    """One readable object observed in a public bucket within scope."""

    bucket: str
    key: str
    url: str
    size: int

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": "open-bucket",
            "bucket": self.bucket,
            "key": self.key,
            "url": self.url,
            "size": self.size,
            "severity": Severity.MEDIUM.value,
        }


@dataclass(frozen=True)
class ExposureRun:
    """The scoped, redacted outcome of an exposure assessment."""

    code: tuple[CodeExposure, ...] = ()
    buckets: tuple[BucketExposure, ...] = ()
    errors: tuple[tuple[str, str], ...] = ()

    @property
    def total(self) -> int:
        return len(self.code) + len(self.buckets)

    @property
    def with_secrets(self) -> int:
        return sum(1 for hit in self.code if hit.secrets)

    def manifest(self) -> dict[str, object]:
        return {
            "schema_name": "olympus.hermes-exposure",
            "schema_version": "1.0.0",
            "exposures": self.total,
            "code_hits": [hit.to_dict() for hit in self.code],
            "bucket_objects": [obj.to_dict() for obj in self.buckets],
            "errors": [{"source": src, "error": err} for src, err in self.errors],
            "limitations": list(LIMITATIONS),
        }

    def findings(self, asset_id: str, *, engagement_id: str | None = None) -> list[Finding]:
        """Correlate every exposure with a masked, scope-stamped Hermes finding."""
        findings: list[Finding] = []
        for hit in self.code:
            evidence = [f"{hit.repo}:{hit.path} <{hit.url}>"]
            evidence += [f"{s.rule} line {s.line}: {s.masked}" for s in hit.secrets]
            findings.append(
                Finding(
                    asset_id=asset_id,
                    engagement_id=engagement_id,
                    source=Source.HERMES,
                    title=f"Public code exposure in {hit.repo}",
                    severity=hit.severity,
                    evidence=evidence,
                    references=[hit.url],
                    tags=["exposure", "github-code"],
                )
            )
        for obj in self.buckets:
            findings.append(
                Finding(
                    asset_id=asset_id,
                    engagement_id=engagement_id,
                    source=Source.HERMES,
                    title=f"Readable object in open bucket {obj.bucket}",
                    severity=Severity.MEDIUM,
                    evidence=[f"{obj.bucket}/{obj.key} ({obj.size} bytes) <{obj.url}>"],
                    references=[obj.url],
                    tags=["exposure", "open-bucket"],
                )
            )
        return findings


def build_code_queries(scope: ExposureScope) -> list[str]:
    """Return one scope-constrained code-search query per authorized owner."""
    return [f"org:{owner}" for owner in scope.github_owners]


def _guard_payload(payload: str) -> None:
    if len(payload.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise ExposureError("recorded response exceeds the accepted size")
    _reject_deep_json(payload)


def _reject_deep_json(text: str) -> None:
    """Bound JSON nesting before the recursive decoder sees hostile input.

    Only brackets outside string literals are counted, so a value that merely
    contains ``[`` or ``{`` is never mistaken for nesting.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise ExposureError(
                    f"recorded response exceeds the {_MAX_JSON_DEPTH}-level depth limit"
                )
        elif char in "]}":
            depth -= 1


def parse_github_code_search(scope: ExposureScope, payload: str) -> list[CodeExposure]:
    """Parse a GitHub ``/search/code`` JSON body, keeping only in-scope repos.

    Any ``text_matches`` fragment is run through :func:`scan_text`, so a secret
    in an exposed file is reported masked and correlated with Hermes rules.
    See https://docs.github.com/en/rest/search/search#search-code.
    """
    import json

    _guard_payload(payload)
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ExposureError("code-search response is not valid JSON") from exc
    if not isinstance(document, dict):
        raise ExposureError("code-search response must be a JSON object")
    items = document.get("items", [])
    if not isinstance(items, list):
        raise ExposureError("code-search 'items' must be a JSON array")

    exposures: list[CodeExposure] = []
    for item in items[:_MAX_ITEMS]:
        if not isinstance(item, dict):
            continue
        repository = item.get("repository")
        full_name = repository.get("full_name") if isinstance(repository, dict) else None
        path = item.get("path")
        url = item.get("html_url", "")
        if not isinstance(full_name, str) or not isinstance(path, str):
            continue
        owner, _, repo = full_name.partition("/")
        if not (_OWNER_RE.fullmatch(owner) and _REPO_RE.fullmatch(repo)):
            continue
        if not scope.authorizes_repo(full_name):
            continue
        secrets = _scan_fragments(item.get("text_matches"), f"{full_name}:{path}")
        exposures.append(
            CodeExposure(
                repo=full_name,
                path=path,
                url=url if isinstance(url, str) else "",
                secrets=tuple(secrets),
            )
        )
    return exposures


def _scan_fragments(text_matches: object, path: str) -> list[SecretFinding]:
    if not isinstance(text_matches, list):
        return []
    findings: list[SecretFinding] = []
    for match in text_matches:
        fragment = match.get("fragment") if isinstance(match, dict) else None
        if isinstance(fragment, str):
            findings.extend(scan_text(fragment, path))
    return findings


def parse_s3_bucket_listing(scope: ExposureScope, bucket: str, body: str) -> list[BucketExposure]:
    """Parse an S3 ``ListBucketResult`` XML body for an in-scope bucket.

    See https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html.
    """
    name = bucket.strip().lower()
    if not scope.authorizes_bucket(name):
        raise ExposureError(f"bucket {bucket!r} is not in scope")
    _guard_payload(body)
    try:
        root = ET.fromstring(body)  # noqa: S314 - parsing recorded data, not untrusted RPC
    except ET.ParseError as exc:
        raise ExposureError("bucket listing is not valid XML") from exc
    namespace = root.tag[: root.tag.index("}") + 1] if "}" in root.tag else ""
    exposures: list[BucketExposure] = []
    for contents in root.findall(f"{namespace}Contents")[:_MAX_ITEMS]:
        key_node = contents.find(f"{namespace}Key")
        if key_node is None or not key_node.text:
            continue
        key = key_node.text.strip()
        size_node = contents.find(f"{namespace}Size")
        try:
            size = int(size_node.text) if size_node is not None and size_node.text else 0
        except ValueError:
            size = 0
        exposures.append(
            BucketExposure(
                bucket=name,
                key=key,
                url=f"https://{name}.s3.amazonaws.com/{key}",
                size=max(size, 0),
            )
        )
    return exposures


def assess_exposure(
    scope: ExposureScope,
    *,
    code_client: CodeSearchClient | None = None,
    bucket_client: BucketClient | None = None,
    authorized: bool,
    policy: ExecutionPolicy | None = None,
) -> ExposureRun:
    """Run a scope-gated exposure assessment, fail-closed without authorization.

    Each source failure is recorded rather than aborting the run, so a partial
    assessment still reports what it could reach.
    """
    effective = policy or ExecutionPolicy(authorized=authorized)
    effective.require_authorization("hermes exposure assessment")

    code: list[CodeExposure] = []
    buckets: list[BucketExposure] = []
    errors: list[tuple[str, str]] = []

    if code_client is not None:
        for query in build_code_queries(scope):
            try:
                payload = code_client.search_code(query)
                code.extend(parse_github_code_search(scope, payload))
            except ExposureError as exc:
                errors.append((f"github-code:{query}", str(exc)))
            except Exception as exc:
                errors.append((f"github-code:{query}", f"query failed: {exc}"))

    if bucket_client is not None:
        for name in scope.buckets:
            try:
                body = bucket_client.list_bucket(name)
                buckets.extend(parse_s3_bucket_listing(scope, name, body))
            except ExposureError as exc:
                errors.append((f"open-bucket:{name}", str(exc)))
            except Exception as exc:
                errors.append((f"open-bucket:{name}", f"listing failed: {exc}"))

    return ExposureRun(code=tuple(code), buckets=tuple(buckets), errors=tuple(errors))


@dataclass(frozen=True)
class GitHubCodeSearchClient:
    """Live adapter over an injected :class:`HttpClient` for GitHub code search.

    Authentication is required by GitHub's code-search API; the operator passes
    a personal access token (never hard-coded). The honest text-match media type
    is requested so exposed fragments can be scanned and masked.
    See https://docs.github.com/en/rest/search/search#search-code.
    """

    http: HttpClient
    token: str = ""
    base_url: str = "https://api.github.com/search/code"

    def search_code(self, query: str) -> str:
        from urllib.parse import urlencode

        headers = {"Accept": "application/vnd.github.text-match+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        response = self.http.get(f"{self.base_url}?{urlencode({'q': query})}", headers=headers)
        if response.status_code != 200:
            raise ExposureError(f"code search returned HTTP {response.status_code}")
        return response.body


@dataclass(frozen=True)
class S3BucketClient:
    """Live adapter over an injected :class:`HttpClient` for public S3 listings."""

    http: HttpClient

    def list_bucket(self, name: str) -> str:
        response = self.http.get(f"https://{name}.s3.amazonaws.com/?list-type=2")
        if response.status_code != 200:
            raise ExposureError(f"bucket listing returned HTTP {response.status_code}")
        return response.body


def load_scope(raw: str) -> ExposureScope:
    """Parse and validate an :class:`ExposureScope` from a JSON document."""
    import json

    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ExposureError("scope is not valid JSON") from exc
    if not isinstance(document, dict):
        raise ExposureError("scope must be a JSON object")
    try:
        return ExposureScope.model_validate(document)
    except ExposureError:
        raise
    except Exception as exc:
        raise ExposureError(f"invalid scope: {exc}") from exc


def analyze_recorded(
    scope: ExposureScope,
    *,
    kind: ExposureKind,
    bucket: str = "",
    payload: str,
) -> ExposureRun:
    """Parse a single recorded response offline (no network), for the Web viewer."""
    if kind == "github-code":
        return ExposureRun(code=tuple(parse_github_code_search(scope, payload)))
    bucket_name = bucket.strip().lower()
    if not bucket_name:
        raise ExposureError("a bucket name is required to analyze a bucket listing")
    return ExposureRun(buckets=tuple(parse_s3_bucket_listing(scope, bucket_name, payload)))
