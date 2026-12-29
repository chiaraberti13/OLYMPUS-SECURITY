"""Offline surface pages: Argus, Artemis, Helios, Hermes and Proteus."""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse
from starlette.responses import Response

from olympus.argus.archive import ArchiveError, build_archive_intel, parse_cdx_response
from olympus.argus.asn import AsnError, AsnParseError, build_asn_intel, parse_announced_prefixes
from olympus.argus.breach import BreachError, build_breach_intel, parse_breach_response
from olympus.argus.ct import CertificateTransparencyError, parse_crtsh_response
from olympus.argus.devices import DeviceScopeError
from olympus.argus.devices import analyze_recorded as analyze_devices
from olympus.argus.devices import load_scope as load_device_scope
from olympus.argus.graph import investigation_from_dict
from olympus.argus.metadata import (
    MAX_FILE_BYTES,
    MetadataError,
    build_metadata_asset,
    build_metadata_findings,
    extract_metadata,
)
from olympus.argus.reputation import (
    ReputationError,
    aggregate_verdict,
    build_reputation_intel,
    parse_abuseipdb,
    parse_greynoise_community,
)
from olympus.artemis.fingerprint import Fingerprint, fingerprint_response
from olympus.artemis.http import HttpResponse
from olympus.artemis.snapshot import SnapshotError, parse_gallery_manifest
from olympus.core.i18n import msg
from olympus.helios.attack_path import AttackPathScopeError
from olympus.helios.attack_path import analyze_recorded as analyze_attack_paths
from olympus.helios.attack_path import load_scope as load_ad_scope
from olympus.helios.scanner import identify_banner, is_risky, sanitize_banner, service_for
from olympus.hermes.exposure import ExposureError, ExposureKind, analyze_recorded, load_scope
from olympus.hermes.scanner import scan_text
from olympus.proteus.campaign import validate_campaign_metadata
from olympus.themis.web_context import WebContext, WebSession


def _parse_header_lines(raw: str) -> dict[str, str]:
    """Parse ``Name: value`` lines into a header map (offline, shape only)."""
    headers: dict[str, str] = {}
    for line in raw.splitlines():
        item = line.strip()
        if not item:
            continue
        name, separator, value = item.partition(":")
        if not separator:
            raise ValueError(msg("each header line must be 'Name: value'"))
        headers[name.strip()] = value.strip()
    return headers


#: Deterministic render targets for an investigation graph, offered in the Web
#: export form. Each maps to a zero-argument renderer on ``Investigation``.
_GRAPH_EXPORT_FORMATS: tuple[tuple[str, str], ...] = (
    ("graphml", "GraphML (Gephi / Neo4j / yEd)"),
    ("maltego", "Maltego connectivity CSV"),
    ("dot", "Graphviz DOT"),
    ("mermaid", "Mermaid diagram"),
)

#: Cap on a pasted investigation JSON for the Web export form.
_GRAPH_EXPORT_MAX_BYTES = 2_000_000

#: Cap on a pasted Artemis snapshot gallery manifest (embeds base64 thumbnails).
_SNAPSHOT_GALLERY_MAX_BYTES = 25_000_000

#: Cap on a pasted recorded exposure response for the offline Hermes analyzer.
_EXPOSURE_WEB_MAX_BYTES = 5_000_000

#: Cap on a pasted recorded host-search response for the offline device analyzer.
_DEVICE_EXPOSURE_MAX_BYTES = 10_000_000
_ATTACK_PATH_MAX_BYTES = 50_000_000

#: The exposure sources the offline Web analyzer can parse.
_EXPOSURE_KINDS: tuple[ExposureKind, ...] = ("github-code", "open-bucket")


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_argus = web.requires("argus:read")
    reads_artemis = web.requires("artemis:read")
    reads_helios = web.requires("helios:read")
    reads_hermes = web.requires("hermes:read")
    reads_proteus = web.requires("proteus:read")

    def _argus_context(
        session: WebSession,
        *,
        domain: str = "",
        payload_text: str = "",
        result: dict[str, object] | None = None,
        error: str | None = None,
        meta_result: dict[str, object] | None = None,
        meta_error: str | None = None,
        asn_value: str = "",
        asn_payload_text: str = "",
        asn_result: dict[str, object] | None = None,
        asn_error: str | None = None,
        arc_domain: str = "",
        arc_payload_text: str = "",
        arc_result: dict[str, object] | None = None,
        arc_error: str | None = None,
        brc_subject: str = "",
        brc_payload_text: str = "",
        brc_result: dict[str, object] | None = None,
        brc_error: str | None = None,
        rep_ip: str = "",
        rep_greynoise_text: str = "",
        rep_abuseipdb_text: str = "",
        rep_result: dict[str, object] | None = None,
        rep_error: str | None = None,
        gex_json: str = "",
        gex_format: str = "graphml",
        gex_output: str | None = None,
        gex_error: str | None = None,
        dev_scope: str = "",
        dev_payload: str = "",
        dev_result: dict[str, object] | None = None,
        dev_error: str | None = None,
    ) -> dict[str, object]:
        return {
            "domain": domain,
            "payload_text": payload_text,
            "result": result,
            "error": error,
            "meta_result": meta_result,
            "meta_error": meta_error,
            "asn_value": asn_value,
            "asn_payload_text": asn_payload_text,
            "asn_result": asn_result,
            "asn_error": asn_error,
            "arc_domain": arc_domain,
            "arc_payload_text": arc_payload_text,
            "arc_result": arc_result,
            "arc_error": arc_error,
            "brc_subject": brc_subject,
            "brc_payload_text": brc_payload_text,
            "brc_result": brc_result,
            "brc_error": brc_error,
            "rep_ip": rep_ip,
            "rep_greynoise_text": rep_greynoise_text,
            "rep_abuseipdb_text": rep_abuseipdb_text,
            "rep_result": rep_result,
            "rep_error": rep_error,
            "gex_json": gex_json,
            "gex_format": gex_format,
            "gex_output": gex_output,
            "gex_error": gex_error,
            "gex_formats": _GRAPH_EXPORT_FORMATS,
            "dev_scope": dev_scope,
            "dev_payload": dev_payload,
            "dev_result": dev_result,
            "dev_error": dev_error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/argus", response_class=HTMLResponse, include_in_schema=False)
    def argus_page(request: Request, session: WebSession = reads_argus) -> Response:
        return web.page(request, "argus.html", _argus_context(session))

    @router.post("/argus/ct-subdomains", response_class=HTMLResponse, include_in_schema=False)
    def argus_ct_subdomains(
        request: Request,
        csrf_token: Annotated[str, Form()],
        domain: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        try:
            subdomains = parse_crtsh_response(domain, payload)
        except CertificateTransparencyError:
            # Static, structural message: the pasted payload is not a crt.sh JSON
            # array. It never echoes the submitted content.
            return web.page(
                request,
                "argus.html",
                _argus_context(
                    session,
                    domain=domain,
                    payload_text=payload,
                    error=msg(
                        "The payload is not a valid Certificate Transparency JSON array "
                        "(crt.sh ?output=json). Paste the exact response and try again."
                    ),
                ),
                code=422,
            )
        result = {
            "domain": domain.lower().rstrip("."),
            "subdomain_count": len(subdomains),
            "subdomains": subdomains,
        }
        return web.page(
            request,
            "argus.html",
            _argus_context(session, domain=domain, payload_text=payload, result=result),
        )

    @router.post("/argus/metadata", response_class=HTMLResponse, include_in_schema=False)
    async def argus_metadata(
        request: Request,
        csrf_token: Annotated[str, Form()],
        upload: Annotated[UploadFile, File()],
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        # Read at most one byte past the cap so an oversized upload is rejected,
        # never buffered whole.
        data = await upload.read(MAX_FILE_BYTES + 1)
        name = (upload.filename or "upload").rsplit("/", 1)[-1][:255]
        try:
            report = extract_metadata(data, source=name)
        except MetadataError as exc:
            return web.page(
                request,
                "argus.html",
                _argus_context(session, meta_error=str(exc)),
                code=422,
            )
        # The web view shows only redacted tags and finding titles: it never
        # echoes the sensitive values it measures. The full owner-only bundle is
        # available through `olympus argus metadata --output`.
        asset = build_metadata_asset(report)
        findings = [f.title for f in build_metadata_findings(asset.asset_id, report)]
        meta_result: dict[str, object] = {
            "source": report.source,
            "media_type": report.media_type,
            "tags": report.redacted_tags(),
            "sensitive_keys": sorted(report.sensitive),
            "findings": findings,
        }
        return web.page(request, "argus.html", _argus_context(session, meta_result=meta_result))

    @router.post("/argus/asn", response_class=HTMLResponse, include_in_schema=False)
    def argus_asn(
        request: Request,
        csrf_token: Annotated[str, Form()],
        asn: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        try:
            report = parse_announced_prefixes(asn, payload)
        except (AsnError, AsnParseError) as exc:
            return web.page(
                request,
                "argus.html",
                _argus_context(
                    session, asn_value=asn, asn_payload_text=payload, asn_error=str(exc)
                ),
                code=422,
            )
        intel = build_asn_intel(report)
        asn_result: dict[str, object] = {
            **report.to_dict(),
            "findings": [f.title for f in intel.findings],
        }
        return web.page(
            request,
            "argus.html",
            _argus_context(session, asn_value=asn, asn_payload_text=payload, asn_result=asn_result),
        )

    @router.post("/argus/archive", response_class=HTMLResponse, include_in_schema=False)
    def argus_archive(
        request: Request,
        csrf_token: Annotated[str, Form()],
        domain: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        try:
            report = parse_cdx_response(domain, payload)
        except ArchiveError as exc:
            return web.page(
                request,
                "argus.html",
                _argus_context(
                    session, arc_domain=domain, arc_payload_text=payload, arc_error=str(exc)
                ),
                code=422,
            )
        intel = build_archive_intel(report)
        arc_result: dict[str, object] = {
            **report.to_dict(),
            "findings": [f.title for f in intel.findings],
        }
        return web.page(
            request,
            "argus.html",
            _argus_context(
                session, arc_domain=domain, arc_payload_text=payload, arc_result=arc_result
            ),
        )

    @router.post("/argus/breach", response_class=HTMLResponse, include_in_schema=False)
    def argus_breach(
        request: Request,
        csrf_token: Annotated[str, Form()],
        subject: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        # The submitted breach payload may carry sensitive breach-index data, so it is
        # never echoed back into the form (brc_payload_text stays empty); only the parsed,
        # secret-free result (metadata and category labels) is rendered.
        try:
            report = parse_breach_response(subject, payload)
        except BreachError as exc:
            return web.page(
                request,
                "argus.html",
                _argus_context(session, brc_subject=subject, brc_error=str(exc)),
                code=422,
            )
        intel = build_breach_intel(report)
        brc_result: dict[str, object] = {
            **report.to_dict(),
            "findings": [f.title for f in intel.findings],
        }
        return web.page(
            request,
            "argus.html",
            _argus_context(session, brc_subject=subject, brc_result=brc_result),
        )

    @router.post("/argus/reputation", response_class=HTMLResponse, include_in_schema=False)
    def argus_reputation(
        request: Request,
        csrf_token: Annotated[str, Form()],
        ip: Annotated[str, Form()],
        greynoise: Annotated[str, Form()] = "",
        abuseipdb: Annotated[str, Form()] = "",
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)

        def _fail(message: str) -> Response:
            return web.page(
                request,
                "argus.html",
                _argus_context(
                    session,
                    rep_ip=ip,
                    rep_greynoise_text=greynoise,
                    rep_abuseipdb_text=abuseipdb,
                    rep_error=message,
                ),
                code=422,
            )

        if not greynoise.strip() and not abuseipdb.strip():
            return _fail("paste at least one source response (GreyNoise or AbuseIPDB)")
        try:
            observations = []
            if greynoise.strip():
                observations.append(parse_greynoise_community(ip, greynoise))
            if abuseipdb.strip():
                observations.append(parse_abuseipdb(ip, abuseipdb))
            verdict = aggregate_verdict(ip, observations)
        except ReputationError as exc:
            return _fail(str(exc))
        intel = build_reputation_intel(verdict)
        rep_result: dict[str, object] = {
            **verdict.to_dict(),
            "findings": [f.title for f in intel.findings],
        }
        return web.page(
            request,
            "argus.html",
            _argus_context(
                session,
                rep_ip=ip,
                rep_greynoise_text=greynoise,
                rep_abuseipdb_text=abuseipdb,
                rep_result=rep_result,
            ),
        )

    @router.post("/argus/graph-export", response_class=HTMLResponse, include_in_schema=False)
    def argus_graph_export(
        request: Request,
        csrf_token: Annotated[str, Form()],
        investigation: Annotated[str, Form()],
        export_format: Annotated[str, Form()] = "graphml",
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        fmt = export_format if export_format in dict(_GRAPH_EXPORT_FORMATS) else "graphml"

        def _fail(message: str) -> Response:
            return web.page(
                request,
                "argus.html",
                _argus_context(session, gex_json=investigation, gex_format=fmt, gex_error=message),
                code=422,
            )

        if len(investigation.encode("utf-8")) > _GRAPH_EXPORT_MAX_BYTES:
            return _fail(msg("The investigation document exceeds the accepted size."))
        try:
            document = json.loads(investigation)
        except json.JSONDecodeError:
            return _fail(msg("The investigation is not valid JSON."))
        try:
            graph = investigation_from_dict(document)
        except ValueError:
            # Static, structural message: not an Argus investigation export.
            return _fail(
                msg(
                    "The JSON is not an Argus investigation export "
                    "(as written by 'olympus argus investigate')."
                )
            )
        renderers = {
            "graphml": graph.to_graphml,
            "maltego": graph.to_maltego_csv,
            "dot": graph.to_dot,
            "mermaid": graph.to_mermaid,
        }
        return web.page(
            request,
            "argus.html",
            _argus_context(
                session, gex_json=investigation, gex_format=fmt, gex_output=renderers[fmt]()
            ),
        )

    @router.post("/argus/device-exposure", response_class=HTMLResponse, include_in_schema=False)
    def argus_device_exposure(
        request: Request,
        csrf_token: Annotated[str, Form()],
        scope: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_argus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)

        def _fail(message: str) -> Response:
            return web.page(
                request,
                "argus.html",
                _argus_context(session, dev_scope=scope, dev_payload=payload, dev_error=message),
                code=422,
            )

        if len(payload.encode("utf-8")) > _DEVICE_EXPOSURE_MAX_BYTES:
            return _fail(msg("The recorded response exceeds the accepted size."))
        try:
            parsed_scope = load_device_scope(scope)
            run = analyze_devices(parsed_scope, payload)
        except DeviceScopeError as exc:
            return _fail(str(exc))
        return web.page(
            request,
            "argus.html",
            _argus_context(
                session, dev_scope=scope, dev_payload=payload, dev_result=run.manifest()
            ),
        )

    def _artemis_context(
        session: WebSession,
        *,
        url: str = "",
        status: str = "200",
        headers_text: str = "",
        body_text: str = "",
        fingerprints: list[Fingerprint] | None = None,
        analyzed: bool = False,
        error: str | None = None,
        gallery_text: str = "",
        gallery: dict[str, object] | None = None,
        gallery_error: str | None = None,
    ) -> dict[str, object]:
        return {
            "url": url,
            "status": status,
            "headers_text": headers_text,
            "body_text": body_text,
            "fingerprints": fingerprints,
            "analyzed": analyzed,
            "error": error,
            "gallery_text": gallery_text,
            "gallery": gallery,
            "gallery_error": gallery_error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/artemis", response_class=HTMLResponse, include_in_schema=False)
    def artemis_page(request: Request, session: WebSession = reads_artemis) -> Response:
        return web.page(request, "artemis.html", _artemis_context(session))

    @router.post("/artemis/fingerprint", response_class=HTMLResponse, include_in_schema=False)
    def artemis_fingerprint(
        request: Request,
        csrf_token: Annotated[str, Form()],
        url: Annotated[str, Form()],
        headers: Annotated[str, Form()],
        status: Annotated[str, Form()] = "200",
        body: Annotated[str, Form()] = "",
        session: WebSession = reads_artemis,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)

        def _error(message: str) -> Response:
            return web.page(
                request,
                "artemis.html",
                _artemis_context(
                    session,
                    url=url,
                    status=status,
                    headers_text=headers,
                    body_text=body,
                    error=message,
                ),
                code=422,
            )

        try:
            status_code = int(status)
        except ValueError:
            return _error(msg("The status code must be an integer between 100 and 599."))
        if not 100 <= status_code <= 599:
            return _error(msg("The status code must be an integer between 100 and 599."))
        try:
            header_map = _parse_header_lines(headers)
        except ValueError as exc:
            return _error(str(exc))
        response = HttpResponse(
            url=url,
            status=status_code,
            headers=header_map,
            body=body.encode("utf-8"),
        )
        fingerprints = fingerprint_response(response)
        return web.page(
            request,
            "artemis.html",
            _artemis_context(
                session,
                url=url,
                status=status,
                headers_text=headers,
                body_text=body,
                fingerprints=fingerprints,
                analyzed=True,
            ),
        )

    @router.post("/artemis/snapshot-gallery", response_class=HTMLResponse, include_in_schema=False)
    def artemis_snapshot_gallery(
        request: Request,
        csrf_token: Annotated[str, Form()],
        manifest: Annotated[str, Form()],
        session: WebSession = reads_artemis,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        if len(manifest.encode("utf-8")) > _SNAPSHOT_GALLERY_MAX_BYTES:
            return web.page(
                request,
                "artemis.html",
                _artemis_context(
                    session,
                    gallery_text=manifest,
                    gallery_error=msg("The gallery manifest exceeds the accepted size."),
                ),
                code=422,
            )
        try:
            gallery = parse_gallery_manifest(manifest)
        except SnapshotError as exc:
            return web.page(
                request,
                "artemis.html",
                _artemis_context(session, gallery_text=manifest, gallery_error=str(exc)),
                code=422,
            )
        return web.page(
            request,
            "artemis.html",
            _artemis_context(session, gallery_text=manifest, gallery=gallery),
        )

    def _helios_context(
        session: WebSession,
        *,
        banner: str = "",
        port: str = "",
        result: dict[str, object] | None = None,
        error: str | None = None,
        ap_scope: str = "",
        ap_payload: str = "",
        ap_result: dict[str, object] | None = None,
        ap_error: str | None = None,
    ) -> dict[str, object]:
        return {
            "banner": banner,
            "port": port,
            "result": result,
            "error": error,
            "ap_scope": ap_scope,
            "ap_payload": ap_payload,
            "ap_result": ap_result,
            "ap_error": ap_error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/helios", response_class=HTMLResponse, include_in_schema=False)
    def helios_page(request: Request, session: WebSession = reads_helios) -> Response:
        return web.page(request, "helios.html", _helios_context(session))

    @router.post("/helios/identify", response_class=HTMLResponse, include_in_schema=False)
    def helios_identify(
        request: Request,
        csrf_token: Annotated[str, Form()],
        banner: Annotated[str, Form()] = "",
        port: Annotated[str, Form()] = "",
        session: WebSession = reads_helios,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)

        def _error(message: str) -> Response:
            return web.page(
                request,
                "helios.html",
                _helios_context(session, banner=banner, port=port, error=message),
                code=422,
            )

        port_number: int | None = None
        if port.strip():
            try:
                port_number = int(port)
            except ValueError:
                return _error(msg("The port must be an integer between 1 and 65535."))
            if not 1 <= port_number <= 65535:
                return _error(msg("The port must be an integer between 1 and 65535."))
        if not banner.strip() and port_number is None:
            return _error(msg("Provide a banner, a port, or both."))

        sanitized = sanitize_banner(banner.encode("utf-8", errors="replace"))
        banner_service, product = identify_banner(sanitized)
        if banner_service is not None:
            service, identified_from = banner_service, "banner"
        elif port_number is not None and service_for(port_number) != "unknown":
            service, identified_from = service_for(port_number), "port"
        else:
            service, identified_from = "unknown", "none"
        result: dict[str, object] = {
            "port": port_number,
            "service": service,
            "product": product,
            "risky": is_risky(service),
            "identified_from": identified_from,
        }
        return web.page(
            request,
            "helios.html",
            _helios_context(session, banner=banner, port=port, result=result),
        )

    @router.post("/helios/attack-paths", response_class=HTMLResponse, include_in_schema=False)
    def helios_attack_paths(
        request: Request,
        csrf_token: Annotated[str, Form()],
        scope: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_helios,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)

        def _fail(message: str) -> Response:
            return web.page(
                request,
                "helios.html",
                _helios_context(session, ap_scope=scope, ap_payload=payload, ap_error=message),
                code=422,
            )

        if len(payload.encode("utf-8")) > _ATTACK_PATH_MAX_BYTES:
            return _fail(msg("The recorded snapshot exceeds the accepted size."))
        try:
            parsed_scope = load_ad_scope(scope)
            run = analyze_attack_paths(parsed_scope, payload)
        except AttackPathScopeError as exc:
            return _fail(str(exc))
        return web.page(
            request,
            "helios.html",
            _helios_context(session, ap_scope=scope, ap_payload=payload, ap_result=run.manifest()),
        )

    def _hermes_context(
        session: WebSession,
        *,
        text: str = "",
        path: str = "submitted",
        result: dict[str, object] | None = None,
        error: str | None = None,
        exp_scope: str = "",
        exp_kind: str = "github-code",
        exp_bucket: str = "",
        exp_payload: str = "",
        exposure: dict[str, object] | None = None,
        exp_error: str | None = None,
    ) -> dict[str, object]:
        return {
            "text": text,
            "path": path,
            "result": result,
            "error": error,
            "exp_scope": exp_scope,
            "exp_kind": exp_kind,
            "exp_bucket": exp_bucket,
            "exp_payload": exp_payload,
            "exposure": exposure,
            "exp_error": exp_error,
            "exp_kinds": _EXPOSURE_KINDS,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/hermes", response_class=HTMLResponse, include_in_schema=False)
    def hermes_page(request: Request, session: WebSession = reads_hermes) -> Response:
        return web.page(request, "hermes.html", _hermes_context(session))

    @router.post("/hermes/scan", response_class=HTMLResponse, include_in_schema=False)
    def hermes_scan(
        request: Request,
        csrf_token: Annotated[str, Form()],
        text: Annotated[str, Form()] = "",
        path: Annotated[str, Form()] = "submitted",
        session: WebSession = reads_hermes,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        label = path.strip() or "submitted"
        if not text:
            return web.page(
                request,
                "hermes.html",
                _hermes_context(session, text=text, path=label, error=msg("Provide text to scan.")),
                code=422,
            )
        # The core masks every value before it is returned: a raw secret is never
        # rendered back into the page, only a masked rendering and a fingerprint.
        findings = scan_text(text, label)
        result = {
            "finding_count": len(findings),
            "findings": [
                {
                    "rule": item.rule,
                    "path": item.path,
                    "line": item.line,
                    "masked": item.masked,
                    "fingerprint": item.fingerprint,
                }
                for item in findings
            ],
        }
        return web.page(
            request,
            "hermes.html",
            _hermes_context(session, text=text, path=label, result=result),
        )

    @router.post("/hermes/exposure", response_class=HTMLResponse, include_in_schema=False)
    def hermes_exposure(
        request: Request,
        csrf_token: Annotated[str, Form()],
        scope: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        kind: Annotated[str, Form()] = "github-code",
        bucket: Annotated[str, Form()] = "",
        session: WebSession = reads_hermes,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        normalized_kind: ExposureKind = "open-bucket" if kind == "open-bucket" else "github-code"

        def _error(message: str) -> Response:
            return web.page(
                request,
                "hermes.html",
                _hermes_context(
                    session,
                    exp_scope=scope,
                    exp_kind=normalized_kind,
                    exp_bucket=bucket,
                    exp_payload=payload,
                    exp_error=message,
                ),
                code=422,
            )

        if len(payload.encode("utf-8")) > _EXPOSURE_WEB_MAX_BYTES:
            return _error(msg("The recorded response exceeds the accepted size."))
        try:
            parsed_scope = load_scope(scope)
            run = analyze_recorded(
                parsed_scope, kind=normalized_kind, bucket=bucket, payload=payload
            )
        except ExposureError as exc:
            return _error(str(exc))
        return web.page(
            request,
            "hermes.html",
            _hermes_context(
                session,
                exp_scope=scope,
                exp_kind=normalized_kind,
                exp_bucket=bucket,
                exp_payload=payload,
                exposure=run.manifest(),
            ),
        )

    def _proteus_context(
        session: WebSession,
        *,
        form: dict[str, str] | None = None,
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "form": form or {"engagement": "", "subject": "", "sender": "", "landing_url": ""},
            "result": result,
            "error": error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/proteus", response_class=HTMLResponse, include_in_schema=False)
    def proteus_page(request: Request, session: WebSession = reads_proteus) -> Response:
        return web.page(request, "proteus.html", _proteus_context(session))

    @router.post("/proteus/validate", response_class=HTMLResponse, include_in_schema=False)
    def proteus_validate(
        request: Request,
        csrf_token: Annotated[str, Form()],
        engagement: Annotated[str, Form()],
        subject: Annotated[str, Form()],
        sender: Annotated[str, Form()],
        landing_url: Annotated[str, Form()],
        session: WebSession = reads_proteus,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        form = {
            "engagement": engagement,
            "subject": subject,
            "sender": sender,
            "landing_url": landing_url,
        }
        try:
            valid_engagement, valid_subject, valid_sender, valid_landing = (
                validate_campaign_metadata(engagement, subject, sender, landing_url)
            )
        except ValueError as exc:
            # ProteusScopeError is a ValueError; the message is a static validation
            # reason from the shared core, not an echo of the submitted content.
            return web.page(
                request,
                "proteus.html",
                _proteus_context(session, form=form, error=exc.args[0]),
                code=422,
            )
        result: dict[str, object] = {
            "engagement": valid_engagement,
            "subject": valid_subject,
            "sender": valid_sender,
            "landing_url": valid_landing,
        }
        return web.page(
            request,
            "proteus.html",
            _proteus_context(session, form=form, result=result),
        )
