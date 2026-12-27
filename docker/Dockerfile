# Native control plane built from the distributed wheel; vendor/ is never copied.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[api,report]"

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OLYMPUS_STATE_DIR=/data/state
COPY --from=build /wheels /wheels
COPY --chown=0:0 deploy/security/scanner-runtime-attestation.json \
    /etc/olympus/scanner-runtime.json
# The runtime-isolation trust anchor must be root-owned and not group/other
# writable, or require_scanner_isolation() rejects it. COPY preserves the build
# context's mode (0664 under a lax umask), so pin it here (builder-agnostic).
RUN chmod 0444 /etc/olympus/scanner-runtime.json
RUN pip install --no-cache-dir --no-index --find-links=/wheels "olympus-security[api,report]" \
    && rm -rf /wheels \
    && groupadd --gid 10001 olympus \
    && useradd --uid 10001 --gid 10001 --no-create-home olympus \
    && mkdir /data && chown 10001:10001 /data
USER 10001:10001
WORKDIR /data
EXPOSE 8443 8600
ENTRYPOINT ["olympus"]
CMD ["themis", "serve"]
