# Native control plane built from the distributed wheel; vendor/ is never copied.
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[api,report]"

FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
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
