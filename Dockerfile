# Self-hosted ScopeGuard gateway: one process. SQLite on /data by default, Postgres via SCOPEGUARD_DB_URL.
# Release images are built by .github/workflows/release.yml, signed with cosign and shipped with an SBOM.

# ---- build: compile wheels in a throwaway stage so the runtime image has no pip cache or build tools
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY scopeguard ./scopeguard
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[postgres,drafter]"

# ---- runtime
FROM python:3.12-slim
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="ScopeGuard" \
      org.opencontainers.image.description="Purpose-bound access control and tamper-evident audit for AI agents" \
      org.opencontainers.image.source="https://github.com/zerohedgequant/scopeguard" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="LicenseRef-ScopeGuard-Commercial"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SCOPEGUARD_DB_URL=sqlite:////data/scopeguard.db
# Apply the latest Debian security fixes on every build; the base tag alone can lag by weeks.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels "scopeguard[postgres,drafter]" && rm -rf /wheels \
    && pip uninstall -y pip setuptools wheel 2>/dev/null || true
RUN useradd -r -u 10001 sg && mkdir /data && chown sg /data
USER 10001
WORKDIR /data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"
CMD ["python", "-m", "scopeguard", "serve", "--host", "0.0.0.0", "--port", "8080"]
