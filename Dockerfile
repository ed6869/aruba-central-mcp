# syntax=docker/dockerfile:1
# Aruba Central (New Central) MCP server - MONITORING profile (read-only).
# One container = one customer tenant. Credentials are injected at runtime
# (environment or Docker secrets), never baked into the image.

ARG PYTHON_IMAGE=python:3.11-slim-bookworm

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.lock /tmp/requirements.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements.lock \
 && find /opt/venv -name '__pycache__' -type d -prune -exec rm -rf {} +

FROM ${PYTHON_IMAGE}
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="aruba-central-mcp-monitoring" \
      org.opencontainers.image.description="Community MCP server exposing read-only Aruba Central (New Central) monitoring tools" \
      org.opencontainers.image.source="https://github.com/ed6869/aruba-central-mcp" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8001

RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin mcp

COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY auth.py settings.py mcp_app.py version.py server_monitoring.py ./
COPY tools/ ./tools/
# Write/config tools are not part of the monitoring image.
RUN rm -rf ./tools/config ./tools/persona.py ./tools/data/build_catalog.py \
 && find /app -name '__pycache__' -type d -prune -exec rm -rf {} + \
 && chmod -R a-w /app

USER 10001:10001
EXPOSE 8001
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('MCP_PORT','8001'), timeout=4)"]

ENTRYPOINT ["python", "/app/server_monitoring.py"]
