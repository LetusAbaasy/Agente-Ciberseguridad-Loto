# syntax=docker/dockerfile:1.7
# Reproducible, rootless, read-only container image for Loto MCP HTTP server.

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml LICENSE NOTICE README.md ./
COPY src ./src

RUN pip install --prefix=/install .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp

# Dedicated non-root user and read-only mount target.
RUN groupadd --gid 10001 loto \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin loto \
    && mkdir -p /data \
    && chown 10001:10001 /data

COPY --from=builder /install /usr/local

USER 10001:10001
WORKDIR /data

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import http.client, sys; c = http.client.HTTPConnection('127.0.0.1', 8765, timeout=3); c.request('GET', '/healthz'); r = c.getresponse(); sys.exit(0 if r.status == 200 else 1)"

ENTRYPOINT ["loto", "mcp", "serve"]
CMD ["--transport", "http", "--host", "0.0.0.0", "--port", "8765", "--root", "/data", "--token-env", "LOTO_MCP_TOKEN"]
