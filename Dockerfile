# Multi-Stage Hardened Dockerfile for Zero-Trust Secrets Mesh
# Author: Shruti Bawase

FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="zero-trust-secrets-mesh" \
      org.opencontainers.image.description="SPIFFE Workload Identity, Ephemeral JIT Secrets, Envelope KMS Rotation & mTLS CA" \
      org.opencontainers.image.authors="Shruti Bawase <shrutibawase01@gmail.com>" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.source="https://github.com/shrutibawase/zero-trust-secrets-mesh"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app" \
    SECRETS_MESH_PORT="9110"

RUN groupadd --gid 10001 vaultmesh && \
    useradd --uid 10001 --gid vaultmesh --shell /sbin/nologin --create-home vaultmesh

WORKDIR /app

COPY --from=builder /install /usr/local
COPY --chown=vaultmesh:vaultmesh . /app

USER 10001:10001

EXPOSE 9110

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9110/healthz', timeout=3)"

CMD ["python", "-c", "import os; from mesh.metrics_exporter import serve_secrets_http; serve_secrets_http('0.0.0.0', int(os.environ.get('SECRETS_MESH_PORT', '9110'))).serve_forever()"]
