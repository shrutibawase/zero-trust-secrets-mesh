# Production Docker, Helm & External Secrets Operator (ESO) Guide

**Author**: Shruti Bawase  
**Release Version**: `v1.0.0`  
**Deployment Targets**: Hardened Non-Root Docker, Kubernetes Helm, External Secrets Operator `v1beta1`, Prometheus & Grafana  

---

## 1. Containerized Control-Plane Deployment

Build and run the hardened non-root container (`USER 10001:10001`):

```bash
docker build -t zero-trust-secrets-mesh:1.0.0 .
docker run -d --name secrets-mesh \
  -p 9110:9110 \
  --read-only \
  --security-opt no-new-privileges:true \
  zero-trust-secrets-mesh:1.0.0
```

### Exposed Endpoints
- `GET http://127.0.0.1:9110/healthz` -> JSON liveness & readiness probe
- `GET http://127.0.0.1:9110/status` -> Live mTLS, OIDC & SHA-256 audit status
- `GET http://127.0.0.1:9110/metrics` -> Prometheus OpenMetrics exposition

---

## 2. Kubernetes Production Helm Installation

```bash
helm upgrade --install secrets-mesh ./deploy/helm/secrets-mesh \
  --namespace security-ops \
  --create-namespace \
  --set replicaCount=2
```

---

## 3. Syncing Dynamic Secrets via External Secrets Operator (ESO)

Generate a `ClusterSecretStore` and namespace-scoped `ExternalSecret` manifest bound to SPIFFE workload identity (`refreshInterval: 5m`):

```python
from mesh.eso_generator import ESOManifestGenerator
print(ESOManifestGenerator.compile_cluster_secret_store())
print(ESOManifestGenerator.compile_external_secret(
    "payments-db", "payments", "db/creds/payments-rw", "payments-db-creds", ["username", "password"]
))
```
