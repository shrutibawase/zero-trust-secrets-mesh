# 🔐 Zero-Trust Secrets Mesh

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![SPIFFE](https://img.shields.io/badge/SPIFFE-Workload_Identity-10b981?style=for-the-badge)](https://spiffe.io)
[![Zero Trust](https://img.shields.io/badge/Zero_Trust-JIT_Secrets-8B5CF6?style=for-the-badge)](https://cisa.gov)

> **Architected by:** [Shruti Bawase](https://github.com/shrutibawase)  
> **Production Caliber:** Cryptographic SPIFFE SVID Workload Attestation, Dynamic Ephemeral JIT Secret Leasing, Envelope KMS Key Rotation, and Zero-Trust Path Policy Enforcement.

---

## 🏛️ Eliminating Static Secrets in Kubernetes & Cloud Workloads

Static long-lived API keys and shared database passwords create unnecessary lateral-movement risk during cluster incidents. **Zero-Trust Secrets Mesh** replaces static credentials with cryptographic ephemeral identities:

1. **SPIFFE Workload Identity Attestor (`mesh/spiffe_attestor.py`)**: Issues and verifies HMAC-SHA256 signed JWT-SVID tokens bound to Kubernetes namespace & ServiceAccount (`spiffe://prod.zero-trust.local/ns/<ns>/sa/<sa>`).
2. **Dynamic JIT Secret Leasing (`mesh/dynamic_secrets.py`)**: Generates short-lived PostgreSQL & Azure STS credentials with renewable leases, hard max TTL bounds, and instant revocation/sweeping.
3. **Envelope KMS & Key Rotation (`mesh/envelope_kms.py`)**: Separates 256-bit Data Encryption Keys (DEKs) from Master Key Encryption Keys (KEKs) with Encrypt-then-MAC integrity and zero-downtime `v1 -> v2` DEK re-wrapping.
4. **Default-Deny Path Policy Enforcer (`mesh/policy_enforcer.py`)**: Evaluates SPIFFE ID patterns against secret-path globs with explicit `deny` overrides and MFA gates for break-glass paths.
5. **Mutual TLS CA & OIDC Cloud Federation (`mesh/mtls_ca.py`, `mesh/oidc_federation.py`)**: Issues short-lived X.509 workload certificates with CRL revocation and exchanges JWT-SVIDs for AWS STS / Azure Managed Identity tokens.
6. **Secret Entropy Scanner & SHA-256 Audit Ledger (`mesh/secret_scanner.py`, `mesh/audit_ledger.py`, `mesh/mesh_controller.py`)**: Detects leaked credentials via Shannon entropy + regex rules and records every access in a tamper-evident hash chain.
7. **External Secrets Operator, Prometheus & Hardened Packaging (`mesh/eso_generator.py`, `mesh/metrics_exporter.py`, `Dockerfile`, `deploy/`)**: Compiles `external-secrets.io/v1beta1` CRDs, serves OpenMetrics (`/metrics`, `/status`, `/healthz` on `:9110`), and ships a non-root `USER 10001:10001` Docker image + Helm Chart.

---

## 💻 Quick Start & Verification

```bash
git clone https://github.com/shrutibawase/zero-trust-secrets-mesh.git
cd zero-trust-secrets-mesh
pip install -r requirements.txt

# Run Zero-Trust Secrets Mesh & Control-Plane Federation Demos
python cli.py
python cli.py --mesh
python cli.py --mesh --json

# Execute Unit & E2E Integration Tests (12/12 Passing)
python -m unittest discover tests -v
```

### Container & Kubernetes Helm Deployment
```bash
# Non-root Docker image
docker build -t zero-trust-secrets-mesh:1.0.0 .
docker run -d -p 9110:9110 --read-only zero-trust-secrets-mesh:1.0.0

# Kubernetes Helm Chart
helm upgrade --install secrets-mesh ./deploy/helm/secrets-mesh --namespace security-ops --create-namespace
```

---

## 📖 Architecture Documentation

- [Zero-Trust SPIFFE Workload Identity, JIT Secrets & Envelope KMS Architecture](docs/spiffe-and-jit-secrets-architecture.md)
- [Mutual TLS (mTLS) Mesh CA, OIDC Cloud Federation & Cryptographic Audit Guide](docs/mtls-federation-and-auditing.md)
- [Production Docker, Helm & External Secrets Operator (ESO) Guide](docs/production-secrets-deployment.md)
- [Cryptographic Threat Model & Security Policy](SECURITY.md)
- [Release Changelog (v1.0.0)](CHANGELOG.md)

---

**Release Sign-Off:** `v1.0.0` Production Ready — Architected by [Shruti Bawase](https://github.com/shrutibawase)
