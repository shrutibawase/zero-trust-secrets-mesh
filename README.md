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

---

## 💻 Quick Start & Verification

```bash
git clone https://github.com/shrutibawase/zero-trust-secrets-mesh.git
cd zero-trust-secrets-mesh
pip install -r requirements.txt

# Run Zero-Trust Secrets Mesh Demo
python cli.py
python cli.py --json

# Execute Unit Tests (4/4 Passing)
python -m unittest discover tests -v
```

---

## 📖 Architecture Documentation

- [Zero-Trust SPIFFE Workload Identity, JIT Secrets & Envelope KMS Architecture](docs/spiffe-and-jit-secrets-architecture.md)
