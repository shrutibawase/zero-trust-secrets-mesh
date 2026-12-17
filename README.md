# 🔐 Zero-Trust Secrets Mesh

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![SPIFFE](https://img.shields.io/badge/SPIFFE-Workload_Identity-10b981?style=for-the-badge)](https://spiffe.io)
[![Zero Trust](https://img.shields.io/badge/Zero_Trust-JIT_Secrets-8B5CF6?style=for-the-badge)](https://cisa.gov)

> **Architected by:** [Shruti Bawase](https://github.com/shrutibawase)  
> **Production Caliber:** Cryptographic SPIFFE SVID Workload Attestation, Dynamic Ephemeral JIT Secret Leasing, Envelope KMS Key Rotation, and Zero-Trust Path Policy Enforcement.

---

## 🏛️ Eliminating Static Secrets in Kubernetes & Cloud Workloads

Static long-lived API keys and shared database passwords are the #1 root cause of lateral movement during cluster breaches. **Zero-Trust Secrets Mesh** replaces static credentials with cryptographic ephemeral identities:

- **SPIFFE Workload Identity Attestor**: Issues short-lived HMAC/cryptographically signed SVID tokens bound to Kubernetes namespace & ServiceAccount (`spiffe://prod.cluster/ns/<ns>/sa/<sa>`).
- **Dynamic Just-In-Time (JIT) Leasing**: Generates ephemeral PostgreSQL & Azure Cloud credentials with hard TTL expiration and instant revocation.
- **Envelope KMS Rotation**: Separates Master Key Wrapping Keys (KEK) from per-secret Data Encryption Keys (DEK) for zero-downtime key rotation.
