# Changelog

All notable engineering milestones for **Zero-Trust Secrets Mesh** (`shrutibawase/zero-trust-secrets-mesh`) are documented in this file.

## [1.0.0] - 2026-12-19

### Added — Day 3: ESO CRDs, Prometheus Exporter, Helm Chart & `v1.0.0` Release
- External Secrets Operator CRD compiler (`mesh/eso_generator.py`) generating `ClusterSecretStore` and `ExternalSecret` `v1beta1` manifests.
- Prometheus OpenMetrics HTTP server (`mesh/metrics_exporter.py`) serving `/metrics`, `/status`, and `/healthz` on port `9110`.
- Multi-stage non-root `Dockerfile` (`USER 10001:10001`), `.dockerignore`, Helm Chart (`deploy/helm/secrets-mesh/`), and Grafana dashboard JSON (`deploy/grafana_secrets_dashboard.json`).
- Full E2E HTTP & Zero-Trust packaging tests (`tests/test_e2e_mesh.py`), deployment guide (`docs/production-secrets-deployment.md`), and `SECURITY.md`.

### Fixed — Day 3
- Fixed sub-millisecond clock-skew race in `MeshCertificateAuthority.issue_certificate()` by preserving exact `not_before`/`not_after` timestamps (`79653cd`).

### Added — Day 2: mTLS Mesh CA, OIDC Federation, Entropy Scanner & Audit Ledger
- SPIFFE X.509 mTLS Certificate Authority with CRL revocation and peer handshake verification (`mesh/mtls_ca.py`).
- Cloud Workload Identity OIDC Federation Broker (`mesh/oidc_federation.py`) for AWS STS and Azure Entra ID exchange.
- Regex + Shannon entropy hardcoded secret leak scanner (`mesh/secret_scanner.py`), tamper-evident SHA-256 `MeshAuditLedger`, and unified `SecretsMeshController`.

### Added — Day 1: Core SPIFFE Attestor, Dynamic JIT Vault & Envelope KMS
- `SPIFFEAttestor` JWT-SVID issuer/verifier, `DynamicSecretsEngine` lease manager, `EnvelopeKMSEngine` with Encrypt-then-MAC & zero-downtime key rotation, `ZeroTrustPolicyEnforcer`, CLI, and CI workflow.
