# Mutual TLS (mTLS) Mesh CA, OIDC Cloud Federation & Cryptographic Audit Guide

**Author**: Shruti Bawase  
**Scope**: `mesh/mtls_ca.py`, `mesh/oidc_federation.py`, `mesh/secret_scanner.py`, `mesh/audit_ledger.py`, `mesh/mesh_controller.py`  

---

## 1. Mutual TLS (mTLS) Workload Certificate Authority (`mtls_ca.py`)

Service-to-service traffic uses short-lived workload certificates stamped with the pod's SPIFFE URI SAN:
- **Short TTL**: Default 1-hour lifetime prevents long-term certificate compromise.
- **Instant CRL Revocation**: `revoke_certificate(serial_number)` immediately invalidates compromised pod identities during `verify_mtls_handshake()`.
- **Strict Trust Domain Boundary**: Cross-domain peer handshakes are denied unless federated via explicit trust bundles.

---

## 2. OIDC Workload Federation (`oidc_federation.py`)

Rather than injecting static `AWS_SECRET_ACCESS_KEY` or Azure `CLIENT_SECRET` variables into pods:
1. Workloads authenticate internally using their signed SPIFFE JWT-SVID (`sub = spiffe://.../ns/<ns>/sa/<sa>`).
2. `OIDCFederationBroker` validates the SVID and checks `FederatedTrustMapping` (`spiffe_pattern` + target IAM Role / Managed Identity).
3. Issues ephemeral **AWS STS (`ASIA...`)** or **Azure Entra ID Bearer (`api://AzureADTokenExchange`)** tokens valid for `15m–1h`.

---

## 3. Shannon Entropy Leak Detection (`secret_scanner.py`)

Detects leaked static credentials across manifests using dual-layer inspection:
- **Deterministic Regex Signatures**: `aws_access_key`, `pem_private_key`, `azure_storage_key`, `github_token`, `jwt_bearer`.
- **Shannon Entropy Threshold**: $H(X) = -\sum p_i \log_2 p_i \ge 4.3$ catches unrecognized high-entropy tokens inside string literals.

---

## 4. Tamper-Evident SHA-256 Audit Ledger (`audit_ledger.py`)

Every control-plane action (`workload.onboard`, `secret.lease` `ALLOW`/`DENY`, `oidc.federate`, `workload.revoke`) is appended to an immutable hash-linked ledger where `entry_hash = SHA256(seq || timestamp || payload || prev_hash)`.
