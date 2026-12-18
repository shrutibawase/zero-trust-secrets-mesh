# Security & Cryptographic Threat Model

**Maintainer:** [Shruti Bawase](https://github.com/shrutibawase) (`shrutibawase01@gmail.com`)

---

## Zero-Trust Cryptographic Guardrails

1. **Short-Lived Identity & Certificate Bounds**: SPIFFE JWT-SVIDs default to `15m` (`<= 1h` max TTL); mTLS peer certificates include explicit CRL serial revocation checking.
2. **Ephemeral Lease Isolation**: Dynamic PostgreSQL/Cloud leases enforce a hard `1800s` maximum lifetime and can be bulk-revoked per SPIFFE workload (`revoke_by_spiffe_id`).
3. **Envelope Encryption Integrity**: Every secret is encrypted with an isolated 256-bit DEK and Encrypt-then-MAC (`HMAC-SHA256`) verification; master KEK rotation preserves zero-downtime decryption.
4. **Default-Deny Path Policy**: Explicit `deny` rules override wildcards, and break-glass secret paths require verified MFA elevation (`mfa_verified=True`).
5. **Hash-Chained Audit Trail**: All access events link sequentially via SHA-256 hashes (`MeshAuditLedger.verify_chain()`).

## Vulnerability Disclosure

Please report security findings responsibly to `shrutibawase01@gmail.com`.
