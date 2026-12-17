# Zero-Trust SPIFFE Workload Identity, JIT Secrets & Envelope KMS Architecture

**Author**: Shruti Bawase  
**Scope**: `mesh/spiffe_attestor.py`, `mesh/dynamic_secrets.py`, `mesh/envelope_kms.py`, `mesh/policy_enforcer.py`  

---

## 1. End-to-End Authentication & Secret Leasing Flow

```mermaid
sequenceDiagram
    autonumber
    participant Pod as Kubernetes Pod (payment-api)
    participant Attestor as SPIFFEAttestor
    participant Policy as ZeroTrustPolicyEnforcer
    participant Vault as DynamicSecretsEngine
    participant KMS as EnvelopeKMSEngine

    Pod->>Attestor: Request JWT-SVID (ns=payments, sa=payment-api)
    Attestor-->>Pod: Signed SVID (spiffe://prod.zero-trust.local/ns/payments/sa/payment-api)
    Pod->>Policy: Request lease on db/creds/payments-rw + SVID
    Policy->>Attestor: Verify signature, TTL & trust domain
    Policy-->>Vault: AUTHORIZED
    Vault-->>Pod: Ephemeral DB User & Secret (TTL=300s, MaxTTL=1800s)
    Vault->>KMS: Encrypt secret via DEK wrapped with active KEK v2
```

---

## 2. Cryptographic & Policy Guarantees

1. **Zero Static Credentials**: Workloads authenticate purely via signed short-lived SVIDs (`<= 1h` max TTL) bound to Kubernetes namespace & ServiceAccount.
2. **Default-Deny Path RBAC**: `ZeroTrustPolicyEnforcer` denies all paths by default, allows explicit glob rules, gives explicit `deny` precedence over wildcards, and enforces MFA verification (`mfa_verified=True`) on break-glass paths.
3. **Envelope Encryption & Zero-Downtime KEK Rotation**: Each secret uses an isolated 256-bit DEK with Encrypt-then-MAC (`HMAC-SHA256`). Rotating Master KEK `v1 -> v2` re-wraps only the DEK (`rewrap_envelope`) without exposing plaintext or invalidating `v1` envelopes during rollout.
