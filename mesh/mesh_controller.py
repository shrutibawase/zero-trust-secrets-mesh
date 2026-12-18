"""
Unified Zero-Trust Secrets Mesh Control Plane
Orchestrates SPIFFE SVID issuance, mTLS peer certificates, OIDC cloud federation,
Path ACL enforcement, dynamic JIT secret leasing, envelope KMS, and SHA-256 auditing.
Author: Shruti Bawase
"""

from typing import Dict, Any, List, Optional

from mesh.spiffe_attestor import SPIFFEAttestor, WorkloadSVID
from mesh.mtls_ca import MeshCertificateAuthority, MeshCertificate
from mesh.oidc_federation import OIDCFederationBroker, FederatedTrustMapping
from mesh.policy_enforcer import ZeroTrustPolicyEnforcer, PathPolicyRule
from mesh.dynamic_secrets import DynamicSecretsEngine
from mesh.envelope_kms import EnvelopeKMSEngine
from mesh.audit_ledger import MeshAuditLedger


class SecretsMeshController:
    """Central control plane enforcing Zero-Trust identity and secret leasing."""

    def __init__(
        self,
        trust_domain: str = "prod.zero-trust.local",
        policy_rules: Optional[List[PathPolicyRule]] = None,
        federation_mappings: Optional[List[FederatedTrustMapping]] = None,
    ):
        self.trust_domain = trust_domain
        self.attestor = SPIFFEAttestor(trust_domain=trust_domain)
        self.ca = MeshCertificateAuthority(trust_domain=trust_domain)
        self.enforcer = ZeroTrustPolicyEnforcer(policy_rules)
        self.federation = OIDCFederationBroker(self.attestor, federation_mappings)
        self.vault = DynamicSecretsEngine()
        self.kms = EnvelopeKMSEngine()
        self.audit = MeshAuditLedger()

    def onboard_workload(
        self,
        namespace: str,
        service_account: str,
        ttl_seconds: int = 900,
    ) -> Dict[str, Any]:
        svid: WorkloadSVID = self.attestor.issue_svid(namespace, service_account, ttl_seconds=ttl_seconds)
        cert: MeshCertificate = self.ca.issue_certificate(svid.spiffe_id, ttl_seconds=ttl_seconds)
        self.audit.record("workload.onboard", svid.spiffe_id, f"cert:{cert.serial_number}", "ISSUED")
        return {"svid": svid, "certificate": cert}

    def request_dynamic_secret(
        self,
        svid_token: str,
        secret_path: str,
        role: str,
        backend: str = "postgresql",
        mfa_verified: bool = False,
    ) -> Dict[str, Any]:
        claims = self.attestor.verify_svid(svid_token)
        spiffe_id = claims["sub"]

        decision = self.enforcer.authorize(
            spiffe_id=spiffe_id,
            secret_path=secret_path,
            capability="lease",
            mfa_verified=mfa_verified,
        )
        if not decision.allowed:
            self.audit.record("secret.lease", spiffe_id, secret_path, "DENY")
            raise PermissionError(decision.reason)

        lease = self.vault.issue_dynamic_credentials(spiffe_id, role=role, backend=backend)
        encrypted_envelope = self.kms.encrypt(lease.ephemeral_secret)
        self.audit.record("secret.lease", spiffe_id, secret_path, "ALLOW")

        return {
            "authorized": True,
            "lease": lease.to_public_dict(),
            "encrypted_envelope": encrypted_envelope,
        }

    def federate_cloud_access(
        self,
        svid_token: str,
        cloud: str,
        target_role_or_mi: str,
    ) -> Dict[str, Any]:
        res = self.federation.exchange_svid_for_cloud_token(
            svid_token=svid_token,
            cloud=cloud,
            target_role_or_mi=target_role_or_mi,
        )
        self.audit.record("oidc.federate", res["spiffe_id"], f"{cloud}:{target_role_or_mi}", "ISSUED")
        return res

    def revoke_workload(self, spiffe_id: str, cert_serial: str) -> Dict[str, Any]:
        self.ca.revoke_certificate(cert_serial)
        revoked_leases = self.vault.revoke_by_spiffe_id(spiffe_id)
        self.audit.record("workload.revoke", spiffe_id, f"cert:{cert_serial}", "REVOKED")
        return {
            "spiffe_id": spiffe_id,
            "revoked_cert_serial": cert_serial,
            "revoked_leases_count": revoked_leases,
        }
