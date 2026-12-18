"""
Automated Unit Test Suite for mTLS Mesh CA, OIDC Federation,
Secret Entropy Leak Detection, Cryptographic Audit Ledger & Control Plane
Author: Shruti Bawase
"""

import unittest

from mesh.spiffe_attestor import SPIFFEAttestor
from mesh.mtls_ca import MeshCertificateAuthority, CertificateValidationError
from mesh.oidc_federation import OIDCFederationBroker, FederatedTrustMapping, FederationError
from mesh.secret_scanner import SecretLeakScanner
from mesh.audit_ledger import MeshAuditLedger
from mesh.mesh_controller import SecretsMeshController
from mesh.policy_enforcer import PathPolicyRule


class TestMTLSAndFederation(unittest.TestCase):

    def test_mtls_ca_handshake_crl_revocation_and_tampering(self):
        ca = MeshCertificateAuthority(trust_domain="prod.zero-trust.local")
        c_client = ca.issue_certificate("spiffe://prod.zero-trust.local/ns/pay/sa/api", ttl_seconds=600, now=1000.0)
        c_server = ca.issue_certificate("spiffe://prod.zero-trust.local/ns/orders/sa/svc", ttl_seconds=600, now=1000.0)

        handshake = ca.verify_mtls_handshake(c_client, c_server, now=1200.0)
        self.assertTrue(handshake["mutual_tls_verified"])

        # CRL revocation blocks subsequent handshakes immediately
        ca.revoke_certificate(c_client.serial_number)
        with self.assertRaises(CertificateValidationError):
            ca.verify_mtls_handshake(c_client, c_server, now=1250.0)

        # Foreign domain issuance is rejected
        with self.assertRaises(ValueError):
            ca.issue_certificate("spiffe://evil.cluster/ns/pay/sa/api")

    def test_oidc_federation_azure_aws_and_unauthorized_rejection(self):
        att = SPIFFEAttestor("prod.zero-trust.local")
        sv_pay = att.issue_svid("payments", "pay-api", now=1000.0)
        sv_dev = att.issue_svid("sandbox", "test-pod", now=1000.0)

        broker = OIDCFederationBroker(
            att,
            mappings=[
                FederatedTrustMapping(
                    "spiffe://prod.zero-trust.local/ns/payments/*",
                    "aws",
                    "arn:aws:iam::123456789012:role/PaymentsS3Role",
                    "sts.amazonaws.com",
                ),
                FederatedTrustMapping(
                    "spiffe://prod.zero-trust.local/ns/payments/*",
                    "azure",
                    "mi-payments-prod",
                    "api://AzureADTokenExchange",
                ),
            ],
        )

        aws_res = broker.exchange_svid_for_cloud_token(sv_pay.token, "aws", "arn:aws:iam::123456789012:role/PaymentsS3Role", now=1100.0)
        self.assertTrue(aws_res["federated"])
        self.assertTrue(aws_res["credentials"]["AccessKeyId"].startswith("ASIA"))

        az_res = broker.exchange_svid_for_cloud_token(sv_pay.token, "azure", "mi-payments-prod", now=1100.0)
        self.assertEqual(az_res["audience"], "api://AzureADTokenExchange")

        with self.assertRaises(FederationError):
            broker.exchange_svid_for_cloud_token(sv_dev.token, "azure", "mi-payments-prod", now=1100.0)

    def test_secret_leak_scanner_patterns_and_entropy(self):
        scanner = SecretLeakScanner(entropy_threshold=4.3)
        q = '"'
        sample = "\n".join([
            f'normal_setting = {q}production_cluster_eastus2{q}',
            f'aws_key = {q}AK' + f'IA1234567890ABCDEF{q}',
            f'pem_hdr = {q}-----BEGIN RSA ' + f'PRIVATE KEY-----{q}',
            f'high_ent = {q}x9K2mQ8pL4vR7tW3zN6bY5cF1hJ0{q}',
        ])
        findings = scanner.scan_text(sample, source_name="test.tfvars")
        types = {f["finding_type"] for f in findings}

        self.assertEqual(len(findings), 3)
        self.assertEqual(types, {"aws_access_key", "pem_private_key", "high_entropy_literal"})

    def test_audit_ledger_hash_chain_and_tamper_detection(self):
        ledger = MeshAuditLedger()
        ledger.record("svid.issue", "spiffe://prod/ns/pay/sa/api", "svid", "ISSUED")
        ledger.record("secret.lease", "spiffe://prod/ns/pay/sa/api", "db/creds/pay", "ALLOW")
        self.assertTrue(ledger.verify_chain())

        # Mutate historical event directly -> hash chain check fails
        ledger._events[0].outcome = "DENY"
        self.assertFalse(ledger.verify_chain())

    def test_secrets_mesh_controller_end_to_end(self):
        ctrl = SecretsMeshController(
            policy_rules=[PathPolicyRule("spiffe://prod.zero-trust.local/ns/pay/*", "db/creds/pay-*", {"lease"})],
            federation_mappings=[FederatedTrustMapping("spiffe://prod.zero-trust.local/ns/pay/*", "azure", "mi-pay", "api://AzureADTokenExchange")],
        )
        bundle = ctrl.onboard_workload("pay", "api")
        sec = ctrl.request_dynamic_secret(bundle["svid"].token, "db/creds/pay-ro", "pay-ro")
        self.assertTrue(sec["authorized"])
        self.assertIn("ciphertext_b64", sec["encrypted_envelope"])

        fed = ctrl.federate_cloud_access(bundle["svid"].token, "azure", "mi-pay")
        self.assertTrue(fed["federated"])

        with self.assertRaises(PermissionError):
            ctrl.request_dynamic_secret(bundle["svid"].token, "secret/admin/root", "admin")

        rev = ctrl.revoke_workload(bundle["svid"].spiffe_id, bundle["certificate"].serial_number)
        self.assertEqual(rev["revoked_leases_count"], 1)
        self.assertTrue(ctrl.audit.verify_chain())


if __name__ == "__main__":
    unittest.main()
