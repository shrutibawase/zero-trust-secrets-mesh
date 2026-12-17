"""
Automated Unit Test Suite for Zero-Trust Secrets Mesh
Covers SPIFFE SVID Attestation, Dynamic Secret Leasing, Envelope KMS Rotation & Path ACLs
Author: Shruti Bawase
"""

import unittest

from mesh.spiffe_attestor import SPIFFEAttestor, SVIDVerificationError
from mesh.dynamic_secrets import DynamicSecretsEngine, LeaseError
from mesh.envelope_kms import EnvelopeKMSEngine, DecryptionError
from mesh.policy_enforcer import ZeroTrustPolicyEnforcer, PathPolicyRule


class TestZeroTrustSecretsMesh(unittest.TestCase):

    def test_spiffe_svid_issuance_expiry_and_tamper_detection(self):
        attestor = SPIFFEAttestor(trust_domain="prod.mesh.local", max_ttl_seconds=1800)
        svid = attestor.issue_svid("payments", "pay-api", ttl_seconds=600, now=1000.0)

        claims = attestor.verify_svid(svid.token, now=1300.0)
        self.assertEqual(claims["sub"], "spiffe://prod.mesh.local/ns/payments/sa/pay-api")

        with self.assertRaises(SVIDVerificationError):
            attestor.verify_svid(svid.token, now=1605.0)

        tampered = svid.token[:-4] + "AAAA"
        with self.assertRaises(SVIDVerificationError):
            attestor.verify_svid(tampered, now=1200.0)

    def test_dynamic_secrets_renewal_max_ttl_and_revocation(self):
        engine = DynamicSecretsEngine(default_ttl_seconds=300, max_ttl_seconds=900)
        spiffe_id = "spiffe://prod.mesh.local/ns/orders/sa/worker"

        lease = engine.issue_dynamic_credentials(spiffe_id, role="orders-rw", now=1000.0)
        self.assertTrue(lease.is_active(1200.0))

        # Renew respects max_expires_at ceiling (1900.0)
        renewed = engine.renew_lease(lease.lease_id, increment_seconds=1500, now=1200.0)
        self.assertEqual(renewed.expires_at, 1900.0)

        # Revocation invalidates immediately and blocks renewal
        engine.revoke_lease(lease.lease_id)
        self.assertFalse(lease.is_active(1250.0))
        with self.assertRaises(LeaseError):
            engine.renew_lease(lease.lease_id, 300, now=1260.0)

    def test_envelope_kms_encryption_rotation_and_mac_tampering(self):
        kms = EnvelopeKMSEngine()
        env_v1 = kms.encrypt("postgresql://jit-user:secret@db:5432/prod")
        self.assertEqual(env_v1["kek_version"], 1)

        new_ver = kms.rotate_master_key()
        self.assertEqual(new_ver, 2)

        # v1 remains decryptable
        self.assertEqual(kms.decrypt(env_v1), "postgresql://jit-user:secret@db:5432/prod")

        # Rewrap upgrades DEK to KEK v2 without data loss
        env_v2 = kms.rewrap_envelope(env_v1)
        self.assertEqual(env_v2["kek_version"], 2)
        self.assertEqual(kms.decrypt(env_v2), "postgresql://jit-user:secret@db:5432/prod")

        # Tampered MAC fails decryption
        bad_env = dict(env_v2)
        bad_env["ciphertext_b64"] = "AAAA" + bad_env["ciphertext_b64"][4:]
        with self.assertRaises(DecryptionError):
            kms.decrypt(bad_env)

    def test_policy_enforcer_default_deny_explicit_deny_and_mfa(self):
        enforcer = ZeroTrustPolicyEnforcer([
            PathPolicyRule("spiffe://prod/ns/pay/*", "db/creds/pay-*", {"read", "lease"}),
            PathPolicyRule("spiffe://prod/ns/pay/*", "db/creds/pay-admin", {"deny"}),
            PathPolicyRule("*", "secret/breakglass/*", {"read"}, require_mfa=True),
        ])

        self.assertTrue(enforcer.authorize("spiffe://prod/ns/pay/sa/api", "db/creds/pay-ro", "lease").allowed)
        # Explicit deny overrides wildcard allow
        self.assertFalse(enforcer.authorize("spiffe://prod/ns/pay/sa/api", "db/creds/pay-admin", "read").allowed)
        # Default deny on unmatched path
        self.assertFalse(enforcer.authorize("spiffe://prod/ns/pay/sa/api", "secret/hr/payroll", "read").allowed)
        # MFA enforcement
        self.assertFalse(enforcer.authorize("spiffe://prod/ns/ops/sa/admin", "secret/breakglass/key", "read", False).allowed)
        self.assertTrue(enforcer.authorize("spiffe://prod/ns/ops/sa/admin", "secret/breakglass/key", "read", True).allowed)


if __name__ == "__main__":
    unittest.main()
