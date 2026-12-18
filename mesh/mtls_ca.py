"""
SPIFFE Mesh Mutual TLS (mTLS) Certificate Authority & Peer Handshake Validator
Issues short-lived workload certificates bound to SPIFFE URI SANs with CRL
revocation tracking and mutual authentication policy checks.
Author: Shruti Bawase
"""

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Any, Set, Optional


class CertificateValidationError(Exception):
    """Raised when an mTLS workload certificate is expired, revoked, or forged."""


@dataclass
class MeshCertificate:
    serial_number: str
    spiffe_id: str
    trust_domain: str
    not_before: float
    not_after: float
    public_fingerprint: str
    ca_signature: str

    def is_valid_time(self, now: Optional[float] = None) -> bool:
        current = now if now is not None else time.time()
        return self.not_before <= current <= self.not_after

    def to_dict(self) -> Dict[str, Any]:
        return {
            "serial_number": self.serial_number,
            "spiffe_id": self.spiffe_id,
            "trust_domain": self.trust_domain,
            "not_before": round(self.not_before, 3),
            "not_after": round(self.not_after, 3),
            "public_fingerprint": self.public_fingerprint,
            "ca_signature_preview": f"{self.ca_signature[:16]}...",
        }


class MeshCertificateAuthority:
    """Internal mTLS CA issuing and verifying short-lived SPIFFE certificates."""

    DEFAULT_CA_KEY = b"spiffe-mesh-root-ca-hmac-key-2026"

    def __init__(self, trust_domain: str = "prod.zero-trust.local", ca_key: Optional[bytes] = None):
        self.trust_domain = trust_domain
        self.ca_key = ca_key or self.DEFAULT_CA_KEY
        self._revoked_serials: Set[str] = set()

    def _sign_cert_body(self, body: Dict[str, Any]) -> str:
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.ca_key, raw, hashlib.sha256).hexdigest()

    def issue_certificate(
        self,
        spiffe_id: str,
        ttl_seconds: int = 3600,
        now: Optional[float] = None,
    ) -> MeshCertificate:
        expected_prefix = f"spiffe://{self.trust_domain}/"
        if not spiffe_id.startswith(expected_prefix):
            raise ValueError(f"Cannot issue cert for foreign trust domain: '{spiffe_id}'.")

        issued = now if now is not None else time.time()
        serial = secrets.token_hex(8).upper()
        pub_fp = hashlib.sha256(f"{serial}:{spiffe_id}:{issued}".encode("utf-8")).hexdigest()[:32]
        not_after = issued + max(60, int(ttl_seconds))

        body = {
            "serial_number": serial,
            "spiffe_id": spiffe_id,
            "trust_domain": self.trust_domain,
            "not_before": round(issued, 3),
            "not_after": round(not_after, 3),
            "public_fingerprint": pub_fp,
        }
        sig = self._sign_cert_body(body)

        return MeshCertificate(
            serial_number=serial,
            spiffe_id=spiffe_id,
            trust_domain=self.trust_domain,
            not_before=body["not_before"],
            not_after=body["not_after"],
            public_fingerprint=pub_fp,
            ca_signature=sig,
        )

    def revoke_certificate(self, serial_number: str) -> None:
        self._revoked_serials.add(serial_number)

    def verify_certificate(self, cert: MeshCertificate, now: Optional[float] = None) -> None:
        if cert.serial_number in self._revoked_serials:
            raise CertificateValidationError(f"Certificate serial '{cert.serial_number}' has been revoked (CRL).")

        if not cert.is_valid_time(now):
            raise CertificateValidationError(f"Certificate for '{cert.spiffe_id}' is expired or not yet valid.")

        body = {
            "serial_number": cert.serial_number,
            "spiffe_id": cert.spiffe_id,
            "trust_domain": cert.trust_domain,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "public_fingerprint": cert.public_fingerprint,
        }
        expected_sig = self._sign_cert_body(body)
        if not hmac.compare_digest(expected_sig, cert.ca_signature):
            raise CertificateValidationError("Certificate CA signature verification failed.")

    def verify_mtls_handshake(
        self,
        client_cert: MeshCertificate,
        server_cert: MeshCertificate,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Performs mutual verification requiring both peers to present valid SVID certs."""
        self.verify_certificate(client_cert, now=now)
        self.verify_certificate(server_cert, now=now)

        if client_cert.trust_domain != server_cert.trust_domain:
            raise CertificateValidationError("Cross-domain mTLS handshake rejected without federation trust bundle.")

        return {
            "mutual_tls_verified": True,
            "client_spiffe_id": client_cert.spiffe_id,
            "server_spiffe_id": server_cert.spiffe_id,
            "trust_domain": self.trust_domain,
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
        }
