"""
SPIFFE Workload Identity & SVID Attestor
Issues and verifies short-lived SPIFFE Verifiable Identity Documents (SVIDs)
bound to Kubernetes namespaces and ServiceAccounts (spiffe://<domain>/ns/<ns>/sa/<sa>).
Author: Shruti Bawase
"""

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Dict, Any, Optional


class SVIDVerificationError(Exception):
    """Raised when an SVID token fails cryptographic or TTL verification."""


@dataclass
class WorkloadSVID:
    spiffe_id: str
    trust_domain: str
    namespace: str
    service_account: str
    issued_at: float
    expires_at: float
    token: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "spiffe_id": self.spiffe_id,
            "trust_domain": self.trust_domain,
            "namespace": self.namespace,
            "service_account": self.service_account,
            "issued_at": round(self.issued_at, 3),
            "expires_at": round(self.expires_at, 3),
            "token_preview": f"{self.token[:18]}...",
        }


class SPIFFEAttestor:
    """Issues and validates signed SPIFFE JWT-SVID tokens."""

    DEFAULT_SIGNING_KEY = b"spiffe-spire-workload-attestor-signing-key-2026"

    def __init__(
        self,
        trust_domain: str = "prod.zero-trust.local",
        signing_key: Optional[bytes] = None,
        max_ttl_seconds: int = 3600,
    ):
        self.trust_domain = trust_domain
        self.signing_key = signing_key or self.DEFAULT_SIGNING_KEY
        self.max_ttl_seconds = max_ttl_seconds

    @staticmethod
    def _b64_encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    @staticmethod
    def _b64_decode(s: str) -> bytes:
        padding = "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode((s + padding).encode("ascii"))

    def issue_svid(
        self,
        namespace: str,
        service_account: str,
        ttl_seconds: int = 900,
        now: Optional[float] = None,
    ) -> WorkloadSVID:
        if not namespace.strip() or not service_account.strip():
            raise ValueError("Namespace and ServiceAccount are mandatory for SVID attestation.")

        effective_ttl = min(self.max_ttl_seconds, max(60, int(ttl_seconds)))
        issued = now if now is not None else time.time()
        expires = issued + effective_ttl
        spiffe_id = f"spiffe://{self.trust_domain}/ns/{namespace}/sa/{service_account}"

        header = {"alg": "HS256", "typ": "JWT-SVID"}
        claims = {
            "sub": spiffe_id,
            "iss": f"https://spire.{self.trust_domain}",
            "ns": namespace,
            "sa": service_account,
            "iat": int(issued),
            "exp": int(expires),
        }

        h_enc = self._b64_encode(json.dumps(header, sort_keys=True).encode("utf-8"))
        c_enc = self._b64_encode(json.dumps(claims, sort_keys=True).encode("utf-8"))
        signing_input = f"{h_enc}.{c_enc}".encode("ascii")
        sig = hmac.new(self.signing_key, signing_input, hashlib.sha256).digest()
        token = f"{h_enc}.{c_enc}.{self._b64_encode(sig)}"

        return WorkloadSVID(
            spiffe_id=spiffe_id,
            trust_domain=self.trust_domain,
            namespace=namespace,
            service_account=service_account,
            issued_at=issued,
            expires_at=expires,
            token=token,
        )

    def verify_svid(self, token: str, now: Optional[float] = None) -> Dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise SVIDVerificationError("Malformed SVID JWT structure.")

        h_enc, c_enc, sig_enc = parts
        signing_input = f"{h_enc}.{c_enc}".encode("ascii")
        expected_sig = hmac.new(self.signing_key, signing_input, hashlib.sha256).digest()

        try:
            provided_sig = self._b64_decode(sig_enc)
        except Exception as ex:
            raise SVIDVerificationError(f"Invalid SVID signature encoding: {ex}") from ex

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise SVIDVerificationError("SVID cryptographic signature mismatch.")

        claims = json.loads(self._b64_decode(c_enc).decode("utf-8"))
        current = now if now is not None else time.time()
        if current > float(claims.get("exp", 0)):
            raise SVIDVerificationError(f"SVID expired for identity '{claims.get('sub')}'.")

        expected_prefix = f"spiffe://{self.trust_domain}/"
        if not str(claims.get("sub", "")).startswith(expected_prefix):
            raise SVIDVerificationError(f"Untrusted SPIFFE trust domain in '{claims.get('sub')}'.")

        return claims
