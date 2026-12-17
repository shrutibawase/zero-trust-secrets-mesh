"""
Dynamic Just-In-Time (JIT) Ephemeral Secret Lease Engine
Issues short-lived PostgreSQL & Azure ephemeral credentials bound to a verified
SPIFFE workload identity with renewable leases, hard max TTLs, and instant revocation.
Author: Shruti Bawase
"""

import secrets
import time
import threading
from dataclasses import dataclass
from typing import Dict, Any, List, Optional


class LeaseError(Exception):
    """Raised on invalid, expired, or revoked secret lease operations."""


@dataclass
class SecretLease:
    lease_id: str
    spiffe_id: str
    role: str
    backend: str  # "postgresql" | "azure_sts"
    username: str
    ephemeral_secret: str
    issued_at: float
    expires_at: float
    max_expires_at: float
    revoked: bool = False

    def is_active(self, now: Optional[float] = None) -> bool:
        current = now if now is not None else time.time()
        return (not self.revoked) and (current <= self.expires_at)

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "spiffe_id": self.spiffe_id,
            "role": self.role,
            "backend": self.backend,
            "username": self.username,
            "issued_at": round(self.issued_at, 3),
            "expires_at": round(self.expires_at, 3),
            "revoked": self.revoked,
        }


class DynamicSecretsEngine:
    """Manages lifecycle of dynamic short-lived credentials."""

    def __init__(self, default_ttl_seconds: int = 300, max_ttl_seconds: int = 1800):
        self.default_ttl_seconds = default_ttl_seconds
        self.max_ttl_seconds = max_ttl_seconds
        self._lock = threading.RLock()
        self._leases: Dict[str, SecretLease] = {}

    def issue_dynamic_credentials(
        self,
        spiffe_id: str,
        role: str,
        backend: str = "postgresql",
        ttl_seconds: Optional[int] = None,
        now: Optional[float] = None,
    ) -> SecretLease:
        current = now if now is not None else time.time()
        requested_ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        effective_ttl = min(self.max_ttl_seconds, max(30, int(requested_ttl)))

        lease_id = f"lease-{backend[:3]}-{secrets.token_hex(6)}"
        short_role = role.replace("-", "_")[:12]
        username = f"v_{short_role}_{secrets.token_hex(4)}"
        ephemeral_secret = f"jit_{secrets.token_urlsafe(24)}"

        lease = SecretLease(
            lease_id=lease_id,
            spiffe_id=spiffe_id,
            role=role,
            backend=backend,
            username=username,
            ephemeral_secret=ephemeral_secret,
            issued_at=current,
            expires_at=current + effective_ttl,
            max_expires_at=current + self.max_ttl_seconds,
            revoked=False,
        )
        with self._lock:
            self._leases[lease_id] = lease
        return lease

    def renew_lease(self, lease_id: str, increment_seconds: int = 300, now: Optional[float] = None) -> SecretLease:
        current = now if now is not None else time.time()
        with self._lock:
            lease = self._leases.get(lease_id)
            if not lease:
                raise LeaseError(f"Unknown lease '{lease_id}'.")
            if not lease.is_active(current):
                raise LeaseError(f"Cannot renew expired or revoked lease '{lease_id}'.")

            proposed_exp = min(lease.max_expires_at, current + max(30, increment_seconds))
            lease.expires_at = proposed_exp
            return lease

    def revoke_lease(self, lease_id: str) -> SecretLease:
        with self._lock:
            lease = self._leases.get(lease_id)
            if not lease:
                raise LeaseError(f"Unknown lease '{lease_id}'.")
            lease.revoked = True
            return lease

    def revoke_by_spiffe_id(self, spiffe_id: str) -> int:
        count = 0
        with self._lock:
            for lease in self._leases.values():
                if lease.spiffe_id == spiffe_id and not lease.revoked:
                    lease.revoked = True
                    count += 1
        return count

    def sweep_expired(self, now: Optional[float] = None) -> List[str]:
        current = now if now is not None else time.time()
        reaped: List[str] = []
        with self._lock:
            for lid, lease in self._leases.items():
                if not lease.revoked and current > lease.expires_at:
                    lease.revoked = True
                    reaped.append(lid)
        return reaped

    def list_active_leases(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        current = now if now is not None else time.time()
        with self._lock:
            return [lease_obj.to_public_dict() for lease_obj in self._leases.values() if lease_obj.is_active(current)]
