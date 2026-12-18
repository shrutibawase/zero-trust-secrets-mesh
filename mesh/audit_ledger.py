"""
Tamper-Evident Cryptographic Secrets Audit Ledger
Records every SPIFFE identity verification, policy check, JIT secret lease,
and mTLS issuance in a SHA-256 hash chain for SOC 2 and ISO 27001 compliance.
Author: Shruti Bawase
"""

import hashlib
import json
import threading
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import List, Dict, Any


@dataclass
class AuditEvent:
    seq: int
    timestamp: str
    event_type: str
    actor_spiffe_id: str
    resource: str
    outcome: str  # "ALLOW", "DENY", "ISSUED", "REVOKED", "ROTATED"
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "actor_spiffe_id": self.actor_spiffe_id,
            "resource": self.resource,
            "outcome": self.outcome,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


class MeshAuditLedger:
    """Append-only SHA-256 hash-chained audit trail for Zero-Trust secret operations."""

    GENESIS_HASH = "0" * 64

    def __init__(self):
        self._lock = threading.Lock()
        self._events: List[AuditEvent] = []

    @staticmethod
    def _compute_hash(payload: Dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def record(
        self,
        event_type: str,
        actor_spiffe_id: str,
        resource: str,
        outcome: str,
    ) -> AuditEvent:
        with self._lock:
            seq = len(self._events) + 1
            prev_hash = self._events[-1].entry_hash if self._events else self.GENESIS_HASH
            ts = datetime.now(timezone.utc).isoformat()

            body = {
                "seq": seq,
                "timestamp": ts,
                "event_type": event_type,
                "actor_spiffe_id": actor_spiffe_id,
                "resource": resource,
                "outcome": outcome,
                "prev_hash": prev_hash,
            }
            entry_hash = self._compute_hash(body)
            ev = AuditEvent(
                seq=seq,
                timestamp=ts,
                event_type=event_type,
                actor_spiffe_id=actor_spiffe_id,
                resource=resource,
                outcome=outcome,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._events.append(ev)
            return ev

    def verify_chain(self) -> bool:
        with self._lock:
            expected_prev = self.GENESIS_HASH
            for ev in self._events:
                if ev.prev_hash != expected_prev:
                    return False
                body = {
                    "seq": ev.seq,
                    "timestamp": ev.timestamp,
                    "event_type": ev.event_type,
                    "actor_spiffe_id": ev.actor_spiffe_id,
                    "resource": ev.resource,
                    "outcome": ev.outcome,
                    "prev_hash": ev.prev_hash,
                }
                if self._compute_hash(body) != ev.entry_hash:
                    return False
                expected_prev = ev.entry_hash
            return True

    def export_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in self._events]
