"""
Cloud Workload Identity OIDC Federation Broker
Exchanges verified SPIFFE JWT-SVID tokens for short-lived Azure Entra ID
or AWS STS AssumeRoleWithWebIdentity cloud credentials without static keys.
Author: Shruti Bawase
"""

import secrets
import time
from fnmatch import fnmatch
from dataclasses import dataclass
from typing import Dict, Any, List, Optional

from mesh.spiffe_attestor import SPIFFEAttestor


class FederationError(Exception):
    """Raised when OIDC token exchange violates subject trust or audience rules."""


@dataclass
class FederatedTrustMapping:
    spiffe_pattern: str
    cloud: str  # "azure" | "aws"
    target_role_or_mi: str  # e.g., AWS IAM Role ARN or Azure Managed Identity Client ID
    audience: str


class OIDCFederationBroker:
    """Issues short-lived federated cloud STS tokens for attested SPIFFE identities."""

    def __init__(self, attestor: SPIFFEAttestor, mappings: Optional[List[FederatedTrustMapping]] = None):
        self.attestor = attestor
        self.mappings: List[FederatedTrustMapping] = list(mappings or [])

    def register_mapping(self, mapping: FederatedTrustMapping) -> None:
        self.mappings.append(mapping)

    def exchange_svid_for_cloud_token(
        self,
        svid_token: str,
        cloud: str,
        target_role_or_mi: str,
        ttl_seconds: int = 900,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        claims = self.attestor.verify_svid(svid_token, now=now)
        spiffe_id = claims["sub"]

        matched = None
        for m in self.mappings:
            if (
                m.cloud.lower() == cloud.lower()
                and m.target_role_or_mi == target_role_or_mi
                and fnmatch(spiffe_id, m.spiffe_pattern)
            ):
                matched = m
                break

        if not matched:
            raise FederationError(
                f"OIDC federation denied: SPIFFE identity '{spiffe_id}' is not authorized "
                f"to assume {cloud} target '{target_role_or_mi}'."
            )

        current = now if now is not None else time.time()
        effective_ttl = min(3600, max(60, int(ttl_seconds)))

        if cloud.lower() == "aws":
            creds = {
                "AccessKeyId": f"ASIA{secrets.token_hex(8).upper()}",
                "SecretAccessKey_preview": f"sts_{secrets.token_hex(4)}...",
                "SessionToken_preview": f"FwoGZXIvYXdzE{secrets.token_hex(6)}...",
            }
        else:
            creds = {
                "token_type": "Bearer",
                "audience": matched.audience,
                "access_token_preview": f"eyJ0eXAiOiJKV1QiLCJh.{secrets.token_hex(8)}...",
            }

        return {
            "federated": True,
            "cloud": cloud.lower(),
            "spiffe_id": spiffe_id,
            "assumed_target": target_role_or_mi,
            "audience": matched.audience,
            "expires_at": round(current + effective_ttl, 3),
            "credentials": creds,
        }
