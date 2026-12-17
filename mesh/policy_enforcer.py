"""
Zero-Trust Path Policy & RBAC Enforcer
Evaluates SPIFFE workload identities against Vault-style path glob ACLs
enforcing Default-Deny authorization, explicit deny overrides, and MFA gates.
Author: Shruti Bawase
"""

from fnmatch import fnmatch
from dataclasses import dataclass, field
from typing import Dict, Any, List, Set


@dataclass
class PathPolicyRule:
    spiffe_pattern: str
    path_pattern: str
    capabilities: Set[str]  # e.g., {"read", "create", "update", "delete", "lease", "deny"}
    require_mfa: bool = False


@dataclass
class AuthorizationDecision:
    allowed: bool
    spiffe_id: str
    secret_path: str
    capability: str
    reason: str
    matched_rules: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "spiffe_id": self.spiffe_id,
            "secret_path": self.secret_path,
            "capability": self.capability,
            "reason": self.reason,
            "matched_rules": self.matched_rules,
        }


class ZeroTrustPolicyEnforcer:
    """Default-Deny policy engine enforcing SPIFFE ID to secret-path ACL mappings."""

    def __init__(self, rules: List[PathPolicyRule] = None):
        self.rules: List[PathPolicyRule] = list(rules or [])

    def add_rule(self, rule: PathPolicyRule) -> None:
        self.rules.append(rule)

    def authorize(
        self,
        spiffe_id: str,
        secret_path: str,
        capability: str,
        mfa_verified: bool = False,
    ) -> AuthorizationDecision:
        matched: List[str] = []
        explicit_allow = False
        mfa_blocked = False

        for rule in self.rules:
            if fnmatch(spiffe_id, rule.spiffe_pattern) and fnmatch(secret_path, rule.path_pattern):
                matched.append(f"{rule.spiffe_pattern}->{rule.path_pattern}")

                # Explicit deny overrides everything
                if "deny" in rule.capabilities:
                    return AuthorizationDecision(
                        allowed=False,
                        spiffe_id=spiffe_id,
                        secret_path=secret_path,
                        capability=capability,
                        reason=f"Explicit DENY policy matched on '{rule.path_pattern}'.",
                        matched_rules=matched,
                    )

                if capability in rule.capabilities:
                    if rule.require_mfa and not mfa_verified:
                        mfa_blocked = True
                    else:
                        explicit_allow = True

        if mfa_blocked and not explicit_allow:
            return AuthorizationDecision(
                allowed=False,
                spiffe_id=spiffe_id,
                secret_path=secret_path,
                capability=capability,
                reason="Access requires verified MFA elevation (mfa_verified=True).",
                matched_rules=matched,
            )

        if explicit_allow:
            return AuthorizationDecision(
                allowed=True,
                spiffe_id=spiffe_id,
                secret_path=secret_path,
                capability=capability,
                reason="Authorized by matching Zero-Trust path ACL.",
                matched_rules=matched,
            )

        return AuthorizationDecision(
            allowed=False,
            spiffe_id=spiffe_id,
            secret_path=secret_path,
            capability=capability,
            reason="Default-Deny: No matching policy grants requested capability.",
            matched_rules=matched,
        )
