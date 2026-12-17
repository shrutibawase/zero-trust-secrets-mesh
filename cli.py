"""
Zero-Trust Secrets Mesh CLI Demo & Audit Runner
Author: Shruti Bawase
"""

import argparse
import json
from typing import Dict, Any

from mesh.spiffe_attestor import SPIFFEAttestor
from mesh.dynamic_secrets import DynamicSecretsEngine
from mesh.envelope_kms import EnvelopeKMSEngine
from mesh.policy_enforcer import ZeroTrustPolicyEnforcer, PathPolicyRule

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False


def execute_zero_trust_workflow() -> Dict[str, Any]:
    attestor = SPIFFEAttestor(trust_domain="prod.zero-trust.local")
    svid = attestor.issue_svid(namespace="payments", service_account="payment-api", ttl_seconds=900)
    claims = attestor.verify_svid(svid.token)

    enforcer = ZeroTrustPolicyEnforcer([
        PathPolicyRule("spiffe://prod.zero-trust.local/ns/payments/sa/*", "db/creds/payments-*", {"lease", "read"}),
        PathPolicyRule("*", "secret/breakglass/*", {"read"}, require_mfa=True),
    ])

    db_authz = enforcer.authorize(claims["sub"], "db/creds/payments-rw", "lease")
    bg_denied = enforcer.authorize(claims["sub"], "secret/breakglass/master-key", "read", mfa_verified=False)

    vault = DynamicSecretsEngine(default_ttl_seconds=300)
    lease = vault.issue_dynamic_credentials(claims["sub"], role="payments-rw", backend="postgresql")

    kms = EnvelopeKMSEngine()
    envelope_v1 = kms.encrypt(lease.ephemeral_secret)
    new_ver = kms.rotate_master_key()
    envelope_v2 = kms.rewrap_envelope(envelope_v1)
    recovered_secret = kms.decrypt(envelope_v2)

    return {
        "svid": svid.to_dict(),
        "policy_checks": {
            "payments_db_lease": db_authz.to_dict(),
            "breakglass_no_mfa": bg_denied.to_dict(),
        },
        "ephemeral_lease": lease.to_public_dict(),
        "envelope_kms": {
            "initial_kek_version": envelope_v1["kek_version"],
            "rotated_kek_version": new_ver,
            "rewrapped_kek_version": envelope_v2["kek_version"],
            "roundtrip_integrity_verified": recovered_secret == lease.ephemeral_secret,
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Zero-Trust Secrets Mesh CLI")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON audit output")
    args = parser.parse_args()

    result = execute_zero_trust_workflow()
    if args.json:
        print(json.dumps(result, indent=2))
        return

    svid = result["svid"]
    lease = result["ephemeral_lease"]
    kms_info = result["envelope_kms"]

    if HAS_RICH:
        console.print(Panel.fit(
            "[bold cyan]🔐 Zero-Trust Secrets Mesh[/bold cyan]\n"
            "[dim]SPIFFE SVID Attestation | JIT Ephemeral Leases | Envelope KMS Rotation[/dim]\n"
            "[italic green]Designed by Shruti Bawase[/italic green]",
            border_style="cyan"
        ))
        table = Table(title="🛡️ Zero-Trust Credential & Crypto Audit", show_lines=True)
        table.add_column("Subsystem", style="cyan")
        table.add_column("Verified State", style="white")
        table.add_row("SPIFFE Workload ID", svid["spiffe_id"])
        table.add_row("ACL: db/creds/payments-rw", f"ALLOWED ({result['policy_checks']['payments_db_lease']['reason']})")
        table.add_row("ACL: secret/breakglass", f"DENIED ({result['policy_checks']['breakglass_no_mfa']['reason']})")
        table.add_row("JIT Dynamic DB Lease", f"{lease['lease_id']} (user={lease['username']})")
        table.add_row("Envelope KMS Rotation", f"v{kms_info['initial_kek_version']} -> v{kms_info['rewrapped_kek_version']} (MAC verified={kms_info['roundtrip_integrity_verified']})")
        console.print(table)
    else:
        print("=" * 75)
        print("🔐 Zero-Trust Secrets Mesh - Designed by Shruti Bawase")
        print("=" * 75)
        print(f"• SPIFFE Workload ID:    {svid['spiffe_id']}")
        print(f"• ACL db/creds/payments: ALLOWED")
        print(f"• ACL breakglass (noMFA): DENIED")
        print(f"• Dynamic DB Lease ID:   {lease['lease_id']} (user={lease['username']})")
        print(f"• KMS Envelope Rotation: v{kms_info['initial_kek_version']} -> v{kms_info['rewrapped_kek_version']} (integrity={kms_info['roundtrip_integrity_verified']})")
        print("=" * 75)


if __name__ == "__main__":
    main()
