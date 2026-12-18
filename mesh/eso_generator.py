"""
Kubernetes External Secrets Operator (ESO) CRD Generator
Generates ExternalSecret and ClusterSecretStore manifests bound to SPIFFE
workload identity authentication with short-lived refresh intervals.
Author: Shruti Bawase
"""

from typing import List


class ESOManifestGenerator:
    """Synthesizes external-secrets.io/v1beta1 Kubernetes manifests."""

    @staticmethod
    def compile_cluster_secret_store(
        store_name: str = "spiffe-zero-trust-store",
        vault_url: str = "https://secrets-mesh.security.svc.cluster.local:9110",
        trust_domain: str = "prod.zero-trust.local",
    ) -> str:
        return (
            "apiVersion: external-secrets.io/v1beta1\n"
            "kind: ClusterSecretStore\n"
            "metadata:\n"
            f"  name: {store_name}\n"
            "spec:\n"
            "  provider:\n"
            "    vault:\n"
            f'      server: "{vault_url}"\n'
            '      path: "secret"\n'
            '      version: "v2"\n'
            "      auth:\n"
            "        kubernetes:\n"
            '          mountPath: "kubernetes"\n'
            f'          role: "spiffe-{trust_domain}"\n'
        )

    @staticmethod
    def compile_external_secret(
        name: str,
        namespace: str,
        remote_secret_key: str,
        target_k8s_secret: str,
        data_keys: List[str],
        store_name: str = "spiffe-zero-trust-store",
        refresh_interval: str = "5m",
    ) -> str:
        mappings = ""
        for k in data_keys:
            mappings += (
                f"    - secretKey: {k}\n"
                "      remoteRef:\n"
                f"        key: {remote_secret_key}\n"
                f"        property: {k}\n"
            )

        return (
            "apiVersion: external-secrets.io/v1beta1\n"
            "kind: ExternalSecret\n"
            "metadata:\n"
            f"  name: {name}\n"
            f"  namespace: {namespace}\n"
            "spec:\n"
            f'  refreshInterval: "{refresh_interval}"\n'
            "  secretStoreRef:\n"
            "    kind: ClusterSecretStore\n"
            f"    name: {store_name}\n"
            "  target:\n"
            f"    name: {target_k8s_secret}\n"
            "    creationPolicy: Owner\n"
            "  data:\n"
            f"{mappings}"
        )
