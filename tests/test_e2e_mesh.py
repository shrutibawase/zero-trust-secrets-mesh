"""
End-to-End Integration, ESO CRD Synthesis & Packaging Security Test Suite
Author: Shruti Bawase
"""

import os
import json
import threading
import unittest
import urllib.request

from mesh.eso_generator import ESOManifestGenerator
from mesh.metrics_exporter import serve_secrets_http


BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class TestEndToEndSecretsMesh(unittest.TestCase):

    def test_live_http_health_status_and_prometheus_metrics(self):
        server = serve_secrets_http(host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "healthy")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                status = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(status["mtls_handshake"]["mutual_tls_verified"])
                self.assertTrue(status["audit_chain_valid"])

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                prom = resp.read().decode("utf-8")
                self.assertIn("secrets_mesh_mtls_verified 1", prom)
                self.assertIn("secrets_mesh_audit_chain_valid 1", prom)
                self.assertIn("secrets_mesh_leaked_secrets_detected 1", prom)
        finally:
            server.shutdown()
            server.server_close()

    def test_eso_crd_generation_cluster_store_and_external_secret(self):
        store_yaml = ESOManifestGenerator.compile_cluster_secret_store()
        self.assertIn("kind: ClusterSecretStore", store_yaml)
        self.assertIn("external-secrets.io/v1beta1", store_yaml)

        ext_yaml = ESOManifestGenerator.compile_external_secret(
            "payments-db", "payments", "db/creds/payments-rw", "payments-db-creds", ["username", "password"]
        )
        self.assertIn("kind: ExternalSecret", ext_yaml)
        self.assertIn('refreshInterval: "5m"', ext_yaml)
        self.assertIn("property: username", ext_yaml)

    def test_dockerfile_and_helm_zero_trust_hardening(self):
        with open(os.path.join(BASE_DIR, "Dockerfile"), "r", encoding="utf-8") as f:
            df = f.read()
        self.assertIn("USER 10001:10001", df)
        self.assertIn("EXPOSE 9110", df)
        self.assertIn("HEALTHCHECK", df)

        chart_dir = os.path.join(BASE_DIR, "deploy", "helm", "secrets-mesh")
        with open(os.path.join(chart_dir, "Chart.yaml"), "r", encoding="utf-8") as f:
            self.assertIn("version: 1.0.0", f.read())

        with open(os.path.join(chart_dir, "values.yaml"), "r", encoding="utf-8") as f:
            vals = f.read()
            self.assertIn("runAsNonRoot: true", vals)
            self.assertIn("readOnlyRootFilesystem: true", vals)
            self.assertIn("allowPrivilegeEscalation: false", vals)


if __name__ == "__main__":
    unittest.main()
