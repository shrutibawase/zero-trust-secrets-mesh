"""
Zero-Trust Secrets Mesh Prometheus OpenMetrics Exporter & HTTP Server
Exposes /metrics (Prometheus v0.0.4), /status (control-plane audit JSON),
and /healthz endpoints for continuous vault & identity observability.
Author: Shruti Bawase
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Any, Optional

from cli import execute_mesh_control_plane_demo


def render_secrets_prometheus_metrics(status_data: Optional[Dict[str, Any]] = None) -> str:
    data = status_data or execute_mesh_control_plane_demo()
    chain_ok = 1 if data.get("audit_chain_valid") else 0
    leaks_count = len(data.get("entropy_leaks_detected", []))
    audit_count = int(data.get("audit_events_count", 0))
    mtls_ok = 1 if (data.get("mtls_handshake") or {}).get("mutual_tls_verified") else 0
    fed_ok = 1 if (data.get("oidc_federation") or {}).get("federated") else 0

    lines = [
        "# HELP secrets_mesh_mtls_verified Whether mutual TLS SPIFFE peer handshake succeeded (1=yes, 0=no)",
        "# TYPE secrets_mesh_mtls_verified gauge",
        f"secrets_mesh_mtls_verified {mtls_ok}",
        "# HELP secrets_mesh_oidc_federated Whether OIDC cloud token exchange succeeded (1=yes, 0=no)",
        "# TYPE secrets_mesh_oidc_federated gauge",
        f"secrets_mesh_oidc_federated {fed_ok}",
        "# HELP secrets_mesh_audit_chain_valid Cryptographic SHA-256 hash chain integrity status (1=intact, 0=tampered)",
        "# TYPE secrets_mesh_audit_chain_valid gauge",
        f"secrets_mesh_audit_chain_valid {chain_ok}",
        "# HELP secrets_mesh_audit_events_total Total tamper-evident audit ledger entries",
        "# TYPE secrets_mesh_audit_events_total counter",
        f"secrets_mesh_audit_events_total {audit_count}",
        "# HELP secrets_mesh_leaked_secrets_detected Total static credentials flagged by entropy scanner",
        "# TYPE secrets_mesh_leaked_secrets_detected gauge",
        f"secrets_mesh_leaked_secrets_detected {leaks_count}",
    ]
    return "\n".join(lines) + "\n"


def create_secrets_http_handler():
    class SecretsHTTPHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, content_type: str, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/healthz":
                payload = json.dumps({"status": "healthy", "service": "zero-trust-secrets-mesh"}).encode("utf-8")
                self._send(200, "application/json", payload)
            elif self.path == "/metrics":
                prom = render_secrets_prometheus_metrics().encode("utf-8")
                self._send(200, "text/plain; version=0.0.4; charset=utf-8", prom)
            elif self.path == "/status":
                status = execute_mesh_control_plane_demo()
                self._send(200, "application/json", json.dumps(status, indent=2).encode("utf-8"))
            else:
                self._send(404, "application/json", b'{"error": "Not found"}')

        def log_message(self, format, *args):
            return

    return SecretsHTTPHandler


def serve_secrets_http(host: str = "127.0.0.1", port: int = 9110) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), create_secrets_http_handler())
