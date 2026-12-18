"""
Hardcoded Secret & Shannon Entropy Leak Scanner
Audits manifests, configs, and source text for accidentally committed credentials
(AWS Access Keys, PEM Private Keys, Azure Connection Strings, GitHub tokens, high-entropy strings).
Author: Shruti Bawase
"""

import math
import re
from collections import Counter
from typing import List, Dict, Any


class SecretLeakScanner:
    """Combines deterministic secret regex signatures with Shannon entropy scoring."""

    PATTERNS = {
        "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "pem_private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "azure_storage_key": re.compile(r"AccountKey=[A-Za-z0-9+/=]{20,}"),
        "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"),
        "jwt_bearer": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    }

    QUOTED_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9+/=_-]{24,})["']""")

    def __init__(self, entropy_threshold: float = 4.3):
        self.entropy_threshold = entropy_threshold

    @staticmethod
    def shannon_entropy(data: str) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        length = len(data)
        return round(
            -sum((c / length) * math.log2(c / length) for c in counts.values()),
            3,
        )

    def scan_text(self, content: str, source_name: str = "inline") -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        lines = content.splitlines()

        for line_no, line in enumerate(lines, start=1):
            matched_line = False
            for secret_type, regex in self.PATTERNS.items():
                m = regex.search(line)
                if m:
                    val = m.group(0)
                    redacted = f"{val[:6]}***{val[-3:]}" if len(val) > 10 else "***"
                    findings.append({
                        "source": source_name,
                        "line": line_no,
                        "finding_type": secret_type,
                        "severity": "CRITICAL",
                        "redacted_preview": redacted,
                    })
                    matched_line = True

            if not matched_line:
                for qm in self.QUOTED_TOKEN_RE.finditer(line):
                    candidate = qm.group(1)
                    entropy = self.shannon_entropy(candidate)
                    if entropy >= self.entropy_threshold:
                        findings.append({
                            "source": source_name,
                            "line": line_no,
                            "finding_type": "high_entropy_literal",
                            "severity": "HIGH",
                            "entropy": entropy,
                            "redacted_preview": f"{candidate[:4]}***{candidate[-3:]}",
                        })

        return findings
