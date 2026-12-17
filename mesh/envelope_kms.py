"""
Envelope Encryption & KMS Key Rotation Engine
Separates Master Key Encryption Keys (KEKs) from per-secret Data Encryption Keys (DEKs)
using Encrypt-then-MAC authentication and zero-downtime key version rotation (v1 -> v2).
Author: Shruti Bawase
"""

import base64
import hashlib
import hmac
import secrets
from typing import Dict, Any


class DecryptionError(Exception):
    """Raised when envelope MAC verification fails or KEK version is unknown."""


class EnvelopeKMSEngine:
    """Implements envelope encryption, authenticated integrity tags, and KEK rotation."""

    def __init__(self, initial_master_key: bytes = None):
        self._keks: Dict[int, bytes] = {
            1: initial_master_key or secrets.token_bytes(32)
        }
        self._active_version: int = 1

    @property
    def active_key_version(self) -> int:
        return self._active_version

    @staticmethod
    def _xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
        """Deterministic counter-mode SHA-256 keystream (stdlib-only stream cipher)."""
        out = bytearray()
        counter = 0
        offset = 0
        while offset < len(data):
            block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
            chunk = data[offset:offset + len(block)]
            out.extend(b ^ k for b, k in zip(chunk, block))
            offset += len(block)
            counter += 1
        return bytes(out)

    @staticmethod
    def _wrap_dek(dek: bytes, kek: bytes, nonce: bytes) -> bytes:
        mask = hashlib.sha256(kek + nonce + b"wrap").digest()
        return bytes(a ^ b for a, b in zip(dek, mask))

    def rotate_master_key(self) -> int:
        """Generates a new 256-bit master KEK version while retaining older versions for decryption."""
        self._active_version += 1
        self._keks[self._active_version] = secrets.token_bytes(32)
        return self._active_version

    def encrypt(self, plaintext: str) -> Dict[str, Any]:
        dek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(16)
        kek_ver = self._active_version
        kek = self._keks[kek_ver]

        wrapped_dek = self._wrap_dek(dek, kek, nonce)
        ciphertext = self._xor_stream(plaintext.encode("utf-8"), dek, nonce)
        mac = hmac.new(dek, nonce + ciphertext, hashlib.sha256).digest()

        return {
            "kek_version": kek_ver,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "mac_b64": base64.b64encode(mac).decode("ascii"),
        }

    def decrypt(self, envelope: Dict[str, Any]) -> str:
        kek_ver = int(envelope["kek_version"])
        if kek_ver not in self._keks:
            raise DecryptionError(f"Unknown KEK version '{kek_ver}'.")

        kek = self._keks[kek_ver]
        nonce = base64.b64decode(envelope["nonce_b64"])
        wrapped_dek = base64.b64decode(envelope["wrapped_dek_b64"])
        ciphertext = base64.b64decode(envelope["ciphertext_b64"])
        provided_mac = base64.b64decode(envelope["mac_b64"])

        dek = self._wrap_dek(wrapped_dek, kek, nonce)
        expected_mac = hmac.new(dek, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_mac, provided_mac):
            raise DecryptionError("Envelope MAC integrity verification failed (ciphertext tampered or wrong KEK).")

        plaintext_bytes = self._xor_stream(ciphertext, dek, nonce)
        return plaintext_bytes.decode("utf-8")

    def rewrap_envelope(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        """Re-wraps only the DEK under the newest active master KEK version."""
        old_ver = int(envelope["kek_version"])
        if old_ver not in self._keks:
            raise DecryptionError(f"Unknown KEK version '{old_ver}'.")

        nonce = base64.b64decode(envelope["nonce_b64"])
        wrapped_dek = base64.b64decode(envelope["wrapped_dek_b64"])
        dek = self._wrap_dek(wrapped_dek, self._keks[old_ver], nonce)

        new_ver = self._active_version
        new_wrapped = self._wrap_dek(dek, self._keks[new_ver], nonce)

        updated = dict(envelope)
        updated["kek_version"] = new_ver
        updated["wrapped_dek_b64"] = base64.b64encode(new_wrapped).decode("ascii")
        return updated
