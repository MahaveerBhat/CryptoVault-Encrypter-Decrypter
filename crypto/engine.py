"""
CryptoVault – Core Encryption Engine
AES-256-GCM with PBKDF2-HMAC-SHA256 key derivation.
"""
import os
import base64
import json
import hashlib
import hmac
import re
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag


SECURITY_PROFILES: dict = {
    "light": {
        "label": "Light",
        "iterations": 100_000,
        "salt_size": 16,
        "key_size": 32,
        "description": "Fast encryption for low-risk data",
        "color": "#4ade80",
    },
    "standard": {
        "label": "Standard",
        "iterations": 310_000,
        "salt_size": 32,
        "key_size": 32,
        "description": "Balanced security for everyday use",
        "color": "#60a5fa",
    },
    "high": {
        "label": "High",
        "iterations": 480_000,
        "salt_size": 48,
        "key_size": 32,
        "description": "Strong security for sensitive data",
        "color": "#f59e0b",
    },
    "paranoid": {
        "label": "Paranoid",
        "iterations": 720_000,
        "salt_size": 64,
        "key_size": 32,
        "description": "Maximum security — computationally intensive",
        "color": "#f43f5e",
    },
}

VAULT_MAGIC = b"CVLT"  # 4-byte magic header
VAULT_VERSION = 1


class CryptoEngineError(Exception):
    pass


class InvalidPasswordError(CryptoEngineError):
    pass


class CryptoEngine:
    """AES-256-GCM encryption engine with PBKDF2 key derivation."""

    # ------------------------------------------------------------------ #
    #  Key Derivation                                                       #
    # ------------------------------------------------------------------ #
    def derive_key(self, password: str, salt: bytes, profile: str = "standard") -> bytes:
        cfg = SECURITY_PROFILES.get(profile, SECURITY_PROFILES["standard"])
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=cfg["key_size"],
            salt=salt,
            iterations=cfg["iterations"],
            backend=default_backend(),
        )
        return kdf.derive(password.encode("utf-8"))

    # ------------------------------------------------------------------ #
    #  Text / Bytes Encryption                                             #
    # ------------------------------------------------------------------ #
    def encrypt_bytes(
        self,
        plaintext: bytes,
        password: str,
        profile: str = "standard",
        aad: Optional[bytes] = None,
    ) -> dict:
        cfg = SECURITY_PROFILES.get(profile, SECURITY_PROFILES["standard"])
        salt = os.urandom(cfg["salt_size"])
        nonce = os.urandom(12)
        key = self.derive_key(password, salt, profile)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        return {
            "magic": base64.b64encode(VAULT_MAGIC).decode(),
            "version": VAULT_VERSION,
            "profile": profile,
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "aad": base64.b64encode(aad).decode() if aad else None,
            "checksum": self._checksum(ciphertext),
        }

    def decrypt_bytes(self, payload: dict, password: str) -> bytes:
        try:
            salt = base64.b64decode(payload["salt"])
            nonce = base64.b64decode(payload["nonce"])
            ciphertext = base64.b64decode(payload["ciphertext"])
            aad = base64.b64decode(payload["aad"]) if payload.get("aad") else None
            profile = payload.get("profile", "standard")
            key = self.derive_key(password, salt, profile)
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise InvalidPasswordError("Decryption failed — wrong password or corrupted data.")
        except Exception as exc:
            raise CryptoEngineError(f"Decryption error: {exc}") from exc

    # ------------------------------------------------------------------ #
    #  Convenience: str → str                                              #
    # ------------------------------------------------------------------ #
    def encrypt_text(self, text: str, password: str, profile: str = "standard") -> str:
        payload = self.encrypt_bytes(text.encode("utf-8"), password, profile)
        return json.dumps(payload, separators=(",", ":"))

    def decrypt_text(self, token: str, password: str) -> str:
        payload = json.loads(token)
        return self.decrypt_bytes(payload, password).decode("utf-8")

    # ------------------------------------------------------------------ #
    #  Convenience: compact binary blob (for file headers)                #
    # ------------------------------------------------------------------ #
    def encrypt_to_blob(self, plaintext: bytes, password: str, profile: str = "standard") -> bytes:
        payload = self.encrypt_bytes(plaintext, password, profile)
        raw = json.dumps(payload).encode("utf-8")
        length = len(raw).to_bytes(4, "big")
        return VAULT_MAGIC + length + raw

    def decrypt_from_blob(self, blob: bytes, password: str) -> bytes:
        if not blob.startswith(VAULT_MAGIC):
            raise CryptoEngineError("Not a CryptoVault blob.")
        length = int.from_bytes(blob[4:8], "big")
        payload = json.loads(blob[8: 8 + length])
        return self.decrypt_bytes(payload, password)

    # ------------------------------------------------------------------ #
    #  Password Strength                                                   #
    # ------------------------------------------------------------------ #
    @staticmethod
    def password_strength(password: str) -> dict:
        score = 0
        issues = []
        if len(password) >= 8:
            score += 1
        else:
            issues.append("At least 8 characters")
        if len(password) >= 12:
            score += 1
        if len(password) >= 16:
            score += 1
        if re.search(r"[A-Z]", password):
            score += 1
        else:
            issues.append("Uppercase letter")
        if re.search(r"[a-z]", password):
            score += 1
        else:
            issues.append("Lowercase letter")
        if re.search(r"\d", password):
            score += 1
        else:
            issues.append("Number")
        if re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?`~]", password):
            score += 1
        else:
            issues.append("Special character")

        levels = ["Very Weak", "Weak", "Fair", "Good", "Strong", "Very Strong", "Excellent"]
        colors = ["#ef4444", "#f97316", "#eab308", "#84cc16", "#22c55e", "#06b6d4", "#8b5cf6"]
        idx = min(score, len(levels) - 1)
        return {
            "score": score,
            "max": 7,
            "label": levels[idx],
            "color": colors[idx],
            "percent": round(score / 7 * 100),
            "missing": issues,
        }

    # ------------------------------------------------------------------ #
    #  Internal                                                            #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _checksum(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()[:16]
