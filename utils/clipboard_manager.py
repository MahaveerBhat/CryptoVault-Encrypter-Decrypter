"""
CryptoVault – Clipboard Manager
Encrypt / decrypt clipboard contents (cross-platform).
"""
import json
from typing import Optional

try:
    import pyperclip
    HAS_CLIPBOARD = True
except ImportError:
    HAS_CLIPBOARD = False

from crypto.engine import CryptoEngine


class ClipboardManager:
    def __init__(self) -> None:
        self.engine = CryptoEngine()

    def encrypt_clipboard(self, password: str, profile: str = "standard") -> dict:
        if not HAS_CLIPBOARD:
            return {"ok": False, "error": "pyperclip not available"}
        text = pyperclip.paste()
        if not text:
            return {"ok": False, "error": "Clipboard is empty"}
        token = self.engine.encrypt_text(text, password, profile)
        pyperclip.copy(token)
        return {"ok": True, "original_length": len(text), "token_length": len(token)}

    def decrypt_clipboard(self, password: str) -> dict:
        if not HAS_CLIPBOARD:
            return {"ok": False, "error": "pyperclip not available"}
        token = pyperclip.paste()
        if not token:
            return {"ok": False, "error": "Clipboard is empty"}
        try:
            text = self.engine.decrypt_text(token, password)
            pyperclip.copy(text)
            return {"ok": True, "decrypted_length": len(text)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def encrypt_text_to_clipboard(self, text: str, password: str, profile: str = "standard") -> str:
        token = self.engine.encrypt_text(text, password, profile)
        if HAS_CLIPBOARD:
            pyperclip.copy(token)
        return token

    def decrypt_text_from_clipboard(self, password: str) -> str:
        if not HAS_CLIPBOARD:
            raise RuntimeError("pyperclip not available")
        token = pyperclip.paste()
        return self.engine.decrypt_text(token, password)
