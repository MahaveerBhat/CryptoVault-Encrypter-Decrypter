"""
CryptoVault – File Handler
Encrypts / decrypts files with optional zstandard compression.
Produces .cvault files with a self-describing binary header.
"""
import io
import os
import json
import struct
import hashlib
import base64
from pathlib import Path
from typing import Callable, Optional

try:
    import zstandard as zstd
    HAS_ZSTD = True
except ImportError:
    import zlib
    HAS_ZSTD = False

from .engine import CryptoEngine, VAULT_MAGIC


CVAULT_EXT = ".cvault"


class FileHandler:
    """
    File format (binary):
        [4]  magic  = CVLT
        [2]  version = 1
        [1]  flags   (bit 0 = compressed)
        [4]  header_len (big-endian uint32)
        [N]  header_json  (encrypted metadata)
        [M]  encrypted payload
    """

    def __init__(self) -> None:
        self.engine = CryptoEngine()

    # ------------------------------------------------------------------ #
    #  Encrypt                                                             #
    # ------------------------------------------------------------------ #
    def encrypt_file(
        self,
        src: str | Path,
        password: str,
        dest_dir: Optional[str | Path] = None,
        compress: bool = True,
        profile: str = "standard",
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> str:
        src = Path(src)
        if not src.is_file():
            raise FileNotFoundError(f"Source file not found: {src}")

        dest_dir = Path(dest_dir) if dest_dir else src.parent
        dest_dir.mkdir(parents=True, exist_ok=True)
        out_path = dest_dir / (src.name + CVAULT_EXT)

        raw = src.read_bytes()
        if progress_cb:
            progress_cb(10)

        original_hash = hashlib.sha256(raw).hexdigest()
        original_size = len(raw)

        if compress:
            if HAS_ZSTD:
                cctx = zstd.ZstdCompressor(level=3)
                data = cctx.compress(raw)
            else:
                data = zlib.compress(raw, level=6)
        else:
            data = raw

        if progress_cb:
            progress_cb(30)

        payload_pkg = self.engine.encrypt_bytes(data, password, profile)

        if progress_cb:
            progress_cb(70)

        meta = {
            "filename": src.name,
            "original_size": original_size,
            "compressed_size": len(data),
            "compress": compress,
            "original_hash": original_hash,
            "profile": profile,
            "payload": payload_pkg,
        }

        meta_bytes = json.dumps(meta).encode("utf-8")
        header_len = struct.pack(">I", len(meta_bytes))
        flags = bytes([1 if compress else 0])
        version = struct.pack(">H", 1)

        with open(out_path, "wb") as f:
            f.write(VAULT_MAGIC)
            f.write(version)
            f.write(flags)
            f.write(header_len)
            f.write(meta_bytes)

        if progress_cb:
            progress_cb(100)

        return str(out_path)

    # ------------------------------------------------------------------ #
    #  Decrypt                                                             #
    # ------------------------------------------------------------------ #
    def decrypt_file(
        self,
        src: str | Path,
        password: str,
        dest_dir: Optional[str | Path] = None,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> dict:
        src = Path(src)
        if not src.is_file():
            raise FileNotFoundError(f"Vault file not found: {src}")

        with open(src, "rb") as f:
            magic = f.read(4)
            if magic != VAULT_MAGIC:
                raise ValueError("Not a valid CryptoVault file.")
            _version = f.read(2)
            _flags = f.read(1)
            header_len = struct.unpack(">I", f.read(4))[0]
            meta = json.loads(f.read(header_len))

        if progress_cb:
            progress_cb(20)

        compressed_data = self.engine.decrypt_bytes(meta["payload"], password)

        if progress_cb:
            progress_cb(60)

        if meta.get("compress"):
            if HAS_ZSTD:
                dctx = zstd.ZstdDecompressor()
                raw = dctx.decompress(compressed_data)
            else:
                raw = zlib.decompress(compressed_data)
        else:
            raw = compressed_data

        if progress_cb:
            progress_cb(80)

        actual_hash = hashlib.sha256(raw).hexdigest()
        if actual_hash != meta.get("original_hash", actual_hash):
            raise ValueError("Integrity check failed — file may be corrupted.")

        dest_dir = Path(dest_dir) if dest_dir else src.parent
        dest_dir.mkdir(parents=True, exist_ok=True)
        out_path = dest_dir / meta["filename"]
        out_path.write_bytes(raw)

        if progress_cb:
            progress_cb(100)

        return {
            "output_path": str(out_path),
            "filename": meta["filename"],
            "original_size": meta["original_size"],
            "hash_verified": True,
        }

    # ------------------------------------------------------------------ #
    #  Batch operations                                                    #
    # ------------------------------------------------------------------ #
    def encrypt_directory(
        self,
        dir_path: str | Path,
        password: str,
        dest_dir: Optional[str | Path] = None,
        compress: bool = True,
        profile: str = "standard",
        recursive: bool = True,
    ) -> dict:
        dir_path = Path(dir_path)
        if not dir_path.is_dir():
            raise NotADirectoryError(f"Not a directory: {dir_path}")

        pattern = "**/*" if recursive else "*"
        files = [f for f in dir_path.glob(pattern) if f.is_file() and f.suffix != CVAULT_EXT]

        results = {"encrypted": [], "failed": [], "total": len(files)}
        for f in files:
            rel = f.relative_to(dir_path)
            target = (Path(dest_dir) / rel.parent) if dest_dir else f.parent
            try:
                out = self.encrypt_file(f, password, target, compress, profile)
                results["encrypted"].append({"source": str(f), "output": out})
            except Exception as exc:
                results["failed"].append({"source": str(f), "error": str(exc)})

        return results

    def decrypt_directory(
        self,
        dir_path: str | Path,
        password: str,
        dest_dir: Optional[str | Path] = None,
        recursive: bool = True,
    ) -> dict:
        dir_path = Path(dir_path)
        pattern = "**/*" + CVAULT_EXT if recursive else "*" + CVAULT_EXT
        files = list(dir_path.glob(pattern))

        results = {"decrypted": [], "failed": [], "total": len(files)}
        for f in files:
            rel = f.relative_to(dir_path)
            target = (Path(dest_dir) / rel.parent) if dest_dir else f.parent
            try:
                info = self.decrypt_file(f, password, target)
                results["decrypted"].append(info)
            except Exception as exc:
                results["failed"].append({"source": str(f), "error": str(exc)})

        return results
