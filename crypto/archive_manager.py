"""
CryptoVault – Archive Manager
Create / extract encrypted .cvault_zip archives from multiple files.
"""
import io
import os
import json
import zipfile
import hashlib
import struct
from pathlib import Path
from typing import Optional

from .engine import CryptoEngine, VAULT_MAGIC


ARCHIVE_EXT = ".cvault_zip"


class ArchiveManager:
    def __init__(self) -> None:
        self.engine = CryptoEngine()

    # ------------------------------------------------------------------ #
    #  Create archive                                                      #
    # ------------------------------------------------------------------ #
    def create_archive(
        self,
        sources: list,          # list of file/dir paths
        password: str,
        output_path: Optional[str] = None,
        archive_name: str = "archive",
        profile: str = "standard",
        compress: bool = True,
    ) -> str:
        buf = io.BytesIO()
        manifest = []

        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED) as zf:
            for src in sources:
                src = Path(src)
                if src.is_file():
                    data = src.read_bytes()
                    manifest.append({
                        "arcname": src.name,
                        "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    })
                    zf.write(src, src.name)
                elif src.is_dir():
                    for f in src.rglob("*"):
                        if f.is_file():
                            rel = f.relative_to(src.parent)
                            data = f.read_bytes()
                            manifest.append({
                                "arcname": str(rel),
                                "size": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                            })
                            zf.write(f, str(rel))

        zip_bytes = buf.getvalue()
        encrypted = self.engine.encrypt_bytes(zip_bytes, password, profile)

        meta = {
            "archive_name": archive_name,
            "profile": profile,
            "compressed": compress,
            "file_count": len(manifest),
            "manifest": manifest,
            "payload": encrypted,
        }
        meta_bytes = json.dumps(meta).encode("utf-8")
        header_len = struct.pack(">I", len(meta_bytes))

        if not output_path:
            output_path = str(Path(sources[0]).parent / (archive_name + ARCHIVE_EXT))

        with open(output_path, "wb") as f:
            f.write(VAULT_MAGIC + b"AR")          # 6-byte signature
            f.write(header_len)
            f.write(meta_bytes)

        return output_path

    # ------------------------------------------------------------------ #
    #  Extract archive                                                     #
    # ------------------------------------------------------------------ #
    def extract_archive(
        self,
        archive_path: str,
        password: str,
        dest_dir: Optional[str] = None,
    ) -> dict:
        archive_path = Path(archive_path)
        if not archive_path.is_file():
            raise FileNotFoundError(f"Archive not found: {archive_path}")

        with open(archive_path, "rb") as f:
            sig = f.read(6)
            if sig[:4] != VAULT_MAGIC:
                raise ValueError("Not a CryptoVault archive.")
            header_len = struct.unpack(">I", f.read(4))[0]
            meta = json.loads(f.read(header_len))

        zip_bytes = self.engine.decrypt_bytes(meta["payload"], password)

        dest = Path(dest_dir) if dest_dir else archive_path.parent / archive_path.stem
        dest.mkdir(parents=True, exist_ok=True)

        extracted = []
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                zf.extract(info, dest)
                extracted.append(info.filename)

        return {
            "archive": str(archive_path),
            "destination": str(dest),
            "files_extracted": extracted,
            "total": len(extracted),
            "manifest": meta.get("manifest", []),
        }

    # ------------------------------------------------------------------ #
    #  Inspect archive (no password needed for metadata)                  #
    # ------------------------------------------------------------------ #
    def inspect_archive(self, archive_path: str) -> dict:
        archive_path = Path(archive_path)
        with open(archive_path, "rb") as f:
            sig = f.read(6)
            if sig[:4] != VAULT_MAGIC:
                raise ValueError("Not a CryptoVault archive.")
            header_len = struct.unpack(">I", f.read(4))[0]
            meta_raw = f.read(header_len)

        meta = json.loads(meta_raw)
        # strip payload from public inspection
        meta.pop("payload", None)
        return meta
