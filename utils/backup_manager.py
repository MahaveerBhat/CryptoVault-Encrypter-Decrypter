"""
CryptoVault – Backup Manager
Schedule and manage encrypted backups of files/directories.
"""
import json
import os
import shutil
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


BACKUP_DIR = Path(__file__).parent.parent / "backups"
MANIFEST_FILE = BACKUP_DIR / "manifest.json"


class BackupManager:
    def __init__(self, backup_dir: Optional[str] = None) -> None:
        self.backup_dir = Path(backup_dir) if backup_dir else BACKUP_DIR
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.backup_dir / "manifest.json"
        self._manifest = self._load_manifest()

    # ------------------------------------------------------------------ #
    #  Manifest                                                            #
    # ------------------------------------------------------------------ #
    def _load_manifest(self) -> dict:
        if self.manifest_path.exists():
            try:
                return json.loads(self.manifest_path.read_text("utf-8"))
            except Exception:
                pass
        return {"backups": []}

    def _save_manifest(self) -> None:
        self.manifest_path.write_text(
            json.dumps(self._manifest, indent=2), encoding="utf-8"
        )

    # ------------------------------------------------------------------ #
    #  Create Backup                                                       #
    # ------------------------------------------------------------------ #
    def create_backup(
        self,
        source: str,
        label: Optional[str] = None,
        tags: Optional[list] = None,
    ) -> dict:
        source = Path(source)
        if not source.exists():
            raise FileNotFoundError(f"Source not found: {source}")

        ts = datetime.now(timezone.utc)
        ts_str = ts.strftime("%Y%m%d_%H%M%S")
        backup_id = f"bkp_{ts_str}_{source.name}"
        dest = self.backup_dir / backup_id

        if source.is_dir():
            shutil.copytree(source, dest)
            size = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file())
            btype = "directory"
        else:
            shutil.copy2(source, dest)
            size = dest.stat().st_size
            btype = "file"

        # compute checksum of original
        sha256 = self._checksum(source)

        entry = {
            "id": backup_id,
            "label": label or source.name,
            "source": str(source),
            "destination": str(dest),
            "type": btype,
            "size_bytes": size,
            "sha256": sha256,
            "tags": tags or [],
            "created_at": ts.isoformat(),
        }
        self._manifest["backups"].append(entry)
        self._save_manifest()
        return entry

    # ------------------------------------------------------------------ #
    #  Restore Backup                                                      #
    # ------------------------------------------------------------------ #
    def restore_backup(self, backup_id: str, dest_override: Optional[str] = None) -> dict:
        entry = next((b for b in self._manifest["backups"] if b["id"] == backup_id), None)
        if not entry:
            raise KeyError(f"Backup not found: {backup_id}")

        src = Path(entry["destination"])
        if not src.exists():
            raise FileNotFoundError(f"Backup data missing: {src}")

        dest = Path(dest_override) if dest_override else Path(entry["source"])

        if entry["type"] == "directory":
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(src, dest)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)

        return {"restored_to": str(dest), "backup_id": backup_id}

    # ------------------------------------------------------------------ #
    #  Delete Backup                                                       #
    # ------------------------------------------------------------------ #
    def delete_backup(self, backup_id: str) -> bool:
        entry = next((b for b in self._manifest["backups"] if b["id"] == backup_id), None)
        if not entry:
            return False
        dest = Path(entry["destination"])
        if dest.exists():
            if dest.is_dir():
                shutil.rmtree(dest)
            else:
                dest.unlink()
        self._manifest["backups"] = [
            b for b in self._manifest["backups"] if b["id"] != backup_id
        ]
        self._save_manifest()
        return True

    # ------------------------------------------------------------------ #
    #  List / Stats                                                        #
    # ------------------------------------------------------------------ #
    def list_backups(self, tag: Optional[str] = None) -> list:
        backups = self._manifest["backups"]
        if tag:
            backups = [b for b in backups if tag in b.get("tags", [])]
        return list(reversed(backups))

    def stats(self) -> dict:
        backups = self._manifest["backups"]
        total_size = sum(b.get("size_bytes", 0) for b in backups)
        return {
            "total_backups": len(backups),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / 1024 / 1024, 2),
        }

    # ------------------------------------------------------------------ #
    #  Internal                                                            #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _checksum(path: Path) -> str:
        h = hashlib.sha256()
        if path.is_file():
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        elif path.is_dir():
            for fp in sorted(path.rglob("*")):
                if fp.is_file():
                    h.update(fp.read_bytes())
        return h.hexdigest()
