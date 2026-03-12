"""
CryptoVault – Audit Logger
Thread-safe JSON-lines audit log with filtering and export.
"""
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


LOG_DIR = Path(__file__).parent.parent / "logs"
LOG_FILE = LOG_DIR / "audit.jsonl"


class AuditLogger:
    _lock = threading.Lock()

    def __init__(self, log_path: Optional[str] = None) -> None:
        self.log_path = Path(log_path) if log_path else LOG_FILE
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  Write                                                               #
    # ------------------------------------------------------------------ #
    def log(
        self,
        action: str,
        status: str,                # "success" | "failure" | "warning"
        detail: str = "",
        profile: Optional[str] = None,
        filename: Optional[str] = None,
        size_bytes: Optional[int] = None,
        ip: Optional[str] = None,
    ) -> dict:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "status": status,
            "detail": detail,
            "profile": profile,
            "filename": filename,
            "size_bytes": size_bytes,
            "ip": ip,
        }
        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        return entry

    # ------------------------------------------------------------------ #
    #  Read                                                                #
    # ------------------------------------------------------------------ #
    def get_logs(
        self,
        limit: int = 200,
        action_filter: Optional[str] = None,
        status_filter: Optional[str] = None,
    ) -> list:
        if not self.log_path.exists():
            return []
        entries = []
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if action_filter and entry.get("action") != action_filter:
                        continue
                    if status_filter and entry.get("status") != status_filter:
                        continue
                    entries.append(entry)
                except json.JSONDecodeError:
                    pass
        return list(reversed(entries[-limit:]))

    def clear_logs(self) -> int:
        if not self.log_path.exists():
            return 0
        with self._lock:
            count = sum(1 for line in open(self.log_path) if line.strip())
            open(self.log_path, "w").close()
        return count

    def export_logs(self, fmt: str = "json") -> str:
        logs = self.get_logs(limit=100_000)
        if fmt == "csv":
            import csv, io
            buf = io.StringIO()
            if logs:
                writer = csv.DictWriter(buf, fieldnames=list(logs[0].keys()))
                writer.writeheader()
                writer.writerows(logs)
            return buf.getvalue()
        return json.dumps(logs, indent=2)

    def stats(self) -> dict:
        logs = self.get_logs(limit=100_000)
        total = len(logs)
        by_action: dict = {}
        by_status: dict = {}
        for e in logs:
            a = e.get("action", "unknown")
            s = e.get("status", "unknown")
            by_action[a] = by_action.get(a, 0) + 1
            by_status[s] = by_status.get(s, 0) + 1
        return {"total": total, "by_action": by_action, "by_status": by_status}
