"""
CryptoVault – File Comparator
Compare files by hash, size, byte-diff summary, and metadata.
"""
import hashlib
import os
import stat
from pathlib import Path
from datetime import datetime


class FileComparator:

    ALGORITHMS = ["md5", "sha1", "sha256", "sha512"]

    # ------------------------------------------------------------------ #
    #  Single file fingerprint                                             #
    # ------------------------------------------------------------------ #
    def fingerprint(self, path: str, algorithms: list = None) -> dict:
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        algos = algorithms or ["sha256"]
        data = path.read_bytes() if path.is_file() else None
        hashes = {}
        if data is not None:
            for algo in algos:
                h = hashlib.new(algo)
                h.update(data)
                hashes[algo] = h.hexdigest()

        st = path.stat()
        return {
            "path": str(path),
            "name": path.name,
            "size_bytes": st.st_size,
            "size_human": self._human_size(st.st_size),
            "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
            "created": datetime.fromtimestamp(st.st_ctime).isoformat(),
            "hashes": hashes,
            "is_dir": path.is_dir(),
        }

    # ------------------------------------------------------------------ #
    #  Compare two files                                                   #
    # ------------------------------------------------------------------ #
    def compare(self, path_a: str, path_b: str) -> dict:
        fp_a = self.fingerprint(path_a, self.ALGORITHMS)
        fp_b = self.fingerprint(path_b, self.ALGORITHMS)

        hash_matches = {
            algo: fp_a["hashes"].get(algo) == fp_b["hashes"].get(algo)
            for algo in self.ALGORITHMS
            if algo in fp_a["hashes"] and algo in fp_b["hashes"]
        }
        identical = all(hash_matches.values())

        size_diff = fp_b["size_bytes"] - fp_a["size_bytes"]
        size_ratio = (
            round(fp_b["size_bytes"] / fp_a["size_bytes"], 4)
            if fp_a["size_bytes"] > 0
            else None
        )

        # Byte-level diff sample (first 32 different byte offsets)
        diff_offsets = []
        if not identical and fp_a["size_bytes"] < 50 * 1024 * 1024:
            try:
                data_a = Path(path_a).read_bytes()
                data_b = Path(path_b).read_bytes()
                for i, (ba, bb) in enumerate(zip(data_a, data_b)):
                    if ba != bb:
                        diff_offsets.append(i)
                        if len(diff_offsets) >= 32:
                            break
            except Exception:
                pass

        return {
            "file_a": fp_a,
            "file_b": fp_b,
            "identical": identical,
            "hash_matches": hash_matches,
            "size_diff_bytes": size_diff,
            "size_ratio": size_ratio,
            "first_diff_offsets": diff_offsets[:32],
            "summary": "Files are identical" if identical else f"Files differ — {len(diff_offsets)} byte positions sampled",
        }

    # ------------------------------------------------------------------ #
    #  Directory diff                                                      #
    # ------------------------------------------------------------------ #
    def compare_dirs(self, dir_a: str, dir_b: str) -> dict:
        dir_a, dir_b = Path(dir_a), Path(dir_b)
        files_a = {f.relative_to(dir_a): f for f in dir_a.rglob("*") if f.is_file()}
        files_b = {f.relative_to(dir_b): f for f in dir_b.rglob("*") if f.is_file()}

        keys_a, keys_b = set(files_a.keys()), set(files_b.keys())
        only_a = [str(k) for k in keys_a - keys_b]
        only_b = [str(k) for k in keys_b - keys_a]
        common = keys_a & keys_b

        changed, unchanged = [], []
        for rel in common:
            h_a = self._sha256(files_a[rel])
            h_b = self._sha256(files_b[rel])
            if h_a == h_b:
                unchanged.append(str(rel))
            else:
                changed.append(str(rel))

        return {
            "dir_a": str(dir_a),
            "dir_b": str(dir_b),
            "only_in_a": only_a,
            "only_in_b": only_b,
            "changed": changed,
            "unchanged": unchanged,
        }

    # ------------------------------------------------------------------ #
    #  Helpers                                                             #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _sha256(path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _human_size(n: int) -> str:
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if n < 1024:
                return f"{n:.1f} {unit}"
            n /= 1024
        return f"{n:.1f} PB"
