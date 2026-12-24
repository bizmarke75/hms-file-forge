"""HMS File Forge — Persistent SQLite Hash Cache.

Caches `(normalized_path, size, mtime_ns) -> (sample_hash, sha256)` in a local
WAL-mode SQLite database (`~/.hms_file_forge/hash_cache.db` by default) so repeat
scans skip re-hashing unchanged files while remaining 100% Python stdlib.

Includes isolated `--selftest` driver using `tempfile.TemporaryDirectory()`.
"""
from __future__ import annotations

import argparse
import logging
import os
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple

logger = logging.getLogger("hms_file_forge.hash_cache")

DEFAULT_DATA_DIR = Path.home() / ".hms_file_forge"
DEFAULT_CACHE_DB = DEFAULT_DATA_DIR / "hash_cache.db"


def _norm_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


class HashCache:
    """Thread-safe persistent SQLite cache for 3-point sample and full SHA-256 digests."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_CACHE_DB
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS file_hashes (
                norm_path   TEXT PRIMARY KEY,
                size        INTEGER NOT NULL,
                mtime_ns    INTEGER NOT NULL,
                sample_hash TEXT NOT NULL DEFAULT '',
                sha256      TEXT NOT NULL DEFAULT '',
                updated_at  REAL NOT NULL
            )
            """
        )
        conn.commit()
        self._conn = conn

    def get(self, path: str, size: int, mtime_ns: int) -> Tuple[str, str]:
        """Return `(sample_hash, sha256)` if path+size+mtime_ns match, else `('', '')`."""
        if self._conn is None:
            return ("", "")
        key = _norm_key(path)
        with self._lock:
            row = self._conn.execute(
                "SELECT sample_hash, sha256 FROM file_hashes WHERE norm_path = ? AND size = ? AND mtime_ns = ?",
                (key, int(size), int(mtime_ns)),
            ).fetchone()
        if row:
            return (row[0] or "", row[1] or "")
        return ("", "")

    def put_many(self, records: Iterable[Tuple[str, int, int, str, str]]) -> int:
        """Batch-upsert `(path, size, mtime_ns, sample_hash, sha256)` records."""
        if self._conn is None:
            return 0
        now = time.time()
        rows = []
        for path, size, mtime_ns, sample_hash, sha256 in records:
            rows.append((_norm_key(path), int(size), int(mtime_ns), sample_hash or "", sha256 or "", now))
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO file_hashes (norm_path, size, mtime_ns, sample_hash, sha256, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(norm_path) DO UPDATE SET
                    size = excluded.size,
                    mtime_ns = excluded.mtime_ns,
                    sample_hash = CASE WHEN excluded.sample_hash != '' THEN excluded.sample_hash ELSE file_hashes.sample_hash END,
                    sha256 = CASE WHEN excluded.sha256 != '' THEN excluded.sha256 ELSE file_hashes.sha256 END,
                    updated_at = excluded.updated_at
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def stats(self) -> Dict[str, int]:
        """Return entry count and database size in bytes."""
        if self._conn is None:
            return {"entries": 0, "size_bytes": 0}
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM file_hashes").fetchone()
            count = int(row[0]) if row else 0
        size_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        return {"entries": count, "size_bytes": size_bytes}

    def clear(self) -> None:
        """Delete all cached hash entries."""
        if self._conn is None:
            return
        with self._lock:
            self._conn.execute("DELETE FROM file_hashes")
            self._conn.commit()
            self._conn.execute("VACUUM")

    def close(self) -> None:
        """Close the SQLite connection cleanly."""
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def __enter__(self) -> "HashCache":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def run_selftest() -> bool:
    """Run isolated self-tests for SQLite HashCache lookup, invalidation, batch upsert, and clear."""
    try:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "test_cache.db"
            with HashCache(db) as cache:
                p = str(Path(td) / "sample.wav")
                assert cache.get(p, 1024, 1000) == ("", "")

                written = cache.put_many([(p, 1024, 1000, "sample_aaa", "")])
                assert written == 1
                assert cache.get(p, 1024, 1000) == ("sample_aaa", "")

                # Preserve sample_hash when later updating with full sha256
                cache.put_many([(p, 1024, 1000, "", "full_bbb")])
                assert cache.get(p, 1024, 1000) == ("sample_aaa", "full_bbb")

                # Cache miss when mtime or size changes
                assert cache.get(p, 1024, 2000) == ("", "")
                assert cache.get(p, 2048, 1000) == ("", "")
                assert cache.stats()["entries"] == 1

                cache.clear()
                assert cache.stats()["entries"] == 0

        print("hash_cache.py SELFTEST PASSED: all SQLite cache assertions succeeded.")
        return True
    except Exception as exc:
        print(f"hash_cache.py SELFTEST FAILED: {exc}", file=sys.stderr)
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HMS File Forge — SQLite Hash Cache")
    parser.add_argument("--selftest", action="store_true", help="Run isolated SQLite cache self-tests")
    args = parser.parse_args()
    if args.selftest:
        sys.exit(0 if run_selftest() else 1)
    parser.print_help()
