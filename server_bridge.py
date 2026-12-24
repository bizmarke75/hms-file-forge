"""HMS File Forge — Local Multithreaded HTTP/JSON Bridge Server.

Connects the dark studio Web UI (`ui/index.html`) to `core.scanner`, `core.organizer`,
and `core.hash_cache` over `127.0.0.1:<port>` with zero third-party dependencies.

Security:
    - Generates a random per-session `X-Forge-Token` injected into `ui/index.html`.
    - Validates `Host`, `Origin`, and `X-Forge-Token` on all mutating & media endpoints.
    - Scopes `/api/preview-media` strictly to files present in the active scan report.

Includes isolated, proxy-proof `--selftest` driver verifying live HTTP JSON endpoints.
"""
from __future__ import annotations

import argparse
import gzip
import json
import logging
import mimetypes
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import parse_qs, urlparse

from core import __version__
from core.hash_cache import DEFAULT_CACHE_DB, DEFAULT_DATA_DIR, HashCache
from core.organizer import (
    atomic_write_bytes,
    atomic_write_json,
    execute_delete_verified,
    execute_quarantine,
    execute_recycle_verified,
    execute_sort_latest,
    execute_zero_byte_cleanup,
    export_report_csv,
    export_report_json,
    preview_action,
    restore_quarantine,
)
from core.scanner import (
    EXCLUSION_PRESETS,
    FileEntry,
    ScanConfig,
    ScanProgress,
    _select_keep_winner,
    get_windows_drives,
    human_size,
    run_duplicate_scan,
)

logger = logging.getLogger("hms_file_forge.bridge")

APP_DIR = Path(__file__).resolve().parent
DEFAULT_SETTINGS_PATH = DEFAULT_DATA_DIR / "settings.json"
DEFAULT_SNAPSHOT_PATH = DEFAULT_DATA_DIR / "last_scan.json.gz"
DRIVE_CACHE_TTL_SEC = 20.0


def _resolve_ui_html() -> Path:
    """Locate ui/index.html across source checkout, installed wheel, and PyInstaller bundle."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(meipass) / "ui" / "index.html"
        if candidate.exists():
            return candidate
    return APP_DIR / "ui" / "index.html"


def _resolve_reports_dir() -> Path:
    """Resolve a writable reports directory for source checkout, installed wheel, or standalone EXE."""
    if getattr(sys, "frozen", False):
        exe_reports = Path(sys.executable).resolve().parent / "reports"
        try:
            exe_reports.mkdir(parents=True, exist_ok=True)
            return exe_reports
        except OSError:
            return DEFAULT_DATA_DIR / "reports"
    if "site-packages" in str(APP_DIR).lower():
        return DEFAULT_DATA_DIR / "reports"
    return APP_DIR / "reports"


UI_HTML = _resolve_ui_html()
REPORTS_DIR = _resolve_reports_dir()

PREVIEW_MIME_BY_EXT: Dict[str, str] = {
    ".wav": "audio/wav",
    ".mp3": "audio/mpeg",
    ".flac": "audio/flac",
    ".m4a": "audio/mp4",
    ".ogg": "audio/ogg",
    ".aac": "audio/aac",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
}


def _default_settings() -> dict:
    return {
        "roots": [],
        "excludes": [],
        "profile": "all",
        "custom_exts": "",
        "min_size_bytes": 1,
        "full_sha256": True,
        "use_cache": True,
        "preferred_keep_root": "",
        "action_mode": "quarantine",
        "action_target_dir": "",
        "sort_layout": "per_item_folder",
        "prune_empty": False,
        "quarantine_history": [],
    }


class ForgeState:
    """Thread-safe application state shared across HTTP handler threads."""

    def __init__(
        self,
        settings_path: Optional[Path] = None,
        cache_db_path: Optional[Path] = None,
        snapshot_path: Optional[Path] = None,
    ) -> None:
        self.lock = threading.Lock()
        self.session_token = secrets.token_hex(32)
        self.settings_path = Path(settings_path) if settings_path is not None else DEFAULT_SETTINGS_PATH
        self.cache_db_path = Path(cache_db_path) if cache_db_path is not None else DEFAULT_CACHE_DB
        self.snapshot_path = Path(snapshot_path) if snapshot_path is not None else DEFAULT_SNAPSHOT_PATH
        self.settings: dict = self._load_settings()

        self.scan_thread: Optional[threading.Thread] = None
        self.scan_cancel: Optional[threading.Event] = None
        self.scan_progress: dict = asdict(ScanProgress())
        self.scan_report: Optional[dict] = None
        self.scan_error: str = ""
        self._allowed_preview_paths: Set[str] = set()
        self._last_snapshot_meta: Optional[dict] = self._read_snapshot_meta()

        self.action_thread: Optional[threading.Thread] = None
        self.action_progress: dict = {
            "running": False,
            "mode": "",
            "done": 0,
            "total": 0,
            "current": "",
            "result": None,
            "error": "",
        }

        self._drives_cache: List[dict] = []
        self._drives_cache_ts: float = 0.0
        self._cache_stats: dict = {"entries": 0, "size_bytes": 0, "size_human": "0.00 B"}
        self._cache_stats_ts: float = 0.0

        self.activity_log: List[dict] = []
        self.log_event("info", f"HMS File Forge v{__version__} engine initialized (session token locked).")

    def _load_settings(self) -> dict:
        base = _default_settings()
        try:
            if self.settings_path.exists():
                loaded = json.loads(self.settings_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    base.update(loaded)
        except Exception as exc:
            logger.warning("Could not load settings from %s: %s", self.settings_path, exc)
        return base

    def _save_settings_unlocked(self) -> None:
        try:
            atomic_write_json(self.settings_path, self.settings)
        except Exception as exc:
            logger.warning("Could not save settings to %s: %s", self.settings_path, exc)

    def _rebuild_preview_whitelist_unlocked(self) -> None:
        allowed: Set[str] = set()
        if self.scan_report:
            for grp in self.scan_report.get("groups", []):
                for f in grp.get("files", []):
                    allowed.add(os.path.normcase(os.path.abspath(f["path"])))
            for fam in self.scan_report.get("version_families", []):
                for f in fam.get("files", []):
                    allowed.add(os.path.normcase(os.path.abspath(f["path"])))
            for z in self.scan_report.get("zero_byte_files", []):
                allowed.add(os.path.normcase(os.path.abspath(z["path"])))
        self._allowed_preview_paths = allowed

    def is_path_previewable(self, raw_path: str) -> bool:
        if not raw_path:
            return False
        norm = os.path.normcase(os.path.abspath(raw_path))
        with self.lock:
            return norm in self._allowed_preview_paths

    def _save_snapshot(self, report: dict) -> None:
        try:
            payload = gzip.compress(json.dumps(report, ensure_ascii=False).encode("utf-8"), compresslevel=5)
            atomic_write_bytes(self.snapshot_path, payload)
            s = report.get("summary", {})
            meta = {
                "scanned_at": report.get("scanned_at", ""),
                "duplicate_groups": int(s.get("duplicate_groups", 0)),
                "reclaimable_human": s.get("reclaimable_human", "0.00 B"),
                "roots": report.get("config", {}).get("roots", []),
            }
            with self.lock:
                self._last_snapshot_meta = meta
        except Exception as exc:
            logger.warning("Could not save scan snapshot to %s: %s", self.snapshot_path, exc)

    def _read_snapshot_meta(self) -> Optional[dict]:
        try:
            if not self.snapshot_path.exists():
                return None
            raw = gzip.decompress(self.snapshot_path.read_bytes())
            rep = json.loads(raw.decode("utf-8"))
            s = rep.get("summary", {})
            return {
                "scanned_at": rep.get("scanned_at", ""),
                "duplicate_groups": int(s.get("duplicate_groups", 0)),
                "reclaimable_human": s.get("reclaimable_human", "0.00 B"),
                "roots": rep.get("config", {}).get("roots", []),
            }
        except Exception:
            return None

    def load_last_snapshot(self) -> dict:
        if not self.snapshot_path.exists():
            return {"ok": False, "error": "No saved scan snapshot found."}
        try:
            raw = gzip.decompress(self.snapshot_path.read_bytes())
            report = json.loads(raw.decode("utf-8"))
            with self.lock:
                self.scan_report = report
                self._rebuild_preview_whitelist_unlocked()
                s = report.get("summary", {})
                self.scan_progress = asdict(
                    ScanProgress(
                        stage="complete",
                        percent=100.0,
                        files_walked=int(s.get("files_walked", 0)),
                        bytes_walked=int(s.get("bytes_walked", 0)),
                        elapsed_sec=float(report.get("elapsed_sec", 0.0)),
                        message=f"Reloaded saved scan from {report.get('scanned_at', '')[:19]} ({s.get('duplicate_groups', 0)} groups, {s.get('reclaimable_human', '0.00 B')}).",
                    )
                )
            self.log_event("success", f"Loaded saved scan snapshot ({report.get('summary', {}).get('duplicate_groups', 0)} groups).")
            return {"ok": True, "summary": report.get("summary")}
        except Exception as exc:
            return {"ok": False, "error": f"Failed to load snapshot: {exc}"}

    def get_settings(self) -> dict:
        with self.lock:
            return json.loads(json.dumps(self.settings))

    def update_settings(self, patch: dict) -> dict:
        allowed_keys = {
            "roots",
            "excludes",
            "profile",
            "custom_exts",
            "min_size_bytes",
            "full_sha256",
            "use_cache",
            "preferred_keep_root",
            "action_mode",
            "action_target_dir",
            "sort_layout",
            "prune_empty",
        }
        with self.lock:
            for k, v in patch.items():
                if k in allowed_keys:
                    self.settings[k] = v
            self._save_settings_unlocked()
            return {"ok": True, "settings": json.loads(json.dumps(self.settings))}

    def _record_quarantine_history(self, res: dict) -> None:
        manifest_path = res.get("manifest_path")
        if not manifest_path or int(res.get("moved_count", 0)) <= 0:
            return
        entry = {
            "created_at": res.get("created_at") or res.get("completed_at") or datetime.now().isoformat(),
            "kind": res.get("kind", "duplicates"),
            "moved_count": int(res.get("moved_count", 0)),
            "freed_human": res.get("freed_human", "0.00 B"),
            "quarantine_dir": res.get("quarantine_dir", ""),
            "manifest_path": str(manifest_path),
            "restored": False,
        }
        with self.lock:
            hist = list(self.settings.get("quarantine_history", []))
            hist = [h for h in hist if h.get("manifest_path") != entry["manifest_path"]]
            hist.insert(0, entry)
            self.settings["quarantine_history"] = hist[:25]
            self._save_settings_unlocked()

    def mark_quarantine_restored(self, manifest_path: str) -> None:
        norm = os.path.normcase(os.path.abspath(manifest_path))
        with self.lock:
            changed = False
            for h in self.settings.get("quarantine_history", []):
                mp = h.get("manifest_path", "")
                if mp and os.path.normcase(os.path.abspath(mp)) == norm:
                    h["restored"] = True
                    changed = True
            if changed:
                self._save_settings_unlocked()
            self._drives_cache_ts = 0.0

    def get_drives_cached(self, force: bool = False) -> List[dict]:
        now = time.time()
        with self.lock:
            if not force and self._drives_cache and (now - self._drives_cache_ts) < DRIVE_CACHE_TTL_SEC:
                return self._drives_cache
        drives = get_windows_drives()
        with self.lock:
            self._drives_cache = drives
            self._drives_cache_ts = now
        return drives

    def get_cache_stats_cached(self, force: bool = False) -> dict:
        now = time.time()
        with self.lock:
            if not force and (now - self._cache_stats_ts) < DRIVE_CACHE_TTL_SEC and self._cache_stats_ts > 0:
                return self._cache_stats
        stats = {"entries": 0, "size_bytes": 0, "size_human": "0.00 B"}
        try:
            if self.cache_db_path.exists():
                with HashCache(self.cache_db_path) as hc:
                    raw = hc.stats()
                    stats = {
                        "entries": raw["entries"],
                        "size_bytes": raw["size_bytes"],
                        "size_human": human_size(raw["size_bytes"]),
                    }
        except Exception:
            pass
        with self.lock:
            self._cache_stats = stats
            self._cache_stats_ts = now
        return stats

    def clear_hash_cache(self) -> dict:
        try:
            with HashCache(self.cache_db_path) as hc:
                hc.clear()
            with self.lock:
                self._cache_stats_ts = 0.0
            self.log_event("info", "Cleared SQLite SHA-256 hash cache.")
            return {"ok": True, "cache_stats": self.get_cache_stats_cached(force=True)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def log_event(self, level: str, message: str) -> None:
        """Append a timestamped event to the in-memory activity console."""
        entry = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "level": level,
            "message": message,
        }
        with self.lock:
            self.activity_log.append(entry)
            if len(self.activity_log) > 250:
                self.activity_log = self.activity_log[-250:]

    def start_scan(self, payload: dict) -> dict:
        """Launch a background duplicate scan if one is not already active."""
        with self.lock:
            if self.scan_thread and self.scan_thread.is_alive():
                return {"ok": False, "error": "A scan is already running."}
            self.scan_cancel = threading.Event()
            self.scan_error = ""
            self.scan_progress = asdict(ScanProgress(stage="walking", message="Starting scan..."))

        cfg = ScanConfig(
            roots=[str(r) for r in payload.get("roots", []) if str(r).strip()],
            exclude_dirs=[str(e) for e in payload.get("exclude_dirs", []) if str(e).strip()],
            profile=str(payload.get("profile", "all")),
            custom_exts=[str(x) for x in payload.get("custom_exts", [])],
            min_size_bytes=max(1, int(payload.get("min_size_bytes", 1))),
            full_sha256=bool(payload.get("full_sha256", True)),
            preferred_keep_root=str(payload.get("preferred_keep_root", "")),
            keep_strategy=str(payload.get("keep_strategy", "latest")),
            use_cache=bool(payload.get("use_cache", True)),
            cache_db_path=str(self.cache_db_path),
            max_workers=int(payload.get("max_workers", 4)),
        )
        self.log_event(
            "info",
            f"Starting scan across {len(cfg.roots)} folder(s) (profile={cfg.profile}, exclusions={len(cfg.exclude_dirs)}, cache={cfg.use_cache}).",
        )

        def _worker() -> None:
            def _on_prog(p: ScanProgress) -> None:
                with self.lock:
                    self.scan_progress = asdict(p)

            try:
                report = run_duplicate_scan(cfg, progress_cb=_on_prog, cancel_event=self.scan_cancel)
                with self.lock:
                    if not report.get("cancelled"):
                        self.scan_report = report
                        self._rebuild_preview_whitelist_unlocked()
                    self._cache_stats_ts = 0.0
                if report.get("cancelled"):
                    self.log_event("warn", "Scan cancelled by user.")
                else:
                    self._save_snapshot(report)
                    s = report["summary"]
                    self.log_event(
                        "success",
                        f"Scan complete: {s['duplicate_groups']} groups, {s.get('duplicate_folders_count', 0)} redundant folders ({s['reclaimable_human']} reclaimable).",
                    )
            except Exception as exc:
                logger.exception("Scan worker failed")
                with self.lock:
                    self.scan_error = str(exc)
                    self.scan_progress = asdict(ScanProgress(stage="error", message=str(exc)))
                self.log_event("error", f"Scan failed: {exc}")

        t = threading.Thread(target=_worker, name="hms-scan-worker", daemon=True)
        with self.lock:
            self.scan_thread = t
        t.start()
        return {"ok": True}

    def cancel_scan(self) -> dict:
        """Signal any active scan to cancel cleanly."""
        with self.lock:
            if self.scan_cancel is not None:
                self.scan_cancel.set()
                return {"ok": True}
        return {"ok": False, "error": "No active scan."}

    def set_group_keeper(self, group_id: str, keep_path: str) -> dict:
        """Manually override which copy is marked KEEP in a duplicate group."""
        with self.lock:
            if not self.scan_report:
                return {"ok": False, "error": "No scan report loaded."}
            for grp in self.scan_report.get("groups", []):
                if grp["group_id"] == group_id:
                    matched = False
                    for f in grp["files"]:
                        is_target = f["path"] == keep_path
                        f["keep"] = is_target
                        if is_target:
                            matched = True
                    if not matched:
                        return {"ok": False, "error": "Specified file path not found in group."}
                    return {"ok": True}
        return {"ok": False, "error": f"Group not found: {group_id}"}

    def set_group_selected(self, group_id: str, selected: bool) -> dict:
        """Include or skip a specific duplicate group for Dry-Run and Execute actions."""
        with self.lock:
            if not self.scan_report:
                return {"ok": False, "error": "No scan report loaded."}
            for grp in self.scan_report.get("groups", []):
                if grp["group_id"] == group_id:
                    grp["selected"] = bool(selected)
                    return {"ok": True}
        return {"ok": False, "error": f"Group not found: {group_id}"}

    def set_all_groups_selected(self, selected: bool, group_ids: Optional[List[str]] = None) -> dict:
        """Toggle selection across all groups or a specified subset of group IDs."""
        with self.lock:
            if not self.scan_report:
                return {"ok": False, "error": "No scan report loaded."}
            id_set = set(group_ids) if group_ids is not None else None
            count = 0
            for grp in self.scan_report.get("groups", []):
                if id_set is None or grp["group_id"] in id_set:
                    grp["selected"] = bool(selected)
                    count += 1
        return {"ok": True, "updated": count}

    def select_only_folder_groups(self, folder_path: str) -> dict:
        """Select ONLY the duplicate groups belonging to a redundant folder for 1-click Dry-Run."""
        norm_target = os.path.normcase(os.path.abspath(folder_path))
        with self.lock:
            if not self.scan_report:
                return {"ok": False, "error": "No scan report loaded."}
            matched_ids: Set[str] = set()
            for df in self.scan_report.get("duplicate_folders", []):
                if os.path.normcase(os.path.abspath(df["folder_path"])) == norm_target:
                    matched_ids = set(df.get("group_ids", []))
                    break
            if not matched_ids:
                return {"ok": False, "error": "Duplicate folder not found in current scan."}
            for grp in self.scan_report.get("groups", []):
                grp["selected"] = grp["group_id"] in matched_ids
        return {"ok": True, "selected_groups": len(matched_ids)}

    def auto_select_latest(self, preferred_root: str = "", strategy: str = "latest") -> dict:
        """Re-run KEEP winner selection across every duplicate group."""
        strat = strategy if strategy in ("latest", "shortest_path", "preferred_root") else "latest"
        with self.lock:
            if not self.scan_report:
                return {"ok": False, "error": "No scan report loaded."}
            for grp in self.scan_report.get("groups", []):
                entries = [FileEntry(**f) for f in grp["files"]]
                _select_keep_winner(entries, preferred_keep_root=preferred_root, strategy=strat)
                grp["files"] = [asdict(e) for e in entries]
        self.log_event(
            "info",
            f"Applied batch KEEP rule '{strat}' across all groups (preferred={preferred_root or 'none'}).",
        )
        return {"ok": True, "strategy": strat}

    def start_action(self, payload: dict) -> dict:
        """Run Quarantine, Sort Latest-Only, Recycle Bin, or Verified Delete in a background worker."""
        mode = str(payload.get("mode", "")).strip()
        target_dir = str(payload.get("target_dir", "")).strip()
        sort_layout = str(payload.get("sort_layout", "per_item_folder")).strip()
        only_if_newer = bool(payload.get("only_if_newer", True))
        prune_empty = bool(payload.get("prune_empty", False))

        if mode not in ("quarantine", "recycle_verified", "delete_verified", "sort_latest"):
            return {"ok": False, "error": f"Unsupported action mode: {mode}"}
        if mode in ("quarantine", "sort_latest") and not target_dir:
            return {"ok": False, "error": "Target folder is required for this mode."}

        with self.lock:
            if self.action_thread and self.action_thread.is_alive():
                return {"ok": False, "error": "An action is already running."}
            if not self.scan_report or not self.scan_report.get("groups"):
                return {"ok": False, "error": "No duplicate groups available. Run a scan first."}
            groups_snapshot = json.loads(json.dumps(self.scan_report["groups"]))
            protected_roots = list(self.scan_report.get("config", {}).get("roots", []))
            self.action_progress = {
                "running": True,
                "mode": mode,
                "done": 0,
                "total": 0,
                "current": "Preparing verified execution...",
                "result": None,
                "error": "",
            }

        self.log_event("info", f"Executing verified action: {mode} (target={target_dir or 'in-place'}, prune_empty={prune_empty}).")

        def _worker() -> None:
            def _on_step(done: int, total: int, cur: str) -> None:
                with self.lock:
                    self.action_progress["done"] = done
                    self.action_progress["total"] = total
                    self.action_progress["current"] = cur

            try:
                if mode == "quarantine":
                    res = execute_quarantine(
                        groups_snapshot,
                        Path(target_dir),
                        progress_cb=_on_step,
                        prune_empty=prune_empty,
                        protected_roots=protected_roots,
                    )
                    self._record_quarantine_history(res)
                    pruned_n = len(res.get("pruned_empty_dirs", []))
                    self.log_event(
                        "success",
                        f"Quarantined {res['moved_count']} files ({res['freed_human']} freed{f', {pruned_n} empty dirs pruned' if pruned_n else ''}).",
                    )
                elif mode == "recycle_verified":
                    res = execute_recycle_verified(
                        groups_snapshot,
                        progress_cb=_on_step,
                        prune_empty=prune_empty,
                        protected_roots=protected_roots,
                    )
                    pruned_n = len(res.get("pruned_empty_dirs", []))
                    self.log_event(
                        "success",
                        f"Sent {res['recycled_count']} verified duplicates to Recycle Bin ({res['freed_human']} freed{f', {pruned_n} empty dirs pruned' if pruned_n else ''}).",
                    )
                elif mode == "delete_verified":
                    res = execute_delete_verified(
                        groups_snapshot,
                        progress_cb=_on_step,
                        prune_empty=prune_empty,
                        protected_roots=protected_roots,
                    )
                    pruned_n = len(res.get("pruned_empty_dirs", []))
                    self.log_event(
                        "success",
                        f"Deleted {res['deleted_count']} verified duplicates ({res['freed_human']} freed{f', {pruned_n} empty dirs pruned' if pruned_n else ''}).",
                    )
                else:
                    res = execute_sort_latest(
                        groups_snapshot,
                        Path(target_dir),
                        sort_layout=sort_layout,
                        only_if_newer=only_if_newer,
                        progress_cb=_on_step,
                    )
                    self.log_event("success", f"Sorted {res['processed_count']} latest files ({res['processed_human']}) to {target_dir}.")

                with self.lock:
                    self.action_progress["running"] = False
                    self.action_progress["result"] = res
                    self._drives_cache_ts = 0.0
                    if mode in ("quarantine", "recycle_verified", "delete_verified") and self.scan_report:
                        removed_paths = {
                            item.get("original_path") or item.get("deleted_path")
                            for item in res.get("items", [])
                        }
                        new_groups = []
                        for grp in self.scan_report.get("groups", []):
                            rem = [f for f in grp["files"] if f["path"] not in removed_paths]
                            if len(rem) > 1:
                                grp["files"] = rem
                                grp["wasted_bytes"] = grp["file_size"] * (len(rem) - 1)
                                new_groups.append(grp)
                        self.scan_report["groups"] = new_groups
                        self.scan_report["summary"]["duplicate_groups"] = len(new_groups)
                        self.scan_report["summary"]["redundant_files"] = sum(len(g["files"]) - 1 for g in new_groups)
                        recl = sum(g["wasted_bytes"] for g in new_groups)
                        self.scan_report["summary"]["reclaimable_bytes"] = recl
                        self.scan_report["summary"]["reclaimable_human"] = human_size(recl)
                        remaining_gids = {g["group_id"] for g in new_groups}
                        self.scan_report["duplicate_folders"] = [
                            df
                            for df in self.scan_report.get("duplicate_folders", [])
                            if set(df.get("group_ids", [])).issubset(remaining_gids) and Path(df["folder_path"]).exists()
                        ]
                        self.scan_report["summary"]["duplicate_folders_count"] = len(self.scan_report["duplicate_folders"])
                        self._rebuild_preview_whitelist_unlocked()
                        updated_report = self.scan_report
                    else:
                        updated_report = None
                if updated_report is not None:
                    self._save_snapshot(updated_report)
            except Exception as exc:
                logger.exception("Action execution failed")
                with self.lock:
                    self.action_progress["running"] = False
                    self.action_progress["error"] = str(exc)
                self.log_event("error", f"Action {mode} failed: {exc}")

        t = threading.Thread(target=_worker, name="hms-action-worker", daemon=True)
        with self.lock:
            self.action_thread = t
        t.start()
        return {"ok": True}

    def start_zero_byte_cleanup(self, payload: dict) -> dict:
        """Quarantine or delete selected verified 0-byte files in a background worker."""
        mode = str(payload.get("mode", "quarantine")).strip()
        target_dir = str(payload.get("target_dir", "")).strip()
        paths = [str(p) for p in payload.get("paths", []) if str(p).strip()]

        if mode not in ("quarantine", "delete"):
            return {"ok": False, "error": f"Unsupported zero-byte mode: {mode}"}
        if mode == "quarantine" and not target_dir:
            return {"ok": False, "error": "Quarantine folder is required to quarantine 0-byte files."}
        if not paths:
            return {"ok": False, "error": "No zero-byte files selected."}

        with self.lock:
            if self.action_thread and self.action_thread.is_alive():
                return {"ok": False, "error": "An action is already running."}
            self.action_progress = {
                "running": True,
                "mode": f"zero_byte_{mode}",
                "done": 0,
                "total": len(paths),
                "current": "Preparing zero-byte cleanup...",
                "result": None,
                "error": "",
            }

        self.log_event("info", f"Starting zero-byte {mode} for {len(paths)} file(s).")

        def _worker() -> None:
            def _on_step(done: int, total: int, cur: str) -> None:
                with self.lock:
                    self.action_progress["done"] = done
                    self.action_progress["total"] = total
                    self.action_progress["current"] = cur

            try:
                q_base = Path(target_dir) if mode == "quarantine" else None
                res = execute_zero_byte_cleanup(paths, mode=mode, quarantine_base_dir=q_base, progress_cb=_on_step)
                if mode == "quarantine":
                    self._record_quarantine_history(res)
                self.log_event("success", f"Zero-byte {mode} processed {res['processed_count']} file(s).")

                with self.lock:
                    self.action_progress["running"] = False
                    self.action_progress["result"] = res
                    if self.scan_report:
                        removed = {
                            it.get("original_path") or it.get("deleted_path")
                            for it in res.get("items", [])
                        }
                        rem_z = [z for z in self.scan_report.get("zero_byte_files", []) if z["path"] not in removed]
                        self.scan_report["zero_byte_files"] = rem_z
                        self.scan_report["summary"]["zero_byte_count"] = len(rem_z)
            except Exception as exc:
                logger.exception("Zero-byte cleanup failed")
                with self.lock:
                    self.action_progress["running"] = False
                    self.action_progress["error"] = str(exc)
                self.log_event("error", f"Zero-byte cleanup failed: {exc}")

        t = threading.Thread(target=_worker, name="hms-zero-worker", daemon=True)
        with self.lock:
            self.action_thread = t
        t.start()
        return {"ok": True}


def browse_native_folder(initial_dir: str = "") -> Optional[str]:
    """Open a native OS folder selection dialog and return the chosen path or None."""
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        chosen = filedialog.askdirectory(
            title="Select Folder — HMS File Forge",
            initialdir=initial_dir if initial_dir and os.path.isdir(initial_dir) else None,
        )
        root.destroy()
        return chosen if chosen else None
    except Exception as exc:
        logger.warning("Native folder dialog unavailable: %s", exc)
        return None


def browse_native_manifest(initial_dir: str = "") -> Optional[str]:
    """Open a native OS file picker for selecting a `restore_manifest.json` file."""
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        chosen = filedialog.askopenfilename(
            title="Select Quarantine restore_manifest.json — HMS File Forge",
            initialdir=initial_dir if initial_dir and os.path.isdir(initial_dir) else None,
            filetypes=[("Quarantine Manifest", "restore_manifest.json"), ("JSON Files", "*.json"), ("All Files", "*.*")],
        )
        root.destroy()
        return chosen if chosen else None
    except Exception as exc:
        logger.warning("Native file dialog unavailable: %s", exc)
        return None


def open_in_explorer(target_path: str) -> bool:
    """Reveal a file or directory in Windows Explorer."""
    p = Path(target_path)
    if not p.exists():
        return False
    if os.name == "nt":
        if p.is_file():
            subprocess.Popen(["explorer", f"/select,{p}"])
        else:
            subprocess.Popen(["explorer", str(p)])
        return True
    return False


def make_handler(state: ForgeState):
    """Build a BaseHTTPRequestHandler class bound to the provided ForgeState."""

    class ForgeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("HTTP %s - " + format, self.address_string(), *args)

        def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body) if body.strip() else {}

        def _check_localhost_security(self, require_token: bool = False, query_token: str = "") -> bool:
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            if host and host not in ("127.0.0.1", "localhost"):
                self._send_json({"ok": False, "error": "Forbidden host header."}, HTTPStatus.FORBIDDEN)
                return False

            origin = self.headers.get("Origin")
            if origin:
                op = urlparse(origin)
                if op.hostname not in ("127.0.0.1", "localhost"):
                    self._send_json({"ok": False, "error": "Cross-origin request blocked."}, HTTPStatus.FORBIDDEN)
                    return False

            if require_token:
                hdr_tok = self.headers.get("X-Forge-Token", "")
                provided = hdr_tok or query_token
                if not provided or not secrets.compare_digest(provided, state.session_token):
                    self._send_json({"ok": False, "error": "Missing or invalid X-Forge-Token."}, HTTPStatus.FORBIDDEN)
                    return False
            return True

        def _serve_media_preview(self, qs: Dict[str, List[str]]) -> None:
            token = qs.get("token", [""])[0]
            if not self._check_localhost_security(require_token=True, query_token=token):
                return
            raw_path = qs.get("path", [""])[0]
            if not raw_path or not state.is_path_previewable(raw_path):
                self._send_json({"ok": False, "error": "Path not in active scan report."}, HTTPStatus.FORBIDDEN)
                return
            p = Path(raw_path)
            if not p.exists() or not p.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "File not found")
                return
            ext = p.suffix.lower()
            ctype = PREVIEW_MIME_BY_EXT.get(ext)
            if not ctype:
                self._send_json({"ok": False, "error": f"Preview unsupported for {ext}"}, HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
                return

            file_size = p.stat().st_size
            range_hdr = self.headers.get("Range")
            if range_hdr and range_hdr.startswith("bytes="):
                try:
                    spec = range_hdr.split("=", 1)[1].split(",")[0].strip()
                    start_s, end_s = spec.split("-", 1)
                    start = int(start_s) if start_s else 0
                    end = int(end_s) if end_s else file_size - 1
                    start = max(0, min(start, file_size - 1))
                    end = max(start, min(end, file_size - 1))
                    length = end - start + 1
                    self.send_response(HTTPStatus.PARTIAL_CONTENT)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                    self.send_header("Content-Length", str(length))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    with p.open("rb") as fh:
                        fh.seek(start)
                        remaining = length
                        while remaining > 0:
                            chunk = fh.read(min(65536, remaining))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                    return
                except Exception:
                    pass

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(file_size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with p.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)

            if not self._check_localhost_security(require_token=False):
                return

            if parsed.path in ("/", "/index.html"):
                if not UI_HTML.exists():
                    self.send_error(HTTPStatus.NOT_FOUND, "ui/index.html missing")
                    return
                html_text = UI_HTML.read_text(encoding="utf-8")
                meta_tag = f'  <meta name="forge-token" content="{state.session_token}" />\n'
                if "</head>" in html_text:
                    html_text = html_text.replace("</head>", meta_tag + "</head>", 1)
                html = html_text.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html)
                return

            if parsed.path == "/api/preview-media":
                self._serve_media_preview(qs)
                return

            if parsed.path == "/api/status":
                force_refresh = qs.get("refresh_drives", ["0"])[0] in ("1", "true", "yes")
                drives = state.get_drives_cached(force=force_refresh)
                cache_stats = state.get_cache_stats_cached(force=force_refresh)
                with state.lock:
                    scan_running = bool(state.scan_thread and state.scan_thread.is_alive())
                    has_report = state.scan_report is not None
                    summary = state.scan_report["summary"] if state.scan_report else None
                    q_history = list(state.settings.get("quarantine_history", []))
                    payload = {
                        "version": __version__,
                        "drives": drives,
                        "presets": EXCLUSION_PRESETS,
                        "cache_stats": cache_stats,
                        "quarantine_history": q_history,
                        "last_snapshot": state._last_snapshot_meta,
                        "is_windows": os.name == "nt",
                        "scan_running": scan_running,
                        "scan_progress": state.scan_progress,
                        "scan_error": state.scan_error,
                        "has_report": has_report,
                        "summary": summary,
                        "action_progress": state.action_progress,
                        "activity_log": state.activity_log[-80:],
                    }
                self._send_json(payload)
                return

            if parsed.path == "/api/settings":
                self._send_json({"ok": True, "settings": state.get_settings()})
                return

            if parsed.path == "/api/results":
                with state.lock:
                    if not state.scan_report:
                        self._send_json({"ok": True, "report": None})
                        return
                    self._send_json({"ok": True, "report": state.scan_report})
                return

            self._send_json({"ok": False, "error": f"Unknown GET endpoint: {parsed.path}"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if not self._check_localhost_security(require_token=True):
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"ok": False, "error": f"Invalid JSON body: {exc}"}, HTTPStatus.BAD_REQUEST)
                return

            if parsed.path == "/api/settings":
                self._send_json(state.update_settings(body))
                return

            if parsed.path == "/api/cache/clear":
                self._send_json(state.clear_hash_cache())
                return

            if parsed.path == "/api/browse-folder":
                chosen = browse_native_folder(str(body.get("initial_dir", "")))
                self._send_json({"ok": True, "path": chosen})
                return

            if parsed.path == "/api/browse-file":
                chosen = browse_native_manifest(str(body.get("initial_dir", "")))
                self._send_json({"ok": True, "path": chosen})
                return

            if parsed.path == "/api/scan/start":
                self._send_json(state.start_scan(body))
                return

            if parsed.path == "/api/scan/cancel":
                self._send_json(state.cancel_scan())
                return

            if parsed.path == "/api/scan/load-last":
                self._send_json(state.load_last_snapshot())
                return

            if parsed.path == "/api/group/keep":
                self._send_json(state.set_group_keeper(str(body.get("group_id", "")), str(body.get("path", ""))))
                return

            if parsed.path == "/api/group/select":
                self._send_json(state.set_group_selected(str(body.get("group_id", "")), bool(body.get("selected", True))))
                return

            if parsed.path == "/api/group/select-all":
                gids = body.get("group_ids")
                self._send_json(
                    state.set_all_groups_selected(
                        bool(body.get("selected", True)),
                        [str(x) for x in gids] if isinstance(gids, list) else None,
                    )
                )
                return

            if parsed.path == "/api/folder/select-only":
                self._send_json(state.select_only_folder_groups(str(body.get("folder_path", ""))))
                return

            if parsed.path == "/api/group/auto-latest":
                self._send_json(
                    state.auto_select_latest(
                        str(body.get("preferred_root", "")),
                        strategy=str(body.get("strategy", "latest")),
                    )
                )
                return

            if parsed.path == "/api/action/preview":
                with state.lock:
                    groups = state.scan_report["groups"] if state.scan_report else []
                prev = preview_action(
                    groups,
                    mode=str(body.get("mode", "quarantine")),
                    target_dir=str(body.get("target_dir", "")),
                    sort_layout=str(body.get("sort_layout", "per_item_folder")),
                )
                self._send_json({"ok": True, "preview": prev})
                return

            if parsed.path == "/api/action/execute":
                self._send_json(state.start_action(body))
                return

            if parsed.path == "/api/zero-byte/cleanup":
                self._send_json(state.start_zero_byte_cleanup(body))
                return

            if parsed.path == "/api/quarantine/restore":
                mpath = Path(str(body.get("manifest_path", "")))
                try:
                    res = restore_quarantine(mpath)
                    state.mark_quarantine_restored(str(mpath))
                    state.log_event("success", f"Restored {res['restored_count']} files from quarantine.")
                    self._send_json({"ok": True, "result": res})
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if parsed.path == "/api/export":
                fmt = str(body.get("format", "json")).lower()
                with state.lock:
                    report = state.scan_report
                if not report:
                    self._send_json({"ok": False, "error": "No scan report to export."}, HTTPStatus.BAD_REQUEST)
                    return
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                REPORTS_DIR.mkdir(parents=True, exist_ok=True)
                if fmt == "csv":
                    out = export_report_csv(report, REPORTS_DIR / f"hms_file_forge_report_{ts}.csv")
                else:
                    out = export_report_json(report, REPORTS_DIR / f"hms_file_forge_report_{ts}.json")
                state.log_event("success", f"Exported {fmt.upper()} report: {out}")
                self._send_json({"ok": True, "path": str(out)})
                return

            if parsed.path == "/api/open-explorer":
                ok = open_in_explorer(str(body.get("path", "")))
                self._send_json({"ok": ok})
                return

            self._send_json({"ok": False, "error": f"Unknown POST endpoint: {parsed.path}"}, HTTPStatus.NOT_FOUND)

    return ForgeHandler


class FileForgeServer:
    """Lifecycle wrapper around ThreadingHTTPServer bound to localhost."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        settings_path: Optional[Path] = None,
        cache_db_path: Optional[Path] = None,
        snapshot_path: Optional[Path] = None,
    ) -> None:
        self.state = ForgeState(
            settings_path=settings_path,
            cache_db_path=cache_db_path,
            snapshot_path=snapshot_path,
        )
        self.httpd = ThreadingHTTPServer((host, port), make_handler(self.state))
        self.host, self.port = self.httpd.server_address
        self.url = f"http://{self.host}:{self.port}"
        self._thread: Optional[threading.Thread] = None

    def start_background(self) -> str:
        """Start serving in a background daemon thread and return the base URL."""
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="hms-http-server", daemon=True)
        self._thread.start()
        return self.url

    def shutdown(self) -> None:
        """Gracefully shut down the HTTP server."""
        self.httpd.shutdown()
        self.httpd.server_close()


def run_selftest() -> bool:
    """Start an ephemeral FileForgeServer, verify CSRF token lock, snapshot reload, media preview, scan, quarantine & cleanup."""
    srv: Optional[FileForgeServer] = None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "scan_target"
            data_dir.mkdir()
            (data_dir / "dup_folder").mkdir()
            q_dir = root / "quarantine"
            unscanned_file = root / "secret.wav"
            unscanned_file.write_bytes(b"RIFF_SECRET")

            srv = FileForgeServer(
                host="127.0.0.1",
                port=0,
                settings_path=root / "settings.json",
                cache_db_path=root / "cache.db",
                snapshot_path=root / "last_scan.json.gz",
            )
            url = srv.start_background()
            tok = srv.state.session_token

            def _get(u: str) -> dict:
                with opener.open(u, timeout=5) as resp:
                    assert resp.status == 200
                    return json.loads(resp.read().decode("utf-8"))

            def _post(u: str, data: dict, token: Optional[str] = tok) -> dict:
                headers = {"Content-Type": "application/json"}
                if token is not None:
                    headers["X-Forge-Token"] = token
                req = urllib.request.Request(
                    u,
                    data=json.dumps(data).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with opener.open(req, timeout=5) as resp:
                    assert resp.status == 200
                    return json.loads(resp.read().decode("utf-8"))

            # 1. Verify CSRF protection rejects POST without token (403 Forbidden)
            blocked = False
            try:
                _post(f"{url}/api/settings", {"profile": "audio"}, token=None)
            except urllib.error.HTTPError as he:
                blocked = he.code == 403
            assert blocked, "Expected 403 Forbidden for POST without X-Forge-Token"

            # 2. Verify injected meta token in GET /
            with opener.open(f"{url}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                assert f'content="{tok}"' in html

            # 3. GET /api/status + GET/POST /api/settings
            status_data = _get(f"{url}/api/status")
            assert status_data["version"] == __version__
            assert len(status_data["presets"]["emulation_vault"]) == 16

            saved = _post(f"{url}/api/settings", {"roots": [str(data_dir)], "profile": "audio", "prune_empty": True})
            assert saved["ok"] is True and saved["settings"]["prune_empty"] is True

            # 4. Scan folder with duplicates + redundant folder + 0-byte file
            payload = b"RIFF" + os.urandom(2048)
            f_keep = data_dir / "a.wav"
            f_dup = data_dir / "dup_folder" / "b.wav"
            f_keep.write_bytes(payload)
            f_dup.write_bytes(payload)
            os.utime(f_dup, (time.time() - 3600, time.time() - 3600))
            (data_dir / "empty.wav").write_bytes(b"")

            assert _post(f"{url}/api/scan/start", {"roots": [str(data_dir)], "profile": "audio"})["ok"] is True

            for _ in range(50):
                st = _get(f"{url}/api/status")
                if not st["scan_running"] and st["has_report"]:
                    break
                time.sleep(0.1)

            res = _get(f"{url}/api/results")
            assert res["ok"] is True
            assert res["report"]["summary"]["duplicate_groups"] == 1
            assert res["report"]["summary"]["duplicate_folders_count"] == 1
            assert res["report"]["summary"]["zero_byte_count"] == 1

            # 5. Verify scoped /api/preview-media allows scanned file & blocks unscanned file
            q_ok = urllib.parse.urlencode({"path": str(f_keep), "token": tok})
            with opener.open(f"{url}/api/preview-media?{q_ok}", timeout=5) as resp:
                assert resp.status == 200 and resp.read() == payload

            q_bad = urllib.parse.urlencode({"path": str(unscanned_file), "token": tok})
            media_blocked = False
            try:
                opener.open(f"{url}/api/preview-media?{q_bad}", timeout=5)
            except urllib.error.HTTPError as he:
                media_blocked = he.code == 403
            assert media_blocked, "Expected 403 for unscanned path on /api/preview-media"

            # 6. Verify last-scan snapshot reload
            srv.state.scan_report = None
            loaded = _post(f"{url}/api/scan/load-last", {})
            assert loaded["ok"] is True and loaded["summary"]["duplicate_groups"] == 1

            # 7. Group selection + whole-folder select-only + quarantine + empty dir prune + restore
            gid = res["report"]["groups"][0]["group_id"]
            assert _post(f"{url}/api/group/select", {"group_id": gid, "selected": False})["ok"] is True
            assert _post(f"{url}/api/folder/select-only", {"folder_path": str(data_dir / "dup_folder")})["ok"] is True
            prev = _post(f"{url}/api/action/preview", {"mode": "quarantine", "target_dir": str(q_dir)})
            assert prev["preview"]["op_count"] == 1

            assert _post(f"{url}/api/action/execute", {"mode": "quarantine", "target_dir": str(q_dir), "prune_empty": True})["ok"] is True
            for _ in range(50):
                st = _get(f"{url}/api/status")
                if not st["action_progress"]["running"] and st["action_progress"]["result"]:
                    break
                time.sleep(0.1)
            assert not (data_dir / "dup_folder").exists(), "Empty dup_folder should have been pruned"
            assert len(st["quarantine_history"]) == 1
            mpath = st["quarantine_history"][0]["manifest_path"]
            restored = _post(f"{url}/api/quarantine/restore", {"manifest_path": mpath})
            assert restored["ok"] is True and restored["result"]["restored_count"] == 1

            # 8. Zero-byte delete cleanup
            z_path = res["report"]["zero_byte_files"][0]["path"]
            assert _post(f"{url}/api/zero-byte/cleanup", {"mode": "delete", "paths": [z_path]})["ok"] is True
            for _ in range(50):
                st = _get(f"{url}/api/status")
                if not st["action_progress"]["running"] and st["action_progress"]["mode"] == "zero_byte_delete":
                    break
                time.sleep(0.1)
            assert not Path(z_path).exists()

        print("server_bridge.py SELFTEST PASSED: all HTTP/JSON API & security assertions succeeded.")
        return True
    except Exception as exc:
        print(f"server_bridge.py SELFTEST FAILED: {exc}", file=sys.stderr)
        return False
    finally:
        if srv is not None:
            srv.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HMS File Forge — Local Bridge Server")
    parser.add_argument("--selftest", action="store_true", help="Run localized bridge API self-tests")
    args = parser.parse_args()
    if args.selftest:
        sys.exit(0 if run_selftest() else 1)
    parser.print_help()
