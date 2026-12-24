"""HMS File Forge — Local Multithreaded HTTP/JSON Bridge Server.

Connects the dark studio Web UI (`ui/index.html`) to `core.scanner`, `core.organizer`,
and `core.hash_cache` over `127.0.0.1:<port>` with zero third-party dependencies.

Includes isolated, proxy-proof `--selftest` driver verifying live HTTP JSON endpoints.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from dataclasses import asdict
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from core import __version__
from core.hash_cache import DEFAULT_CACHE_DB, DEFAULT_DATA_DIR, HashCache
from core.organizer import (
    atomic_write_json,
    execute_delete_verified,
    execute_quarantine,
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
UI_HTML = APP_DIR / "ui" / "index.html"
REPORTS_DIR = APP_DIR / "reports"
DEFAULT_SETTINGS_PATH = DEFAULT_DATA_DIR / "settings.json"
DRIVE_CACHE_TTL_SEC = 20.0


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
        "quarantine_history": [],
    }


class ForgeState:
    """Thread-safe application state shared across HTTP handler threads."""

    def __init__(
        self,
        settings_path: Optional[Path] = None,
        cache_db_path: Optional[Path] = None,
    ) -> None:
        self.lock = threading.Lock()
        self.settings_path = Path(settings_path) if settings_path is not None else DEFAULT_SETTINGS_PATH
        self.cache_db_path = Path(cache_db_path) if cache_db_path is not None else DEFAULT_CACHE_DB
        self.settings: dict = self._load_settings()

        self.scan_thread: Optional[threading.Thread] = None
        self.scan_cancel: Optional[threading.Event] = None
        self.scan_progress: dict = asdict(ScanProgress())
        self.scan_report: Optional[dict] = None
        self.scan_error: str = ""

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
        self.log_event("info", f"HMS File Forge v{__version__} engine initialized.")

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
                    self._cache_stats_ts = 0.0
                if report.get("cancelled"):
                    self.log_event("warn", "Scan cancelled by user.")
                else:
                    s = report["summary"]
                    self.log_event(
                        "success",
                        f"Scan complete: {s['duplicate_groups']} duplicate groups ({s['reclaimable_human']} reclaimable, {s.get('cache_hits', 0)} cache hits).",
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
        """Run Quarantine, Sort Latest-Only, or Verified Delete in a background worker."""
        mode = str(payload.get("mode", "")).strip()
        target_dir = str(payload.get("target_dir", "")).strip()
        sort_layout = str(payload.get("sort_layout", "per_item_folder")).strip()
        only_if_newer = bool(payload.get("only_if_newer", True))

        if mode not in ("quarantine", "delete_verified", "sort_latest"):
            return {"ok": False, "error": f"Unsupported action mode: {mode}"}
        if mode in ("quarantine", "sort_latest") and not target_dir:
            return {"ok": False, "error": "Target folder is required for this mode."}

        with self.lock:
            if self.action_thread and self.action_thread.is_alive():
                return {"ok": False, "error": "An action is already running."}
            if not self.scan_report or not self.scan_report.get("groups"):
                return {"ok": False, "error": "No duplicate groups available. Run a scan first."}
            groups_snapshot = json.loads(json.dumps(self.scan_report["groups"]))
            self.action_progress = {
                "running": True,
                "mode": mode,
                "done": 0,
                "total": 0,
                "current": "Preparing verified execution...",
                "result": None,
                "error": "",
            }

        self.log_event("info", f"Executing verified action: {mode} (target={target_dir or 'in-place'}).")

        def _worker() -> None:
            def _on_step(done: int, total: int, cur: str) -> None:
                with self.lock:
                    self.action_progress["done"] = done
                    self.action_progress["total"] = total
                    self.action_progress["current"] = cur

            try:
                if mode == "quarantine":
                    res = execute_quarantine(groups_snapshot, Path(target_dir), progress_cb=_on_step)
                    self._record_quarantine_history(res)
                    self.log_event("success", f"Quarantined {res['moved_count']} files ({res['freed_human']} freed).")
                elif mode == "delete_verified":
                    res = execute_delete_verified(groups_snapshot, progress_cb=_on_step)
                    self.log_event("success", f"Deleted {res['deleted_count']} verified duplicates ({res['freed_human']} freed).")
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
                    if mode in ("quarantine", "delete_verified") and self.scan_report:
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

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)

            if parsed.path in ("/", "/index.html"):
                if not UI_HTML.exists():
                    self.send_error(HTTPStatus.NOT_FOUND, "ui/index.html missing")
                    return
                html = UI_HTML.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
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
    ) -> None:
        self.state = ForgeState(settings_path=settings_path, cache_db_path=cache_db_path)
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
    """Start an ephemeral FileForgeServer, verify JSON API endpoints, settings, scan, quarantine & zero-byte cleanup."""
    srv: Optional[FileForgeServer] = None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _get(u: str) -> dict:
        with opener.open(u, timeout=5) as resp:
            assert resp.status == 200
            return json.loads(resp.read().decode("utf-8"))

    def _post(u: str, data: dict) -> dict:
        req = urllib.request.Request(
            u,
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=5) as resp:
            assert resp.status == 200
            return json.loads(resp.read().decode("utf-8"))

    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "scan_target"
            data_dir.mkdir()
            q_dir = root / "quarantine"
            srv = FileForgeServer(
                host="127.0.0.1",
                port=0,
                settings_path=root / "settings.json",
                cache_db_path=root / "cache.db",
            )
            url = srv.start_background()

            # 1. GET /api/status + GET/POST /api/settings
            status_data = _get(f"{url}/api/status")
            assert status_data["version"] == __version__
            assert len(status_data["presets"]["emulation_vault"]) == 16

            saved = _post(f"{url}/api/settings", {"roots": [str(data_dir)], "profile": "audio"})
            assert saved["ok"] is True and saved["settings"]["profile"] == "audio"
            reloaded = _get(f"{url}/api/settings")
            assert reloaded["settings"]["roots"] == [str(data_dir)]

            # 2. Scan folder with duplicates + 0-byte file
            payload = b"TEST_FORGE_PAYLOAD_" + os.urandom(2048)
            (data_dir / "a.wav").write_bytes(payload)
            (data_dir / "b.wav").write_bytes(payload)
            (data_dir / "empty.wav").write_bytes(b"")

            start_res = _post(f"{url}/api/scan/start", {"roots": [str(data_dir)], "profile": "audio"})
            assert start_res["ok"] is True

            for _ in range(50):
                st = _get(f"{url}/api/status")
                if not st["scan_running"] and st["has_report"]:
                    break
                time.sleep(0.1)

            res = _get(f"{url}/api/results")
            assert res["ok"] is True
            assert res["report"]["summary"]["duplicate_groups"] == 1
            assert res["report"]["summary"]["zero_byte_count"] == 1

            # 3. Group selection toggle + preview skip + restore selection
            gid = res["report"]["groups"][0]["group_id"]
            assert _post(f"{url}/api/group/select", {"group_id": gid, "selected": False})["ok"] is True
            prev0 = _post(f"{url}/api/action/preview", {"mode": "quarantine", "target_dir": str(q_dir)})
            assert prev0["preview"]["op_count"] == 0
            assert _post(f"{url}/api/group/select", {"group_id": gid, "selected": True})["ok"] is True

            # 4. Batch keep strategy
            assert _post(f"{url}/api/group/auto-latest", {"strategy": "shortest_path"})["ok"] is True

            # 5. Execute quarantine + verify history + restore
            assert _post(f"{url}/api/action/execute", {"mode": "quarantine", "target_dir": str(q_dir)})["ok"] is True
            for _ in range(50):
                st = _get(f"{url}/api/status")
                if not st["action_progress"]["running"] and st["action_progress"]["result"]:
                    break
                time.sleep(0.1)
            assert len(st["quarantine_history"]) == 1
            mpath = st["quarantine_history"][0]["manifest_path"]
            restored = _post(f"{url}/api/quarantine/restore", {"manifest_path": mpath})
            assert restored["ok"] is True and restored["result"]["restored_count"] == 1

            # 6. Zero-byte delete cleanup
            z_path = res["report"]["zero_byte_files"][0]["path"]
            assert _post(f"{url}/api/zero-byte/cleanup", {"mode": "delete", "paths": [z_path]})["ok"] is True
            for _ in range(50):
                st = _get(f"{url}/api/status")
                if not st["action_progress"]["running"] and st["action_progress"]["mode"] == "zero_byte_delete":
                    break
                time.sleep(0.1)
            assert not Path(z_path).exists()

        print("server_bridge.py SELFTEST PASSED: all HTTP/JSON API assertions succeeded.")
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
