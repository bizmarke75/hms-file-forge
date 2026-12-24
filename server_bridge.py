"""HMS File Forge — Local Multithreaded HTTP/JSON Bridge Server.

Connects the dark studio Web UI (`ui/index.html`) to `core.scanner` and `core.organizer`
over `127.0.0.1:<port>` with zero third-party dependencies.

Includes isolated `--selftest` driver verifying live HTTP JSON endpoints.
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
from urllib.parse import urlparse

from core import __version__
from core.organizer import (
    execute_delete_verified,
    execute_quarantine,
    execute_sort_latest,
    export_report_csv,
    export_report_json,
    preview_action,
    restore_quarantine,
)
from core.scanner import (
    EXCLUSION_PRESETS,
    ScanConfig,
    ScanProgress,
    _select_keep_winner,
    FileEntry,
    get_windows_drives,
    human_size,
    run_duplicate_scan,
)

logger = logging.getLogger("hms_file_forge.bridge")

APP_DIR = Path(__file__).resolve().parent
UI_HTML = APP_DIR / "ui" / "index.html"
REPORTS_DIR = APP_DIR / "reports"


class ForgeState:
    """Thread-safe application state shared across HTTP handler threads."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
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
        self.activity_log: List[dict] = []
        self.log_event("info", "HMS File Forge engine initialized.")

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
        )
        self.log_event("info", f"Starting scan across {len(cfg.roots)} folder(s) (profile={cfg.profile}, exclusions={len(cfg.exclude_dirs)}).")

        def _worker() -> None:
            def _on_prog(p: ScanProgress) -> None:
                with self.lock:
                    self.scan_progress = asdict(p)

            try:
                report = run_duplicate_scan(cfg, progress_cb=_on_prog, cancel_event=self.scan_cancel)
                with self.lock:
                    if not report.get("cancelled"):
                        self.scan_report = report
                if report.get("cancelled"):
                    self.log_event("warn", "Scan cancelled by user.")
                else:
                    s = report["summary"]
                    self.log_event(
                        "success",
                        f"Scan complete: {s['duplicate_groups']} duplicate groups ({s['reclaimable_human']} reclaimable).",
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

    def auto_select_latest(self, preferred_root: str = "") -> dict:
        """Re-run keep-latest winner selection across every duplicate group."""
        with self.lock:
            if not self.scan_report:
                return {"ok": False, "error": "No scan report loaded."}
            for grp in self.scan_report.get("groups", []):
                entries = [FileEntry(**f) for f in grp["files"]]
                _select_keep_winner(entries, preferred_keep_root=preferred_root)
                grp["files"] = [asdict(e) for e in entries]
        self.log_event("info", f"Auto-selected latest version across all groups (preferred={preferred_root or 'newest overall'}).")
        return {"ok": True}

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
                    # Remove acted-upon duplicate entries from in-memory scan report if moved/deleted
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
                with state.lock:
                    scan_running = bool(state.scan_thread and state.scan_thread.is_alive())
                    has_report = state.scan_report is not None
                    summary = state.scan_report["summary"] if state.scan_report else None
                    payload = {
                        "version": __version__,
                        "drives": get_windows_drives(),
                        "presets": EXCLUSION_PRESETS,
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

            if parsed.path == "/api/browse-folder":
                chosen = browse_native_folder(str(body.get("initial_dir", "")))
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

            if parsed.path == "/api/group/auto-latest":
                self._send_json(state.auto_select_latest(str(body.get("preferred_root", ""))))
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

            if parsed.path == "/api/quarantine/restore":
                mpath = Path(str(body.get("manifest_path", "")))
                try:
                    res = restore_quarantine(mpath)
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

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.state = ForgeState()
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
    """Start an ephemeral FileForgeServer, verify JSON API endpoints + scan lifecycle, then shut down."""
    srv: Optional[FileForgeServer] = None
    try:
        srv = FileForgeServer(host="127.0.0.1", port=0)
        url = srv.start_background()

        # 1. GET /api/status
        with urllib.request.urlopen(f"{url}/api/status", timeout=5) as resp:
            assert resp.status == 200
            status_data = json.loads(resp.read().decode("utf-8"))
            assert "version" in status_data and "presets" in status_data
            assert len(status_data["presets"]["emulation_vault"]) == 16

        # 2. POST /api/scan/start on isolated temp folder
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            payload = b"TEST_FORGE_PAYLOAD_" + os.urandom(2048)
            (root / "a.wav").write_bytes(payload)
            (root / "b.wav").write_bytes(payload)

            req = urllib.request.Request(
                f"{url}/api/scan/start",
                data=json.dumps({"roots": [str(root)], "profile": "audio"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                start_res = json.loads(resp.read().decode("utf-8"))
                assert start_res["ok"] is True

            # Wait up to 5s for completion
            for _ in range(50):
                with urllib.request.urlopen(f"{url}/api/status", timeout=5) as resp:
                    st = json.loads(resp.read().decode("utf-8"))
                    if not st["scan_running"] and st["has_report"]:
                        break
                time.sleep(0.1)

            with urllib.request.urlopen(f"{url}/api/results", timeout=5) as resp:
                res = json.loads(resp.read().decode("utf-8"))
                assert res["ok"] is True
                assert res["report"]["summary"]["duplicate_groups"] == 1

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
