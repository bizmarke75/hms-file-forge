"""HMS File Forge — Desktop Application & Headless CLI Entrypoint.

Launches the local bridge server and opens the dark studio GUI inside a native
PyWebView desktop window (when `pywebview` is installed), automatically falling
back to the system browser with zero required third-party dependencies.

Also supports headless CLI read-only audits (`--scan`) and full isolated self-tests (`--selftest`).
"""
from __future__ import annotations

import argparse
import json
import logging
import multiprocessing
import sys
import time
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import List

from core import __version__
from core.hash_cache import run_selftest as run_cache_selftest
from core.organizer import (
    export_report_csv,
    export_report_json,
    run_selftest as run_organizer_selftest,
)
from core.scanner import (
    EXCLUSION_PRESETS,
    ScanConfig,
    run_duplicate_scan,
    run_selftest as run_scanner_selftest,
)
from server_bridge import REPORTS_DIR, FileForgeServer, run_selftest as run_bridge_selftest


def configure_logging(verbose: bool = False) -> None:
    """Configure structured console logging."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def run_selftest() -> bool:
    """Run the full modular self-test suite across cache, scanner, organizer, and bridge."""
    ok_cache = run_cache_selftest()
    ok_scan = run_scanner_selftest()
    ok_org = run_organizer_selftest()
    ok_bridge = run_bridge_selftest()
    all_ok = ok_cache and ok_scan and ok_org and ok_bridge
    print(
        f"app.py FULL SELFTEST {'PASSED' if all_ok else 'FAILED'} "
        f"(cache={ok_cache}, scanner={ok_scan}, organizer={ok_org}, bridge={ok_bridge})"
    )
    return all_ok


def run_headless_scan(args: argparse.Namespace) -> int:
    """Execute a read-only CLI duplicate audit without opening the desktop GUI."""
    excludes: List[str] = list(args.exclude or [])
    for preset_name in args.preset or []:
        excludes.extend(EXCLUSION_PRESETS.get(preset_name, []))

    cfg = ScanConfig(
        roots=list(args.scan),
        exclude_dirs=excludes,
        profile=args.profile,
        custom_exts=list(args.custom_ext or []),
        min_size_bytes=max(1, int(args.min_size)),
        full_sha256=not args.fast_sample,
        preferred_keep_root=args.preferred_root or "",
        keep_strategy=args.strategy,
        use_cache=not args.no_cache,
        max_workers=max(1, int(args.workers)),
    )

    report = run_duplicate_scan(cfg)
    s = report["summary"]

    exported_path = None
    if args.export:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        if args.out:
            out_path = Path(args.out)
        else:
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            out_path = REPORTS_DIR / f"hms_file_forge_cli_{ts}.{args.export}"
        if args.export == "csv":
            exported_path = export_report_csv(report, out_path)
        else:
            exported_path = export_report_json(report, out_path)

    output = {
        "version": __version__,
        "elapsed_sec": report["elapsed_sec"],
        "summary": s,
        "exported_report": str(exported_path) if exported_path else None,
    }
    print(json.dumps(output, indent=2))
    return 0


def launch_app(port: int = 0, force_browser: bool = False) -> int:
    """Start the local API server and launch the GUI window or browser."""
    server = FileForgeServer(host="127.0.0.1", port=port)
    url = server.start_background()
    logging.info("HMS File Forge v%s listening at %s", __version__, url)

    use_webview = False
    if not force_browser:
        try:
            import webview  # type: ignore

            use_webview = True
        except ImportError:
            use_webview = False

    try:
        if use_webview:
            import webview  # type: ignore

            webview.create_window(
                title=f"HMS File Forge v{__version__} — SHA-256 Duplicate & Vault Organizer",
                url=url,
                width=1460,
                height=920,
                min_size=(1080, 720),
                background_color="#0A0B0E",
            )
            webview.start()
        else:
            logging.info("Opening HMS File Forge in your default browser (install pywebview for native window mode)...")
            webbrowser.open(url)
            print(f"\n  HMS File Forge is running at: {url}")
            print("  Press Ctrl+C in this window to stop the server.\n")
            while True:
                time.sleep(0.5)
    except KeyboardInterrupt:
        logging.info("Shutting down HMS File Forge...")
    finally:
        server.shutdown()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="HMS File Forge — Studio SHA-256 Duplicate Finder & Organizer")
    parser.add_argument("--selftest", action="store_true", help="Run full isolated self-test suite")
    parser.add_argument("--browser", action="store_true", help="Open in default browser instead of native PyWebView")
    parser.add_argument("--port", type=int, default=0, help="Bind port (default: auto free port)")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")

    cli = parser.add_argument_group("Headless CLI Scan (read-only audit without GUI)")
    cli.add_argument("--scan", nargs="+", metavar="DIR", help="One or more target folders to audit headlessly")
    cli.add_argument("--exclude", action="append", default=[], metavar="DIR", help="Folder name or path to exclude (repeatable)")
    cli.add_argument("--preset", action="append", choices=sorted(EXCLUSION_PRESETS.keys()), help="Built-in exclusion preset (repeatable)")
    cli.add_argument("--profile", default="all", choices=["all", "audio", "media", "archives", "custom"], help="File filter profile")
    cli.add_argument("--custom-ext", action="append", default=[], metavar="EXT", help="Custom extension when --profile=custom")
    cli.add_argument("--min-size", type=int, default=1, help="Minimum file size in bytes (default: 1)")
    cli.add_argument("--preferred-root", default="", help="Preferred keep root for tie-breaking or preferred_root strategy")
    cli.add_argument("--strategy", default="latest", choices=["latest", "shortest_path", "preferred_root"], help="KEEP selection rule")
    cli.add_argument("--fast-sample", action="store_true", help="Stop at 3-point sample fingerprint (skip full SHA-256)")
    cli.add_argument("--no-cache", action="store_true", help="Disable SQLite hash cache for this scan")
    cli.add_argument("--workers", type=int, default=4, help="Parallel hashing worker threads (default: 4)")
    cli.add_argument("--export", choices=["json", "csv"], help="Export full scan report to JSON or CSV")
    cli.add_argument("--out", default="", help="Custom output path for --export")
    return parser


def main() -> int:
    multiprocessing.freeze_support()
    parser = build_parser()
    args = parser.parse_args()

    configure_logging(verbose=args.verbose)
    if args.selftest:
        return 0 if run_selftest() else 1
    if args.scan:
        return run_headless_scan(args)
    return launch_app(port=args.port, force_browser=args.browser)


if __name__ == "__main__":
    sys.exit(main())
