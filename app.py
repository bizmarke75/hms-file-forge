"""HMS File Forge — Desktop Application Entrypoint.

Launches the local bridge server and opens the dark studio GUI inside a native
PyWebView desktop window (when `pywebview` is installed), automatically falling
back to the system browser with zero required third-party dependencies.
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
import webbrowser

from core import __version__
from core.organizer import run_selftest as run_organizer_selftest
from core.scanner import run_selftest as run_scanner_selftest
from server_bridge import FileForgeServer, run_selftest as run_bridge_selftest


def configure_logging(verbose: bool = False) -> None:
    """Configure structured console logging."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def run_selftest() -> bool:
    """Run the full modular self-test suite across scanner, organizer, and bridge."""
    ok_scan = run_scanner_selftest()
    ok_org = run_organizer_selftest()
    ok_bridge = run_bridge_selftest()
    all_ok = ok_scan and ok_org and ok_bridge
    print(f"app.py FULL SELFTEST {'PASSED' if all_ok else 'FAILED'} (scanner={ok_scan}, organizer={ok_org}, bridge={ok_bridge})")
    return all_ok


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


def main() -> int:
    parser = argparse.ArgumentParser(description="HMS File Forge — Studio SHA-256 Duplicate Finder & Organizer")
    parser.add_argument("--selftest", action="store_true", help="Run full isolated self-test suite")
    parser.add_argument("--browser", action="store_true", help="Open in default browser instead of native PyWebView")
    parser.add_argument("--port", type=int, default=0, help="Bind port (default: auto free port)")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    configure_logging(verbose=args.verbose)
    if args.selftest:
        return 0 if run_selftest() else 1
    return launch_app(port=args.port, force_browser=args.browser)


if __name__ == "__main__":
    sys.exit(main())
