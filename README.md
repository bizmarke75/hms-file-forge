# HMS File Forge

**Studio-grade, 3-stage SHA-256 duplicate finder, reversible quarantine cleaner, and latest-only vault organizer for Windows.**

Built with modular Python, atomic zero-byte-safe file writes, and a dark tactical desktop GUI (native PyWebView window with automatic zero-dependency browser fallback).

---

## Features

- **3-Stage High-Speed Duplicate Engine (`core/scanner.py`):**
  1. **Directory Indexing with Hard Exclusions** — Skips excluded directories completely during tree walk (built-in **Emulation Vault 16** and **Dev/Build Noise** presets + custom folder/path chips).
  2. **3-Point 64 KB Sample Fingerprint** — Hashes head, middle, and tail slices + exact byte size on size-matched candidates for rapid triage across multi-terabyte drives.
  3. **Full SHA-256 Verification** — Byte-for-byte mathematical confirmation before any file is moved, sorted, or deleted.
- **Keep-Latest-Only Intelligence:** Automatically marks the newest version as `KEEP` (with optional preferred-drive/root tie-breaking) while letting you override any group manually.
- **3 Safe Verified Action Modes (`core/organizer.py`):**
  - **Reversible Quarantine (Default):** Atomically moves redundant duplicates into `_HMS_QUARANTINE_<timestamp>\` with a one-click `restore_manifest.json` undo.
  - **Sort Latest-Only to Vault:** Atomically copies & SHA-256 verifies only `KEEP` files into a clean destination folder (`Own Folder / File`, `Preserve Subfolders`, or `Flat Latest`), updating destination files only if newer.
  - **Verified Permanent Delete:** Re-verifies every kept counterpart's SHA-256 on disk before unlinking redundant copies.
- **Zero-Byte Corruption Detection:** Flags empty/truncated 0-byte files in a dedicated tab.
- **Atomic Reporting:** Export full scan results to **JSON** or **CSV** with zero partial writes.
- **Live Drive Telemetry:** Real-time free-space capacity bars across all mounted drives.

---

## Quick Start

### 1. Run Immediately (Zero Dependencies Required)
Requires **Python 3.10+**.

```powershell
# Double-click launch.bat, or run:
python app.py
```

For native desktop window mode (instead of browser fallback), optionally install `pywebview`:

```powershell
pip install -r requirements.txt
python app.py
```

Force browser mode anytime:
```powershell
python app.py --browser
```

---

## Self-Tests

Every core module ships with an isolated `tempfile.TemporaryDirectory()` `--selftest` driver:

```powershell
python app.py --selftest
```

Or run modules individually:

```powershell
python core/scanner.py --selftest
python core/organizer.py --selftest
python server_bridge.py --selftest
```

---

## Architecture

```text
hms-file-forge/
├── core/
│   ├── __init__.py
│   ├── scanner.py         # 3-stage duplicate engine, presets, drive telemetry, --selftest
│   └── organizer.py       # Atomic writes/copy, quarantine + restore, verified delete, exports, --selftest
├── ui/
│   └── index.html         # Dark tactical studio GUI (HTML5 / CSS3 / vanilla ES6+)
├── server_bridge.py       # Local multithreaded HTTP/JSON API + native Windows folder picker + --selftest
├── app.py                 # PyWebView desktop / browser launcher + full --selftest runner
├── launch.bat             # Double-click Windows launcher
├── requirements.txt       # Optional pywebview dependency
├── .gitignore
├── LICENSE                # MIT
└── README.md
```

---

## Initialize & Push to GitHub

```powershell
cd C:\github\projects\hms-file-forge
git init -b main
git add .
git commit -m "feat: initial HMS File Forge v1.0.0 release"
gh repo create hms-file-forge --public --source=. --remote=origin --push
```

---

## License

MIT License — see [LICENSE](LICENSE).
