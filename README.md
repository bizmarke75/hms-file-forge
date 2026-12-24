# HMS File Forge

**Studio-grade, 3-stage SHA-256 duplicate finder, reversible quarantine cleaner, and latest-only vault organizer for Windows.**

Built with modular zero-dependency Python, atomic zero-byte-safe file writes, and a dark tactical desktop GUI (native PyWebView window with automatic browser fallback).

---

## Features

- **3-Stage High-Speed Duplicate Engine (`core/scanner.py`):**
  1. **Directory Indexing with Hard Exclusions** — Prunes excluded folders during the directory walk so they are never traversed (includes built-in **Emulation Vault 16** and **Dev/Build Noise** presets plus custom folder-name or full-path chips).
  2. **3-Point 64 KB Sample Fingerprint** — Groups files by exact byte size, then hashes head, middle, and tail 64 KB slices + byte length for rapid triage across multi-terabyte drives.
  3. **Full SHA-256 Verification** — Performs byte-for-byte SHA-256 confirmation on sample collisions before any file is quarantined, sorted, or deleted.
- **File Filter Profiles:** Filter scans by `All Files`, `Audio / Stems`, `Media`, `Archives`, or `Custom` extensions, plus configurable minimum file size.
- **Keep-Latest-Only Intelligence:** Automatically marks the newest version in each duplicate group as `KEEP` (with optional preferred-drive/root tie-breaking) while letting you override any group manually.
- **Dry-Run Planner & 3 Verified Action Modes (`core/organizer.py`):**
  - **Reversible Quarantine (Safest / Default):** Re-verifies every kept counterpart's SHA-256, atomically copies redundant duplicates into a timestamped quarantine folder with `restore_manifest.json` for one-click undo, and only then removes the redundant source copy.
  - **Sort Latest-Only to Vault:** Atomically copies and SHA-256 verifies only `KEEP` files into a clean destination folder (`Own Folder / File`, `Preserve Subfolders`, or `Flat Latest`), skipping identical files and updating only when newer.
  - **Verified Permanent Delete:** Re-verifies each kept counterpart's SHA-256 on disk before permanently deleting redundant copies.
- **Zero-Byte Protection & Detection:** Refuses to write or copy 0-byte files atomically and flags existing 0-byte empty/truncated files in a dedicated tab.
- **Atomic Reporting:** Exports full scan reports to **JSON** or **CSV** with zero partial writes.
- **Live Drive Telemetry:** Real-time free-space capacity bars across all mounted Windows drives.

---

## Quick Start

### Requirements
- **Windows** with **Python 3.10+**
- **Zero required third-party packages** (runs on 100% Python standard library using your default browser).

### 1. Clone & Launch
```powershell
git clone https://github.com/bizmarke75/hms-file-forge.git
cd hms-file-forge
python app.py
```

Or double-click `launch.bat` in Windows Explorer.

### 2. Optional: Native Desktop Window Mode
Install `pywebview` to open HMS File Forge in a dedicated native desktop window instead of the browser fallback:

```powershell
pip install -r requirements.txt
python app.py
```

### CLI Options
```powershell
python app.py                   # Launch in PyWebView (or browser fallback) on an auto free port
python app.py --browser         # Force opening in the default web browser
python app.py --port 8765       # Bind the local HTTP/JSON bridge to a specific localhost port
python app.py --verbose         # Enable debug logging in the console
python app.py --selftest        # Run the full isolated self-test suite
```

---

## Where Output Files Are Stored

HMS File Forge never writes to hidden system locations or modifies files during a scan.

| Artifact | Location | Notes |
| :--- | :--- | :--- |
| **Reversible Quarantine** | `<chosen destination>\_HMS_QUARANTINE_<YYYYMMDD_HHMMSS>\` | You pick `<chosen destination>` in the **Action Planner** tab. Preserves original `<DriveLetter>\<relative\path>` to avoid collisions and writes `restore_manifest.json` for one-click restore. |
| **Sort Latest-Only Manifest** | `<chosen vault>\_HMS_SORT_MANIFEST_<YYYYMMDD_HHMMSS>.json` | Written atomically alongside sorted files in your chosen vault directory. |
| **Exported Scan Reports** | `<repo>\reports\hms_file_forge_report_<YYYYMMDD_HHMMSS>.{json,csv}` | Created on demand via **Export JSON** / **Export CSV** in the top bar (git-ignored). |

---

## Safety & Verification Guarantees

- **Read-Only Scans:** Scanning never modifies, moves, or deletes files.
- **Atomic Writes (`temp -> fsync -> non-zero size check -> os.replace`):** Prevents partial or 0-byte output files on crash or power loss.
- **Mandatory Dry-Run Preview:** Inspect every planned operation in the **Action Planner** before confirming execution.
- **Pre-Action SHA-256 Re-Verification:** Before moving or deleting any duplicate, the engine re-hashes both the duplicate and its `KEEP` counterpart on disk and aborts that item if hashes diverge or the kept copy is missing.
- **One-Click Quarantine Restore:** `restore_manifest.json` records every original path, quarantine path, and SHA-256 digest so quarantined files can be restored with full hash verification.

---

## Self-Tests

Every core module ships with an isolated `tempfile.TemporaryDirectory()` `--selftest` driver that leaves your workspace untouched:

```powershell
python app.py --selftest
```

Or run each module individually:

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
│   ├── __init__.py        # Package metadata & version (v1.0.0)
│   ├── scanner.py         # 3-stage duplicate engine, presets, drive telemetry, --selftest
│   └── organizer.py       # Atomic writes/copy, quarantine + restore, verified delete, exports, --selftest
├── ui/
│   └── index.html         # Dark tactical studio GUI (HTML5 / CSS3 / vanilla ES6+)
├── server_bridge.py       # Local 127.0.0.1 HTTP/JSON API + native Windows folder picker + --selftest
├── app.py                 # PyWebView desktop / browser launcher + full --selftest runner
├── launch.bat             # Double-click Windows launcher
├── requirements.txt       # Optional pywebview dependency
├── .gitignore
├── LICENSE                # MIT
└── README.md
```

### Local HTTP/JSON Bridge API (`127.0.0.1`)
- `GET /` — Serves the studio web GUI (`ui/index.html`)
- `GET /api/status` — Version, Windows drive telemetry, presets, scan/action progress, and activity log
- `GET /api/results` — Full duplicate group report and zero-byte file list
- `POST /api/browse-folder` — Native Windows folder selection dialog
- `POST /api/scan/start` / `POST /api/scan/cancel` — Start or cancel a background 3-stage scan
- `POST /api/group/keep` / `POST /api/group/auto-latest` — Override or auto-select `KEEP` winners
- `POST /api/action/preview` / `POST /api/action/execute` — Build a dry-run plan or execute a verified action
- `POST /api/quarantine/restore` — Restore files from a `restore_manifest.json`
- `POST /api/export` — Atomically export `json` or `csv` report to `reports/`
- `POST /api/open-explorer` — Reveal a file or folder in Windows Explorer

---

## License

MIT License — see [LICENSE](LICENSE).
