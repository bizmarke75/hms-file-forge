# HMS File Forge

**Studio-grade, 3-stage SHA-256 duplicate finder, reversible quarantine cleaner, and latest-only vault organizer for Windows.**

Built with modular zero-dependency Python, persistent SQLite hash caching, parallel hashing, atomic zero-byte-safe writes, localhost CSRF security hardening, and a dark tactical desktop GUI (native PyWebView window with automatic browser fallback + headless CLI audit mode).

---

## Features

- **3-Stage High-Speed Parallel Duplicate Engine (`core/scanner.py`):**
  1. **Directory Indexing with Hard Exclusions & Link Safety** — Prunes excluded folders and `_HMS_QUARANTINE_*` directories during traversal so they are never walked (includes built-in **Emulation Vault 16** and **Dev/Build Noise** presets plus custom folder-name/path chips). Automatically skips symlinks and deduplicates NTFS hardlinks by `(st_dev, st_ino)`.
  2. **Parallel 3-Point 64 KB Sample Fingerprint** — Groups files by exact byte size, then hashes head, middle, and tail 64 KB slices + byte length across worker threads for rapid triage across multi-terabyte drives.
  3. **Parallel Full SHA-256 Verification** — Performs multi-threaded byte-for-byte SHA-256 confirmation on sample collisions before any file is quarantined, recycled, sorted, or deleted.
- **Whole-Folder Duplicate Detection & Version Family Triage:**
  - **Duplicate Folders Tab:** Flags subfolders where **100%** of files already have verified `KEEP` copies elsewhere, with one-click **Plan Cleanup** (automatically enables empty folder pruning and builds the Dry-Run).
  - **Version Families Tab (Read-Only):** Groups non-identical files sharing a base name—such as `.wav` vs `.mp3` lossless/lossy pairs or `Track (1).wav` / `Track_v2.wav` copies—for quick studio review.
- **Inline Audio & Image Preview:** Play `.wav`, `.mp3`, `.flac`, `.m4a`, `.ogg`, `.aac` or preview images right inside Duplicate Groups and Version Families via a strictly scoped, token-authenticated `/api/preview-media` endpoint with HTTP `206` range streaming.
- **Persistent SQLite Hash Cache (`core/hash_cache.py`):** Stores `(path, size, mtime_ns) -> (sample_hash, sha256)` in WAL-mode SQLite (`~/.hms_file_forge/hash_cache.db`) so repeat scans skip re-hashing unchanged files, with one-click cache clear in the UI.
- **File Filter Profiles & Batch KEEP Rules:** Filter by `All Files`, `Audio / Stems`, `Media`, `Archives`, or `Custom` extensions + minimum file size. Apply batch `KEEP` strategies (`Latest Modified`, `Shortest Path`, or `Preferred Root`), override individual copies, and check/uncheck specific groups before Dry-Run with paginated browsing (`Ctrl+K` to search, `Esc` to close dialogs/previews).
- **Dry-Run Planner & 4 Verified Action Modes (`core/organizer.py`):**
  - **Reversible Quarantine (Safest / Default):** Re-verifies every kept counterpart's SHA-256, then uses **instant atomic same-volume rename** (`os.replace`) when on the same drive—or atomic SHA-256 verified copy + unlink across drives—into `_HMS_QUARANTINE_<timestamp>\` with `restore_manifest.json`.
  - **Windows Recycle Bin:** Re-verifies each kept copy's SHA-256 and sends redundant duplicates to the native Windows Recycle Bin via stdlib `ctypes` (`SHFileOperationW` + `FOF_ALLOWUNDO`).
  - **Sort Latest-Only to Vault:** Atomically copies and SHA-256 verifies only `KEEP` files from selected groups into a clean destination folder (`Own Folder / File`, `Preserve Subfolders`, or `Flat Latest`), updating destination files only if newer.
  - **Verified Permanent Delete:** Re-verifies each kept counterpart's SHA-256 on disk before permanently deleting redundant copies.
  - **Optional Empty Folder Pruner:** Cleanly removes empty subfolders left behind after Quarantine, Recycle Bin, or Permanent Delete (never touches protected root folders).
- **Persistent Settings, Last-Scan Snapshot & Quarantine Restore Manager:** Remembers target folders, exclusions, filter profile, prune setting, and quarantine history across restarts—plus **Load Last Scan** (reloads `%USERPROFILE%\.hms_file_forge\last_scan.json.gz` instantly) and **Browse Manifest...** to restore any existing `restore_manifest.json`.
- **Zero-Byte Detection & Safe Cleanup:** Flags empty/truncated 0-byte files in a dedicated tab with selectable batch **Quarantine** or **Delete** (re-verifying `size == 0` right before touching each file).
- **Atomic Reporting & Smart Drive Telemetry:** Exports full scan reports to **JSON** or **CSV**, displays cached Windows drive capacity bars without waking idle disks, and adapts UI polling automatically when idle.
- **Headless CLI Mode:** Run read-only duplicate audits and export JSON/CSV reports directly from PowerShell or scheduled tasks without opening the GUI.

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

### 3. Install from Python Wheel or Standalone Windows EXE
Pre-built **Windows Standalone `.exe`** (`HMS-File-Forge.exe`) and **Python Wheel** (`hms_file_forge-1.2.0-py3-none-any.whl`) binaries are attached to [GitHub Releases](https://github.com/bizmarke75/hms-file-forge/releases):

```powershell
# Install the wheel (adds `hms-file-forge` CLI and `hms-file-forge-gui` launcher)
pip install hms_file_forge-1.2.0-py3-none-any.whl
hms-file-forge --selftest
hms-file-forge

# Or install with optional native PyWebView window support:
pip install "hms_file_forge-1.2.0-py3-none-any.whl[gui]"
```

### 4. Self-Build Standalone EXE & Python Wheel
Build both artifacts locally on Windows in one step (requires `pip install ".[build]"` or `build` + `pyinstaller`):

```powershell
# Build + verify BOTH wheel (.whl) and standalone Windows executable (dist\HMS-File-Forge.exe)
build_windows.bat

# Optional: build a console-attached EXE for CLI output
build_windows.bat --console

# Build only the Python wheel + sdist into dist\
build_wheel.bat
```

### CLI & Headless Scan Options
```powershell
# Desktop / Browser GUI
python app.py                   # Launch in PyWebView (or browser fallback) on an auto free port
python app.py --browser         # Force opening in the default web browser
python app.py --port 8765       # Bind the local HTTP/JSON bridge to a specific localhost port
python app.py --verbose         # Enable debug logging in the console
python app.py --selftest        # Run the full isolated self-test suite

# Headless Read-Only Audit (no GUI)
python app.py --scan "D:\Media" --preset dev_noise --profile audio --export json
python app.py --scan "H:\Vault" --preset emulation_vault --strategy shortest_path --workers 4 --export csv --out report.csv
```

---

## Where Output & State Files Are Stored

HMS File Forge never modifies scanned files during a scan.

| Artifact | Location | Notes |
| :--- | :--- | :--- |
| **Reversible Quarantine** | `<chosen destination>\_HMS_QUARANTINE_<YYYYMMDD_HHMMSS>\` | Auto-suggests `<first target root>\_HMS_Quarantine` (editable in **Action Planner**). Preserves `<DriveLetter>\<relative\path>` and writes `restore_manifest.json` for one-click restore. |
| **Sort Latest-Only Manifest** | `<chosen vault>\_HMS_SORT_MANIFEST_<YYYYMMDD_HHMMSS>.json` | Written atomically alongside sorted files in your chosen vault directory. |
| **Exported Scan Reports** | `<repo>\reports\hms_file_forge_report_<YYYYMMDD_HHMMSS>.{json,csv}` | Created on demand via **Export JSON** / **Export CSV** or CLI `--export` (git-ignored). |
| **Persisted Settings & History** | `%USERPROFILE%\.hms_file_forge\settings.json` | Stores saved folders, exclusions, filter profile, prune toggle, and recent quarantine restore manifests. |
| **Last-Scan Snapshot** | `%USERPROFILE%\.hms_file_forge\last_scan.json.gz` | Gzip-compressed snapshot enabling instant **Load Last Scan** after restarting the app. |
| **SQLite Hash Cache** | `%USERPROFILE%\.hms_file_forge\hash_cache.db` | WAL-mode SQLite cache speeding up repeat scans; toggleable and clearable from the sidebar. |

---

## Safety & Security Guarantees

- **Localhost CSRF & Origin Lock:** Generates a random 256-bit per-session `X-Forge-Token` injected into `ui/index.html`, validates `Host` and `Origin` headers on every request, rejects unauthorized `POST` calls with HTTP `403`, and restricts `/api/preview-media` strictly to files present in the active scan report.
- **Read-Only Scans:** Scanning never modifies, moves, or deletes files; `_HMS_QUARANTINE_*` folders, symlinks, and hardlink duplicates are safely skipped.
- **Atomic Writes (`temp -> fsync -> non-zero size check -> os.replace`):** Prevents partial or 0-byte output files on crash or power loss.
- **Mandatory Dry-Run Preview:** Inspect every planned operation (and skip any unchecked duplicate groups) before confirming execution.
- **Pre-Action SHA-256 Re-Verification:** Before quarantining, recycling, or deleting any duplicate, the engine re-hashes both the duplicate and its `KEEP` counterpart on disk and aborts that item if hashes diverge or the kept copy is missing.
- **One-Click Quarantine Restore:** `restore_manifest.json` records every original path, quarantine path, and SHA-256 digest so quarantined files can be restored with full hash verification even after restarting the app.

---

## Self-Tests

Every core module ships with an isolated, proxy-proof `tempfile.TemporaryDirectory()` `--selftest` driver that leaves your workspace, Recycle Bin, and user settings untouched:

```powershell
python app.py --selftest
```

Or run each module individually:

```powershell
python core/hash_cache.py --selftest
python core/scanner.py --selftest
python core/organizer.py --selftest
python server_bridge.py --selftest
```

---

## Architecture

```text
hms-file-forge/
├── core/
│   ├── __init__.py        # Package metadata & version (v1.2.0)
│   ├── hash_cache.py      # WAL-mode SQLite hash cache + --selftest
│   ├── scanner.py         # Parallel 3-stage engine, folder dupes, version families, hardlink/symlink safety, --selftest
│   └── organizer.py       # Atomic quarantine, Recycle Bin, restore, verified delete, empty dir pruner, zero-byte cleanup, --selftest
├── ui/
│   ├── __init__.py        # UI assets package marker for wheel builds
│   └── index.html         # Dark tactical studio GUI (HTML5 / CSS3 / vanilla ES6+)
├── server_bridge.py       # Local 127.0.0.1 HTTP/JSON API, CSRF/Origin lock, media preview, snapshots, settings, --selftest
├── app.py                 # PyWebView / browser launcher, headless CLI scanner, full --selftest runner
├── pyproject.toml         # PEP 517/518 Python wheel packaging (`hms-file-forge` / `hms-file-forge-gui`)
├── hms_file_forge.spec    # Reproducible PyInstaller spec for single-file Windows EXE
├── build_windows.bat      # One-click self-build script for standalone Windows EXE + wheel
├── build_wheel.bat        # One-click self-build script for Python wheel + sdist
├── launch.bat             # Double-click Windows launcher
├── requirements.txt       # Optional pywebview dependency
├── .gitignore
├── LICENSE                # MIT
└── README.md
```

### Local HTTP/JSON Bridge API (`127.0.0.1`)
All `POST` routes and `/api/preview-media` require the per-session `X-Forge-Token` header (or `?token=` query param for media elements).

- `GET /` — Serves `ui/index.html` with injected `<meta name="forge-token">`
- `GET /api/status` — Version, cached Windows drive telemetry (`?refresh_drives=1` to force), presets, SQLite cache stats, quarantine history, last-scan snapshot metadata, scan/action progress, and activity log
- `GET /api/preview-media?path=...&token=...` — Scoped audio/image preview with HTTP `206` range support (whitelisted strictly to active scan paths)
- `GET /api/settings` / `POST /api/settings` — Load or atomically persist UI configuration
- `POST /api/cache/clear` — Clear the SQLite hash cache
- `GET /api/results` — Full duplicate groups, duplicate folders, version families, and zero-byte file list
- `POST /api/browse-folder` / `POST /api/browse-file` — Native Windows folder or manifest picker
- `POST /api/scan/start` / `POST /api/scan/cancel` / `POST /api/scan/load-last` — Start, cancel, or reload last gzipped scan snapshot
- `POST /api/group/keep` / `POST /api/group/auto-latest` — Override `KEEP` copy or apply batch KEEP strategy (`latest`, `shortest_path`, `preferred_root`)
- `POST /api/group/select` / `POST /api/group/select-all` / `POST /api/folder/select-only` — Include/skip duplicate groups or isolate a redundant folder for 1-click cleanup
- `POST /api/action/preview` / `POST /api/action/execute` — Build a dry-run plan or execute a verified action (`quarantine`, `recycle_verified`, `sort_latest`, `delete_verified`, with optional `prune_empty`)
- `POST /api/zero-byte/cleanup` — Safely quarantine or delete verified 0-byte files
- `POST /api/quarantine/restore` — Restore files from a `restore_manifest.json`
- `POST /api/export` — Atomically export `json` or `csv` report to `reports/`
- `POST /api/open-explorer` — Reveal a file or folder in Windows Explorer

---

## License

MIT License — see [LICENSE](LICENSE).
