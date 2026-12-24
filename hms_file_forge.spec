# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building standalone Windows HMS-File-Forge.exe.

Usage:
    pyinstaller --clean --noconfirm hms_file_forge.spec
    set HMS_CONSOLE=1 && pyinstaller --clean --noconfirm hms_file_forge.spec
"""
from __future__ import annotations

import os
from PyInstaller.utils.hooks import collect_all

datas = [("ui/index.html", "ui")]
binaries = []
hiddenimports = [
    "core",
    "core.hash_cache",
    "core.scanner",
    "core.organizer",
    "server_bridge",
    "tkinter",
    "tkinter.filedialog",
]

# Bundle native PyWebView + pythonnet/WebView2 runtime if installed
for pkg in ("webview", "clr_loader", "pythonnet", "proxy_tools", "bottle"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

use_console = os.environ.get("HMS_CONSOLE", "0").strip().lower() in ("1", "true", "yes")

a = Analysis(
    ["app.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "unittest", "pip", "setuptools", "wheel"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="HMS-File-Forge",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=use_console,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
