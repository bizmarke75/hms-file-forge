@echo off
setlocal
title Build HMS File Forge Standalone Windows EXE + Wheel
cd /d "%~dp0"

if /I "%~1"=="--console" set HMS_CONSOLE=1

echo [1/4] Running full self-test suite...
python app.py --selftest
if errorlevel 1 exit /b 1

echo [2/4] Building Python wheel (.whl)...
python -m build --wheel --no-isolation
if errorlevel 1 exit /b 1

echo [3/4] Building standalone Windows executable (HMS-File-Forge.exe)...
python -m PyInstaller --clean --noconfirm hms_file_forge.spec
if errorlevel 1 exit /b 1

echo [4/4] Verifying standalone executable (--selftest)...
dist\HMS-File-Forge.exe --selftest
if errorlevel 1 (
    echo ERROR: dist\HMS-File-Forge.exe --selftest failed!
    exit /b 1
)

echo.
echo ============================================================
echo BUILD COMPLETE:
dir /b dist\*.whl dist\*.exe
echo ============================================================
endlocal
