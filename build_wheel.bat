@echo off
setlocal
title Build HMS File Forge Python Wheel
cd /d "%~dp0"

echo [1/3] Running self-tests...
python app.py --selftest
if errorlevel 1 exit /b 1

echo [2/3] Building Python wheel and source distribution...
python -m build --no-isolation
if errorlevel 1 exit /b 1

echo [3/3] Built artifacts in dist\:
dir /b dist\*.whl dist\*.tar.gz
echo.
echo Wheel build succeeded.
endlocal
