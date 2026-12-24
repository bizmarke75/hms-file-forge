@echo off
title HMS File Forge
cd /d "%~dp0"
python app.py %*
if errorlevel 1 (
    echo.
    echo HMS File Forge exited with an error. Press any key to close...
    pause >nul
)
