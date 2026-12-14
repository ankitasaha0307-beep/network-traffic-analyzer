@echo off
REM One-click setup for Windows: creates a virtual environment and installs all packages.
python --version >nul 2>&1 || (echo Python 3.11+ not found. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH". & pause & exit /b 1)
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
echo.
echo Setup complete. Next steps:
echo   1. Install Npcap from https://npcap.com/#download  (tick "WinPcap API-compatible Mode")
echo   2. Open PowerShell AS ADMINISTRATOR in this folder, then run:
echo        .venv\Scripts\Activate.ps1
echo        python gui.py
pause
