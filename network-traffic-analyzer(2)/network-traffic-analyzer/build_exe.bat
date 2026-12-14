@echo off
REM Builds dist\NetworkTrafficAnalyzer.exe (single file, GUI, asks for Administrator on launch).
python --version >nul 2>&1 || (echo Python 3.11+ not found. & pause & exit /b 1)
if not exist .venv ( python -m venv .venv )
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
pyinstaller --noconfirm --clean --onefile --windowed --uac-admin ^
  --name NetworkTrafficAnalyzer ^
  --collect-all customtkinter ^
  --collect-submodules scapy.layers ^
  --hidden-import scapy.arch.windows ^
  gui.py
echo.
if exist dist\NetworkTrafficAnalyzer.exe (
  echo SUCCESS: dist\NetworkTrafficAnalyzer.exe
  echo Install Npcap on any PC that runs it: https://npcap.com/#download
) else ( echo Build failed - see messages above. )
pause
