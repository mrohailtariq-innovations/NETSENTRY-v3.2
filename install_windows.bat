@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel% equ 0 (set PYTHON=py) else (set PYTHON=python)
%PYTHON% --version >nul 2>&1
if %errorlevel% neq 0 (
  echo Python 3.10+ is required. Download it from https://www.python.org/downloads/
  pause
  exit /b 1
)
if not exist .venv (
  %PYTHON% -m venv .venv
  .venv\Scripts\python.exe -m pip install --upgrade pip
  .venv\Scripts\python.exe -m pip install -r requirements.txt
)
if not exist data\db mkdir data\db
if not exist data\logs mkdir data\logs
if not exist data\reports mkdir data\reports
echo Installation complete. Start the app with run_windows.bat.
pause
