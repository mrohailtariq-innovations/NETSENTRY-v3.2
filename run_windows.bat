@echo off
setlocal
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Packet capture requires Administrator privileges.
    echo Right-click this file and choose ^"Run as administrator^".
    pause
    exit /b 1
)
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
    echo First run detected. Installing NetSentry dependencies...
    call install_windows.bat
    if %errorLevel% neq 0 exit /b %errorLevel%
)
if not exist data\db mkdir data\db
if not exist data\logs mkdir data\logs
if not exist data\reports mkdir data\reports
echo.
echo  ==========================================
echo    NETSENTRY v3.3 — Starting realtime sensor
echo    Network Intelligence Platform
echo    Developed by M.Rohail 043
echo  ==========================================
echo.
.venv\Scripts\python.exe -m streamlit run frontend\app.py --server.headless false
pause
