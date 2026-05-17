@echo off
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Run as Administrator! Right-click ^> Run as administrator
    pause
    exit /b 1
)
echo.
echo  ==========================================
echo    NETSENTRY v3.2 — Starting...
echo    Network Intelligence Platform
echo    Developed by M.Rohail 043
echo  ==========================================
echo.
cd /d "%~dp0"
python -m streamlit run frontend\app.py --server.headless false
pause
