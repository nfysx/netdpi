@echo off
chcp 65001 >nul
rem NetDPI release packaging: builds dist\NetDPI-1.0-*.zip / .tar.gz + SHA256SUMS.txt
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0release.ps1"
if errorlevel 1 (
  echo [FAIL] packaging failed
  exit /b 1
)
echo.
echo [OK] artifacts are in dist\
pause
