@echo off
chcp 65001 >nul
cd /d "%~dp0.."
if not exist windows\out\com\netdpi\Main.class call windows\build.bat
set IFACE=%1
if "%IFACE%"=="" set IFACE=1
set FILTER=%2
net session >nul 2>&1
if not "%ERRORLEVEL%"=="0" (
    echo [WARN] Not running as Administrator - live capture may fail.
    echo        Right click this file and choose "Run as administrator",
    echo        or reinstall Npcap with "restrict to administrators" unchecked.
    echo.
)
echo Available interfaces ^(dumpcap -D^):
if exist "C:\Program Files\Wireshark\dumpcap.exe" "C:\Program Files\Wireshark\dumpcap.exe" -D
if exist "C:\Program Files\Npcap\dumpcap.exe" "C:\Program Files\Npcap\dumpcap.exe" -D
echo.
if "%FILTER%"=="" (
    java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.Main --web web --mode live --iface %IFACE%
) else (
    java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.Main --web web --mode live --iface %IFACE% --filter "%FILTER%"
)
pause