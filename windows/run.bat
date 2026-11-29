@echo off
chcp 65001 >nul
cd /d "%~dp0.."
if not exist windows\out\com\netdpi\Main.class call windows\build.bat
if errorlevel 1 exit /b 1
java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.Main --web web %*
if errorlevel 1 pause