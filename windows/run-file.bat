@echo off
chcp 65001 >nul
cd /d "%~dp0.."
set FILE=%1
if "%FILE%"=="" set FILE=samples\demo.pcap
if not exist windows\out\com\netdpi\Main.class call windows\build.bat
if not exist "%FILE%" java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.Main --sample
java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.Main --web web --mode file --file "%FILE%"
pause