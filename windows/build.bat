@echo off
setlocal
cd /d "%~dp0.."
where javac >nul 2>&1
if errorlevel 1 (
    echo [FAIL] javac not found. Please install JDK 17+ and add it to PATH.
    exit /b 1
)
if not exist windows\out mkdir windows\out
dir /s /b src\main\java\*.java > windows\src_list.txt
javac -encoding UTF-8 -d windows\out @windows\src_list.txt
set ERR=%ERRORLEVEL%
del windows\src_list.txt
if not "%ERR%"=="0" (
    echo.
    echo [FAIL] compile error
    exit /b 1
)
echo [OK] compiled into windows\out