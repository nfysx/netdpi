@echo off
chcp 65001 >nul
cd /d "%~dp0.."
if not exist windows\out\com\netdpi\Main.class call windows\build.bat
echo === 1/3 SelfTest: capability check ==========
java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.tools.SelfTest
if errorlevel 1 goto fail
echo.
echo === 2/3 EdgeCaseProbe: protocol edges ========
java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.tools.EdgeCaseProbe
if errorlevel 1 goto fail
echo.
echo === 3/3 FuzzCheck: robustness ================
java -Dnetdpi.console=utf8 -cp windows\out com.netdpi.tools.FuzzCheck
if errorlevel 1 goto fail
echo.
echo [PASS] all checks passed
pause
exit /b 0
:fail
echo.
echo [FAIL] see output above
pause
exit /b 1