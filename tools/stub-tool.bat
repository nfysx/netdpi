@echo off
rem Test stub: simulates an external tool (tcpreplay / arpspoof ...) lifecycle and output.
rem Used only to verify the offense module's start/stop/output plumbing; it generates no traffic.
echo [stub] received args: %*
for /L %%i in (1,1,6) do (
  echo [stub] tick %%i of 6
  ping -n 2 127.0.0.1 >nul
)
echo [stub] done
