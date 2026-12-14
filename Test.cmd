@echo off
rem Run this BEFORE disconnecting Hiddify. It keeps running while you are
rem offline, checks that the block holds, releases the internet on its own,
and writes the result to:
rem   %LOCALAPPDATA%\HiddifyKillSwitch\test-result.log
rem
rem Pass a URL that is reachable on your normal connection without the VPN:
rem   Test.cmd https://www.example.com
setlocal
if "%~1"=="" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-KillSwitch.ps1"
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-KillSwitch.ps1" -ProbeUrl "%~1"
)
echo.
echo Done. You can reconnect Hiddify now, then check test-result.log.
pause
