@echo off
rem Allow the internet again after you disconnected Hiddify.
rem No administrator rights needed: this just drops a request file that the
rem already-elevated watcher picks up within a second.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0HiddifyKillSwitch.ps1" -Action Release
echo.
pause
