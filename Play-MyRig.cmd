@echo off
rem Double click: checks this PC, then starts the game with settings worked out for it (scripts\play-rig.ps1,
rem docs\rig-launcher.md). ASCII only.
rem   Play-MyRig.cmd                     check, then play (asks once for game_scarlett_master.exe)
rem   Play-MyRig.cmd -Check              only the checks, the settings and the command
rem   Play-MyRig.cmd -Summary            what the newest run's log says
rem   Play-MyRig.cmd -Cores pcores       the title's threads on the fast cores as well (compare with -Summary)
setlocal
set "PS1=%~dp0scripts\play-rig.ps1"
if not exist "%PS1%" (
  echo Not found: %PS1%
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
echo.
pause
