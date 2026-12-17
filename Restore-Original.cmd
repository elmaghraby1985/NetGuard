@echo off
setlocal DisableDelayedExpansion
title NetGuard - Restore original settings
if not exist "%~dp0FirewallEngine.ps1" (
  echo Missing FirewallEngine.ps1. Extract the entire NetGuard ZIP first.
  pause
  exit /b 1
)
echo Run as administrator from a trusted NetGuard folder.
echo This restores saved firewall and browser policies for this PC.
echo Later policy changes may be lost. Close your browsers first.
"%SystemRoot%\System32\choice.exe" /C YN /N /M "Restore now? [Y/N] "
if not "%errorlevel%"=="1" exit /b 2
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "%~dp0FirewallEngine.ps1" -Action Restore <nul
if errorlevel 1 (
  echo Restore failed. Check administrator rights and the error above.
  echo See "%ProgramData%\NetGuard71B8A4\operations.log" if available.
  pause
  exit /b 1
)
echo Review RestoreVerified above. False means verification was limited.
echo Restart browsers and check network connectivity.
pause
exit /b 0
