@echo off
rem ColdPunk: copies the firmware update of this folder to an SD card
rem (2026-11-28, docs\sd_update.md).
rem
rem   write-sd.bat [E:]     the drive letter of the card; left out, a single
rem                         removable drive is taken (several: it asks)
rem
rem Checks the file against SHA256SUMS.txt, copies it to E:\update\, reads
rem the copy back and compares it, and prints the SHA-256 the device shows
rem before the update. Then: the card into the device, Settings -> Update
rem firmware from SD. The work is done by write-sd.ps1 next to this file.
setlocal EnableExtensions
set "PAUSE_AT_END="
echo %CMDCMDLINE% | findstr /i /c:" /c " >nul && set "PAUSE_AT_END=1"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0write-sd.ps1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0write-sd.ps1" -Card "%~1"
)
set "RC=%errorlevel%"
if defined PAUSE_AT_END pause
exit /b %RC%
