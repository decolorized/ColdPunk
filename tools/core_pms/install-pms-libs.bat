@echo off
rem ColdPunk: ESP32-S3 core libraries with PMS. See README.md.
rem   install-pms-libs.bat                 this project's toolchain\ (build.bat) and the Arduino IDE;
rem                                        archive or its .part files next to this file
rem   install-pms-libs.bat C:\path\ColdPunk   another copy of the project (its toolchain\)
rem   install-pms-libs.bat path\to\esp32s3-libs-3.3.11-pms.zip
rem   install-pms-libs.bat restore [C:\path\ColdPunk]
rem A trailing backslash would turn \" into a quote for PowerShell: drop it.
set "A1=%~1"
set "A2=%~2"
if "%A1:~-1%"=="\" set "A1=%A1:~0,-1%"
if "%A2:~-1%"=="\" set "A2=%A2:~0,-1%"
set "PS=powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-pms-libs.ps1""
if /I "%~1"=="restore" (
  if "%A2%"=="" ( %PS% -Restore ) else ( %PS% -Restore -Project "%A2%" )
) else if "%~1"=="" (
  %PS%
) else if exist "%A1%\toolchain\" (
  %PS% -Project "%A1%"
) else (
  %PS% -Zip "%A1%"
)
