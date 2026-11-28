@echo off
rem ColdPunk: chooses what the build scripts build (2026-11-28) - the board,
rem the flash layout and the firmware type - and remembers it in coldpunk.conf.
rem
rem   configure.bat                           asks (Enter keeps the current value)
rem   configure.bat BOARD LAYOUT TYPE [KIND]  e.g. configure.bat ES3C28P 16 secure
rem   configure.bat --show                    prints the current choice
rem   configure.bat --detect [COM5]           reads the flash size of a board on
rem                                           USB (esptool flash-id) and asks
rem
rem BOARD   one of the MW_BOARD_* of board_config.h (written into that file:
rem         exactly one #define stays uncommented)
rem LAYOUT  16 (16 MB, two firmware slots)   8ab (8 MB, two slots)
rem         8  (8 MB, one slot)               4ab (4 MB, two slots)
rem         4  (4 MB, one slot)
rem         Two slots (A/B) are needed for the update from the SD card and a
rem         safe update at all once flashing is locked. The layout must match
rem         the flash chip of the board.
rem TYPE    plain   the usual firmware (build.bat); nothing is burned into the chip
rem         secure  Secure Boot V2 + flash encryption (build-secure.bat): the
rem                 first flash (secure-first-flash) burns eFuses - OTP,
rem                 IRREVERSIBLE - and from then on the chip runs only firmware
rem                 signed with keys\ and keeps the flash encrypted
rem KIND    release (default), debug or hid
rem
rem build.bat, build-secure.bat and build-update.bat take the layout and the
rem kind from coldpunk.conf when they are not given; build-update.bat also
rem the type. The work is done by tools\build\configure.ps1.
setlocal EnableExtensions
set "PAUSE_AT_END="
echo %CMDCMDLINE% | findstr /i /c:" /c " >nul && set "PAUSE_AT_END=1"
cd /d "%~dp0"
set "ROOT=%CD%"
set "PS=powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\configure.ps1""
set "RC=0"
if /i "%~1"=="-h" goto :help
if /i "%~1"=="--help" goto :help
if /i "%~1"=="--show" goto :show
if /i "%~1"=="--detect" goto :detect
if not "%~3"=="" goto :direct
if not "%~1"=="" (
    echo Give BOARD LAYOUT TYPE [KIND], or nothing to be asked ^(configure.bat --help^).
    set "RC=1"
    goto :end
)
%PS%
set "RC=%errorlevel%"
goto :end

:show
%PS% -Show
set "RC=%errorlevel%"
goto :end

:direct
%PS% -Board "%~1" -Layout "%~2" -Type "%~3" -Kind "%~4"
set "RC=%errorlevel%"
goto :end

:detect
set "LIB=%ROOT%\tools\build\lib.bat"
call "%LIB%" :init configure.bat release >nul || (set "RC=1" & goto :end)
call "%LIB%" :esptool || (set "RC=1" & goto :detect_done)
if "%~2"=="" (
    %PS% -Detect -Esptool "%ESPTOOL%"
) else (
    %PS% -Detect -Port "%~2" -Esptool "%ESPTOOL%"
)
set "RC=%errorlevel%"
:detect_done
call "%LIB%" :unmap
goto :end

:help
findstr /b /c:"rem " "%~f0"

:end
if defined PAUSE_AT_END pause
exit /b %RC%
