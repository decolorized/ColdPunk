@echo off
rem ColdPunk: chooses what the build scripts build (2026-11-28) - the board,
rem the flash layout and the firmware type - and remembers it in coldpunk.conf.
rem
rem   configure.bat                           asks (Enter keeps the current value)
rem   configure.bat BOARD LAYOUT TYPE [KIND [USERS [LINKS]]]  e.g. configure.bat ES3C28P 8 secure
rem   configure.bat --show                    prints the current choice
rem   configure.bat --detect COM5             only this port is asked for the board
rem   configure.bat --no-detect               asks without looking for the board
rem
rem 2026-11-28: when asking, configure first looks for the board on every COM
rem port: its flash size, its partition table, the ColdPunk it runs (version,
rem board) and whether its storage holds wallets. Nothing is written; each
rem board found restarts. The defaults follow it: that board, and the
rem TWO-SLOT layout for its flash - unless that layout would cover the
rem wallets of a one-slot table on the board (then it says so and proposes
rem the one-slot layout it has).
rem
rem BOARD   one of the MW_BOARD_* of board_config.h (written into that file:
rem         exactly one #define stays uncommented)
rem LAYOUT  16       16 MB, two firmware slots
rem         8        8 MB, two slots (the build scripts call it 8ab)
rem         4        4 MB, two slots (4ab)
rem         8-1slot  8 MB, one slot  (8 in the build scripts)  DANGEROUS
rem         4-1slot  4 MB, one slot  (4)                       DANGEROUS
rem         Two slots (A/B) are needed for the update from the SD card and a
rem         safe update at all once flashing is locked. With one slot an
rem         update from the card would overwrite the running firmware - a
rem         power cut leaves nothing that starts - so it is not offered
rem         there: every update by cable. The layout must match the chip.
rem TYPE    plain   the usual firmware (build.bat); nothing is burned into the chip
rem         secure  Secure Boot V2 + flash encryption (build-secure.bat): the
rem                 first flash (secure-first-flash) burns eFuses - OTP,
rem                 IRREVERSIBLE - and from then on the chip runs only firmware
rem                 signed with keys\ and keeps the flash encrypted
rem KIND    release (default) or debug (the core log)
rem LINKS   (2026-11-28) the wallet's links with the PC, each on or off:
rem         serial (mwlink over a USB COM port), hid (USB HID,
rem         MoneroPunkSigner), sd (files on the microSD card), camera
rem         (animated QR scanned with the camera; the address / view key QR
rem         codes stay), audio (0.3.38, sound exchange, boards with a codec),
rem         ble (0.3.39, Bluetooth LE exchange, off by default).
rem         A list like hid,sd,camera,audio
rem         (the default: all but serial). The old KIND=hid is release with
rem         the default links.
rem USERS   account slots (2026-11-28): 1 up to what the layout holds (16, 8,
rem         8-1slot: 24; 4-1slot: 12; 4: 2), the default that maximum. Every
rem         slot is an account or a decoy of the same size, so a flash dump
rem         does not show how many accounts there are; fewer slots leave more
rem         room for the key images of each (1: one account, no decoys).
rem         Changes only by cable: flash.bat shows what it does to the board.
rem
rem build.bat, build-secure.bat and build-update.bat take the layout, the
rem kind and the links from coldpunk.conf when they are not given; build-update.bat also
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
if /i "%~1"=="--no-detect" goto :nodetect
if not "%~3"=="" goto :direct
if not "%~1"=="" (
    echo Give BOARD LAYOUT TYPE [KIND [USERS [LINKS]]], or nothing to be asked ^(configure.bat --help^).
    set "RC=1"
    goto :end
)
goto :detect

:nodetect
%PS% -NoDetect
set "RC=%errorlevel%"
goto :end

:show
%PS% -Show
set "RC=%errorlevel%"
goto :end

:direct
rem cmd splits "hid,sd" into words: they are joined again.
%PS% -Board "%~1" -Layout "%~2" -Type "%~3" -Kind "%~4" -Users "%~5" -Links "%~6,%~7,%~8,%~9"
set "RC=%errorlevel%"
goto :end

:detect
rem esptool for looking for the board; without it configure only asks.
echo Getting esptool to look for the board...
set "LIB=%ROOT%\tools\build\lib.bat"
set "ESPTOOL="
call "%LIB%" :init configure.bat release >nul 2>nul || goto :detect_none
call "%LIB%" :esptool >nul 2>nul || set "ESPTOOL="
if not defined ESPTOOL goto :detect_none
if "%~2"=="" goto :detect_all
%PS% -Port "%~2" -Esptool "%ESPTOOL%"
set "RC=%errorlevel%"
goto :detect_done
:detect_all
%PS% -Esptool "%ESPTOOL%"
set "RC=%errorlevel%"
goto :detect_done
:detect_none
echo ^(esptool could not be fetched: the board is not looked for^)
%PS% -NoDetect
set "RC=%errorlevel%"
:detect_done
call "%LIB%" :unmap
goto :end

:help
findstr /b /c:"rem " "%~f0"

:end
if defined PAUSE_AT_END pause
exit /b %RC%
