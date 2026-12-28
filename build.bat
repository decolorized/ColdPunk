@echo off
rem ColdPunk: builds the firmware on Windows 10 / 11. Everything the build
rem needs is downloaded into toolchain\ next to this file - arduino-cli, the
rem ESP32 core with its compilers, the libraries and esptool - nothing is
rem installed into the system or the user profile. The first build downloads
rem about 1.5 GB; later builds reuse it.
rem
rem   build.bat            release build (sketch.yaml profile "coldpunk")
rem   build.bat debug      core log at Info level ("coldpunk-debug")
rem   build.bat hid,sd     the wallet's links with the PC (2026-11-28): any of
rem                        serial, hid, sd, camera, audio, ble; default hid,sd,camera,audio (no serial, no ble)
rem   build.bat logo=lz4   the Monero logo (2026-11-30): auto (default: the
rem                        uncompressed sticker if the slot has room, else lz4, else svg),
rem                        raw, lz4, svg or none; also LOGO= in coldpunk.conf
rem
rem The flash layout (2026-11, docs\flash_layouts.md) is the last argument:
rem   16 (default)  16 MB, two firmware slots      8ab  8 MB, two slots
rem   8             8 MB, one slot                 4ab  4 MB, two slots
rem   4             4 MB, one slot
rem e.g. "build.bat release 8ab" or "build.bat 8ab". The build checks that the
rem firmware fits the layout; the flash scripts of the result refuse a board
rem with another flash size and any table that would overwrite the wallets.
rem
rem The board is the one selected in board_config.h. The result goes to
rem firmware\ColdPunk-<version>-<board>[-debug][-hid+sd...][-8mb-ab|...]\: the images, esptool.exe
rem and flash.bat / flash.sh, which flash the board without touching the
rem wallets.
rem
rem With keys\ (make-keys.bat) the folder also holds sd\coldpunk-<version>-
rem <board>.bin, the signed file for an update from the SD card, and
rem write-sd.bat / write-sd.sh, which copy it to a card (docs\sd_update.md).
rem Without arguments the board, layout and build of configure.bat are used.
rem
rem See also build-idf-bootloader.bat, build-secure.bat and build-update.bat.
rem Uses curl, tar and certutil, which come with Windows 10 1803 and later.
setlocal EnableExtensions

rem Started by a double-click (cmd /c): keep the window open at the end.
set "PAUSE_AT_END="
echo %CMDCMDLINE% | findstr /i /c:" /c " >nul && set "PAUSE_AT_END=1"

cd /d "%~dp0"
set "ROOT=%CD%"
set "LIB=%ROOT%\tools\build\lib.bat"
call "%LIB%" :init build.bat %* || goto :fail
call "%LIB%" :arduino_cli || goto :fail
call "%LIB%" :esptool || goto :fail
call "%LIB%" :commit
call "%LIB%" :board_version || goto :fail
set "NAME=ColdPunk-%VERSION%-%BOARD%%SUFFIX%"
echo Building %NAME% (profile %PROFILE%, flash layout %LAYOUT%)
call "%LIB%" :arduino_build || goto :fail

call "%LIB%" :out "%NAME%" || goto :fail
copy /y "%BUILD%\ColdPunk.ino.bootloader.bin" "%OUT%\bootloader.bin" >nul || goto :fail
copy /y "%BUILD%\ColdPunk.ino.partitions.bin" "%OUT%\partitions.bin" >nul || goto :fail
copy /y "%BUILD%\boot_app0.bin"               "%OUT%\boot_app0.bin"  >nul || goto :fail
copy /y "%BUILD%\ColdPunk.ino.bin"            "%OUT%\coldpunk.bin"   >nul || goto :fail
copy /y "%ESPTOOL%"                           "%OUT%\esptool.exe"    >nul || goto :fail
copy /y "%ET_DIR%\LICENSE"                    "%OUT%\esptool-LICENSE.txt" >nul
copy /y "tools\flash\flash.bat"  "%OUT%\" >nul || goto :fail
copy /y "tools\flash\flash.sh"   "%OUT%\" >nul || goto :fail
copy /y "tools\flash\README.txt" "%OUT%\" >nul || goto :fail
call "%LIB%" :layout_files || goto :fail
call "%LIB%" :ext_zip || goto :fail
rem 2026-11-28: with keys\ the file for an update from the SD card as well
rem (signed; the firmware above carries the key that checks it).
set "SD_FILE="
if not "%UPDATE_KEY%"=="1" goto :no_sd
if not "%AB%"=="1" goto :no_sd
set "W=%TD%\sd\%PROFILE%"
if exist "%W%" rmdir /s /q "%W%"
mkdir "%W%" || goto :fail
call "%LIB%" :sign_app "%W%" || goto :fail
call "%LIB%" :sd_package "%W%\coldpunk.bin" || goto :fail
:no_sd
call "%LIB%" :sums "%OUT%" bootloader.bin partitions.bin boot_app0.bin coldpunk.bin layout.txt layouts.txt layout.sh layout.ps1 %SD_FILE% %EXT_ZIP% || goto :fail

call "%LIB%" :unmap
echo.
echo Done: firmware\%NAME%
echo Flash: firmware\%NAME%\flash.bat [COMx]   (wallets are kept)
if defined SD_FILE echo SD update: firmware\%NAME%\write-sd.bat [E:]   (%SD_FILE%)
if /i "%CONF_TYPE%"=="secure" echo NOTE: coldpunk.conf says "secure": build-secure.bat (or build-update.bat) builds that type.
if defined PAUSE_AT_END pause
exit /b 0

:fail
call "%LIB%" :unmap
echo.
echo Build failed.
if defined PAUSE_AT_END pause
exit /b 1
