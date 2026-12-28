@echo off
rem Flashes the ColdPunk firmware in this folder (Windows).
rem
rem   flash.bat                 asks for the port (Enter: esptool finds it)
rem   flash.bat COM5            this port
rem   flash.bat COM5 460800     a lower speed, if 921600 fails
rem
rem The port: the board's USB-UART bridge (CH340 / CP210x) if it has one;
rem otherwise the native USB in the ROM download mode - hold BOOT, plug in
rem (or press RESET), release BOOT: "USB JTAG/serial debug unit" appears. Only the
rem bootloader, the partition table and the program are written: the wallets
rem (NVS) and the storage partition are kept, exactly as with an upload from
rem the Arduino IDE.
rem
rem 2026-11, before anything is written (layout.ps1, docs\flash_layouts.md):
rem the board's real flash size and the partition table on it are read and
rem compared with the layout of this folder (layout.txt). A build for more or
rem for less flash than the board has is refused; so is a table that would
rem put the storage or the firmware over the wallets on the board. Any other
rem change of the table is shown and must be confirmed. esptool checks every
rem image after writing (MD5 of the flash against the file) and fails when
rem one differs; after the restart Settings -^> Firmware check shows the ELF
rem SHA-256 to compare with elf_sha256.txt.
rem
rem 2026-11-28, also before anything is written: the chip's security state
rem (a secured chip is refused: a plain firmware would not start on it), the
rem slot the board starts and the firmware in it (read back: its version,
rem board and security epoch), and whether the storage holds wallets. Another
rem board, an older version or a lower epoch is shown and needs YES; a table
rem change over an EMPTY storage is allowed (nothing to lose). The wallets
rem are never copied to this computer.
rem
rem Uses esptool.exe from this folder, or esptool (v5) from PATH.
setlocal
cd /d "%~dp0"

set "ESPTOOL="
if exist "esptool.exe" set "ESPTOOL=esptool.exe"
if not defined ESPTOOL (
    where esptool >nul 2>nul && set "ESPTOOL=esptool"
)
if not defined ESPTOOL (
    echo esptool.exe is missing from this folder and esptool is not in PATH.
    echo Build on Windows with build.bat, or: pip install esptool
    goto :fail
)

rem The images must be the ones the build wrote.
if not exist "SHA256SUMS.txt" goto :sums_done
powershell -NoProfile -ExecutionPolicy Bypass -Command "$bad = 0; foreach ($l in Get-Content 'SHA256SUMS.txt') { if ($l -match '^([0-9a-f]{64})\s+\*?(.+)$') { $f = $Matches[2]; $want = $Matches[1]; if (-not (Test-Path -LiteralPath $f)) { Write-Host ('missing: ' + $f); $bad = 1 } elseif ((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower() -ne $want) { Write-Host ('damaged: ' + $f); $bad = 1 } } }; exit $bad"
if errorlevel 1 (
    echo The firmware files do not match SHA256SUMS.txt - not flashing.
    goto :fail
)
:sums_done

set "PORT=%~1"
if "%PORT%"=="" (
    echo Port of the board, e.g. COM5 ^(Device Manager -^> Ports^).
    set /p "PORT=Port, or Enter to let esptool find it: "
)
set "PORT_ARGS="
if not "%PORT%"=="" set "PORT_ARGS=--port %PORT%"
set "BAUD=%~2"
if "%BAUD%"=="" set "BAUD=921600"

rem 0.3.6: a board without a USB-UART bridge is put into the ROM download
rem mode by hand: hold BOOT, plug in or press RESET, release BOOT. The chip
rem then already waits, and esptool must not reset it first - after "Flash
rem only with BOOT" (DIS_FORCE_DOWNLOAD) a reset from the host may not bring
rem it back into the download mode. So: talk to it as it is; only if nothing
rem answers, let esptool reset it the usual way (USB-UART auto-reset).
set "BEFORE=no-reset"
"%ESPTOOL%" --chip esp32s3 %PORT_ARGS% --no-stub --connect-attempts 2 --before no-reset --after no-reset get-security-info >nul 2>nul || set "BEFORE=default-reset"
if "%BEFORE%"=="default-reset" echo Not in the download mode yet: esptool resets the board ^(or hold BOOT and press RESET, then run this again^).

rem The chip, the board, its partition table and what it runs against this
rem folder (layout.ps1).
set "PSPORT="
if not "%PORT%"=="" set "PSPORT=-Port %PORT%"
set "EMPTY_FLAG=%TEMP%\coldpunk-empty-%RANDOM%.txt"
if exist "%EMPTY_FLAG%" del "%EMPTY_FLAG%"
powershell -NoProfile -ExecutionPolicy Bypass -File layout.ps1 -Action probe -Esptool "%ESPTOOL%" %PSPORT% -Before %BEFORE% -Baud %BAUD% -App coldpunk.bin -EmptyFlag "%EMPTY_FLAG%"
if errorlevel 1 goto :fail
rem 0.3.58: the Chrome extension, when this firmware does not hold it itself:
rem only on a board without wallets, into the second firmware slot of layout 16
rem (what was there is lost). The device takes it into its storage after the
rem first login.
set "EXT_ARGS="
if not exist chrome-extension.zip goto :ext_done
if not exist "%EMPTY_FLAG%" goto :ext_done
findstr /x /c:"LAYOUT=16" layout.txt >nul 2>nul || goto :ext_done
set "EXT_ARGS=0xc00000 chrome-extension.zip"
echo The storage is empty: the Chrome extension is written too.
:ext_done
if exist "%EMPTY_FLAG%" del "%EMPTY_FLAG%"
set "BEFORE=no-reset"

"%ESPTOOL%" --chip esp32s3 %PORT_ARGS% --baud %BAUD% --before %BEFORE% --after hard-reset write-flash -z --flash-mode keep --flash-freq keep --flash-size keep 0x0 bootloader.bin 0x8000 partitions.bin 0xe000 boot_app0.bin 0x10000 coldpunk.bin %EXT_ARGS%
if errorlevel 1 goto :fail

echo.
echo Written and verified ^(esptool compared every image with the flash^).
echo Done. The board restarts with the new firmware; Settings -^> Firmware check
echo shows the ELF SHA-256 to compare with elf_sha256.txt.
pause
exit /b 0

:fail
echo.
echo Flashing failed.
pause
exit /b 1
