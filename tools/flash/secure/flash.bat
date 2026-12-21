@echo off
rem Updates a SECURED ColdPunk device (secure boot + flash encryption already
rem on) with the signed and encrypted images in update\ (Windows).
rem
rem   flash.bat                   the firmware only (and otadata, so that the
rem                               device starts it); asks for the port
rem   flash.bat COM5              this port
rem   flash.bat COM5 460800       a lower speed, if 921600 fails
rem   flash.bat full [COM5] [baud]   also the bootloader, partition table and
rem                               otadata - only when this folder's bootloader
rem                               must replace the one on the device
rem
rem Before writing it checks, and stops on any mismatch:
rem   * the images against SHA256SUMS.txt;
rem   * that the keys this folder was built with are YOUR keys: the signing key
rem     digest against keys\secure_boot_key_digest.txt and the flash
rem     encryption key file against flash_encryption_key_sha256.txt
rem     (keys folder: COLDPUNK_KEYS, else keys\ next to this script, ..\keys
rem     or ..\..\keys; a key ZIP from the website has no digest file: then
rem     only the flash key is checked and you confirm the digest on the device);
rem   * keys\devices.txt (written by secure-first-flash): which bootloader the
rem     device got, so "full" is suggested only when it changed;
rem   * you confirm that the digest shown matches Settings -> About -> "SB key".
rem The chip is in Secure Download Mode: esptool runs without its stub, cannot
rem read the flash and cannot tell an encrypted image from a plain one, so it
rem refuses to write unless forced; the checks above are why --force is safe
rem here. It writes uncompressed (-u): Secure Download Mode accepts only
rem FLASH_BEGIN/DATA/END, not the compressed FLASH_DEFL_* commands. The wallets (NVS) and the storage partition are never touched.
rem
rem 2026-11, the flash layout (layout.ps1, docs\flash_layouts.md): a secured
rem chip cannot tell its flash size or show its partition table, so you type
rem both from Settings -> About on the device ("flash N MB ... table X";
rem 0.3.6 and older show neither: 16 MB, table 8). A build for more or less
rem flash than the board, a firmware that does not fit the board's app0, and
rem with "full" a table over the wallets are refused; any other table change
rem is shown and must be confirmed. esptool cannot check what it wrote here:
rem after the restart Settings -> Firmware check shows the ELF SHA-256 to
rem compare with elf_sha256.txt.
rem
rem 2026-11-28, first of all the chip's eFuses (get-security-info): secure
rem boot and flash encryption must be on and a signing key digest must be
rem left, otherwise these images would not start - refused. The version on
rem the device is typed (Settings -^> About) and an older firmware needs YES;
rem a one-slot layout is marked (no SD update).
setlocal EnableExtensions
cd /d "%~dp0"

set "FULL=0"
set "PORT="
set "BAUD="
for %%A in (%*) do (
    if /i "%%~A"=="full" (
        set "FULL=1"
    ) else (
        if not defined PORT (set "PORT=%%~A") else (set "BAUD=%%~A")
    )
)
if not defined BAUD set "BAUD=921600"

set "ESPTOOL="
if exist "esptool.exe" set "ESPTOOL=esptool.exe"
if not defined ESPTOOL (
    where esptool >nul 2>nul && set "ESPTOOL=esptool"
)
if not defined ESPTOOL (
    echo esptool.exe is missing from this folder and esptool is not in PATH.
    goto :fail
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "$bad = 0; foreach ($l in Get-Content 'SHA256SUMS.txt') { if ($l -match '^([0-9a-f]{64})\s+\*?(.+)$') { $f = $Matches[2]; $want = $Matches[1]; if (-not (Test-Path -LiteralPath $f)) { Write-Host ('missing: ' + $f); $bad = 1 } elseif ((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower() -ne $want) { Write-Host ('damaged: ' + $f); $bad = 1 } } }; exit $bad"
if errorlevel 1 (
    echo The firmware files do not match SHA256SUMS.txt - not flashing.
    goto :fail
)

rem ---- the keys ------------------------------------------------------------
rem 2026-12-21: also keys\ next to this script and ..\keys (a secure ZIP made
rem on the website is unpacked anywhere, e.g. in Downloads).
set "KEYS="
if defined COLDPUNK_KEYS set "KEYS=%COLDPUNK_KEYS%"
if not defined KEYS if exist "%~dp0keys\flash_encryption_key.bin" set "KEYS=%~dp0keys"
if not defined KEYS if exist "%~dp0..\keys\flash_encryption_key.bin" set "KEYS=%~dp0..\keys"
if not defined KEYS set "KEYS=%~dp0..\..\keys"
set /p DIGEST=<secure_boot_key_digest.txt
set "DIGEST=%DIGEST: =%"
if not exist "%KEYS%\flash_encryption_key.bin" goto :nokeys
if not exist "%KEYS%\secure_boot_key_digest.txt" goto :nodigest
set /p KDIGEST=<"%KEYS%\secure_boot_key_digest.txt"
set "KDIGEST=%KDIGEST: =%"
if /i not "%KDIGEST%"=="%DIGEST%" (
    echo This folder is signed with a DIFFERENT key than the keys folder - the device would not boot it.
    echo Keys folder: "%KEYS%"
    goto :fail
)
goto :keysok
:nodigest
rem A key ZIP from the website (secure_boot_signing_key.pem +
rem flash_encryption_key.bin) has no digest file: the signing key cannot be
rem checked here, the device shows it (About -> SB key) before writing.
echo Note: no secure_boot_key_digest.txt in the keys folder - the signing key is
echo       not checked here; compare the digest with the device below.
:keysok
set "HAVE="
for /f "skip=1 delims=" %%H in ('certutil -hashfile "%KEYS%\flash_encryption_key.bin" SHA256') do if not defined HAVE set "HAVE=%%H"
set "HAVE=%HAVE: =%"
set /p WANT=<flash_encryption_key_sha256.txt
set "WANT=%WANT: =%"
if /i not "%HAVE%"=="%WANT%" (
    echo This folder is encrypted with a DIFFERENT flash encryption key than %KEYS%.
    goto :fail
)

rem ---- the chip ------------------------------------------------------------
if not defined PORT (
    echo Port of the board, e.g. COM5 ^(Device Manager -^> Ports^).
    set /p "PORT=Port, or Enter to let esptool find it: "
)
set "PORT_ARGS="
if defined PORT set "PORT_ARGS=--port %PORT%"

rem 0.3.6: a board without a USB-UART bridge is put into the ROM download
rem mode by hand: hold BOOT, plug in or press RESET, release BOOT. The chip
rem then already waits, and esptool must not reset it first - after "Flash
rem only with BOOT" (DIS_FORCE_DOWNLOAD) a reset from the host may not bring
rem it back into the download mode. So: talk to it as it is; only if nothing
rem answers, let esptool reset it the usual way (USB-UART auto-reset).
set "BEFORE=no-reset"
"%ESPTOOL%" --chip esp32s3 %PORT_ARGS% --no-stub --connect-attempts 2 --before no-reset --after no-reset get-security-info >nul 2>nul || set "BEFORE=default-reset"
if "%BEFORE%"=="default-reset" echo Not in the download mode yet: esptool resets the board ^(or hold BOOT and press RESET, then run this again^).
set "PSPORT="
if defined PORT set "PSPORT=-Port %PORT%"
rem 2026-11-28: the images are signed AND encrypted for a chip with both on;
rem on any other chip they would not start. The flash of a secured chip
rem cannot be read, so its eFuses are checked (get-security-info).
powershell -NoProfile -ExecutionPolicy Bypass -File layout.ps1 -Action secure -Esptool "%ESPTOOL%" %PSPORT% -Before %BEFORE%
if errorlevel 1 goto :fail
set "BEFORE=no-reset"

rem ---- the device registry -------------------------------------------------
set /p BLSHA=<bootloader_sha256.txt
set "BLSHA=%BLSHA: =%"
set "REG=%KEYS%\devices.txt"
set "KNOWN="
if exist "%REG%" (
    for /f "delims=" %%B in ('powershell -NoProfile -ExecutionPolicy Bypass -File devices.ps1 lookup "%REG%" %DIGEST%') do set "KNOWN=%%B"
)
if exist "%REG%" if not defined KNOWN echo keys\devices.txt lists no device secured with these keys.
if "%FULL%"=="0" if defined KNOWN if /i not "%KNOWN%"=="%BLSHA%" (
    echo Note: this folder's bootloader differs from the one recorded for your device.
    echo       Only the firmware is written; the bootloader on the device keeps working.
    echo       Run with "full" only if the new bootloader is needed.
)

rem ---- the board's flash size and partition table -----------------------------
set "LMODE=app"
if "%FULL%"=="1" set "LMODE=full"
powershell -NoProfile -ExecutionPolicy Bypass -File layout.ps1 -Action ask -Mode %LMODE% -App first\coldpunk.bin
if errorlevel 1 goto :fail

rem ---- confirm ---------------------------------------------------------------
echo.
echo   Signing key digest: %DIGEST:~0,8%...%DIGEST:~56,8%
echo   On the device: Settings -^> About -^> "SB key" must show the same,
echo   and the board named above.
if "%FULL%"=="1" (
    echo   Writing: bootloader, partition table, otadata and firmware.
) else (
    echo   Writing: firmware and otadata ^(the device starts the new firmware^).
)
set "ANSWER="
set /p "ANSWER=Same digest (and board) on the device? Type y to write: "
if /i not "%ANSWER%"=="y" (
    echo Cancelled, nothing was written.
    goto :fail
)

if "%FULL%"=="1" (
    set "IMAGES=0x0 update\bootloader.bin 0x8000 update\partitions.bin 0xe000 update\boot_app0.bin 0x10000 update\coldpunk.bin"
) else (
    rem otadata too: after an update from the SD card the device may run
    rem app1, and would go on starting that one.
    set "IMAGES=0xe000 update\boot_app0.bin 0x10000 update\coldpunk.bin"
)
"%ESPTOOL%" --chip esp32s3 %PORT_ARGS% --baud %BAUD% --no-stub --before %BEFORE% --after hard-reset write-flash --force -u --flash-mode keep --flash-freq keep --flash-size keep %IMAGES%
if errorlevel 1 goto :fail

if "%FULL%"=="1" if exist "%REG%" powershell -NoProfile -ExecutionPolicy Bypass -File devices.ps1 set "%REG%" %DIGEST% %BLSHA%

echo.
set "ELFSHA="
if exist elf_sha256.txt set /p ELFSHA=<elf_sha256.txt
echo Done. The board restarts with the new firmware. Check it there:
echo Settings -^> Firmware check, ELF SHA-256 = %ELFSHA:~0,16%... ^(elf_sha256.txt^).
pause
exit /b 0

:nokeys
echo No flash_encryption_key.bin found. Put your key files (secure_boot_signing_key.pem
echo and flash_encryption_key.bin) into a folder "keys" next to flash.bat, or run
echo     set COLDPUNK_KEYS=C:\path\to\your\keys
echo first. The images here are already signed; the key is only used to check that
echo they were made with YOUR keys.
echo Looked in: "%KEYS%"
goto :fail

:fail
echo.
echo Nothing was flashed.
pause
exit /b 1
