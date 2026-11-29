@echo off
rem ColdPunk: builds the firmware together with the file for an update from
rem the SD card (2026-11-28, docs\sd_update.md), of the type configure.bat chose.
rem
rem   build-update.bat                       as in coldpunk.conf (configure.bat)
rem   build-update.bat [release|debug] [16|8ab|4ab] [plain|secure] [serial,hid,sd,camera]
rem
rem plain = build.bat, secure = build-secure.bat (Secure Boot V2 and flash
rem encryption). Both put sd\coldpunk-<version>-<board>.bin and write-sd.bat /
rem write-sd.sh into the firmware folder. Needs keys\ (make-keys.bat, once):
rem the file is signed with keys\secure_boot_signing_key.pem and the firmware
rem carries that key's digest, so a device takes only files signed with it.
rem The first install is always by cable (flash.bat, or secure-first-flash.bat);
rem every later one can come from the card. Only layouts with two firmware
rem slots (16, 8ab, 4ab) can be updated from the card.
setlocal EnableExtensions
set "PAUSE_AT_END="
echo %CMDCMDLINE% | findstr /i /c:" /c " >nul && set "PAUSE_AT_END=1"
cd /d "%~dp0"
set "ROOT=%CD%"
set "LIB=%ROOT%\tools\build\lib.bat"
call "%LIB%" :conf
call "%LIB%" :keys_dir
set "K="
set "L="
set "T="
set "LK="
:args
if "%~1"=="" goto :args_done
set "A=%~1"
set "OK="
for %%V in (release debug) do if /i "%A%"=="%%V" (set "K=%%V" & set "OK=1")
rem 2026-11-28: the links with the PC go on to build.bat (it checks them).
for %%V in (serial hid sd camera qr) do if /i "%A%"=="%%V" (set "LK=%LK% %%V" & set "OK=1")
for %%V in (16 8ab 8 4ab 4) do if /i "%A%"=="%%V" (set "L=%%V" & set "OK=1")
for %%V in (plain secure) do if /i "%A%"=="%%V" (set "T=%%V" & set "OK=1")
if not defined OK (
    echo Unknown argument "%A%": release^|debug, 16^|8ab^|4ab, plain^|secure, links serial^|hid^|sd^|camera.
    goto :fail
)
shift
goto :args
:args_done
if not defined K set "K=%CONF_KIND%"
if /i "%K%"=="hid" set "K=release"
if not defined K set "K=release"
if not defined L set "L=%CONF_LAYOUT%"
if not defined L set "L=16"
if not defined T set "T=%CONF_TYPE%"
if not defined T set "T=plain"
rem 2026-11-29 (owner): one slot - built, at the user's own risk; the device
rem says the danger and asks twice before it writes.
set "ONE="
if "%L%"=="8" set "ONE=1"
if "%L%"=="4" set "ONE=1"
if defined ONE (
    echo WARNING: UNSAFE - layout %L% has ONE firmware slot: the device writes this update
    echo          OVER the running firmware. A power cut then ^(about a minute^) and nothing
    echo          starts: cable flash only. No way back. Safe: %L%ab ^(two slots^).
)
if not exist "%SB_KEY%" (
    echo No %SB_KEY% - run make-keys.bat once first ^(the SD update needs the signing key^).
    goto :fail
)
echo SD update build: %T%, layout %L%, %K%%LK%
set "PAUSE_AT_END="
if /i "%T%"=="secure" (
    call "%ROOT%\build-secure.bat" %K% %L%%LK%
) else (
    call "%ROOT%\build.bat" %K% %L%%LK%
)
exit /b %errorlevel%

:fail
if defined PAUSE_AT_END pause
exit /b 1
