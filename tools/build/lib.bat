@rem ColdPunk build helpers for Windows, called by build.bat,
@rem build-idf-bootloader.bat, build-secure.bat and make-keys.bat:
@rem     call "%ROOT%\tools\build\lib.bat" :label args...
@rem Everything is downloaded into toolchain\; nothing goes into the system or
@rem the user profile. No setlocal here: the variables set by a label are
@rem meant for the caller. Not meant to be run by itself.
@rem
@rem Pinned versions (with the SHA-256 of every archive this file downloads):
@rem   arduino-cli 1.5.1        the Arduino build (core and libraries: sketch.yaml)
@rem   esptool 5.3.1            esptool, espsecure, espefuse (standalone)
@rem   ESP-IDF 5.5.5            the version the Arduino core 3.3.11 is built from
@rem   Python 3.12.13           python-build-standalone 20260610, for ESP-IDF
@call %*
@exit /b %errorlevel%

rem ---- :init SCRIPT [KIND] [LAYOUT] [LINKS] --------------------------------
rem ROOT (the caller's folder), TC, TD (short drive letter), PROFILE, SUFFIX,
rem LINKS, the flash layout (LAYOUT, FLASH_MB, AB, PT_CSV; 2026-11,
rem docs\flash_layouts.md). Any order, any left out (coldpunk.conf, then the
rem defaults): "build.bat 8ab" is "build.bat release 8ab hid,sd,camera,audio". LINKS
rem (2026-11-28): serial, hid, sd, camera, audio (0.3.38), ble (0.3.39, off by default) (tools\build\links.ps1).
:init
set "SCRIPT=%~1"
set "CLI_VERSION=1.5.1"
set "CLI_SHA=fabe42e0eb04d00e776a66178299ff95a46c623dbc260f997e58fd514853dd40"
set "ESPTOOL_VERSION=5.3.1"
set "ET_SHA=2b4a73c45db27426685896f64ce3e557f63a64f43cc100cb65c0cc3486af96d3"
set "IDF_VERSION=5.5.5"
set "IDF_SHA=48fffe90304573ef366bda06e38c92fd65c6f3636d785ce103ff82e4647964c8"
set "PY_RELEASE=20260610"
set "PY_VERSION=3.12.13"
set "PY_SHA=f5e4d9f856567493776f3d1e832c939fbaba5dcbcc5e0492a82ecfceea83b316"
set "IDF_GCC=esp-14.2.0_20260121"
set "IDF_CMAKE=3.30.2"
set "IDF_NINJA=1.12.1"
set "TC=%ROOT%\toolchain"
rem 0.3.28 (docs\efuse_counter.md): never anti-rollback.
call :no_antirollback || exit /b 1

rem What configure.bat chose (coldpunk.conf) fills what the arguments leave out.
call :conf
rem The arguments after SCRIPT (cmd splits "hid,sd" into two words: both
rem are collected), classified by links.ps1.
set "ARGS="
:init_args
shift
if "%~1"=="" goto :init_args_done
set ARGS=%ARGS% "%~1"
goto :init_args
:init_args_done
set "KIND="
set "LAYOUT="
set "LINKS="
set "LOGO="
set "LSUF="
set "ERR="
for /f "usebackq tokens=1,* delims==" %%A in (`powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\links.ps1" -Action args -ConfKind "%CONF_KIND%" -ConfLayout "%CONF_LAYOUT%" -ConfLinks "%CONF_LINKS%" -ConfAudioAsked "%CONF_AUDIO_ASKED%" -ConfLogo "%CONF_LOGO%" %ARGS%`) do set "%%A=%%B"
if defined ERR (
    echo %SCRIPT%: %ERR%
    exit /b 1
)
if not defined KIND (
    echo %SCRIPT%: tools\build\links.ps1 did not run ^(PowerShell?^).
    exit /b 1
)
if defined CONF_LAYOUT echo coldpunk.conf: board %CONF_BOARD%, layout %CONF_LAYOUT%, type %CONF_TYPE%, build %CONF_KIND%, links %CONF_LINKS%
echo Links with the PC: %LINKS%
set "PROFILE="
set "SUFFIX="
if /i "%KIND%"=="release" (set "PROFILE=coldpunk")
if /i "%KIND%"=="debug"   (set "PROFILE=coldpunk-debug" & set "SUFFIX=-debug")
if not defined PROFILE (
    echo Unknown build "%KIND%": use release or debug.
    exit /b 1
)
set "SUFFIX=%SUFFIX%%LSUF%"
set "VSUF="
set "PT_CSV="
if /i "%LAYOUT%"=="16"  (set "VSUF="        & set "PT_CSV=partitions.csv"        & set "FLASH_MB=16" & set "AB=1")
if /i "%LAYOUT%"=="8ab" (set "VSUF=-8mb-ab" & set "PT_CSV=partitions-8mb-ab.csv" & set "FLASH_MB=8"  & set "AB=1")
if /i "%LAYOUT%"=="8"   (set "VSUF=-8mb"    & set "PT_CSV=partitions-8mb.csv"    & set "FLASH_MB=8"  & set "AB=0")
if /i "%LAYOUT%"=="4ab" (set "VSUF=-4mb-ab" & set "PT_CSV=partitions-4mb-ab.csv" & set "FLASH_MB=4"  & set "AB=1")
if /i "%LAYOUT%"=="4"   (set "VSUF=-4mb"    & set "PT_CSV=partitions-4mb.csv"    & set "FLASH_MB=4"  & set "AB=0")
if not defined PT_CSV (
    echo Unknown flash layout "%LAYOUT%": use 16, 8ab, 8, 4ab or 4.
    exit /b 1
)
set "PROFILE=%PROFILE%%VSUF%"
set "SUFFIX=%SUFFIX%%VSUF%"
if "%AB%"=="0" echo WARNING: layout %LAYOUT% has ONE firmware slot - UNSAFE: an SD update overwrites the running firmware ^(own risk: a power cut during it and nothing starts^), and once locked never a safe update by cable either. %FLASH_MB%ab is the A/B layout for %FLASH_MB% MB.

rem arduino-cli wants the sketch folder named after the .ino file.
for %%I in ("%ROOT%") do set "DIRNAME=%%~nxI"
if /i not "%DIRNAME%"=="ColdPunk" (
    echo The project folder must be named ColdPunk ^(it is %DIRNAME%^).
    exit /b 1
)
for %%T in (curl tar certutil) do (
    where %%T >nul 2>nul || (
        echo %%T.exe is missing: Windows 10 1803 or later is needed.
        exit /b 1
    )
)
if not exist "%TC%\downloads" mkdir "%TC%\downloads"

rem The ESP32 core and ESP-IDF have deeply nested folders and their compilers
rem do not handle paths over 260 characters. toolchain\ is mapped to a free
rem drive letter with subst while the script runs (the files stay in
rem toolchain\). A mapping left by an interrupted run is reused.
set "TD="
set "TD_MADE="
for /f "tokens=1" %%D in ('subst ^| findstr /i /e /c:"=> %TC%"') do if not defined TD set "TD=%%D"
if defined TD set "TD=%TD:~0,2%" & set "TD_MADE=1"
if not defined TD (
    for %%L in (T U V W X Y Z S R Q P O N M L K) do (
        if not defined TD if not exist %%L:\ (
            subst %%L: "%TC%" >nul 2>nul && set "TD=%%L:" && set "TD_MADE=1"
        )
    )
)
if not defined TD set "TD=%TC%"
exit /b 0

:unmap
if defined TD_MADE subst %TD% /d >nul 2>nul
set "TD_MADE="
exit /b 0

rem ---- :conf: CONF_BOARD, CONF_LAYOUT, CONF_TYPE, CONF_KIND, CONF_USERS, CONF_LINKS, CONF_LOGO from coldpunk.conf
rem (configure.bat); empty without the file or for a value it does not know.
:conf
set "CONF_BOARD="
set "CONF_LAYOUT="
set "CONF_TYPE="
set "CONF_KIND="
set "CONF_USERS="
set "CONF_LINKS="
set "CONF_AUDIO_ASKED="
set "CONF_LOGO="
set "CONF_PMS="
set "CONF_EXT="
if not exist "%ROOT%\coldpunk.conf" exit /b 0
for /f "usebackq tokens=1,* delims==" %%A in ("%ROOT%\coldpunk.conf") do (
    if /i "%%A"=="BOARD"  if not defined CONF_BOARD  set "CONF_BOARD=%%B"
    if /i "%%A"=="LAYOUT" if not defined CONF_LAYOUT for %%V in (16 8ab 8 4ab 4) do if /i "%%B"=="%%V" set "CONF_LAYOUT=%%V"
    if /i "%%A"=="TYPE"   if not defined CONF_TYPE   for %%V in (plain secure) do if /i "%%B"=="%%V" set "CONF_TYPE=%%V"
    if /i "%%A"=="KIND"   if not defined CONF_KIND   for %%V in (release debug hid) do if /i "%%B"=="%%V" set "CONF_KIND=%%V"
    if /i "%%A"=="USERS"  if not defined CONF_USERS  set "CONF_USERS=%%B"
    if /i "%%A"=="LINKS"  if not defined CONF_LINKS  set "CONF_LINKS=%%B"
    if /i "%%A"=="AUDIO_ASKED" set "CONF_AUDIO_ASKED=%%B"
    if /i "%%A"=="LOGO"   if not defined CONF_LOGO   for %%V in (auto raw lz4 svg none) do if /i "%%B"=="%%V" set "CONF_LOGO=%%V"
    if /i "%%A"=="PMS"    if not defined CONF_PMS    for %%V in (on off) do if /i "%%B"=="%%V" set "CONF_PMS=%%V"
    if /i "%%A"=="EXT"    if not defined CONF_EXT    for %%V in (auto on off) do if /i "%%B"=="%%V" set "CONF_EXT=%%V"
)
exit /b 0

rem ---- :fetch URL FILE SHA256: downloads once, checks every time ----------
:fetch
if exist "%~2" goto :fetch_check
echo Downloading %~1
curl -fL --retry 3 -o "%~2.part" "%~1" || (
    echo Download failed: %~1
    exit /b 1
)
move /y "%~2.part" "%~2" >nul
:fetch_check
call :sha256 "%~2" || exit /b 1
if /i not "%SHA%"=="%~3" (
    del "%~2"
    echo Checksum mismatch for %~nx2 ^(removed; run again^).
    exit /b 1
)
exit /b 0

rem ---- :sha256 FILE: sets SHA ---------------------------------------------
:sha256
set "SHA="
for /f "skip=1 delims=" %%H in ('certutil -hashfile "%~1" SHA256') do if not defined SHA set "SHA=%%H"
if not defined SHA exit /b 1
rem Older Windows prints the hash with spaces between the bytes.
set "SHA=%SHA: =%"
exit /b 0

rem ---- :esptool: ET_DIR, ESPTOOL, ESPSECURE, ESPEFUSE ---------------------
:esptool
set "ET_DIR=%TD%\esptool-%ESPTOOL_VERSION%"
set "ESPTOOL=%ET_DIR%\esptool.exe"
set "ESPSECURE=%ET_DIR%\espsecure.exe"
set "ESPEFUSE=%ET_DIR%\espefuse.exe"
if exist "%ESPTOOL%" exit /b 0
set "F=%TD%\downloads\esptool-v%ESPTOOL_VERSION%-windows-amd64.zip"
call :fetch "https://github.com/espressif/esptool/releases/download/v%ESPTOOL_VERSION%/esptool-v%ESPTOOL_VERSION%-windows-amd64.zip" "%F%" %ET_SHA% || exit /b 1
if exist "%ET_DIR%.tmp" rmdir /s /q "%ET_DIR%.tmp"
mkdir "%ET_DIR%.tmp"
tar -xf "%F%" -C "%ET_DIR%.tmp" || exit /b 1
if exist "%ET_DIR%" rmdir /s /q "%ET_DIR%"
move "%ET_DIR%.tmp\esptool-windows-amd64" "%ET_DIR%" >nul || exit /b 1
rmdir /s /q "%ET_DIR%.tmp"
exit /b 0

rem ---- :arduino_cli: CLI, CFG ----------------------------------------------
:arduino_cli
set "CLI=%TD%\arduino-cli-%CLI_VERSION%\arduino-cli.exe"
if exist "%CLI%" goto :cli_cfg
set "F=%TD%\downloads\arduino-cli_%CLI_VERSION%_Windows_64bit.zip"
call :fetch "https://github.com/arduino/arduino-cli/releases/download/v%CLI_VERSION%/arduino-cli_%CLI_VERSION%_Windows_64bit.zip" "%F%" %CLI_SHA% || exit /b 1
mkdir "%TD%\arduino-cli-%CLI_VERSION%" 2>nul
tar -xf "%F%" -C "%TD%\arduino-cli-%CLI_VERSION%" || exit /b 1
:cli_cfg
rem Every folder arduino-cli uses lies inside toolchain\.
set "CFG=%TD%\arduino-cli.yaml"
> "%CFG%" echo # Written by the build scripts: arduino-cli keeps everything inside the project.
>>"%CFG%" echo directories:
>>"%CFG%" echo   data: '%TD%\data'
>>"%CFG%" echo   downloads: '%TD%\downloads'
>>"%CFG%" echo   user: '%TD%\user'
>>"%CFG%" echo build_cache:
>>"%CFG%" echo   path: '%TD%\cache'
>>"%CFG%" echo updater:
>>"%CFG%" echo   enable_notification: false
exit /b 0

rem ---- :commit: the commit shown in About (src\config\build_commit.h) -------
:commit
if not exist "%ROOT%\.git" exit /b 0
where git >nul 2>nul || exit /b 0
set "COMMIT="
for /f %%C in ('git -C "%ROOT%" describe --always --dirty --abbrev^=7 2^>nul') do set "COMMIT=%%C"
if not defined COMMIT exit /b 0
findstr /x /c:"#define MW_BUILD_COMMIT \"%COMMIT%\"" "%ROOT%\src\config\build_commit.h" >nul 2>nul && exit /b 0
> "%ROOT%\src\config\build_commit.h" echo #define MW_BUILD_COMMIT "%COMMIT%"
exit /b 0

rem ---- :board_version: BOARD (board_config.h), VERSION ----------------------
:board_version
set "BOARD="
for /f "tokens=2" %%B in ('findstr /r /c:"^ *#define  *MW_BOARD_" "%ROOT%\board_config.h"') do if not defined BOARD set "BOARD=%%B"
if not defined BOARD (
    echo No board selected in board_config.h.
    exit /b 1
)
set "BOARD=%BOARD:MW_BOARD_=%"
set "VERSION="
for /f tokens^=2^ delims^=^" %%V in ('findstr /c:"#define MW_FIRMWARE_VERSION" "%ROOT%\src\config\app_config.h"') do set "VERSION=%%V"
exit /b 0

rem ---- :arduino_build: BUILD (ColdPunk.ino.bin, .elf, ...) ------------------
:arduino_build
set "BUILD=%TD%\build\%PROFILE%"
call :pms || exit /b 1
call :update_key || exit /b 1
rem 2026-11-28: src\config\users_config.h, the account slots of this build
rem (USERS= of coldpunk.conf, for the layout configure chose).
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\users_config.ps1" -Users "%CONF_USERS%" -ConfLayout "%CONF_LAYOUT%" -Layout %LAYOUT% -Mb %FLASH_MB% -Ab %AB% -Out "%ROOT%\src\config\users_config.h" || exit /b 1
rem The links with the PC of this build: src\config\links_config.h.
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\links.ps1" -Action write -Links "%LINKS%" -Out "%ROOT%\src\config\links_config.h" || exit /b 1
rem 2026-11-30: the Monero logo (src\ui\logo_select.h), LOGO= of coldpunk.conf
rem or the argument logo=...: raw, lz4, svg, none, or auto (default): raw if
rem the firmware then leaves 64 KB of app0 free, else lz4 if that does, else
rem svg - built in that order; a rebuild only recompiles the logo and links.
rem 0.3.58: before that, the Chrome extension inside the firmware
rem (src\wallet\ext_pack.h), src\config\ext_config.h. EXT= of coldpunk.conf:
rem auto (default): when the firmware then fits its slot, with a smaller logo
rem if need be; on; off. Layouts with a slot under 4 MB never do.
set "EXT_USED=0"
if /i "%LAYOUT%"=="16" set "EXT_USED=1"
if /i "%LAYOUT%"=="8" set "EXT_USED=1"
if /i "%CONF_EXT%"=="off" set "EXT_USED=0"
:ext_try
findstr /x /c:"#define MW_EXT_EMBED %EXT_USED%" "%ROOT%\src\config\ext_config.h" >nul 2>nul && goto :ext_written
> "%ROOT%\src\config\ext_config.h" echo // Generated by tools\build\lib.bat from EXT= of coldpunk.conf. Not in git.
>>"%ROOT%\src\config\ext_config.h" echo #define MW_EXT_EMBED %EXT_USED%
:ext_written
set "LOGO_TRY=%LOGO%"
if /i "%LOGO%"=="auto" set "LOGO_TRY=raw"
:logo_try
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\logo.ps1" -Action write -Kind %LOGO_TRY% -Out "%ROOT%\src\config\logo_config.h" || exit /b 1
"%CLI%" --config-file "%CFG%" compile --profile %PROFILE% --build-path "%BUILD%" --warnings default "%ROOT%" && goto :logo_built
rem Too big for the slot (arduino-cli checks it) or a real error: the smaller
rem logo builds or shows the error again.
if /i not "%LOGO%"=="auto" goto :ext_next
if /i "%LOGO_TRY%"=="svg" goto :ext_next
echo Logo %LOGO_TRY%: the build failed - trying a smaller logo.
goto :logo_next
:logo_built
if /i not "%LOGO%"=="auto" goto :logo_done
if /i "%LOGO_TRY%"=="svg" goto :logo_done
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\logo.ps1" -Action fits -Kind %LOGO_TRY% -Csv "%ROOT%\%PT_CSV%" -Bin "%BUILD%\ColdPunk.ino.bin" -Spare 65536 && goto :logo_done
:logo_next
if /i "%LOGO_TRY%"=="raw" (set "LOGO_TRY=lz4") else (set "LOGO_TRY=svg")
goto :logo_try
rem Even the smallest logo leaves no room: the firmware without the extension.
:ext_next
if "%EXT_USED%"=="0" exit /b 1
if /i "%CONF_EXT%"=="on" exit /b 1
echo Next: the firmware without the Chrome extension.
set "EXT_USED=0"
goto :ext_try
:logo_done
if "%EXT_USED%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\check_app.ps1" -Csv "%ROOT%\%PT_CSV%" -Bin "%BUILD%\ColdPunk.ino.bin" -Layout %LAYOUT% || goto :ext_next
    echo Chrome extension: inside the firmware
) else (
    echo Chrome extension: not in the firmware
)
echo Logo: %LOGO_TRY% ^(LOGO=%LOGO%^)
rem The build took the layout's partition table, and the firmware fits it.
fc /b "%BUILD%\partitions.csv" "%ROOT%\%PT_CSV%" >nul 2>nul || (
    echo The build did not take %PT_CSV% as its partition table ^(sketch.yaml profile %PROFILE%^).
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\check_app.ps1" -Csv "%ROOT%\%PT_CSV%" -Bin "%BUILD%\ColdPunk.ino.bin" -Layout %LAYOUT% || exit /b 1
exit /b 0

rem ---- :pms: the core libraries with PMS (0.3.46, tools\core_pms\README.md) --
rem The Arduino core 3.3.11 ships its ESP-IDF libraries with the ESP32-S3
rem memory protection (PMS) compiled out. Before every build the S3 libraries
rem of the core in toolchain\data are swapped for the ColdPunk build with PMS
rem (tools\core_pms, the stock ones kept as *.stock) - or put back with
rem PMS=off in coldpunk.conf or COLDPUNK_PMS=off. Nothing happens when they
rem already are what is wanted; after a swap toolchain\build and toolchain\cache
rem are removed (compiled against the other sdkconfig.h).
:pms
set "PMS_MODE=on"
if /i "%CONF_PMS%"=="off" set "PMS_MODE=off"
if /i "%COLDPUNK_PMS%"=="off" set "PMS_MODE=off"
if /i "%COLDPUNK_PMS%"=="on" set "PMS_MODE=on"
set "PMS_PS1=%ROOT%\tools\core_pms\install-pms-libs.ps1"
if not exist "%PMS_PS1%" (
    if /i "%PMS_MODE%"=="on" echo PMS: tools\core_pms is missing - building with the stock core ^(no PMS^).
    exit /b 0
)
set "PMS_ARGS=-Data "%TD%\data" -Cache "%TD%\cache" -Build "%TD%\build""
if /i "%PMS_MODE%"=="off" goto :pms_off
powershell -NoProfile -ExecutionPolicy Bypass -File "%PMS_PS1%" %PMS_ARGS%
if errorlevel 4 exit /b 1
if not errorlevel 3 (
    if errorlevel 1 exit /b 1
    exit /b 0
)
rem First build: arduino-cli downloads the core for the profile; the
rem compilation database alone is enough for that. Then swap.
echo PMS: downloading the ESP32 core first...
"%CLI%" --config-file "%CFG%" compile --profile %PROFILE% --build-path "%BUILD%" --only-compilation-database "%ROOT%" >nul || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File "%PMS_PS1%" %PMS_ARGS%
if errorlevel 4 exit /b 1
if errorlevel 3 (
    echo PMS: WARNING: the core's esp32s3-libs 3.3.11 not found in toolchain\data - building without PMS.
    exit /b 0
)
if errorlevel 1 exit /b 1
exit /b 0
:pms_off
powershell -NoProfile -ExecutionPolicy Bypass -File "%PMS_PS1%" -Restore %PMS_ARGS%
if errorlevel 4 exit /b 1
if errorlevel 3 exit /b 0
if errorlevel 1 exit /b 1
exit /b 0

rem ---- :layout_files: layout.txt, elf_sha256.txt and the layout checks of the
rem flash scripts into OUT (2026-11) ----------------------------------------
:layout_files
> "%OUT%\layout.txt" echo LAYOUT=%LAYOUT%
>> "%OUT%\layout.txt" echo FLASH_MB=%FLASH_MB%
>> "%OUT%\layout.txt" echo AB=%AB%
call :sha256 "%BUILD%\ColdPunk.ino.elf" || exit /b 1
> "%OUT%\elf_sha256.txt" echo %SHA%
for %%F in (layouts.txt layout.sh layout.ps1) do copy /y "%ROOT%\tools\flash\%%F" "%OUT%\" >nul || exit /b 1
exit /b 0

rem ---- :ext_zip (0.3.58): a firmware without the extension for layout 16:
rem its zip goes into OUT (EXT_ZIP), flash.bat / flash.sh write it to a device
rem with an empty storage ----------------------------------------------------
:ext_zip
set "EXT_ZIP="
if not "%EXT_USED%"=="0" exit /b 0
if /i not "%LAYOUT%"=="16" exit /b 0
set "EXT_V="
set "EXT_N="
for /f "tokens=3" %%V in ('findstr /c:"#define MW_EXT_VERSION " "%ROOT%\src\config\ext_archive.h"') do set "EXT_V=%%~V"
for /f "tokens=3" %%N in ('findstr /c:"#define MW_EXT_SIZE " "%ROOT%\src\config\ext_archive.h"') do set "EXT_N=%%N"
set "EXT_SRC=%ROOT%\res\chrome-extension\ColdPunk-Wallet-%EXT_V%.zip"
set "EXT_HAVE="
if exist "%EXT_SRC%" for %%F in ("%EXT_SRC%") do set "EXT_HAVE=%%~zFu"
if not "%EXT_HAVE%"=="%EXT_N%" (
    echo NOTE: %EXT_SRC% is missing or not the one of ext_archive.h ^(tools\build\pack_ext.py^): the extension has to come on an SD card.
    exit /b 0
)
copy /y "%EXT_SRC%" "%OUT%\chrome-extension.zip" >nul || exit /b 1
set "EXT_ZIP=chrome-extension.zip"
exit /b 0

rem ---- :idf: ESP-IDF 5.5.5 with a portable Python, only for its bootloader --
rem About 3 GB downloaded once (ESP-IDF itself is 2 GB), 6 GB on disk.
:idf
set "PY_DIR=%TD%\python-%PY_VERSION%"
set "PY=%PY_DIR%\python.exe"
if exist "%PY%" goto :idf_src
set "F=%TD%\downloads\cpython-%PY_VERSION%+%PY_RELEASE%-x86_64-pc-windows-msvc-install_only.tar.gz"
call :fetch "https://github.com/astral-sh/python-build-standalone/releases/download/%PY_RELEASE%/cpython-%PY_VERSION%+%PY_RELEASE%-x86_64-pc-windows-msvc-install_only.tar.gz" "%F%" %PY_SHA% || exit /b 1
if exist "%PY_DIR%.tmp" rmdir /s /q "%PY_DIR%.tmp"
mkdir "%PY_DIR%.tmp"
tar -xzf "%F%" -C "%PY_DIR%.tmp" || exit /b 1
if exist "%PY_DIR%" rmdir /s /q "%PY_DIR%"
move "%PY_DIR%.tmp\python" "%PY_DIR%" >nul || exit /b 1
rmdir /s /q "%PY_DIR%.tmp"
:idf_src
set "IDF_PATH=%TD%\esp-idf-v%IDF_VERSION%"
if exist "%IDF_PATH%\tools\idf.py" goto :idf_tools
set "F=%TD%\downloads\esp-idf-v%IDF_VERSION%.zip"
echo ESP-IDF %IDF_VERSION% is a 2 GB download (once).
call :fetch "https://github.com/espressif/esp-idf/releases/download/v%IDF_VERSION%/esp-idf-v%IDF_VERSION%.zip" "%F%" %IDF_SHA% || exit /b 1
if exist "%IDF_PATH%.tmp" rmdir /s /q "%IDF_PATH%.tmp"
echo Unpacking ESP-IDF (a few minutes)...
"%PY%" -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "%F%" "%IDF_PATH%.tmp" || (
    echo Unpacking ESP-IDF failed.
    exit /b 1
)
if exist "%IDF_PATH%" rmdir /s /q "%IDF_PATH%"
move "%IDF_PATH%.tmp\esp-idf-v%IDF_VERSION%" "%IDF_PATH%" >nul || exit /b 1
rmdir /s /q "%IDF_PATH%.tmp"
:idf_tools
set "IDF_TOOLS_PATH=%TD%\idf-tools"
set "PIP_CACHE_DIR=%TD%\pip-cache"
set "IDF_COMPONENT_MANAGER=0"
set "IDF_CCACHE_ENABLE=0"
set "IDF_COMPONENT_CACHE_PATH=%TD%\idf-component-cache"
set "STAMP=%IDF_TOOLS_PATH%\.coldpunk-%IDF_VERSION%-py%PY_VERSION%"
if exist "%STAMP%" goto :idf_env
"%PY%" "%IDF_PATH%\tools\idf_tools.py" --non-interactive install xtensa-esp-elf@%IDF_GCC% cmake@%IDF_CMAKE% ninja@%IDF_NINJA% || (
    echo Installing the ESP-IDF tools failed.
    exit /b 1
)
"%PY%" "%IDF_PATH%\tools\idf_tools.py" --non-interactive install-python-env || (
    echo Installing the ESP-IDF Python environment failed.
    exit /b 1
)
type nul > "%STAMP%"
:idf_env
set "IDF_PYTHON_ENV_PATH="
for /d %%E in ("%IDF_TOOLS_PATH%\python_env\idf5.5_py*_env") do if not defined IDF_PYTHON_ENV_PATH set "IDF_PYTHON_ENV_PATH=%%~fE"
if not defined IDF_PYTHON_ENV_PATH (
    echo No ESP-IDF Python environment in %IDF_TOOLS_PATH%.
    exit /b 1
)
set "VENV_PY=%IDF_PYTHON_ENV_PATH%\Scripts\python.exe"
set "CMAKE_BIN="
for /r "%IDF_TOOLS_PATH%\tools\cmake\%IDF_CMAKE%" %%F in (cmake.exe) do if exist "%%F" if not defined CMAKE_BIN set "CMAKE_BIN=%%~dpF"
set "IDF_PATHS=%IDF_TOOLS_PATH%\tools\xtensa-esp-elf\%IDF_GCC%\xtensa-esp-elf\bin;%CMAKE_BIN%;%IDF_TOOLS_PATH%\tools\ninja\%IDF_NINJA%;%IDF_PYTHON_ENV_PATH%\Scripts"
exit /b 0

rem ---- :idf_bootloader plain^|secure: BL_BIN (unsigned bootloader.bin) ------
:idf_bootloader
call :idf || exit /b 1
set "BL_PROJ=%TD%\bootloader\project"
if exist "%BL_PROJ%" rmdir /s /q "%BL_PROJ%"
mkdir "%BL_PROJ%"
xcopy /e /i /q /y "%ROOT%\tools\bootloader" "%BL_PROJ%" >nul || exit /b 1
set "BL_DEFAULTS=%BL_PROJ%\sdkconfig.defaults"
if /i "%~1"=="secure" set "BL_DEFAULTS=%BL_DEFAULTS%;%BL_PROJ%\sdkconfig.secure"
rem The flash size in the bootloader's header: the layout's (2026-11).
if "%FLASH_MB%"=="16" goto :idf_bl_size_done
> "%BL_PROJ%\sdkconfig.flash" echo # CONFIG_ESPTOOLPY_FLASHSIZE_16MB is not set
>> "%BL_PROJ%\sdkconfig.flash" echo CONFIG_ESPTOOLPY_FLASHSIZE_%FLASH_MB%MB=y
set "BL_DEFAULTS=%BL_DEFAULTS%;%BL_PROJ%\sdkconfig.flash"
:idf_bl_size_done
set "BL_OUT=%TD%\bootloader\%~1-%FLASH_MB%mb"
if exist "%BL_OUT%" rmdir /s /q "%BL_OUT%"
echo Building the ESP-IDF %IDF_VERSION% bootloader (%~1)
set "SAVED_PATH=%PATH%"
set "PATH=%IDF_PATHS%;%PATH%"
"%VENV_PY%" "%IDF_PATH%\tools\idf.py" -C "%BL_PROJ%" -B "%BL_OUT%" -D "SDKCONFIG=%BL_OUT%\sdkconfig" -D "SDKCONFIG_DEFAULTS=%BL_DEFAULTS%" bootloader
set "BL_RC=%errorlevel%"
set "PATH=%SAVED_PATH%"
if not "%BL_RC%"=="0" (
    echo The bootloader build failed.
    exit /b 1
)
set "BL_BIN=%BL_OUT%\bootloader\bootloader.bin"
if not exist "%BL_BIN%" (
    echo No bootloader.bin after the build.
    exit /b 1
)
rem 0.3.28: what the build really used, and the mark the firmware looks for
rem before it offers the eFuse counter (bootloader_components\cp_mark).
call :no_antirollback "%BL_OUT%\sdkconfig" || exit /b 1
findstr /m /c:"CPBLMARK:ARB=0;" "%BL_BIN%" >nul 2>nul || (
    echo The bootloader has no ColdPunk mark ^(tools\bootloader\bootloader_components\cp_mark missing?^).
    exit /b 1
)
exit /b 0

rem ---- :no_antirollback [SDKCONFIG...] (0.3.28, docs\efuse_counter.md) ------
rem ESP-IDF anti-rollback uses eFuse SECURE_VERSION, which holds the
rem wrong-password counter; such a bootloader would refuse the firmware once
rem bits are burned. Refused in tools\bootloader\sdkconfig* and the files given.
:no_antirollback
for %%F in ("%ROOT%\tools\bootloader\sdkconfig*" %*) do (
    findstr /r /i /c:"^ *CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK *= *y" /c:"^ *CONFIG_APP_ANTI_ROLLBACK *= *y" "%%~F" >nul 2>nul && (
        echo %SCRIPT%: %%~F turns on anti-rollback ^(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK^). It shares eFuse SECURE_VERSION with the wrong-password counter ^(tools\docs\efuse_counter.md^): remove that line.
        exit /b 1
    )
)
exit /b 0

rem ---- :keys_dir: KEYS, SB_KEY, FE_KEY -------------------------------------
:keys_dir
if defined COLDPUNK_KEYS (set "KEYS=%COLDPUNK_KEYS%") else (set "KEYS=%ROOT%\keys")
set "SB_KEY=%KEYS%\secure_boot_signing_key.pem"
set "FE_KEY=%KEYS%\flash_encryption_key.bin"
exit /b 0

rem ---- the firmware update from the SD card (2026-11-28, docs\sd_update.md) ---
rem :update_key: src\config\update_key.h, the digest of the signing key's public
rem part, built into the firmware (the device takes from the card only files
rem signed with it); without keys\ "no key". UPDATE_KEY=1 when there is one.
:update_key
call :keys_dir
set "UPDATE_KEY=0"
if exist "%TD%\update_key.bin" del "%TD%\update_key.bin"
if not exist "%SB_KEY%" goto :update_key_write
"%ESPSECURE%" digest-sbv2-public-key --keyfile "%SB_KEY%" --output "%TD%\update_key.bin" >nul || (
    echo Cannot read %SB_KEY%.
    exit /b 1
)
set "UPDATE_KEY=1"
:update_key_write
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\update_key.ps1" -Digest "%TD%\update_key.bin" -Out "%ROOT%\src\config\update_key.h" -Have %UPDATE_KEY% || exit /b 1
if exist "%TD%\update_key.bin" del "%TD%\update_key.bin"
if "%UPDATE_KEY%"=="0" echo NOTE: no %SB_KEY% - this firmware gets no SD update key ^(make-keys.bat makes one^).
exit /b 0

rem :sign_app DIR: DIR\coldpunk.bin, the firmware padded and signed for Secure
rem Boot V2 - the image of a secured device and the SD update file.
:sign_app
set "IMG_ARGS=--chip esp32s3 elf2image --flash-mode dio --flash-freq 80m --flash-size %FLASH_MB%MB --elf-sha256-offset 0xb0"
"%ESPTOOL%" %IMG_ARGS% -o "%~1\app_check.bin" "%BUILD%\ColdPunk.ino.elf" >nul || exit /b 1
fc /b "%~1\app_check.bin" "%BUILD%\ColdPunk.ino.bin" >nul || (
    echo The app image does not match the Arduino build ^(flash options changed? see IMG_ARGS^).
    exit /b 1
)
"%ESPTOOL%" %IMG_ARGS% --secure-pad-v2 -o "%~1\app_padded.bin" "%BUILD%\ColdPunk.ino.elf" >nul || exit /b 1
"%ESPSECURE%" sign-data --version 2 --keyfile "%SB_KEY%" --output "%~1\coldpunk.bin" "%~1\app_padded.bin" >nul || exit /b 1
"%ESPSECURE%" verify-signature --version 2 --keyfile "%SB_KEY%" "%~1\coldpunk.bin" >nul || (
    echo Signature check of coldpunk.bin failed.
    exit /b 1
)
exit /b 0

rem :sd_package SIGNED_BIN: OUT\sd\coldpunk-<version>-<board><suffix>.bin (SD_FILE:
rem its path in OUT, with /) and the scripts that copy it to a card.
:sd_package
set "SD_FILE=sd/coldpunk-%VERSION%-%BOARD%%SUFFIX%.bin"
rem The whole file goes into the other slot, the signature sector too.
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\build\check_app.ps1" -Csv "%ROOT%\%PT_CSV%" -Bin "%~1" -Layout %LAYOUT% || exit /b 1
if not exist "%OUT%\sd" mkdir "%OUT%\sd" || exit /b 1
copy /y "%~1" "%OUT%\%SD_FILE:/=\%" >nul || exit /b 1
for %%F in (write-sd.bat write-sd.ps1 write-sd.sh) do copy /y "%ROOT%\tools\flash\%%F" "%OUT%\" >nul || exit /b 1
exit /b 0

rem ---- :out NAME: a fresh firmware\NAME (OUT) -------------------------------
:out
set "OUT=%ROOT%\firmware\%~1"
if exist "%OUT%" rmdir /s /q "%OUT%"
mkdir "%OUT%" || exit /b 1
exit /b 0

rem ---- :sums DIR FILE...: SHA256SUMS.txt (paths relative to DIR, with /) -----
:sums
set "SUMS_DIR=%~1"
type nul > "%SUMS_DIR%\SHA256SUMS.txt"
:sums_next
shift
if "%~1"=="" exit /b 0
set "SUMS_FILE=%~1"
call :sha256 "%SUMS_DIR%\%SUMS_FILE:/=\%" || exit /b 1
>>"%SUMS_DIR%\SHA256SUMS.txt" echo %SHA%  %SUMS_FILE%
goto :sums_next

rem ---- :hex FILE: sets HEX (the file as lower-case hex) ---------------------
:hex
set "HEX="
certutil -f -encodehex "%~1" "%~1.hex" 12 >nul || exit /b 1
set /p HEX=<"%~1.hex"
del "%~1.hex"
exit /b 0
