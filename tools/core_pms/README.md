# ESP32-S3 core libraries with PMS (0.3.43)

The Arduino esp32 core 3.3.11 ships its ESP-IDF libraries prebuilt with
`CONFIG_ESP_SYSTEM_MEMPROT_FEATURE=n` (lib-builder `configs/defconfig.esp32s3`),
so the ESP32-S3 permission control (PMS) is off and its code is not even in the
libraries. `esp32s3-libs-3.3.11-pms.zip` is the same libraries rebuilt with

    CONFIG_ESP_SYSTEM_MEMPROT_FEATURE=y
    CONFIG_ESP_SYSTEM_MEMPROT_FEATURE_LOCK=y

What PMS does at every start (before setup()): internal SRAM is split into an
instruction part (execute, no write) and a data part (write, no execute), the
same for RTC fast memory; the settings are locked until the next reset. Code
copied into RAM can no longer be executed, and code can no longer be
overwritten. A violation stops the chip (panic, reboot).

Build: esp32-arduino-lib-builder ee57070, ESP-IDF v5.5.5 b774170ff46, arduino
0d7a8614b, tinyusb 53f8c53c2 - the versions in the stock `versions.txt`;
managed components pinned to the stock versions (`lib-builder.patch`). The
sdkconfig differs from the stock one ONLY in the two lines above. Same file
list and size as the stock package.

## Install: automatic (0.3.46)

build.bat / build.sh (and build-secure, build-update) do it themselves
before every build (tools/build/lib.bat :pms, lib.sh cp_pms): they find the
core's S3 libraries in `<project>/toolchain/data` (arduino-cli keeps the
sketch.yaml profile's core in `data/internal/esp32_esp32s3-libs_3.3.11_<hash>`),
swap them for this archive (joined from the `.part` files, SHA-256 checked;
the stock ones kept as `*.stock`) and remove toolchain/build and
toolchain/cache. Nothing happens when the PMS libraries are already there.
On the very first build arduino-cli first downloads the core
(`--only-compilation-database`), then the swap, then the build.

Off: `PMS=off` in coldpunk.conf, or `set COLDPUNK_PMS=off` (sh: export) -
the stock libraries go back (the PMS ones kept as `*.pms`, reused when PMS
is on again). Without tools/core_pms the build goes on with the stock core.

By hand (the Arduino IDE's Arduino15 as well):

    tools\core_pms\install-pms-libs.bat [C:\path\to\ColdPunk]
    tools\core_pms\install-pms-libs.bat restore [C:\path\to\ColdPunk]

## Check

Boot log line `memguard: ... PMS: on, locked`. With the stock libraries it
says `PMS: not in this core`.

## Flash encryption / secure boot

Not affected: PMS only sets RAM permissions at run time; the bootloader, the
flash, its encryption and the eFuses are untouched. Install the new firmware
the usual way (signed SD update). Do NOT flash the bootloader from this
package onto a device with secure boot / flash encryption (not needed).

Try it first on a board WITHOUT flash encryption: if something in the
firmware or a library writes executable RAM at run time, the device stops at
start. An SD update that never reaches the first password is rolled back.
