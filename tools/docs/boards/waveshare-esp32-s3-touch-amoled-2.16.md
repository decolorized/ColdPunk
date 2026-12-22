# Waveshare ESP32-S3-Touch-AMOLED-2.16

`boards/waveshare_touch_amoled_2_16.h` · `MW_BOARD_WAVESHARE_TOUCH_AMOLED_2_16`
· since 0.3.57 · **builds, not run on hardware yet**

Pins come from Waveshare's examples and schematic
(github.com/waveshareteam/ESP32-S3-Touch-AMOLED-2.16).

| Part | What | Pins |
| --- | --- | --- |
| Module | ESP32-S3R8, 8 MB OPI PSRAM, 16 MB flash | |
| Display | CO5300, 2.16" AMOLED 480×480, QSPI | CS 12, SCK 38, D0–D3 4–7, RST 39 |
| Touch | CST9220, I²C 0x5A | SDA 15, SCL 14, INT 11, RST 40 |
| microSD | SD_MMC 1-bit | CLK 2, CMD 1, D0 3, DAT3 41 (held high) |
| Power | AXP2101, I²C 0x34, on the touch bus | battery level, USB power |
| Not used | ES8311 / ES7210 audio, QMI8658, PCF85063 | |

- Build: 16 MB layout, PSRAM OPI. No backlight: the brightness setting writes
  the panel register 0x51.
- The microphones go through an ES7210, for which there is no driver, so the
  audio link is off (`HAS_AUDIO 0`).
- If the picture is turned: `CO5300_MADCTL_VALUE` in the header (0xA0 from the
  vendor's example). If the touch does not match the picture:
  `TOUCH_SWAP_XY`, `TOUCH_MIRROR_X`, `TOUCH_MIRROR_Y`.
