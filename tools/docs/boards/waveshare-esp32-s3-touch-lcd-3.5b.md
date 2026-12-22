# Waveshare ESP32-S3-Touch-LCD-3.5B — 3.5" ESP32-S3 with touch

A ready-made Waveshare board: nothing to wire. **Not yet run on hardware**:
pins come from the Waveshare V2 schematic
(`ESP32-S3-Touch-LCD-3.5B_V2.0.pdf`); the wiki says V1 and V2 boards run the
same firmware. Product page:
<https://www.waveshare.com/product/esp32-related/displays/esp32-s3-touch-lcd-3.5b.htm>,
wiki: <https://docs.waveshare.com/ESP32-S3-Touch-LCD-3.5B>.

## On the board

| | |
| --- | --- |
| MCU | ESP32-S3R8 (8 MB in-package PSRAM), 16 MB flash |
| Display | 3.5" IPS 320×480, AXS15231B over **QSPI**; the firmware uses landscape 480×320 (`DISPLAY_ROTATION 1`) |
| Touch | built into the AXS15231B, I²C address 0x3B |
| IO expander | TCA9554 on I²C: panel reset, SD DAT3/CS, camera PWDN, amplifier enable |
| Power | AXP2101 PMU (battery charger, rails, PWR button); battery level and USB power are read by the firmware since 0.3.57 |
| microSD | TF slot; used as SD_MMC in 1-bit mode |
| USB | Type-C, the ESP32-S3 native USB |
| Buttons | BOOT (IO0), RESET, PWR (AXP2101); no input buttons — everything is on the touch screen |
| Camera | 24-pin DVP connector (OV5640 in the cased version); not enabled yet |
| Not used by the firmware | ES8311 codec + NS4150B amplifier (kept off), QMI8658 IMU, PCF85063 RTC |

## Selecting it

```c
// board_config.h
#define MW_BOARD_TOUCH_LCD_3_5B
```

## Pins (`boards/esp32s3_touch_lcd_3_5b.h`) — all routed on the board

| Part | Signal | GPIO / expander |
| --- | --- | --- |
| Display (QSPI, 40 MHz) | CS / CLK | 12 / 5 |
| | D0 / D1 / D2 / D3 | 1 / 2 / 3 / 4 |
| | RST | TCA9554 EXIO1 |
| | backlight (AO3400, active high) | 6 |
| I²C bus (touch, TCA9554, AXP2101, RTC, IMU, codec) | SDA / SCL | 8 / 7 |
| Touch | INT | TCA9554 EXIO2 (not used, polled) |
| microSD (SD_MMC 1-bit) | CLK / CMD / D0 | 11 / 10 / 9 |
| | DAT3 / CS | TCA9554 EXIO3 (held high) |
| TCA9554 others | EXIO0 CAM_PWDN (high) · EXIO4 RTC_INT · EXIO5 AXP_IRQ · EXIO6 SYS_OUT · EXIO7 PA_CTRL (low) | |
| Console | UART0 TX / RX | 43 / 44 |
| Camera (DVP, disabled) | XCLK / PCLK / VSYNC / HREF | 38 / 41 / 17 / 18 |
| | D0..D7 (Y2..Y9) | 45 / 47 / 48 / 46 / 42 / 40 / 39 / 21 |
| | SCCB SDA / SCL, PWDN | 8 / 7, EXIO0 |

## How the firmware drives it

- **Display.** `DISPLAY_AXS15231B` builds `Arduino_ESP32QSPI` +
  `Arduino_AXS15231B` (GFX Library for Arduino). Over QSPI the controller
  ignores the row address of a partial window, so LVGL renders into a
  full-frame `Arduino_Canvas` (320×480×2 = 300 KB, PSRAM) and the whole frame
  is sent once per LVGL refresh (`MW_DISPLAY_CANVAS`, see
  `src/ui/lvgl_port.cpp`). The canvas holds only what is on screen;
  `mw_display_fill()` overwrites all of it.
- **Reset.** `mw_display_init()` brings up the TCA9554
  (`src/hal/io_expander.cpp`), sets the safe levels and pulses EXIO1 before the
  panel init sequence.
- **SD.** The slot's SPI-named lines (SCLK/MOSI/MISO) are used as SD_MMC
  CLK/CMD/D0; the QSPI display already owns SPI2, and SDMMC is a separate
  peripheral. DAT3 stays high through the expander so the card enters SD mode.

## To check on the first run

These were taken from the schematic or common AXS15231B code, not from a
running board:

1. Picture garbled → set `LCD_AXS15231B_INIT_OPS` to
   `axs15231b_320480_type2_init_operations`. Colours inverted → flip
   `DISPLAY_IPS`.
2. Dark screen → the log line `ioexp: TCA9554 ...` shows whether the expander
   answered; if the backlight stays off, the AXP2101 rails may need enabling
   (not implemented).
3. Touch axes → Settings touch-test page; adjust `TOUCH_SWAP_XY` /
   `TOUCH_MIRROR_X` / `TOUCH_MIRROR_Y`.
4. Card not seen → the schematic shows a 0 Ω link R68 between SD_SCLK and
   IO13; try `SD_CLK 13`.

## Flashing

Hold BOOT → plug in USB (or press RESET) → release BOOT → `flash.bat` /
`./flash.sh`.
