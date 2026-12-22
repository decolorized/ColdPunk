# ColdPunk boards

Per-board notes: what is on the board, how to select it in `board_config.h`,
what to wire where, and how to flash it. The pin settings themselves live in
`boards/*.h` (shared rules and the table of all headers: `boards/README.md`).

| Board | Header / macro | Display | Input | SD | What to wire | Status |
| --- | --- | --- | --- | --- | --- | --- |
| [ES3C28P (LCDWiki 2.8")](es3c28p.md) | `boards/es3c28p.h` · `MW_BOARD_ES3C28P` | ILI9341 2.8" 240×320, IPS | FT6336G touch | yes, SDIO | nothing, all on board | tested |
| [Waveshare ESP32-S3-Touch-LCD-2](waveshare-esp32-s3-touch-lcd-2.md) | `boards/esp32s3_touch_lcd_2_240x320.h` · `MW_BOARD_TOUCH_LCD_2` | ST7789T3 2" 240×320, IPS | CST816D touch | yes, SPI | nothing, all on board (optional camera in the connector) | tested (camera: untested) |
| [Waveshare ESP32-S3-Touch-LCD-3.5B](waveshare-esp32-s3-touch-lcd-3.5b.md) | `boards/esp32s3_touch_lcd_3_5b.h` · `MW_BOARD_TOUCH_LCD_3_5B` | AXS15231B 3.5" 320×480, IPS, QSPI | AXS15231B touch | yes, SD_MMC 1-bit | nothing, all on board | not yet built or run on hardware |
| [Waveshare ESP32-S3-Touch-AMOLED-2.16](waveshare-esp32-s3-touch-amoled-2.16.md) | `boards/waveshare_touch_amoled_2_16.h` · `MW_BOARD_WAVESHARE_TOUCH_AMOLED_2_16` | CO5300 2.16" 480×480 AMOLED, QSPI | CST9220 touch | yes, SD_MMC 1-bit | nothing, all on board | builds, untested on hardware |
| [ESP32-S3 CAM + ST7789 240×320 + touch](esp32s3-cam-qr.md) | `boards/esp32s3_cam_qr.h` · `MW_BOARD_CAM_QR` | ST7789 240×320, module with CS | CST816S touch | optional, SPI | display, touch, card by wire; camera on board | builds, untested |
| [YD-ESP32-S3 + ST7789 240×320 + buttons](yd-esp32-s3-st7789-240x240.md#240320-variant) | `boards/esp32s3_st7789_240x320.h` · `MW_BOARD_ST7789_240x320` | ST7789 2.0"/2.4" 240×320, module with CS | 6 buttons | no | display and buttons, by wire (as 240×240 + CS) | self-built |
| [YD-ESP32-S3 + ST7789 240×240 + buttons](yd-esp32-s3-st7789-240x240.md) | `boards/esp32s3_st7789_240x240.h` · `MW_BOARD_ST7789_240x240` | ST7789 1.3"/1.54" 240×240, module without CS | 6 buttons | no | display and buttons, by wire | self-built |

A board is selected with one line in `board_config.h`: uncomment its
`#define MW_BOARD_...` and keep all others commented out. Then `build.bat` /
`./build.sh`, and `flash.bat` / `./flash.sh` from the `firmware/...` folder,
as in the project README.

## Battery (0.3.57)

What charges the cell and what the firmware reads. "No battery" = below 2.5 V
on the measuring point: the icon is not shown.

| Board | Charger | Level | Extra |
| --- | --- | --- | --- |
| ES3C28P | TP4054 | ADC GPIO9, divider 2:1 | |
| Waveshare Touch-LCD-2 | ETA6098 | ADC GPIO5, 3:1 | |
| Waveshare Touch-LCD-2.8 (V1) | ETA6098 | ADC GPIO8, 3:1 | the firmware holds the supply (GPIO7); PWR key (GPIO6) held about 3 s = off |
| Waveshare Touch-LCD-1.28 (round) | ETA6098 | ADC GPIO1, 3:1 (was wrongly 2:1) | |
| Waveshare Touch-LCD-3.5 / 3.5B | AXP2101 | I²C 0x34, SDA 8 / SCL 7 | USB power seen too |
| Waveshare Touch-AMOLED-2.16 | AXP2101 | I²C 0x34, SDA 15 / SCL 14 | USB power seen too |
| Waveshare Touch-LCD-4 | SW6106 | not readable: no published register for the level, no ADC divider | |
| LILYGO T-Display-S3 (all four) | TP4065 | ADC GPIO4, 2:1 | |

The AXP2101 is only read (and its unused TS pin ignored, as in the vendor's
examples): charge current, charge voltage and the rails stay as the board
sets them.

## Common to all boards

- An ESP32-S3 module with 8 MB PSRAM (N8R8 / N16R8 / S3R8). The firmware does
  not run without PSRAM.
- The link to the PC is the chip's native USB (GPIO19/20): after the password
  the device shows up as "Monero Cold Wallet" (HID). Before the password and
  after a lock it is not on USB.
- Flashing over native USB: hold **BOOT**, plug in the cable (or press RESET),
  release BOOT — "USB JTAG/serial debug unit" appears; run `flash.bat`. The
  script notices that the chip is already waiting.
- A board with a USB-UART bridge (CH340 / CH343 / CP210x) and the usual
  auto-reset circuit is flashed through it without the button. Settings →
  "Flash only with BOOT" does not close that path: for the chip the circuit
  is the button.
