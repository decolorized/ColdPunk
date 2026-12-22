// ES3C28P - ESP32-S3 + 2.8" ILI9341 240x320 + FT6336G touch + microSD.
// Board configuration for ES3C28P (LCDWiki).
// Pinout verified against official LCDWiki specification (CR2025-M16872).
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

// app_config.h лежит в src/config/ — путь ОТ папки скетча.
// (Arduino IDE добавляет папку скетча в include path автоматически.)
#include "src/config/app_config.h"

#define BOARD_NAME "ES3C28P"

// ===== Display =====
#define DISPLAY_DRIVER   DISPLAY_ILI9341
#define DISPLAY_WIDTH    240                  // physical panel, rotation 0
#define DISPLAY_HEIGHT   320
#define DISPLAY_ROTATION 1                    // landscape: logical 320x240
#define DISPLAY_IPS      1                    // ILI9341V на этом модуле — IPS
#define DISPLAY_SPI_HZ   40000000UL           // 40 МГц, как в рабочем скетче

#define TFT_CS           10
#define TFT_DC           46
#define TFT_RST          -1    // RST подключён к CHIP_PU (пин сброса платы)
#define TFT_MOSI         11
#define TFT_MISO         13
#define TFT_SCK          12
#define TFT_BL           45    // Подсветка на GPIO45
#define TFT_BL_ACTIVE_HIGH 1   // BSS138 N-channel, активный ВЫСОКИЙ
                               // (в рабочем LovyanGFX-скетче invert = false)

// ===== Touch =====
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_FT6336G
#define TOUCH_SDA        16
#define TOUCH_SCL        15
#define TOUCH_INT        17
#define TOUCH_RST        18
#define TOUCH_SWAP_XY    0
#define TOUCH_I2C_HZ     400000UL

// ===== SD Card =====
// The card slot is wired for SDIO (SD_MMC), not SPI. 4-bit bus; the driver
// falls back to 1-bit (CLK, CMD, D0) when the 4-bit mount fails.
#define HAS_SD           1
#define MW_SD_SDMMC      1
#define SD_CLK           38
#define SD_CMD           40
#define SD_D0            39
#define SD_D1            41
#define SD_D2            48
#define SD_D3            47
// SPI-mode pins are not used on this board.
#define SD_CS            -1
#define SD_MISO          -1
#define SD_MOSI          -1
#define SD_SCK           -1
#define SD_DETECT        -1

// ===== Camera =====
#define HAS_CAMERA       0

// ===== Buttons =====
#define HAS_BUTTONS      0
#define BUTTON_ACTIVE_LOW 1

// ===== Feature flags =====
#define HAS_PSRAM        1

// ===== Sound link CPA1 (0.3.38, tools/docs/audio_link.md) =====
// ES8311 codec (I2C 0x18), MEMS microphone on the board, speaker on the
// 1.25 mm 2P connector through the FM8002E amplifier (IO1 low = on).
// Pins from the LCDWiki schematic and pin table (rechecked 2026-12-13:
// the codec I2C nets are "AU_SCL IIC_SCL CTP_SCL", i.e. the touch bus,
// codec address 0x18). Not yet heard on the board.
#define HAS_AUDIO        1
#define AUDIO_I2S_MCLK   4
#define AUDIO_I2S_BCLK   5
#define AUDIO_I2S_LRCK   7
#define AUDIO_I2S_DOUT   8     // ESP32 -> codec DAC (DSDIN)
#define AUDIO_I2S_DIN    6     // codec ADC (ASDOUT) -> ESP32
#define AUDIO_PA_PIN     1     // FM8002E shutdown control
#define AUDIO_PA_ON_LEVEL 0    // low = amplifier on
#define AUDIO_I2C_SDA    16    // shared with the touch (FT6336G 0x38)
#define AUDIO_I2C_SCL    15
#define AUDIO_CODEC_ADDR 0x18  // the driver also tries 0x19
#define PSRAM_SIZE_MB    8
#define HAS_USB_OTG      1

// ===== Battery =====
// TP4054 charger (reports nothing); 200K/200K divider on IO9 (BAT_ADC in the
// lcdwiki pin table).  0.3.57: was -1.
#define BATTERY_DRIVER   BATTERY_ADC
#define BATTERY_ADC_PIN  9
#define BATTERY_DIV_NUM   2
#define BATTERY_DIV_DEN   1
#define BATTERY_MV_EMPTY  3300
#define BATTERY_MV_FULL   4180
#define USB_VBUS_DET_PIN  -1

// ===== Default input mode =====
#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

// ===== Diagnostics =====
// Serial0 на UART0 (GPIO43/44), а не на USB.
// #define MW_SERIAL_USE_UART0

#endif