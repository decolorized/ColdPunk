// Waveshare ESP32-S3-Touch-LCD-2.8 (V1) - 2.8" IPS 240x320 ST7789 (SPI),
// CST328 capacitive touch, microSD, ESP32-S3R8 (8 MB OPI PSRAM), 16 MB flash.
// 0.3.54.
//
// Pins from the Waveshare wiki / demo (and the Arduino_GFX example
// WAVESHARE_ESP32_S3_LCD_2_8).  NOT for the newer V2 revision with a
// CST3530 touch controller (no driver here).  Not checked on a real board.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "ESP32-S3-Touch-LCD-2.8"

// ===== Дисплей =====
#define DISPLAY_DRIVER   DISPLAY_ST7789
#define DISPLAY_WIDTH    240                  // физическая панель, rotation 0
#define DISPLAY_HEIGHT   320
#define DISPLAY_ROTATION 1                    // 1/3 = альбом 320x240
#define DISPLAY_IPS      1
#define DISPLAY_SPI_HZ   40000000UL

#define TFT_CS           42
#define TFT_DC           41
#define TFT_RST          39
#define TFT_MOSI         45
#define TFT_MISO         46
#define TFT_SCK          40
#define TFT_BL           5
#define TFT_BL_ACTIVE_HIGH 1

// ===== Тачскрин (CST328, I2C 0x1A) =====
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_CST328
#define TOUCH_SDA        1
#define TOUCH_SCL        3
#define TOUCH_INT        4
#define TOUCH_RST        2
#define TOUCH_SWAP_XY    0                    // проверить на странице теста тача
#define TOUCH_MIRROR_X   0
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта =====
// Слот разведён под SPI: SCLK 14, MOSI 17, MISO 16, CS 21. Работаем через
// SD_MMC в 1-битном режиме (CLK = SCLK, CMD = MOSI, D0 = MISO), линия CS
// (DAT3) держится высокой - так карта остаётся в режиме SD.
#define HAS_SD           1
#define MW_SD_SDMMC      1
#define MW_SD_SDMMC_1BIT 1
#define SD_CLK           14
#define SD_CMD           17
#define SD_D0            16
#define SD_DAT3_PIN      21
#define SD_CS            -1
#define SD_MISO          -1
#define SD_MOSI          -1
#define SD_SCK           -1
#define SD_DETECT        -1

// ===== Камера / звук =====
#define HAS_CAMERA       0
#define HAS_AUDIO        0

// ===== Кнопки =====
// Только BOOT (IO0) и PWR - ввод тачем.
#define HAS_BUTTONS      0
#define BUTTON_ACTIVE_LOW 1

// ===== Флаги возможностей =====
#define HAS_PSRAM        1
#define PSRAM_SIZE_MB    8
#define HAS_USB_OTG      1

// ===== Батарея =====
// Зарядка ETA6098 (данных не отдаёт), делитель 200K/100K на IO8.  IO7
// (BAT_Control) держит питание от батареи: прошивка поднимает его при старте,
// иначе плата гаснет, когда отпускают PWR.  IO6 (Key_BAT) - сама кнопка PWR:
// удержание около 3 с выключает.  0.3.57.
#define BATTERY_DRIVER   BATTERY_ADC
#define BATTERY_ADC_PIN  8
#define BATTERY_PWR_HOLD_PIN 7
#define BATTERY_PWR_KEY_PIN  6
#define BATTERY_DIV_NUM  3
#define BATTERY_DIV_DEN  1
#define BATTERY_MV_EMPTY 3300
#define BATTERY_MV_FULL  4180
#define USB_VBUS_DET_PIN -1

#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

#endif
