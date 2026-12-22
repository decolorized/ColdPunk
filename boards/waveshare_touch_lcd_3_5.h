// Waveshare ESP32-S3-Touch-LCD-3.5 - 3.5" IPS 320x480 ST7796 (SPI), FT6336
// capacitive touch, TCA9554 IO expander, microSD, ESP32-S3R8 (8 MB OPI
// PSRAM), 16 MB flash.  0.3.54.
//
// This is the board WITHOUT the "B": the 3.5B (AXS15231B QSPI) is
// esp32s3_touch_lcd_3_5b.h.  Pins from the Waveshare wiki and a working
// ESPHome configuration; marked "проверить" = not confirmed on hardware.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "ESP32-S3-Touch-LCD-3.5"

// ===== Дисплей =====
// ST7796 по SPI. CS и RST панели - на расширителе TCA9554 (EXIO2, EXIO1),
// CS держится низким: панель - единственное устройство на этой шине.
#define DISPLAY_DRIVER   DISPLAY_ST7796
#define DISPLAY_WIDTH    320                  // физическая панель, rotation 0
#define DISPLAY_HEIGHT   480
#define DISPLAY_ROTATION 1                    // 1/3 = альбом 480x320
#define DISPLAY_IPS      1                    // если цвета инвертированы - 0
#define DISPLAY_SPI_HZ   40000000UL

#define TFT_CS           -1                   // EXIO2
#define TFT_DC           3
#define TFT_RST          -1                   // EXIO1
#define TFT_MOSI         1
#define TFT_MISO         2
#define TFT_SCK          5
#define TFT_BL           6
#define TFT_BL_ACTIVE_HIGH 1

// ===== Расширитель портов TCA9554 (общая шина I2C: SDA 8, SCL 7) =====
#define HAS_IO_EXPANDER  1
#define IOEXP_I2C_ADDR   0x20
#define IOEXP_SDA        8
#define IOEXP_SCL        7
#define IOEXP_LCD_RST    1                    // EXIO1
#define IOEXP_LCD_CS     2                    // EXIO2
#define IOEXP_SD_CS      3                    // EXIO3 = DAT3 карты (проверить)

// ===== Тачскрин (FT6336, I2C 0x38) =====
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_FT6336G
#define TOUCH_SDA        8
#define TOUCH_SCL        7
#define TOUCH_INT        -1
#define TOUCH_RST        -1
#define TOUCH_SWAP_XY    0                    // проверить на странице теста тача
#define TOUCH_MIRROR_X   0
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта =====
// Как на 3.5B: SCLK 11, MOSI 10, MISO 9, CS на EXIO3 -> SD_MMC 1 бит
// (проверить).
#define HAS_SD           1
#define MW_SD_SDMMC      1
#define MW_SD_SDMMC_1BIT 1
#define SD_CLK           11
#define SD_CMD           10
#define SD_D0            9
#define SD_CS            -1
#define SD_MISO          -1
#define SD_MOSI          -1
#define SD_SCK           -1
#define SD_DETECT        -1

// ===== Камера / звук =====
#define HAS_CAMERA       0
#define HAS_AUDIO        0

// ===== Кнопки =====
#define HAS_BUTTONS      0
#define BUTTON_ACTIVE_LOW 1

// ===== Флаги возможностей =====
#define HAS_PSRAM        1
#define PSRAM_SIZE_MB    8
#define HAS_USB_OTG      1

// ===== Батарея =====
// AXP2101 (I2C 0x34, шина тача): заряд, процент и наличие USB-питания.  0.3.57.
#define BATTERY_DRIVER   BATTERY_AXP2101
#define BATTERY_I2C_SDA  8
#define BATTERY_I2C_SCL  7
#define BATTERY_ADC_PIN  -1
#define BATTERY_DIV_NUM  2
#define BATTERY_DIV_DEN  1
#define BATTERY_MV_EMPTY 3300
#define BATTERY_MV_FULL  4180
#define USB_VBUS_DET_PIN -1

#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

#endif
