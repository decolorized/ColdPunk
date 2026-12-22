// Waveshare ESP32-S3-Touch-AMOLED-2.16 - 2.16" AMOLED 480x480 (CO5300 over
// QSPI), CST9220 capacitive touch, AXP2101 PMU with a battery connector,
// microSD, ESP32-S3R8 (8 MB OPI PSRAM), 16 MB flash.  0.3.57.
//
// Pins from Waveshare's own examples and schematic
// (github.com/waveshareteam/ESP32-S3-Touch-AMOLED-2.16).  Not checked on a
// real board yet: the picture and touch orientation come from the same
// examples (MADCTL 0xA0, swap XY + mirror X).
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "ESP32-S3-Touch-AMOLED-2.16"  // <= 31 chars (mw_fw_info_t.board)

// ===== Дисплей =====
// CO5300 по QSPI, кадр собирается в PSRAM (Arduino_Canvas, 450 КБ).
// Подсветки нет (AMOLED): TFT_BL -1, яркость - регистр панели 0x51.
#define DISPLAY_DRIVER   DISPLAY_CO5300
#define DISPLAY_WIDTH    480
#define DISPLAY_HEIGHT   480
#define DISPLAY_ROTATION 0
#define DISPLAY_IPS      0
#define DISPLAY_SPI_HZ   40000000UL
#define CO5300_MADCTL_VALUE 0xA0              // как стекло стоит в корпусе (примеры Waveshare)

#define TFT_CS           12
#define TFT_SCK          38
#define TFT_D0           4
#define TFT_D1           5
#define TFT_D2           6
#define TFT_D3           7
#define TFT_DC           -1                   // в QSPI нет линии DC
#define TFT_RST          39
#define TFT_BL           -1

// ===== Тачскрин (CST9220, I2C 0x5A) =====
// На этой же шине AXP2101 (0x34), часы PCF85063, QMI8658, ES8311, ES7210.
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_CST9220
#define TOUCH_SDA        15
#define TOUCH_SCL        14
#define TOUCH_INT        11
#define TOUCH_RST        40
#define TOUCH_SWAP_XY    1                    // проверить на странице теста тача
#define TOUCH_MIRROR_X   1
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта =====
// Слот: CLK 2, CMD 1, D0 3, CS/DAT3 41.  SD_MMC, 1 бит; DAT3 держится
// высокой, чтобы карта осталась в режиме SD.
#define HAS_SD           1
#define MW_SD_SDMMC      1
#define MW_SD_SDMMC_1BIT 1
#define SD_CLK           2
#define SD_CMD           1
#define SD_D0            3
#define SD_DAT3_PIN      41
#define SD_CS            -1
#define SD_MISO          -1
#define SD_MOSI          -1
#define SD_SCK           -1
#define SD_DETECT        -1

// ===== Камера / звук =====
// Динамик через ES8311, но микрофоны через отдельный АЦП ES7210 - для него
// драйвера нет, поэтому обмен звуком выключен.
#define HAS_CAMERA       0
#define HAS_AUDIO        0

// ===== Кнопки =====
// BOOT (IO0), KEY (IO18) и PWR (на AXP2101) - ввод тачем.
#define HAS_BUTTONS      0
#define BUTTON_ACTIVE_LOW 1

// ===== Флаги возможностей =====
#define HAS_PSRAM        1
#define PSRAM_SIZE_MB    8
#define HAS_USB_OTG      1

// ===== Батарея =====
// AXP2101 (I2C 0x34, шина тача): заряд, процент и наличие USB-питания.
#define BATTERY_DRIVER   BATTERY_AXP2101
#define BATTERY_I2C_SDA  15
#define BATTERY_I2C_SCL  14
#define BATTERY_ADC_PIN  -1
#define BATTERY_DIV_NUM  2
#define BATTERY_DIV_DEN  1
#define BATTERY_MV_EMPTY 3300
#define BATTERY_MV_FULL  4180
#define USB_VBUS_DET_PIN -1

#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

#endif
