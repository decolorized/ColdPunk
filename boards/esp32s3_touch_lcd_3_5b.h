// ESP32-S3-Touch-LCD-3.5B - Waveshare 3.5" IPS 320x480, AXS15231B (QSPI
// display + I2C touch in one chip), TCA9554 IO expander, AXP2101 PMU,
// microSD (SD_MMC 1-bit), ESP32-S3R8 (8 MB PSRAM) + 16 MB flash.
//
// Pins from the Waveshare V2 schematic (ESP32-S3-Touch-LCD-3.5B_V2.0.pdf);
// the wiki says V1 and V2 run the same firmware.  Marked "проверить" = not
// confirmed on hardware yet.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

// app_config.h лежит в src/config/
#include "src/config/app_config.h"

#define BOARD_NAME "ESP32-S3-Touch-LCD-3.5B"

// ===== Дисплей =====
// AXS15231B по QSPI. Частичные окна по QSPI контроллер не принимает, поэтому
// кадр собирается в PSRAM-буфере (Arduino_Canvas, ~300 КБ) и уходит целиком.
#define DISPLAY_DRIVER   DISPLAY_AXS15231B
#define DISPLAY_WIDTH    320                  // физическая панель, rotation 0
#define DISPLAY_HEIGHT   480
#define DISPLAY_ROTATION 1                    // 1/3 = альбом 480x320, 0/2 = портрет
#define DISPLAY_IPS      0                    // если цвета инвертированы - поставить 1
#define DISPLAY_SPI_HZ   40000000UL           // QSPI, 40 МГц
// Набор регистров Arduino_GFX для 320x480. Если картинка битая -
// попробовать axs15231b_320480_type2_init_operations (проверить).
// #define LCD_AXS15231B_INIT_OPS axs15231b_320480_type1_init_operations

#define TFT_CS           12
#define TFT_SCK          5
#define TFT_D0           1                    // QSPI IO0 (SDA)
#define TFT_D1           2                    // QSPI IO1
#define TFT_D2           3                    // QSPI IO2
#define TFT_D3           4                    // QSPI IO3
#define TFT_DC           -1                   // в QSPI нет линии DC
#define TFT_RST          -1                   // сброс через TCA9554 EXIO1
#define TFT_BL           6                    // AO3400, N-канал
#define TFT_BL_ACTIVE_HIGH 1

// ===== Расширитель портов TCA9554 (общая шина I2C: SCL 7, SDA 8) =====
#define HAS_IO_EXPANDER  1
#define IOEXP_I2C_ADDR   0x20                 // проверить; init сканирует 0x20..0x27
#define IOEXP_SDA        8
#define IOEXP_SCL        7
#define IOEXP_CAM_PWDN   0                    // EXIO0, держим высоким (камера выкл.)
#define IOEXP_LCD_RST    1                    // EXIO1
// EXIO2 = TP_INT (вход, не используется - тач опрашивается)
#define IOEXP_SD_CS      3                    // EXIO3 = DAT3/CS карты, держим высоким
// EXIO4 = RTC_INT, EXIO5 = AXP_IRQ, EXIO6 = SYS_OUT (входы)
#define IOEXP_PA_EN      7                    // EXIO7, усилитель NS4150B - выкл.

// ===== Звуковой обмен CPA1 (0.3.38) =====
// ES8311 на общей шине I2C (SDA 8, SCL 7), усилитель NS4150B через EXIO7.
// Пины I2S по схеме НЕ подтверждены, поэтому звук на этой плате выключен.
// Когда пины будут сверены: HAS_AUDIO 1 и раскомментировать.
#define HAS_AUDIO        0
// #define AUDIO_I2S_MCLK   ?
// #define AUDIO_I2S_BCLK   ?
// #define AUDIO_I2S_LRCK   ?
// #define AUDIO_I2S_DOUT   ?
// #define AUDIO_I2S_DIN    ?
// #define AUDIO_I2C_SDA    8
// #define AUDIO_I2C_SCL    7
// #define AUDIO_CODEC_ADDR 0x18
// усилитель: IOEXP_PA_EN (EXIO7), высокий = вкл. (проверить)

// ===== Тачскрин (встроен в AXS15231B) =====
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_AXS15231B      // I2C 0x3B (проверить)
#define TOUCH_SDA        8
#define TOUCH_SCL        7
#define TOUCH_INT        -1                   // INT на EXIO2, работаем опросом
#define TOUCH_RST        -1                   // общий сброс с дисплеем (EXIO1)
#define TOUCH_SWAP_XY    0                    // если оси перепутаны - проверить
#define TOUCH_MIRROR_X   0                    // на странице теста тача
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта =====
// TF-слот: SCLK IO11, MOSI IO10, MISO IO9, CS на EXIO3. Используем SD_MMC
// в 1-битном режиме (CLK = SCLK, CMD = MOSI, D0 = MISO), DAT3 держит
// расширитель. QSPI-дисплей занимает SPI2, так что SPI-режим карты
// конфликтовал бы с ним; SDMMC - отдельный контроллер.
// По схеме рядом с SD_SCLK стоит перемычка R68 на IO13 - если карта не
// определяется, проверить SD_CLK 13.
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

// ===== Камера =====
// 24-pin разъём (OV5640 в версии с корпусом). Пока выключена: PWDN идёт
// через EXIO0, а camera.cpp ждёт GPIO. Пины по схеме, на будущее:
// XCLK 38, PCLK 41, VSYNC 17, HREF 18, SIOD 8, SIOC 7,
// D0..D7 (Y2..Y9) = 45, 47, 48, 46, 42, 40, 39, 21.
#define HAS_CAMERA       0

// ===== Кнопки =====
// BOOT на IO0, PWR - на AXP2101. Ввод только с тача.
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
#define BATTERY_DIV_NUM   2
#define BATTERY_DIV_DEN   1
#define BATTERY_MV_EMPTY  3300
#define BATTERY_MV_FULL   4180
#define USB_VBUS_DET_PIN  -1

// ===== Режим ввода по умолчанию =====
#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

// ===== Диагностика =====
// #define MW_SERIAL_USE_UART0

#endif
