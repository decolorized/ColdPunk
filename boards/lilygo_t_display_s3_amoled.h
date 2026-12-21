// LILYGO T-Display-S3 AMOLED (1.91", 240x536, RM67162 over QSPI), two
// buttons (BOOT IO0 and IO21), ESP32-S3R8 (8 MB OPI PSRAM), 16 MB flash.
// No SD slot, no camera.  0.3.54.
//
// Pins from LilyGo-AMOLED-Series (pin_config / LilyGo_AMOLED.cpp) and the
// Arduino_GFX example LILYGO_T_Display_S3_AMOLED.  Not checked on a real
// board yet.  The touch version is lilygo_t_display_s3_amoled_touch.h.
// The 1.64" and 2.41" AMOLED boards use other controllers (CO5300,
// RM690B0) and are NOT covered by this file.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "LILYGO T-Display-S3 AMOLED"

// ===== Дисплей =====
// RM67162 по QSPI, кадр собирается в PSRAM (Arduino_Canvas, 257 КБ).
// Подсветки нет (AMOLED): TFT_BL -1, яркость - регистр панели.
#define DISPLAY_DRIVER   DISPLAY_RM67162
#define DISPLAY_WIDTH    240                  // физическая панель, rotation 0
#define DISPLAY_HEIGHT   536
#define DISPLAY_ROTATION 1                    // 1/3 = альбом 536x240
#define DISPLAY_IPS      0
#define DISPLAY_SPI_HZ   40000000UL           // QSPI; LILYGO гоняет до 75 МГц

#define TFT_CS           6
#define TFT_SCK          47
#define TFT_D0           18
#define TFT_D1           7
#define TFT_D2           48
#define TFT_D3           5
#define TFT_DC           -1                   // в QSPI нет линии DC
#define TFT_RST          17
#define TFT_BL           -1
// IO38 включает питание панели (PMIC EN).
#define LCD_POWER_EN     38

// ===== Тачскрин =====
#define HAS_TOUCH        0

// ===== SD-карта / камера =====
#define HAS_SD           0
#define HAS_CAMERA       0

// ===== Кнопки =====
// IO0 (BOOT) = "назад/вверх", IO21 = "вперёд/вниз" (схема 0.3.53).
#define HAS_BUTTONS      1
#define BUTTON_ACTIVE_LOW 1
#define BUTTON_UP        0
#define BUTTON_DOWN      21

// ===== Флаги возможностей =====
#define HAS_PSRAM        1
#define PSRAM_SIZE_MB    8
#define HAS_USB_OTG      1

// ===== Батарея =====
#define BATTERY_ADC_PIN  4
#define BATTERY_DIV_NUM  2
#define BATTERY_DIV_DEN  1
#define BATTERY_MV_EMPTY 3300
#define BATTERY_MV_FULL  4180
#define USB_VBUS_DET_PIN -1

#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

#endif
