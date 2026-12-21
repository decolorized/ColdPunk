// LILYGO T-Display-S3 AMOLED Touch (1.91", 240x536, RM67162 over QSPI) with
// a CST816T touch panel (I2C 0x15: SDA 3, SCL 2, INT 21).  IO21 is the touch
// interrupt here, so only BOOT is left - the board runs on touch alone.
// ESP32-S3R8 (8 MB OPI PSRAM), 16 MB flash.  0.3.54.
//
// Pins from LilyGo-AMOLED-Series (pin_config / LilyGo_AMOLED.cpp) and the
// Arduino_GFX example LILYGO_T_Display_S3_AMOLED.  Not checked on a real
// board yet.  Without touch: lilygo_t_display_s3_amoled.h.
// The 1.64" and 2.41" AMOLED boards use other controllers (CO5300,
// RM690B0) and are NOT covered by this file.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "T-Display-S3 AMOLED Touch"   // <= 31 chars (mw_fw_info_t.board)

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

// ===== Тачскрин (CST816T) =====
// Координаты в осях панели 240x536 (проверить на странице теста тача).
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_CST816T        // = CST816S, адрес 0x15
#define TOUCH_SDA        3
#define TOUCH_SCL        2
#define TOUCH_INT        21
#define TOUCH_RST        -1
#define TOUCH_SWAP_XY    0
#define TOUCH_MIRROR_X   0
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта / камера =====
#define HAS_SD           0
#define HAS_CAMERA       0

// ===== Кнопки =====
// IO21 занят прерыванием тача, одной кнопки BOOT мало - ввод только тачем.
#define HAS_BUTTONS      0
#define BUTTON_ACTIVE_LOW 1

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
