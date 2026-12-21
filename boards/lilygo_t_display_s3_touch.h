// LILYGO T-Display-S3 Touch - the same board as lilygo_t_display_s3.h plus a
// CST816 capacitive touch panel (I2C 0x15: SDA 18, SCL 17, INT 16, RST 21).
// The two buttons stay.  0.3.54.  Not checked on a real board yet.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "LILYGO T-Display-S3 Touch"

// ===== Дисплей =====
// ST7789 по 8-битной шине i80 (периферия LCD_CAM). Видимые 170 столбцов
// стоят в RAM контроллера (240) со сдвигом 35.
#define DISPLAY_DRIVER   DISPLAY_ST7789_P8
#define DISPLAY_WIDTH    170                  // физическая панель, rotation 0
#define DISPLAY_HEIGHT   320
#define DISPLAY_ROTATION 1                    // 1/3 = альбом 320x170
#define DISPLAY_IPS      1
#define DISPLAY_SPI_HZ   20000000UL           // такт шины WR
#define ST7789_COL_OFFSET  35
#define ST7789_ROW_OFFSET  0
#define ST7789_COL_OFFSET2 35
#define ST7789_ROW_OFFSET2 0

#define TFT_D0           39
#define TFT_D1           40
#define TFT_D2           41
#define TFT_D3           42
#define TFT_D4           45
#define TFT_D5           46
#define TFT_D6           47
#define TFT_D7           48
#define TFT_WR           8
#define TFT_RD           9
#define TFT_DC           7
#define TFT_CS           6
#define TFT_RST          5
#define TFT_BL           38
#define TFT_BL_ACTIVE_HIGH 1
// IO15 включает питание панели (обязательно при работе от батареи).
#define LCD_POWER_EN     15

// ===== Тачскрин (CST816) =====
// Координаты тача в осях панели 170x320. Если оси перепутаны или
// зеркальны - поправить на странице теста тача (проверить).
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_CST816S        // CST816S/T, адрес 0x15
#define TOUCH_SDA        18
#define TOUCH_SCL        17
#define TOUCH_INT        16
#define TOUCH_RST        21
#define TOUCH_SWAP_XY    0
#define TOUCH_MIRROR_X   0
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта / камера =====
#define HAS_SD           0
#define HAS_CAMERA       0

// ===== Кнопки =====
// Две кнопки: IO0 (BOOT) = "назад/вверх", IO14 = "вперёд/вниз".
// Короткое нажатие - перемещение, удержание IO14 - выбор (схема 0.3.53).
// Если удобнее наоборот - поменять номера местами.
#define HAS_BUTTONS      1
#define BUTTON_ACTIVE_LOW 1
#define BUTTON_UP        0
#define BUTTON_DOWN      14

// ===== Флаги возможностей =====
#define HAS_PSRAM        1
#define PSRAM_SIZE_MB    8
#define HAS_USB_OTG      1

// ===== Батарея =====
// IO4 через делитель 1:2.
#define BATTERY_ADC_PIN  4
#define BATTERY_DIV_NUM  2
#define BATTERY_DIV_DEN  1
#define BATTERY_MV_EMPTY 3300
#define BATTERY_MV_FULL  4180
#define USB_VBUS_DET_PIN -1

#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

#endif
