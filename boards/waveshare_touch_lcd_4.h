// Waveshare ESP32-S3-Touch-LCD-4 - square 4" IPS 480x480 ST7701 (16-bit RGB
// + 3-wire SPI init), GT911 touch, TCA9554 IO expander, microSD,
// ESP32-S3R8 (8 MB OPI PSRAM), 16 MB flash.  0.3.54.
//
// Pins and panel registers from the Waveshare BSP esp32_s3_touch_lcd_4 v1.1
// (TCA9554 revision) and the wiki.  The newest revision with a CH32V003
// expander (BSP v3) is NOT covered.  The ESP32-S3-Touch-LCD-4.3 is a
// different, 800x480 board.  Not checked on a real board.
#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

#include "src/config/app_config.h"

#define BOARD_NAME "ESP32-S3-Touch-LCD-4"

// ===== Дисплей =====
// Кадр 480x480 (460 КБ) живёт в PSRAM, его гонит периферия LCD_CAM.
#define DISPLAY_DRIVER   DISPLAY_ST7701S
#define DISPLAY_WIDTH    480
#define DISPLAY_HEIGHT   480
#define DISPLAY_ROTATION 0
#define DISPLAY_IPS      1
#define TFT_CS           -1
#define TFT_DC           -1
#define TFT_RST          -1                   // сброс через EXIO2
#define TFT_MOSI         -1
#define TFT_MISO         -1
#define TFT_SCK          -1
#define TFT_BL           -1                   // подсветка через EXIO1
#define TFT_BL_ACTIVE_HIGH 1

// RGB565: B0..B4, G0..G5, R0..R4 (DATA0..DATA15 в BSP)
#define LCD_B0           5
#define LCD_B1           45
#define LCD_B2           48
#define LCD_B3           47
#define LCD_B4           21
#define LCD_G0           14
#define LCD_G1           13
#define LCD_G2           12
#define LCD_G3           11
#define LCD_G4           10
#define LCD_G5           9
#define LCD_R0           46
#define LCD_R1           3
#define LCD_R2           8
#define LCD_R3           18
#define LCD_R4           17
#define LCD_DE           40
#define LCD_VSYNC        39
#define LCD_HSYNC        38
#define LCD_PCLK         41

// 3-wire SPI только для регистров панели при старте.
#define LCD_SPI_CS       42
#define LCD_SPI_SCK      2
#define LCD_SPI_SDA      1

// Тайминги ST7701_480_480_PANEL_60HZ_RGB_TIMING из BSP: 16 МГц.
#define LCD_HSYNC_POLARITY    1
#define LCD_HSYNC_FRONT_PORCH 20
#define LCD_HSYNC_PULSE_WIDTH 10
#define LCD_HSYNC_BACK_PORCH  10
#define LCD_VSYNC_POLARITY    1
#define LCD_VSYNC_FRONT_PORCH 10
#define LCD_VSYNC_PULSE_WIDTH 10
#define LCD_VSYNC_BACK_PORCH  10
#define LCD_PCLK_ACTIVE_NEG   0
#define LCD_PREFER_SPEED      16000000L

// Регистры панели из BSP Waveshare (src/hal/panel_init_ops.h).
#define LCD_ST7701_INIT_OPS     mw_ws_lcd4_st7701_init_operations
#define LCD_ST7701_INIT_OPS_LEN sizeof(mw_ws_lcd4_st7701_init_operations)

// ===== Расширитель портов TCA9554 (I2C: SDA 15, SCL 7) =====
#define HAS_IO_EXPANDER  1
#define IOEXP_I2C_ADDR   0x20
#define IOEXP_SDA        15
#define IOEXP_SCL        7
#define IOEXP_TP_RST     0                    // EXIO0
#define IOEXP_BL_EN      1                    // EXIO1
#define IOEXP_LCD_RST    2                    // EXIO2
#define IOEXP_SD_CS      3                    // EXIO3 = DAT3 карты

// ===== Тачскрин (GT911) =====
#define HAS_TOUCH        1
#define TOUCH_DRIVER     TOUCH_GT911
#define TOUCH_SDA        15
#define TOUCH_SCL        7
#define TOUCH_INT        -1                   // IO16, работаем опросом
#define TOUCH_RST        -1                   // EXIO0
#define TOUCH_SWAP_XY    0
#define TOUCH_MIRROR_X   0
#define TOUCH_MIRROR_Y   0
#define TOUCH_I2C_HZ     400000UL

// ===== SD-карта =====
// SD_MMC 1 бит: CLK 2, CMD 1, D0 4 (по вики; CLK/CMD - те же линии, что
// и SPI регистров панели, они свободны после её запуска). Проверить.
#define HAS_SD           1
#define MW_SD_SDMMC      1
#define MW_SD_SDMMC_1BIT 1
#define SD_CLK           2
#define SD_CMD           1
#define SD_D0            4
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
// Зарядка SW6106 (I2C 0x3C).  Регистр заряда в открытом описании чипа не
// опубликован, отдельного ADC-пина на ревизии с TCA9554 нет - процент не
// показываем.
#define BATTERY_DRIVER   BATTERY_NONE
#define BATTERY_ADC_PIN  -1
#define BATTERY_DIV_NUM  2
#define BATTERY_DIV_DEN  1
#define BATTERY_MV_EMPTY 3300
#define BATTERY_MV_FULL  4180
#define USB_VBUS_DET_PIN -1

#define DEFAULT_SEED_INPUT_MODE  SEED_INPUT_AUTO

#endif
