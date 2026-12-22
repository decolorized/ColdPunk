// ============================================================================
//  BOARD SELECTION  -  edit this file, nothing else (TZ 2.1: no auto-detect).
// ============================================================================
//
// Pick exactly one board by uncommenting its #define, or point the #include at
// your own file in boards/. See boards/README.md for the full list and
// for how to add a new board.
//
#ifndef BOARD_CONFIG_H_SELECTOR
#define BOARD_CONFIG_H_SELECTOR

 #define MW_BOARD_ES3C28P
// #define MW_BOARD_TOUCH_LCD_2      // Waveshare ESP32-S3-Touch-LCD-2 (ST7789T3)
// #define MW_BOARD_TOUCH_LCD_3_5B   // Waveshare ESP32-S3-Touch-LCD-3.5B (AXS15231B QSPI)
// #define MW_BOARD_ST7789_240x320
// #define MW_BOARD_GC9A01_ROUND
// #define MW_BOARD_ILI9488_320x480
// #define MW_BOARD_ST7701S_480x480
// #define MW_BOARD_SSD1306_BUTTONS
//#define MW_BOARD_ST7789_240x240
// #define MW_BOARD_ST7735S_128x160
// #define MW_BOARD_SSD1306_NO_SD
// #define MW_BOARD_CAM_QR
// 0.3.54:
// #define MW_BOARD_LILYGO_T_DISPLAY_S3              // 1.9" ST7789 8-bit, 2 кнопки
// #define MW_BOARD_LILYGO_T_DISPLAY_S3_TOUCH        // то же + тач CST816
// #define MW_BOARD_LILYGO_T_DISPLAY_S3_AMOLED       // 1.91" AMOLED RM67162, 2 кнопки
// #define MW_BOARD_LILYGO_T_DISPLAY_S3_AMOLED_TOUCH // то же + тач CST816T
// #define MW_BOARD_WAVESHARE_TOUCH_LCD_2_8          // 2.8" ST7789 + CST328 (V1)
// #define MW_BOARD_WAVESHARE_TOUCH_LCD_3_5          // 3.5" ST7796 + FT6336 (не 3.5B)
// #define MW_BOARD_WAVESHARE_TOUCH_LCD_4            // 4" квадрат 480x480 ST7701 + GT911
// 0.3.57:
// #define MW_BOARD_WAVESHARE_TOUCH_AMOLED_2_16      // 2.16" AMOLED 480x480 CO5300 + CST9220, AXP2101

#if defined(MW_BOARD_ES3C28P)
#  include "boards/es3c28p.h"
#elif defined(MW_BOARD_TOUCH_LCD_2)
#  include "boards/esp32s3_touch_lcd_2_240x320.h"
#elif defined(MW_BOARD_TOUCH_LCD_3_5B)
#  include "boards/esp32s3_touch_lcd_3_5b.h"
#elif defined(MW_BOARD_ST7789_240x320)
#  include "boards/esp32s3_st7789_240x320.h"

#elif defined(MW_BOARD_ST7789_240x240)
#  include "boards/esp32s3_st7789_240x240.h"


#elif defined(MW_BOARD_ST7735S_128x160) || defined(ESP32S3_ST7735S_128x160)
#  include "boards/esp32s3_st7735s_128x160.h"

#elif defined(MW_BOARD_GC9A01_ROUND)
#  include "boards/esp32s3_gc9a01_round.h"
#elif defined(MW_BOARD_ILI9488_320x480)
#  include "boards/esp32s3_ili9488_320x480.h"
#elif defined(MW_BOARD_ST7701S_480x480)
#  include "boards/esp32s3_st7701s_480x480.h"
#elif defined(MW_BOARD_SSD1306_BUTTONS)
#  include "boards/esp32s3_ssd1306_buttons.h"
#elif defined(MW_BOARD_SSD1306_NO_SD)
#  include "boards/esp32s3_ssd1306_no_sd.h"
#elif defined(MW_BOARD_CAM_QR)
#  include "boards/esp32s3_cam_qr.h"
#elif defined(MW_BOARD_LILYGO_T_DISPLAY_S3)
#  include "boards/lilygo_t_display_s3.h"
#elif defined(MW_BOARD_LILYGO_T_DISPLAY_S3_TOUCH)
#  include "boards/lilygo_t_display_s3_touch.h"
#elif defined(MW_BOARD_LILYGO_T_DISPLAY_S3_AMOLED)
#  include "boards/lilygo_t_display_s3_amoled.h"
#elif defined(MW_BOARD_LILYGO_T_DISPLAY_S3_AMOLED_TOUCH)
#  include "boards/lilygo_t_display_s3_amoled_touch.h"
#elif defined(MW_BOARD_WAVESHARE_TOUCH_LCD_2_8)
#  include "boards/waveshare_touch_lcd_2_8.h"
#elif defined(MW_BOARD_WAVESHARE_TOUCH_LCD_3_5)
#  include "boards/waveshare_touch_lcd_3_5.h"
#elif defined(MW_BOARD_WAVESHARE_TOUCH_LCD_4)
#  include "boards/waveshare_touch_lcd_4.h"
#elif defined(MW_BOARD_WAVESHARE_TOUCH_AMOLED_2_16)
#  include "boards/waveshare_touch_amoled_2_16.h"
#else
#  error "No board selected in MoneroColdWallet/board_config.h"
#endif

#endif

// Serial goes over UART0 (GPIO43 TX, GPIO44 RX) because DIS_USB_SERIAL_JTAG
// is burned: the native USB is now dedicated to USB-OTG.
#define MW_SERIAL_USE_UART0 1
//#define HAS_HMAC         0