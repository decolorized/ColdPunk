// I2C IO expander (TCA9554 / PCA9554, 8 bits) used by boards that route LCD
// reset, SD DAT3/CS or camera PWDN through it (Waveshare
// ESP32-S3-Touch-LCD-3.5B).  Pins and address come from board_config.h via
// display_drivers.h (HAS_IO_EXPANDER, IOEXP_*).  Every call is a no-op that
// returns false when HAS_IO_EXPANDER is 0.
#ifndef MW_IO_EXPANDER_H
#define MW_IO_EXPANDER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Brings up the I2C bus (IOEXP_SDA / IOEXP_SCL), finds the chip and puts
// every pin the board names into its safe state: LCD reset released, SD
// DAT3/CS high, camera powered down, amplifier off.  Idempotent.
bool mw_ioexp_init(void);

// Drives expander pin `pin` (0..7) as an output.  -1 is accepted and ignored
// so callers can pass an IOEXP_* define unconditionally.
bool mw_ioexp_write(int pin, bool high);

// Pulses the panel reset through IOEXP_LCD_RST (low 20 ms, then 120 ms to let
// the controller boot).  No-op if the board has no such pin.
void mw_ioexp_lcd_reset(void);

#ifdef __cplusplus
}
#endif

#endif
