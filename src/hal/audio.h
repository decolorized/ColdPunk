// Sound link CPA1 on the device (0.3.38): ES8311 codec, I2S, amplifier and
// the task that listens, decodes PC bursts and answers them.
// Protocol: tools/docs/audio_link.md, code: src/transfer/cpa1*.c.
//
// The link runs only while the "Обмен звуком" screen is open (§7.1, §13.1):
// mw_audio_start() powers the codec and starts listening, mw_audio_stop()
// turns the microphone and the amplifier off and forgets the session keys.
//
// SPDX-License-Identifier: MIT
#ifndef MW_HAL_AUDIO_H
#define MW_HAL_AUDIO_H

#include <stdbool.h>
#include <stdint.h>

#include "../config/app_config.h"
#include "../transfer/cpa1.h"
#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// The stored "Макс. громкость" (0 = default) as percent 10..100.
static inline unsigned mw_audio_vol_pct(uint8_t stored) {
    return (stored >= 10u && stored <= 100u) ? stored : (unsigned)MW_AUDIO_MAX_VOL_PCT;
}

// true when the board has the codec and the build includes the sound link.
bool     mw_audio_available(void);
// 2026-12-13: why the last mw_audio_start() failed (step, I2C addresses that
// answer, esp_err, free internal RAM / PSRAM); "" when it did not fail.
const char* mw_audio_diag(void);
// 2026-12-13: one line for the listening page: input level of both I2S
// slots (dBFS), peak, PGA gain, the slot in use, I2S reads ok/failed, chirps
// found and headers that did not decode. "" when not running.
void mw_audio_meter_text(char* buf, size_t cap);
// max_vol_pct: the "Макс. громкость" setting, 10..100 (§8.3).
mw_err_t mw_audio_start(unsigned max_vol_pct);
void     mw_audio_stop(void);
bool     mw_audio_running(void);
void     mw_audio_status(cpa1_status_t* st);
// "Начать заново": drop the link and the session, keep listening.
void     mw_audio_restart(void);
// The user keeps the confirmed link: forget the call of the other PC.
void     mw_audio_keep_link(void);
// 0.3.41 pairing (audio_link.md §10.8): paired PCs for the endpoint (after
// mw_audio_start and after every change), and "Запомнить этот ПК" ticked.
void     mw_audio_set_pairs(const mw_pair_table_t* t);
bool     mw_audio_pair_accept(const uint8_t dev_pub[32]);
// Milliseconds since the last burst from the PC was decoded (UINT32_MAX: never).
uint32_t mw_audio_idle_ms(void);

#ifdef __cplusplus
}
#endif
#endif
