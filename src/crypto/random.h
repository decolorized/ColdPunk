// RNG layer. TZ 8.2: bootloader_random_enable() first in setup(), self-test at
// boot, and CLSAG nonce hedging (TRNG XOR deterministic context).
#ifndef MW_RANDOM_H
#define MW_RANDOM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MW_RNG_OK = 0,
    MW_RNG_ERR_NOT_INIT = -1,
    MW_RNG_ERR_SELFTEST = -2,   // repetition / adaptive-proportion test failed
    MW_RNG_ERR_STUCK    = -3    // identical blocks returned
} mw_rng_status_t;

// Enables the hardware TRNG (bootloader_random_enable on ESP32) and runs the
// boot self-test. Must be the first call in setup().
mw_rng_status_t mw_random_init(void);

// NIST SP 800-90B style health tests over a fresh sample.
mw_rng_status_t mw_random_selftest(void);

void mw_random_bytes(void* out, size_t len);

// 1 when the generator is seeded and no health test has failed since
// power-on. 0 after any failure (sticky until reboot): the UI must then refuse
// to create seeds or burn the eFuse key and tell the user to move the funds.
int mw_random_healthy(void);

// Folds secret material and a context into the DRBG key:
//     key = keccak("mw-drbg-hedge" || key || secret || context)
// Never weakens the state. Called before signing with the wallet's secret
// keys and the transaction, so that with a dead TRNG every random value of
// that signature (CLSAG decoy responses, Bulletproof+ blinding, additional
// tx keys, pseudo-output masks, file IVs) is still unpredictable to anyone
// without the keys and differs between transactions - the RFC 6979 idea
// applied to the whole generator.
void mw_random_hedge(const void* secret, size_t secret_len,
                     const void* context, size_t context_len);

// Mixes 64 fresh bytes of raw platform entropy into the DRBG key, after the
// health tests pass on a fresh raw sample. Call right before generating
// long-lived secrets (wallet seed): the boot seeding may be hours old.
mw_rng_status_t mw_random_reseed(void);

// The SAR ADC is the TRNG's noise source (bootloader_random_enable). Using the
// ADC driver (analogRead) while it is enabled is not allowed and switches the
// entropy off. Bracket every ADC read with these: begin takes the RNG lock and
// disables the source, end re-enables it and releases the lock, so no DRBG
// reseed can run on a disabled source. No-ops on the host.
void mw_random_adc_begin(void);
void mw_random_adc_end(void);

// 0.3.78: call with 1 before the Bluetooth controller starts and with 0 after
// it is gone. Espressif forbids bootloader_random_enable() together with
// Wi-Fi/BT (both drive the SAR ADC); with the radio on, the radio itself is the
// TRNG's noise source. While it is on, the ADC bracket above only takes the lock.
void mw_random_radio(int on);

// Hedged nonce (TZ 8.2): k = hash_to_scalar(TRNG(32) || deterministic_context).
// Never produces a nonce that is weaker than either source alone.
void mw_random_hedged_scalar(void* scalar_out,
                             const uint8_t* context, size_t context_len);

// Host-test only: replace the entropy source with a deterministic stream so
// signatures become reproducible. No-op on the device build.
void mw_random_set_test_source(const uint8_t* stream, size_t len);

#ifdef __cplusplus
}
#endif
#endif
