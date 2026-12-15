#include "transfer/cpa1.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>
typedef size_t (*handle_fn)(const uint8_t*, size_t, uint8_t*, size_t);
static handle_fn H; static int BUSY;
static size_t h(const uint8_t* m, size_t n, uint8_t* o, size_t c) { return H ? H(m, n, o, c) : 0; }
static bool busy(void) { return BUSY; }
static cpa1_dev_t* D; static void* W; static uint8_t BD[64][215];
int dev_create(handle_fn f, unsigned pct) { H = f; cpa1_dev_port_t p = {0}; p.handle = h; p.busy = busy;
  D = cpa1_dev_create(&p, pct); if (!W) W = malloc(cpa1_rx_work_size()); return D != NULL; }
void dev_set_busy(int b) { BUSY = b; }
// returns 1 = must reply, 0 = no, -1 = no burst found
int dev_process(const int16_t* x, size_t n, uint32_t now, float* snr, int* hdr_ok, int* nok, int* nbad) {
  size_t pos, next;
  if (!cpa1_find_burst(x, n, 0, 0.25f, &pos, &next)) return -1;
  cpa1_rx_t r; r.blk_data = BD;
  cpa1_receive(x, n, pos, cpa1_dev_rx_masks(D), W, &r);
  *snr = r.snr_da; *hdr_ok = r.ok; *nok = r.nblocks_ok; *nbad = r.blocks_bad;
  return cpa1_dev_on_burst(D, &r, now) ? 1 : 0;
}
size_t dev_build(int16_t* out, size_t cap) { return cpa1_dev_build(D, out, cap); }
// v6.0: a CALL -> the ANSWER samples (0 = no answer), as audio_es8311.cpp does
size_t dev_call(const int16_t* x, size_t n, uint32_t now, int16_t* out, size_t cap) {
  size_t pos, next; cpa1_r_t r; uint8_t f[CPA1_R_LEN]; float lv;
  if (!cpa1_find_burst(x, n, 0, 0.25f, &pos, &next)) return 0;
  if (!cpa1_r_receive(x, n, pos, &r)) return 0;
  if (!cpa1_dev_on_call(D, &r, now, f, &lv)) return 0;
  return cpa1_r_burst(f, powf(10.0f, lv / 20.0f), out, cap);
}
size_t dev_max(void) { return cpa1_dev_max_burst(); }
void dev_tick(uint32_t now) { cpa1_dev_tick(D, now); }
void dev_status(cpa1_status_t* s) { cpa1_dev_status(D, s); }
size_t status_size(void) { return sizeof(cpa1_status_t); }
// ---- pairing (0.3.41): the device's table survives dev_create (like the sealed store)
#include "crypto/pair.h"
static mw_pair_table_t PT;
static void det_rnd(void* out, size_t n) { for (size_t i = 0; i < n; ++i) ((unsigned char*)out)[i] = (unsigned char)(0x41 + i); }
void dev_pairs_on(void) { cpa1_dev_set_pairs(D, &PT); }
void dev_pairs_clear(void) { memset(&PT, 0, sizeof PT); if (D) cpa1_dev_set_pairs(D, &PT); }
int  dev_accept(void) {                       // the user ticks "Запомнить этот ПК"
  cpa1_status_t st; cpa1_dev_status(D, &st);
  if (!st.pair_offer || st.pair_sent) return -1;
  if (!PT.have_key) mw_pair_new_dev_key(&PT, det_rnd);
  if (!mw_pair_add(&PT, st.pair_offer_pub, (const uint8_t*)st.pair_offer_name, strlen(st.pair_offer_name))) return -2;
  cpa1_dev_set_pairs(D, &PT);
  return cpa1_dev_pair_accept(D, PT.dev_pub) ? 0 : -3;
}
void dev_pub(uint8_t out[32]) { memcpy(out, PT.dev_pub, 32); }
