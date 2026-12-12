#include "transfer/cpa1.h"
#include <stdlib.h>
#include <string.h>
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
size_t dev_max(void) { return cpa1_dev_max_burst(); }
void dev_answer(int m) { cpa1_dev_user_answer(D, m); }
void dev_tick(uint32_t now) { cpa1_dev_tick(D, now); }
void dev_status(cpa1_status_t* s) { cpa1_dev_status(D, s); }
size_t status_size(void) { return sizeof(cpa1_status_t); }
