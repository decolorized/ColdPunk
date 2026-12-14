// e2e shim: the C device endpoint (cpb1_link.c) for the Python PC client.
#include "transfer/cpb1.h"
#include "transfer/link.h"
#include <string.h>
#include <stdio.h>
static size_t s_get = 0;
static int s_logs = 0;
static size_t h(const uint8_t* msg, size_t len, uint8_t* out, size_t cap) {
    mw_link_msg_t m; size_t n = 0;
    if (mw_link_msg_parse(msg, len, &m) != MW_OK) { mw_link_msg_build(0xFF, 7, NULL, 0, out, cap, &n); return n; }
    if (m.cmd == 0x01) mw_link_msg_build(0x81, m.arg, m.payload, m.len, out, cap, &n);
    else if (m.cmd == 0x03) { s_logs = 1; mw_link_msg_build(0x83, 2, NULL, 0, out, cap, &n); }
    else if (m.cmd == 0x04) {
        uint8_t* p = mw_link_msg_begin(0x84, m.arg, (uint32_t)s_get, out, cap);
        for (size_t i = 0; i < s_get; ++i) p[i] = (uint8_t)(i * 31);
        n = mw_link_msg_finish(out, (uint32_t)s_get);
    } else mw_link_msg_build(0xFF, 1, NULL, 0, out, cap, &n);
    return n;
}
static bool lp(uint8_t* lvl, char* line, size_t cap) {
    if (!s_logs) return false;
    s_logs = 0; *lvl = 0; snprintf(line, cap, "[put] stored"); return true;
}
static cpb1_dev_t* d;
int  shim_open(const char* name, const char* id, unsigned mtu, unsigned get_len) {
    cpb1_port_t p; memset(&p, 0, sizeof p); p.handle = h; p.log_pop = lp;
    if (d) cpb1_dev_destroy(d);
    d = cpb1_dev_create(&p, CPB1_RX_WINDOW);
    s_get = get_len;
    if (!cpb1_dev_set_identity(d, name, id)) return -1;
    cpb1_dev_connect(d, (uint16_t)mtu, 1000); cpb1_dev_subscribe(d, true); return 0;
}
void shim_frame(const uint8_t* f, size_t n) { cpb1_dev_on_frame(d, f, n, 2000); }
size_t shim_next(uint8_t* out, size_t cap) { return cpb1_dev_next_frame(d, out, cap); }
// The code on the device screen (what the user reads and types on the PC).
int  shim_code(char* out) { cpb1_status_t st; cpb1_dev_status(d, &st); memcpy(out, st.code, 8); return st.state; }
int  shim_end_reason(void) { cpb1_status_t st; cpb1_dev_status(d, &st); return st.end_reason; }
int  shim_confirmed(void) { cpb1_status_t st; cpb1_dev_status(d, &st); return st.confirmed; }
int  shim_state(void) { cpb1_status_t st; cpb1_dev_status(d, &st); return st.state; }
int  shim_drop(void) { return cpb1_dev_drop_wanted(d); }
void shim_tick(unsigned ms) { cpb1_dev_tick(d, ms); }

// ---- pairing (0.3.41): the device's table survives shim_open (like the store)
#include "crypto/pair.h"
static mw_pair_table_t s_pt;
static void det_rnd(void* out, size_t n) { for (size_t i = 0; i < n; ++i) ((unsigned char*)out)[i] = (unsigned char)(0x41 + i); }
void shim_pairs_on(void) { cpb1_dev_set_pairs(d, &s_pt); }
void shim_pairs_clear(void) { memset(&s_pt, 0, sizeof s_pt); if (d) cpb1_dev_set_pairs(d, &s_pt); }
// The offer on the screen: 1 + pub / name, else 0.
int  shim_offer(uint8_t pub[32], char name[40]) {
    cpb1_status_t st; cpb1_dev_status(d, &st);
    if (!st.pair_offer) return 0;
    memcpy(pub, st.pair_offer_pub, 32); memcpy(name, st.pair_offer_name, sizeof st.pair_offer_name); return 1;
}
// The user ticks "Запомнить этот ПК".
int  shim_accept(void) {
    cpb1_status_t st; cpb1_dev_status(d, &st);
    if (!st.pair_offer) return -1;
    if (!s_pt.have_key) mw_pair_new_dev_key(&s_pt, det_rnd);
    if (!mw_pair_add(&s_pt, st.pair_offer_pub, (const uint8_t*)st.pair_offer_name, strlen(st.pair_offer_name))) return -2;
    cpb1_dev_set_pairs(d, &s_pt);
    return cpb1_dev_pair_accept(d, s_pt.dev_pub) ? 0 : -3;
}
int  shim_paired(char name[40]) { cpb1_status_t st; cpb1_dev_status(d, &st); memcpy(name, st.pair_name, sizeof st.pair_name); return st.paired; }
void shim_dev_pub(uint8_t out[32]) { memcpy(out, s_pt.dev_pub, 32); }
