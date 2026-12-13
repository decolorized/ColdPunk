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
