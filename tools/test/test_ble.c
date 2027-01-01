// Bluetooth LE link CPB1 (0.3.40, tools/docs/ble_link.md v2.0): the device
// endpoint of src/transfer/cpb1_link.c against the vectors of appendix B
// (handshake v2, device-checked code, tools/ble_link/vectors2.py) and a small
// PC model written here (frames, credits, records, session), with MTU 23 and
// 247, large records both ways, progress, and the checks that must end the
// session (wrong code, version, flags, seq, credit, counter, tag, SEALED
// before CONFIRMED, second HELLO, low-order share, timeouts).
#include "test_framework.h"
#include "crypto/x25519.h"
#include "crypto/pake.h"
#include "crypto/aead_chacha.h"
#include "crypto/hash.h"
#include "transfer/cpb1.h"
#include "crypto/pair.h"
#include "transfer/link.h"

#include <string.h>
#include <stdlib.h>

static void hx(const char* h, uint8_t* out, size_t n) { (void)mw_test_hex(h, out, n); }
static void put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }

// ------------------------------------------------------------ device port
static uint8_t s_rand[52];          // code (4) | y_dev (32) | nonce_dev (16)
static size_t  s_rand_pos;
static void fixed_random(void* out, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t*)out)[i] = s_rand[(s_rand_pos++) % sizeof s_rand];
}

static size_t s_big_get = 0;      // size of the FILE reply to GET
static size_t s_last_put = 0;
static bool s_real;              // the real protocol 3 dispatcher
static size_t stub_handle(const uint8_t* msg, size_t len, uint8_t* out, size_t cap) {
    if (s_real) return mw_link_handle_ble(msg, len, out, cap);
    mw_link_msg_t m;
    size_t n = 0;
    if (mw_link_msg_parse(msg, len, &m) != MW_OK) {
        mw_link_msg_build(MW_LINK_RSP_ERROR, 7, NULL, 0, out, cap, &n);
        return n;
    }
    if (m.cmd == MW_LINK_CMD_PING) {
        mw_link_msg_build(MW_LINK_RSP_PONG, m.arg, m.payload, m.len, out, cap, &n);
    } else if (m.cmd == MW_LINK_CMD_PUT) {
        s_last_put = m.len;
        mw_link_msg_build(MW_LINK_RSP_ACK, m.arg, NULL, 0, out, cap, &n);
    } else if (m.cmd == MW_LINK_CMD_GET) {
        uint8_t* p = mw_link_msg_begin(MW_LINK_RSP_FILE, m.arg, (uint32_t)s_big_get, out, cap);
        if (!p) return 0;
        for (size_t i = 0; i < s_big_get; ++i) p[i] = (uint8_t)(i * 7);
        n = mw_link_msg_finish(out, (uint32_t)s_big_get);
    } else {
        mw_link_msg_build(MW_LINK_RSP_ERROR, 1, NULL, 0, out, cap, &n);
    }
    return n;
}

static int s_logs_left = 0;
static bool stub_log(uint8_t* level, char* line, size_t cap) {
    if (s_logs_left <= 0) return false;
    --s_logs_left;
    *level = (s_logs_left & 1) ? 2 : 0;        // every other one is info: not sent
    snprintf(line, cap, "[test] line %d", s_logs_left);
    return true;
}

static cpb1_dev_t* new_dev(void) {
    cpb1_port_t port;
    memset(&port, 0, sizeof port);
    port.handle = stub_handle;
    port.log_pop = stub_log;
    port.random = fixed_random;
    s_rand_pos = 0;
    s_rand[0] = 0x10; s_rand[1] = 0x32; s_rand[2] = 0x54; s_rand[3] = 0x06;   // code 181136
    for (int i = 0; i < 32; ++i) s_rand[4 + i] = (uint8_t)(0x21 + i);
    for (int i = 0; i < 16; ++i) s_rand[36 + i] = (uint8_t)(0xB0 + i);
    cpb1_dev_t* d = cpb1_dev_create(&port, CPB1_RX_WINDOW);
    CHECK(d != NULL);
    CHECK(cpb1_dev_set_identity(d, "ColdPunk 1A2B-3C4D", "1A2B-3C4D"));
    return d;
}

// ------------------------------------------------------------ PC model
typedef struct {
    cpb1_dev_t* d;
    uint16_t mtu;
    uint32_t now;
    uint16_t tx_seq, rx_seq;
    uint32_t sent, peer_limit;           // device's credit to us
    uint32_t got, consumed;              // our window to the device: huge
    uint8_t  stream[CPB1_MAX_BODY * 2u];             // device -> PC stream
    size_t   slen, spos;                 // parsed up to spos
    bool     closed_frame; uint8_t close_reason;
    bool     transport_err;
    uint8_t  k_pd[32], k_dp[32], tag_pc[16];
    uint64_t ctr_tx, ctr_rx;
    uint32_t link;
    size_t   frames_in;
} pc_t;

static void pc_init(pc_t* p, cpb1_dev_t* d, uint16_t mtu) {
    memset(p, 0, sizeof *p);
    p->d = d;
    p->mtu = mtu;
    p->now = 1000;
    p->peer_limit = CPB1_W0;
    p->link = 0x11223344;
    cpb1_dev_connect(d, mtu, p->now);
    cpb1_dev_subscribe(d, true);
}

// Pulls every frame the device has now; checks the device's DATA against our credit.
static void pc_pull(pc_t* p) {
    uint8_t f[260];
    size_t n;
    while ((n = cpb1_dev_next_frame(p->d, f, sizeof f)) > 0) {
        p->frames_in++;
        if (n > (size_t)p->mtu - 3) { p->transport_err = true; return; }
        if (f[0] == CPB1_F_CREDIT) {
            const uint32_t c = get32(f + 1), w = get32(f + 5);
            if (w < CPB1_W0 || c + w < p->peer_limit) p->transport_err = true;
            p->peer_limit = c + w;
        } else if (f[0] == CPB1_F_DATA) {
            if ((uint16_t)(f[1] | f[2] << 8) != p->rx_seq) p->transport_err = true;
            p->rx_seq++;
            if (p->slen + n - 3 > sizeof p->stream) { p->transport_err = true; return; }
            memcpy(p->stream + p->slen, f + 3, n - 3);
            p->slen += n - 3;
            p->got += (uint32_t)(n - 3);
            if (p->got > 0xFFFFFFFFu) p->transport_err = true;
        } else if (f[0] == CPB1_F_CLOSE) {
            p->closed_frame = true;
            p->close_reason = f[1];
        }
    }
}

// Grants the device a window of 300 064 (§6.3), sent as one CREDIT frame.
static void pc_credit(pc_t* p) {
    uint8_t f[9];
    f[0] = CPB1_F_CREDIT;
    put32(f + 1, p->got);
    put32(f + 5, 300064);
    cpb1_dev_on_frame(p->d, f, 9, p->now);
}

// Sends stream bytes as DATA frames, respecting the device's credit; pulls
// the device's frames in between (so its CREDIT comes back).
static bool pc_send(pc_t* p, const uint8_t* b, size_t n) {
    const size_t room = (size_t)p->mtu - 3 - 3;
    size_t off = 0;
    int stall = 0;
    while (off < n) {
        pc_pull(p);
        if (p->transport_err) return false;
        const uint32_t allowed = p->peer_limit - p->sent;
        if (allowed == 0) {
            if (++stall > 3) return false;            // no credit came back: hung
            continue;
        }
        stall = 0;
        size_t k = n - off;
        if (k > room) k = room;
        if (k > allowed) k = allowed;
        uint8_t f[260];
        f[0] = CPB1_F_DATA;
        f[1] = (uint8_t)p->tx_seq; f[2] = (uint8_t)(p->tx_seq >> 8);
        memcpy(f + 3, b + off, k);
        cpb1_dev_on_frame(p->d, f, 3 + k, p->now);
        p->tx_seq++;
        p->sent += (uint32_t)k;
        off += k;
    }
    pc_pull(p);
    return true;
}

static bool pc_send_record(pc_t* p, uint8_t type, const uint8_t* body, size_t n) {
    uint8_t* r = (uint8_t*)malloc(5 + n);
    r[0] = type;
    put32(r + 1, (uint32_t)n);
    memcpy(r + 5, body, n);
    const bool ok = pc_send(p, r, 5 + n);
    free(r);
    return ok;
}

// Next whole record from the device (type, body copied), false if none.
static bool pc_record(pc_t* p, uint8_t* type, uint8_t* body, size_t cap, size_t* n) {
    pc_pull(p);
    if (p->slen - p->spos < 5) return false;
    const uint32_t len = get32(p->stream + p->spos + 1);
    if (p->slen - p->spos < 5 + (size_t)len || len > cap) return false;
    *type = p->stream[p->spos];
    memcpy(body, p->stream + p->spos + 5, len);
    *n = len;
    p->spos += 5 + len;
    return true;
}

static void nonce_aad(uint32_t link, uint64_t ctr, uint8_t nonce[12], uint8_t aad[17]) {
    memset(nonce, 0, 4);
    put64(nonce + 4, ctr);
    memcpy(aad, "CPB1", 4);
    put32(aad + 4, link);
    aad[8] = 0x10;
    put64(aad + 9, ctr);
}

static bool pc_send_sealed(pc_t* p, const uint8_t* inner, size_t n) {
    uint8_t* b = (uint8_t*)malloc(8 + n + 16);
    uint8_t nonce[12], aad[17];
    put64(b, p->ctr_tx);
    nonce_aad(p->link, p->ctr_tx, nonce, aad);
    mw_aead_chacha_seal(p->k_pd, nonce, aad, sizeof aad, inner, n, b + 8);
    p->ctr_tx++;
    const bool ok = pc_send_record(p, 0x10, b, 8 + n + 16);
    free(b);
    return ok;
}

static bool pc_open(pc_t* p, uint8_t* body, size_t n, uint8_t* inner, size_t* ilen) {
    if (n < 8 + 16 + 1) return false;
    uint64_t ctr = 0;
    for (int i = 7; i >= 0; --i) ctr = (ctr << 8) | body[i];
    if (ctr != p->ctr_rx) return false;
    uint8_t nonce[12], aad[17];
    nonce_aad(p->link, ctr, nonce, aad);
    if (mw_aead_chacha_open(p->k_dp, nonce, aad, sizeof aad, body + 8, n - 8, inner) != 0) return false;
    p->ctr_rx++;
    *ilen = n - 8 - 16;
    return true;
}

// The PC's side of appendix B: y_pc = 01..20, nonce_pc = a0..af.
static const char* N_PC = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
static const char* DEV_NAME = "ColdPunk 1A2B-3C4D";

// HELLO v2 with the code the user typed; reads HELLO_R and checks tag_dev.
// Returns 1 when the device proved the same code, 0 when tag_dev is wrong
// (wrong code: the PC would send ABORT 9), -1 on a protocol error.
static int pc_hello(pc_t* p, const char* prog, const char* code, const char* name) {
    uint8_t y[32], hello[100], g[32], isk[32];
    for (int i = 0; i < 32; ++i) y[i] = (uint8_t)(1 + i);
    const size_t m = strlen(prog);
    hello[0] = 2; hello[1] = 0;
    put32(hello + 2, p->link);
    hx(N_PC, hello + 6, 16);
    char ci[40];
    snprintf(ci, sizeof ci, "cpb2 %s", name);
    mw_pake_generator(g, code, ci, hello + 2, 20);
    if (!mw_pake_share(hello + 22, y, g)) return -1;
    hello[54] = (uint8_t)m;
    memcpy(hello + 55, prog, m);
    pc_pull(p);
    if (!pc_send_record(p, 0x01, hello, 55 + m)) return -1;
    uint8_t t, b[200];
    size_t n;
    if (!pc_record(p, &t, b, sizeof b, &n) || t != 0x02 || n < 68 || b[0] != 2) return -1;
    if (!mw_pake_isk(isk, y, b + 2, hello + 22, b + 2, hello + 2, 20)) return -1;
    uint8_t th[32], prk[32], l4[4], tag[16];
    mw_sha256_ctx h;
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"ColdPunk-ble-v2", 15);
    put32(l4, (uint32_t)(55 + m)); mw_sha256_update(&h, l4, 4); mw_sha256_update(&h, hello, 55 + m);
    put32(l4, (uint32_t)(n - 16)); mw_sha256_update(&h, l4, 4);
    mw_sha256_update(&h, b, 50); mw_sha256_update(&h, b + 66, n - 66);
    mw_sha256_final(&h, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    mw_hkdf_expand(p->k_pd, 32, prk, (const uint8_t*)"cpb2 key pc->dev", 16);
    mw_hkdf_expand(p->k_dp, 32, prk, (const uint8_t*)"cpb2 key dev->pc", 16);
    mw_hkdf_expand(tag, 16, prk, (const uint8_t*)"cpb2 confirm dev", 16);
    mw_hkdf_expand(p->tag_pc, 16, prk, (const uint8_t*)"cpb2 confirm pc", 15);
    return memcmp(tag, b + 50, 16) == 0 ? 1 : 0;
}

// HELLO with the code on the device's screen; true when the device waits for CONFIRM.
static bool pc_handshake(pc_t* p, const char* prog) {
    cpb1_status_t st;
    cpb1_dev_status(p->d, &st);
    if (st.state != CPB1_S_CONNECTED || strlen(st.code) != 6) return false;
    char code[8];
    memcpy(code, st.code, sizeof code);
    if (pc_hello(p, prog, code, DEV_NAME) != 1) return false;
    cpb1_dev_status(p->d, &st);
    return st.state == CPB1_S_HELLO;
}

// CONFIRM (tag_pc) -> the device's SEALED{CONFIRMED}.
static bool pc_confirm(pc_t* p) {
    if (!pc_send_record(p, 0x03, p->tag_pc, 16)) return false;
    uint8_t t, b[200], in[200];
    size_t n, il;
    if (!pc_record(p, &t, b, sizeof b, &n) || t != 0x10) return false;
    if (!pc_open(p, b, n, in, &il)) return false;
    return il >= 2 && in[0] == 0x01;
}

// ------------------------------------------------------------ tests
MW_TEST(test_ble_helpers) {
    uint8_t out[64], want[64];
    size_t n = cpb1_info_value("ColdPunk 1A2B-3C4D", false, out, sizeof out);
    size_t w = mw_test_hex("435042310202030010f70012436f6c6450756e6b20314132422d33433444", want, sizeof want);
    CHECK_EQ_INT(n, w);
    CHECK_EQ_MEM(out, want, w);
    n = cpb1_adv_data("ColdPunk 1A2B-3C4D", out);
    w = mw_test_hex("0201061309436f6c6450756e6b20314132422d33433444", want, sizeof want);
    CHECK_EQ_INT(n, w);
    CHECK_EQ_MEM(out, want, w);
    n = cpb1_adv_data("ColdPunk 7F3A", out);
    w = mw_test_hex("0201060e09436f6c6450756e6b2037463341", want, sizeof want);
    CHECK_EQ_INT(n, w);
    CHECK_EQ_MEM(out, want, w);
    n = cpb1_scan_rsp(out);
    w = mw_test_hex("1107d8ed50256681da8b074a4bf79cb944ac", want, sizeof want);
    CHECK_EQ_INT(n, w);
    CHECK_EQ_MEM(out, want, w);
    CHECK(cpb1_name_valid("ColdPunk 1A2B-3C4D"));
    CHECK(cpb1_name_valid("ColdPunk 7F3A"));
    CHECK(cpb1_name_valid("ColdPunk ?7F3A"));
    CHECK(!cpb1_name_valid("ColdPunk 7f3a"));
    CHECK(!cpb1_name_valid("ColdPunk 1A2B3C4D"));
    CHECK(!cpb1_name_valid("ColdPunk ?7F3A-0000"));
    char shown[80];
    CHECK(cpb1_prog_name_check((const uint8_t*)"mwpc 1.2", 8, shown, sizeof shown));
    CHECK_EQ_STR(shown, "mwpc 1.2");
    const char* ru = "\xd0\x9f\xd0\x9a \xe2\x82\xac";         // "ПК €"
    CHECK(cpb1_prog_name_check((const uint8_t*)ru, strlen(ru), shown, sizeof shown));
    CHECK_EQ_STR(shown, "\xd0\x9f\xd0\x9a ?");
    CHECK(!cpb1_prog_name_check((const uint8_t*)"a\nb", 3, NULL, 0));
    CHECK(!cpb1_prog_name_check((const uint8_t*)"\xc0\xaf", 2, NULL, 0));          // overlong
    CHECK(!cpb1_prog_name_check((const uint8_t*)"\xed\xa0\x80", 3, NULL, 0));      // surrogate
    CHECK(!cpb1_prog_name_check((const uint8_t*)"x\xe2\x80\xae", 4, NULL, 0));     // U+202E
    CHECK(!cpb1_prog_name_check((const uint8_t*)"\xef\xbb\xbf", 3, NULL, 0));      // BOM
    CHECK(!cpb1_prog_name_check((const uint8_t*)"\xd0", 1, NULL, 0));              // cut
}

// Appendix B over MTU 23: code, HELLO_R, CONFIRMED, the sealed PING and the
// device's CLOSE are byte for byte the vectors of vectors2.py.
MW_TEST(test_ble_vectors_mtu23) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, 23);
    cpb1_status_t st;
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_CONNECTED);
    CHECK_EQ_STR(st.code, "181136");
    // The device's first frame is its CREDIT (window 32 KiB).
    uint8_t f[64];
    size_t n = cpb1_dev_next_frame(d, f, sizeof f);
    CHECK_EQ_INT(n, 9);
    CHECK_EQ_INT(f[0], CPB1_F_CREDIT);
    CHECK_EQ_INT(get32(f + 5), CPB1_RX_WINDOW);
    p.peer_limit = get32(f + 1) + get32(f + 5);
    pc_credit(&p);

    // HELLO in the four frames of B.3.
    uint8_t want[200];
    const char* fr[4] = { "010000013c000000020044332211a0a1a2a3a4a5", "010100a6a7a8a9aaabacadaeaf6ba1d878bbc76c",
                          "010200af744aece93b7f2243c74f55f9571a5675", "0103006a48bd2f69b5a736056d77706331" };
    for (int i = 0; i < 4; ++i) {
        uint8_t b[32];
        const size_t k = mw_test_hex(fr[i], b, sizeof b);
        cpb1_dev_on_frame(d, b, k, p.now);
    }
    p.tx_seq = 4; p.sent = 65;
    uint8_t t, b[400], in[400];
    size_t bn, il;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK_EQ_INT(t, 0x02);
    uint8_t rec[200];
    rec[0] = t; put32(rec + 1, (uint32_t)bn); memcpy(rec + 5, b, bn);
    size_t w = mw_test_hex("02560000000200a593700d115bfdf436b0560543aeccde1a8bb5a3ecf30237c68f41df3e519043"
                           "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf9bedfa68f4613b30f08e40daef0ced10"
                           "0312436f6c6450756e6b20314132422d33433444", want, sizeof want);
    CHECK_EQ_INT(5 + bn, w);
    CHECK_EQ_MEM(rec, want, w);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_HELLO);
    CHECK_EQ_STR(st.peer_name, "mwpc1");
    CHECK(!st.confirmed);
    // CONFIRM -> CONFIRMED
    w = mw_test_hex("03100000003de7479e62a5cf43fcbe88f9358ebb5e", want, sizeof want);
    CHECK(pc_send(&p, want, w));
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    rec[0] = t; put32(rec + 1, (uint32_t)bn); memcpy(rec + 5, b, bn);
    w = mw_test_hex("102400000000000000000000008b2bceacfb44d5cc3b605d10efcc5b603bcf0d7284a82700b2cee51c", want, sizeof want);
    CHECK_EQ_INT(5 + bn, w);
    CHECK_EQ_MEM(rec, want, w);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_READY);
    CHECK(st.confirmed);
    CHECK_EQ_STR(st.code, "");
    // SEALED{LINK: PING} -> SEALED{LINK: PONG}, ctr 1 from the device.
    w = mw_test_hex("103300000000000000000000007b363329d6e408aeb506a1eb900778e550d605e04c1a5fc2e0ab8c5d"
                    "a23ff56da3c7a399b34e5224a97a48", want, sizeof want);
    CHECK(pc_send(&p, want, w));
    hx("21aa7f2f99e6331adde8301e4cd2eacd99a995d0c30549726054dbc9c6ab8590", p.k_pd, 32);
    hx("18d0bf5622aee8f349a68b7052a27d23b0c3108f32637f080f182167349bb765", p.k_dp, 32);
    p.ctr_rx = 1;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK_EQ_INT(in[0], 0x02);
    mw_link_msg_t m;
    CHECK(mw_link_msg_parse(in + 1, il - 1, &m) == MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_PONG);
    CHECK_EQ_INT(m.arg, 0x2A);
    CHECK_EQ_INT(m.len, 2);
    // "Отключить": SEALED{CLOSE(4)} ctr 2 now; check the shape.
    cpb1_dev_close(d, CPB1_E_SCREEN);
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK_EQ_INT(il, 2);
    CHECK_EQ_INT(in[0], 0x03);
    CHECK_EQ_INT(in[1], 4);
    CHECK(cpb1_dev_drop_wanted(d));
    CHECK(!p.transport_err);
    cpb1_dev_disconnect(d);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_IDLE);
    CHECK(st.confirmed);
    cpb1_dev_destroy(d);
}

// The device's CLOSE right after CONFIRMED is the vector CLOSE_dev_ctr1, and
// the PC model (C PAKE) derives the same keys as vectors2.py.
MW_TEST(test_ble_close_vector) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    uint8_t want[64];
    hx("3de7479e62a5cf43fcbe88f9358ebb5e", want, 16);
    CHECK_EQ_MEM(p.tag_pc, want, 16);
    CHECK(pc_confirm(&p));
    cpb1_dev_close(d, CPB1_E_SCREEN);
    pc_pull(&p);
    const size_t w = mw_test_hex("101a0000000100000000000000baaed035e58b1c29b102beccab444005a396", want, sizeof want);
    CHECK(p.slen - p.spos == w);
    CHECK_EQ_MEM(p.stream + p.spos, want, w);
    cpb1_dev_destroy(d);
}

// A new code for every connection; the code never leaves the device.
MW_TEST(test_ble_code_per_connection) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, 247);
    cpb1_status_t st;
    cpb1_dev_status(d, &st);
    char first[8];
    memcpy(first, st.code, sizeof first);
    cpb1_dev_disconnect(d);
    cpb1_dev_status(d, &st);
    CHECK_EQ_STR(st.code, "");
    pc_init(&p, d, 247);                        // next 4 random bytes: another code
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(strlen(st.code), 6);
    CHECK(strcmp(st.code, first) != 0);
    // nothing the device sends before CONFIRM carries the code: only CREDIT + HELLO_R
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    cpb1_dev_destroy(d);
}

// PUT of 100 000 bytes and MAX_BODY-sized records need credit per frame
// (§6.3); a GET answer of 250 KB goes back with "X of Y" progress.
static void big_exchange(uint16_t mtu, size_t put_len) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, mtu);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "Signer 0.9"));
    CHECK(pc_confirm(&p));

    const size_t msg_len = MW_LINK_OVERHEAD + put_len;
    uint8_t* inner = (uint8_t*)malloc(1 + msg_len);
    uint8_t* file = (uint8_t*)malloc(put_len);
    for (size_t i = 0; i < put_len; ++i) file[i] = (uint8_t)(i * 13);
    inner[0] = 0x02;
    size_t mn = 0;
    CHECK(mw_link_msg_build(MW_LINK_CMD_PUT, 2, file, (uint32_t)put_len, inner + 1, msg_len, &mn) == MW_OK);
    s_last_put = 0;
    CHECK(pc_send_sealed(&p, inner, 1 + mn));          // hangs (returns false) without per-frame credit
    CHECK_EQ_INT(s_last_put, put_len);
    uint8_t t;
    static uint8_t b[CPB1_MAX_BODY], in[CPB1_MAX_BODY];
    size_t bn, il;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    mw_link_msg_t m;
    CHECK(mw_link_msg_parse(in + 1, il - 1, &m) == MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_ACK);
    cpb1_status_t st;
    cpb1_dev_status(d, &st);
    CHECK(st.rx_prog);
    CHECK_EQ_INT(st.rx_total, put_len);
    CHECK_EQ_INT(st.rx_done, put_len);

    // GET of a 250 000-byte file: progress follows our CREDIT.
    s_big_get = 250000;
    uint8_t get[1 + 64];
    get[0] = 0x02;
    CHECK(mw_link_msg_build(MW_LINK_CMD_GET, 3, NULL, 0, get + 1, 64, &mn) == MW_OK);
    p.peer_limit = p.peer_limit;                        // unchanged
    // Give the device only 64 KiB first to see partial progress.
    {
        uint8_t f[9];
        f[0] = CPB1_F_CREDIT;
        put32(f + 1, p.got);
        put32(f + 5, 300064);
        cpb1_dev_on_frame(d, f, 9, p.now);
    }
    CHECK(pc_send_sealed(&p, get, 1 + mn));
    cpb1_dev_status(d, &st);
    CHECK(st.tx_prog);
    CHECK_EQ_INT(st.tx_total, 250000);
    pc_pull(&p);
    {
        uint8_t f[9];
        f[0] = CPB1_F_CREDIT;
        put32(f + 1, p.got);
        put32(f + 5, 300064);
        cpb1_dev_on_frame(d, f, 9, p.now);
    }
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.tx_done, 250000);
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK(mw_link_msg_parse(in + 1, il - 1, &m) == MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_FILE);
    CHECK_EQ_INT(m.len, 250000);
    CHECK(m.payload[249999] == (uint8_t)(249999 * 7));
    CHECK(!p.transport_err);
    free(inner);
    free(file);
    cpb1_dev_destroy(d);
}

MW_TEST(test_ble_big_mtu23)  { big_exchange(23, 100000); }
MW_TEST(test_ble_big_mtu247) { big_exchange(247, 262144); }

// 0.3.89: 512 KB each way; the record buffers grow for it and shrink back.
MW_TEST(test_ble_big_512k)   { big_exchange(247, 524288); }

MW_TEST(test_ble_get_512k) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    static uint8_t b[CPB1_MAX_BODY], in[CPB1_MAX_BODY], file[524288];
    for (size_t i = 0; i < sizeof file; ++i) file[i] = (uint8_t)(i * 7 + (i >> 9));
    CHECK_EQ_INT(mw_link_init(), MW_OK);
    mw_link_set_state(MW_LINK_STATE_WALLET, 0x1F);
    CHECK_EQ_INT(mw_link_outbox_put(MW_FILE_KIND_KEYIMAGES, file, sizeof file), MW_OK);
    s_real = true;
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "Signer 0.9"));
    CHECK(pc_confirm(&p));
    for (int k = 0; k < 2; ++k) {
        uint8_t get[1 + 64], f[9], t;
        size_t mn = 0, bn = 0, il = 0;
        mw_link_msg_t m;
        get[0] = 0x02;
        CHECK(mw_link_msg_build(MW_LINK_CMD_GET, 1, NULL, 0, get + 1, 64, &mn) == MW_OK);
        f[0] = CPB1_F_CREDIT;
        put32(f + 1, p.got);
        put32(f + 5, CPB1_MAX_BODY + 64);
        cpb1_dev_on_frame(d, f, 9, p.now);
        CHECK(pc_send_sealed(&p, get, 1 + mn));
        CHECK(pc_record(&p, &t, b, sizeof b, &bn));
        CHECK(pc_open(&p, b, bn, in, &il));
        CHECK(mw_link_msg_parse(in + 1, il - 1, &m) == MW_OK);
        CHECK_EQ_INT(m.cmd, MW_LINK_RSP_FILE);
        CHECK_EQ_INT(m.len, sizeof file);
        CHECK_EQ_MEM(m.payload, file, sizeof file);
    }
    s_real = false;
    mw_link_deinit();
    cpb1_dev_destroy(d);
}

MW_TEST(test_ble_logs) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    CHECK(pc_confirm(&p));
    s_logs_left = 6;
    cpb1_dev_tick(d, p.now + 100);
    int logs = 0;
    uint8_t t, b[400], in[400];
    size_t bn, il;
    while (pc_record(&p, &t, b, sizeof b, &bn)) {
        CHECK(pc_open(&p, b, bn, in, &il));
        mw_link_msg_t m;
        CHECK(mw_link_msg_parse(in + 1, il - 1, &m) == MW_OK);
        CHECK_EQ_INT(m.cmd, MW_LINK_EVT_LOG);
        CHECK(m.arg <= 1);
        logs++;
    }
    CHECK_EQ_INT(logs, 3);
    cpb1_dev_destroy(d);
}

static uint8_t last_abort(pc_t* p) {
    uint8_t t, b[400];
    size_t bn;
    uint8_t r = 0;
    while (pc_record(p, &t, b, sizeof b, &bn)) if (t == 0x04 && bn >= 1) r = b[0];
    return r;
}

MW_TEST(test_ble_refusals) {
    cpb1_status_t st;
    static pc_t p;
    // wrong code typed on the PC: tag_dev does not match, and the device
    // refuses the PC's CONFIRM -> ABORT 9, not confirmed, a failed attempt
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        cpb1_dev_status(d, &st);
        char bad[8];
        snprintf(bad, sizeof bad, "%06d", (atoi(st.code) + 1) % 1000000);
        CHECK_EQ_INT(pc_hello(&p, "mwpc1", bad, DEV_NAME), 0);
        CHECK(pc_send_record(&p, 0x03, p.tag_pc, 16));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_CODE);
        cpb1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPB1_S_ENDED);
        CHECK_EQ_INT(st.end_reason, CPB1_E_CODE);
        CHECK(!st.confirmed);
        CHECK(cpb1_dev_drop_wanted(d));
        cpb1_dev_destroy(d);
    }
    // right code, but the PC talks to another name (relay): tags differ
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        cpb1_dev_status(d, &st);
        char code[8];
        memcpy(code, st.code, sizeof code);
        CHECK_EQ_INT(pc_hello(&p, "mwpc1", code, "ColdPunk 9999-9999"), 0);
        CHECK(pc_send_record(&p, 0x03, p.tag_pc, 16));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_CODE);
        cpb1_dev_destroy(d);
    }
    // the PC sends SEALED instead of CONFIRM -> refused from the header
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        uint8_t inner[2] = { 0x03, 4 };
        CHECK(pc_send_sealed(&p, inner, 2));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_status(d, &st);
        CHECK(!st.confirmed);
        cpb1_dev_destroy(d);
    }
    // flags not 0 / 1 (1 = paired, 0.3.41) -> ABORT 3; an old v1 HELLO (39 bytes) -> ABORT 3
    for (int k = 0; k < 2; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        uint8_t hello[60] = { 2, 0 };
        size_t hn = 55;
        if (k == 0) hello[1] = 2; else { hello[0] = 1; hn = 39; }
        put32(hello + 2, 7);
        CHECK(pc_send_record(&p, 0x01, hello, hn));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_VERSION);
        cpb1_dev_destroy(d);
    }
    // program name with a control character -> ABORT 7; link_id 0 -> ABORT 7;
    // a v2 HELLO shorter than 55 -> ABORT 7
    for (int k = 0; k < 3; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        uint8_t hello[58] = { 2, 0 };
        put32(hello + 2, k == 1 ? 0 : 7);
        for (int i = 0; i < 32; ++i) hello[22 + i] = (uint8_t)(9 + i);
        hello[54] = 3; memcpy(hello + 55, k == 0 ? "a\x07" "b" : "abc", 3);
        CHECK(pc_send_record(&p, 0x01, hello, k == 2 ? 40 : 58));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_destroy(d);
    }
    // HELLO longer than 95 (paired, 0.3.41) -> refused from the header, before the body
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        uint8_t hdr[5] = { 0x01 };
        put32(hdr + 1, 96);
        CHECK(pc_send(&p, hdr, 5));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_destroy(d);
    }
    // a 300 KB SEALED before CONFIRMED -> ABORT 7 from the header
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "x"));
        uint8_t hdr[5] = { 0x10 };
        put32(hdr + 1, 300000);
        CHECK(pc_send(&p, hdr, 5));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_destroy(d);
    }
    // second HELLO -> ABORT 7
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        uint8_t hello[55] = { 2, 0 };
        put32(hello + 2, 7);
        CHECK(pc_send_record(&p, 0x01, hello, 55));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_destroy(d);
    }
    // low-order share Y_pc = 0 / 1 / p-1 -> ABORT 6 (no HELLO_R)
    for (int k = 0; k < 3; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        uint8_t hello[60] = { 2, 0 };
        put32(hello + 2, 7);
        if (k == 1) hello[22] = 1;
        if (k == 2) { hello[22] = 0xEC; memset(hello + 23, 0xFF, 30); hello[53] = 0x7F; }
        hello[54] = 1; hello[55] = 'x';
        CHECK(pc_send_record(&p, 0x01, hello, 56));
        uint8_t t, b[200]; size_t bn;
        bool got_r = false;
        uint8_t r = 0;
        while (pc_record(&p, &t, b, sizeof b, &bn)) { if (t == 0x02) got_r = true; if (t == 0x04) r = b[0]; }
        CHECK(!got_r);
        CHECK_EQ_INT(r, CPB1_E_CRYPTO);
        cpb1_dev_destroy(d);
    }
    // wrong seq / data over credit / shrinking credit / unknown frame -> CLOSE(7)
    for (int k = 0; k < 4; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        uint8_t f[300];
        memset(f, 0, sizeof f);
        size_t n = 4;
        f[0] = CPB1_F_DATA;
        if (k == 0) { f[1] = 1; }
        if (k == 1) {
            // after the code: a big record, frames past the granted window
            pc_credit(&p);
            CHECK(pc_handshake(&p, "mwpc1"));
            CHECK(pc_confirm(&p));
            uint8_t hdr[5] = { 0x10 };
            put32(hdr + 1, 200000);
            CHECK(pc_send(&p, hdr, 5));
            uint32_t room = p.peer_limit - p.sent;
            f[0] = CPB1_F_DATA;
            while (room) {
                const uint32_t m = room < 241 ? room : 241;
                f[1] = (uint8_t)p.tx_seq; f[2] = (uint8_t)(p.tx_seq >> 8);
                cpb1_dev_on_frame(d, f, 3 + m, p.now);       // no pull: no new CREDIT
                p.tx_seq++; room -= m;
            }
            p.slen = p.spos;
            f[1] = (uint8_t)p.tx_seq; f[2] = (uint8_t)(p.tx_seq >> 8);
            n = 4;
        }
        if (k == 2) {
            uint8_t c[9] = { CPB1_F_CREDIT };
            put32(c + 5, 300064);
            cpb1_dev_on_frame(d, c, 9, p.now);
            put32(c + 5, 4096);
            memcpy(f, c, 9); n = 9;
        }
        if (k == 3) { f[0] = 0x09; n = 2; }
        cpb1_dev_on_frame(d, f, n, p.now);
        pc_pull(&p);
        CHECK(p.closed_frame);
        CHECK_EQ_INT(p.close_reason, CPB1_E_FORMAT);
        CHECK(cpb1_dev_drop_wanted(d));
        cpb1_dev_destroy(d);
    }
    // bad tag / wrong ctr after CONFIRMED -> dropped without a word
    for (int k = 0; k < 2; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        CHECK(pc_confirm(&p));
        uint8_t inner[30] = { 0x02 };
        if (k == 0) p.k_pd[0] ^= 1; else p.ctr_tx = 5;
        CHECK(pc_send_sealed(&p, inner, sizeof inner));
        cpb1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPB1_S_ENDED);
        CHECK_EQ_INT(st.end_reason, CPB1_E_CRYPTO);
        CHECK(cpb1_dev_drop_wanted(d));
        CHECK(p.slen == p.spos);
        CHECK(!p.closed_frame);
        cpb1_dev_destroy(d);
    }
    // plain ABORT after CONFIRMED is an error, not an end by the PC
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        CHECK(pc_confirm(&p));
        uint8_t r = 2;
        CHECK(pc_send_record(&p, 0x04, &r, 1));
        cpb1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPB1_S_ENDED);
        CHECK(!st.end_by_peer);
        cpb1_dev_destroy(d);
    }
    // the PC's SEALED{CLOSE(4)} ends it as "by peer"
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        CHECK(pc_confirm(&p));
        const uint8_t in[2] = { 0x03, 4 };
        CHECK(pc_send_sealed(&p, in, 2));
        cpb1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPB1_S_ENDED);
        CHECK(st.end_by_peer);
        CHECK_EQ_INT(st.end_reason, 4);
        cpb1_dev_destroy(d);
    }
}

// 0.3.83: the PC cannot pick a reason that spares it a counted try.
MW_TEST(test_ble_wrong_code_counts) {
    static pc_t p;
    cpb1_status_t st;
    for (int how = 0; how < 5; how++) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        cpb1_dev_status(d, &st);
        char code[8];
        snprintf(code, sizeof code, "%s", st.code);
        if (how < 4) code[0] = code[0] == '9' ? '0' : (char)(code[0] + 1);
        (void)pc_hello(&p, "mwpc1", code, DEV_NAME);
        const uint8_t r = CPB1_E_PAIR, cl[2] = { CPB1_F_CLOSE, CPB1_E_PAIR };
        if (how == 0) CHECK(pc_send_record(&p, CPB1_R_ABORT, &r, 1));
        if (how == 1) cpb1_dev_on_frame(d, cl, sizeof cl, 1000);
        if (how == 2) CHECK(pc_send_record(&p, CPB1_R_CONFIRM, p.tag_pc, 16));
        if (how == 4) CHECK(pc_confirm(&p));                    // the right code
        cpb1_dev_status(d, &st);                                // how 3: just gone
        CHECK_EQ_INT(cpb1_try_failed(&st), how != 4);
        cpb1_dev_destroy(d);
    }
}

MW_TEST(test_ble_timeouts) {
    cpb1_status_t st;
    static pc_t p;
    // T_CODE: the code is on screen, no HELLO
    cpb1_dev_t* d = new_dev();
    pc_init(&p, d, 247);
    cpb1_dev_tick(d, p.now + CPB1_T_CODE_MS - 1);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_CONNECTED);
    cpb1_dev_tick(d, p.now + CPB1_T_CODE_MS + 1);
    CHECK_EQ_INT(last_abort(&p), CPB1_E_TIMEOUT);
    cpb1_dev_destroy(d);
    // T_CONFIRM
    d = new_dev();
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    cpb1_dev_tick(d, p.now + CPB1_T_CONFIRM_MS - 1);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_HELLO);
    cpb1_dev_tick(d, p.now + CPB1_T_CONFIRM_MS + 1);
    CHECK_EQ_INT(last_abort(&p), CPB1_E_TIMEOUT);
    cpb1_dev_destroy(d);
    // T_IDLE: SEALED{CLOSE(5)}
    d = new_dev();
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    CHECK(pc_confirm(&p));
    cpb1_dev_tick(d, p.now + CPB1_T_IDLE_MS + 10);
    uint8_t t, b[200], in[200];
    size_t bn, il;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK_EQ_INT(in[0], 0x03);
    CHECK_EQ_INT(in[1], CPB1_E_TIMEOUT);
    cpb1_dev_destroy(d);
    // link lost before the code: a failed attempt (reason 5), after it: plain end
    d = new_dev();
    pc_init(&p, d, 247);
    cpb1_dev_disconnect(d);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_IDLE);
    CHECK(!st.confirmed);
    CHECK_EQ_INT(st.end_reason, CPB1_E_TIMEOUT);
    cpb1_dev_destroy(d);
}

// No ID (no eFuse key): CONFIRMED carries an empty ID.
MW_TEST(test_ble_no_id) {
    cpb1_dev_t* d = new_dev();
    CHECK(cpb1_dev_set_identity(d, "ColdPunk ?7F3A", ""));
    static pc_t p;
    pc_init(&p, d, 23);
    pc_credit(&p);
    cpb1_status_t st;
    cpb1_dev_status(d, &st);
    char code[8];
    memcpy(code, st.code, sizeof code);
    CHECK_EQ_INT(pc_hello(&p, "", code, "ColdPunk ?7F3A"), 1);
    CHECK(pc_send_record(&p, 0x03, p.tag_pc, 16));
    uint8_t t, b[200], in[200];
    size_t bn, il;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK_EQ_INT(il, 3);                              // + features byte (0.3.41)
    CHECK_EQ_INT(in[0], 0x01);
    CHECK_EQ_INT(in[1], 0);
    CHECK_EQ_INT(in[2], 0);                           // no pairs table: no pairing
    cpb1_dev_destroy(d);
}

// USB is busy for PUT / GET / CLEAR / REQ while a BLE session is confirmed (§2.3).
MW_TEST(test_ble_usb_busy) {
    CHECK(mw_link_init() == MW_OK);
    static uint8_t msg[64], out[512];
    size_t n = 0, r;
    mw_link_msg_t m;
    mw_link_set_ble(true, true);
    CHECK(mw_link_msg_build(MW_LINK_CMD_GET, 1, NULL, 0, msg, sizeof msg, &n) == MW_OK);
    r = mw_link_handle(msg, n, out, sizeof out);
    CHECK(mw_link_msg_parse(out, r, &m) == MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_ERROR);
    CHECK_EQ_INT(m.arg, MW_LINK_ERR_BUSY);
    r = mw_link_handle_ble(msg, n, out, sizeof out);            // BLE itself: not busy
    CHECK(mw_link_msg_parse(out, r, &m) == MW_OK);
    CHECK(m.arg != MW_LINK_ERR_BUSY);
    CHECK(mw_link_msg_build(MW_LINK_CMD_INFO, 0, NULL, 0, msg, sizeof msg, &n) == MW_OK);
    r = mw_link_handle(msg, n, out, sizeof out);
    CHECK(mw_link_msg_parse(out, r, &m) == MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_INFO);
    CHECK(m.payload[1] & MW_LINK_CAP_BLE);
    mw_link_set_ble(false, false);
    CHECK(mw_link_msg_build(MW_LINK_CMD_GET, 1, NULL, 0, msg, sizeof msg, &n) == MW_OK);
    r = mw_link_handle(msg, n, out, sizeof out);
    CHECK(mw_link_msg_parse(out, r, &m) == MW_OK);
    CHECK(m.arg != MW_LINK_ERR_BUSY);
    CHECK(mw_link_msg_build(MW_LINK_CMD_INFO, 0, NULL, 0, msg, sizeof msg, &n) == MW_OK);
    r = mw_link_handle(msg, n, out, sizeof out);
    CHECK(mw_link_msg_parse(out, r, &m) == MW_OK);
    CHECK(!(m.payload[1] & MW_LINK_CAP_BLE));
    mw_link_deinit();
}

// ------------------------------------------------------------ pairing (0.3.41, §8.8)
static void kfill(uint8_t* o, uint8_t b) { for (int i = 0; i < 32; ++i) o[i] = (uint8_t)(b + i); }
static void rnd_dev_key(void* out, size_t n) { for (size_t i = 0; i < n; ++i) ((uint8_t*)out)[i] = (uint8_t)(0x41 + i); }

// Paired HELLO: e_pc = k(0x71), static pc_priv; the PC expects s_dev_pub.
// Returns 1 = the device proved s_dev, 0 = it did not, 10 = ABORT 10, -1 error.
static int pc_hello_paired(pc_t* p, const char* prog, const uint8_t pc_priv[32],
                           const uint8_t id_of[32], const uint8_t s_dev_pub[32]) {
    uint8_t e[32], hello[120], isk[32];
    kfill(e, 0x71);
    const size_t m = strlen(prog);
    hello[0] = 2; hello[1] = 1;
    put32(hello + 2, p->link);
    hx(N_PC, hello + 6, 16);
    mw_x25519_base(hello + 22, e);
    mw_pair_pc_id(id_of, hello + 54);
    hello[62] = (uint8_t)m;
    memcpy(hello + 63, prog, m);
    pc_pull(p);
    if (!pc_send_record(p, 0x01, hello, 63 + m)) return -1;
    uint8_t t, b[200];
    size_t n;
    if (!pc_record(p, &t, b, sizeof b, &n)) return -1;
    if (t == 0x04) return n >= 1 ? b[0] : -1;
    if (t != 0x02 || n < 68 || b[0] != 2 || b[1] != 1) return -1;
    if (!mw_pair_isk_pc(isk, e, pc_priv, b + 2, s_dev_pub, hello + 22, hello + 2, 20)) return -1;
    uint8_t th[32], prk[32], l4[4], tag[16];
    mw_sha256_ctx h;
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"ColdPunk-ble-v2p", 16);
    put32(l4, (uint32_t)(63 + m)); mw_sha256_update(&h, l4, 4); mw_sha256_update(&h, hello, 63 + m);
    put32(l4, (uint32_t)(n - 16)); mw_sha256_update(&h, l4, 4);
    mw_sha256_update(&h, b, 50); mw_sha256_update(&h, b + 66, n - 66);
    mw_sha256_final(&h, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    mw_hkdf_expand(p->k_pd, 32, prk, (const uint8_t*)"cpb2 key pc->dev", 16);
    mw_hkdf_expand(p->k_dp, 32, prk, (const uint8_t*)"cpb2 key dev->pc", 16);
    mw_hkdf_expand(tag, 16, prk, (const uint8_t*)"cpb2 confirm dev", 16);
    mw_hkdf_expand(p->tag_pc, 16, prk, (const uint8_t*)"cpb2 confirm pc", 15);
    return memcmp(tag, b + 50, 16) == 0 ? 1 : 0;
}

// CONFIRM -> CONFIRMED; returns its features byte (after the ID), -1 on error.
static int pc_confirm_feat(pc_t* p) {
    if (!pc_send_record(p, 0x03, p->tag_pc, 16)) return -1;
    uint8_t t, b[200], in[200];
    size_t n, il;
    if (!pc_record(p, &t, b, sizeof b, &n) || t != 0x10) return -1;
    if (!pc_open(p, b, n, in, &il)) return -1;
    if (il < 2 || in[0] != 0x01 || il < 2u + in[1]) return -1;
    return il >= 3u + in[1] ? in[2 + in[1]] : 0;      // old firmware: no byte
}

static bool pc_offer(pc_t* p, const uint8_t S_pc[32], const char* name) {
    uint8_t in[80];
    const size_t m = strlen(name);
    in[0] = 0x04;
    memcpy(in + 1, S_pc, 32);
    in[33] = (uint8_t)m;
    memcpy(in + 34, name, m);
    return pc_send_sealed(p, in, 34 + m);
}

static mw_pair_table_t s_bt;

MW_TEST(test_ble_pairing) {
    cpb1_status_t st;
    static pc_t p;
    uint8_t pc_priv[32], S_pc[32], other[32], S_o[32];
    kfill(pc_priv, 0x11); mw_x25519_base(S_pc, pc_priv);
    kfill(other, 0x12);   mw_x25519_base(S_o, other);
    memset(&s_bt, 0, sizeof s_bt);

    // without a pairs table (old screen): no FEAT_PAIR, an offer is ignored
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        CHECK_EQ_INT(pc_confirm_feat(&p), 0);
        CHECK(pc_offer(&p, S_pc, "Office"));
        cpb1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPB1_S_READY);
        CHECK(!st.pair_offer);
        cpb1_dev_destroy(d);
    }
    cpb1_dev_t* d = new_dev();
    cpb1_dev_set_pairs(d, &s_bt);                    // empty table: offers taken
    // 1) the code session, the PC offers, the user ticks -> PAIRED
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    CHECK_EQ_INT(pc_confirm_feat(&p), CPB1_FEAT_PAIR);
    CHECK(!cpb1_dev_pair_accept(d, S_o));            // nothing offered yet
    CHECK(pc_offer(&p, S_pc, "Office\x01PC"));
    cpb1_dev_status(d, &st);
    CHECK(st.pair_offer);
    CHECK_EQ_MEM(st.pair_offer_pub, S_pc, 32);
    CHECK_EQ_STR(st.pair_offer_name, "Office?PC");
    CHECK(!st.paired);
    mw_pair_new_dev_key(&s_bt, rnd_dev_key);
    CHECK(mw_pair_add(&s_bt, S_pc, (const uint8_t*)"Office", 6));
    cpb1_dev_set_pairs(d, &s_bt);
    CHECK(cpb1_dev_pair_accept(d, s_bt.dev_pub));
    {
        uint8_t t, b[200], in[200];
        size_t n, il;
        CHECK(pc_record(&p, &t, b, sizeof b, &n));
        CHECK_EQ_INT(t, 0x10);
        CHECK(pc_open(&p, b, n, in, &il));
        CHECK_EQ_INT(il, 33);
        CHECK_EQ_INT(in[0], 0x05);
        CHECK_EQ_MEM(in + 1, s_bt.dev_pub, 32);
    }
    cpb1_dev_status(d, &st);
    CHECK(st.pair_sent);
    cpb1_dev_disconnect(d);

    // 2) next time: paired HELLO, no code, both keys proven
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK_EQ_INT(pc_hello_paired(&p, "mwpc1", pc_priv, S_pc, s_bt.dev_pub), 1);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_HELLO);
    CHECK_EQ_INT(st.code[0], 0);                      // no code on the screen
    CHECK_EQ_INT(pc_confirm_feat(&p), CPB1_FEAT_PAIR | CPB1_FEAT_PAIRED);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_READY);
    CHECK(st.paired);
    CHECK_EQ_STR(st.pair_name, "Office");
    CHECK(pc_offer(&p, S_pc, "Office"));             // no offers in a paired session
    cpb1_dev_status(d, &st);
    CHECK(!st.pair_offer);
    // a request works as in a code session
    {
        uint8_t msg[64], in[4 + MW_LINK_OVERHEAD + 64], out[400], t;
        size_t mlen = 0, n, il;
        CHECK(mw_link_msg_build(MW_LINK_CMD_INFO, 0, NULL, 0, msg, sizeof msg, &mlen) == MW_OK);
        in[0] = 0x02;
        memcpy(in + 1, msg, mlen);
        CHECK(pc_send_sealed(&p, in, 1 + mlen));
        uint8_t b[400];
        CHECK(pc_record(&p, &t, b, sizeof b, &n));
        CHECK_EQ_INT(t, 0x10);
        CHECK(pc_open(&p, b, n, out, &il));
        CHECK_EQ_INT(out[0], 0x02);
    }
    cpb1_dev_disconnect(d);

    // 3) a PC the device does not know: ABORT 10, not "paired"
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK_EQ_INT(pc_hello_paired(&p, "mwpc1", other, S_o, s_bt.dev_pub), CPB1_E_PAIR);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.end_reason, CPB1_E_PAIR);
    CHECK(!st.paired);
    CHECK(!cpb1_try_failed(&st));                     // nothing was guessed
    cpb1_dev_disconnect(d);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.end_reason, CPB1_E_PAIR);
    CHECK(!st.paired);

    // 4) the paired PC's ID without its key: the device's proof does not
    //    check out at the PC; its CONFIRM is refused with ABORT 10
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK_EQ_INT(pc_hello_paired(&p, "mwpc1", other, S_pc, s_bt.dev_pub), 0);
    CHECK(pc_send_record(&p, 0x03, p.tag_pc, 16));
    CHECK_EQ_INT(last_abort(&p), CPB1_E_PAIR);
    cpb1_dev_status(d, &st);
    CHECK(!st.confirmed);
    CHECK(st.paired);
    cpb1_dev_disconnect(d);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.end_reason, CPB1_E_PAIR);
    CHECK(st.paired);                                 // the screen says "did not prove it"
    CHECK(cpb1_try_failed(&st));

    // 5) a fake device (other static key): the PC sees the wrong proof
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK_EQ_INT(pc_hello_paired(&p, "mwpc1", pc_priv, S_pc, S_o), 0);
    cpb1_dev_disconnect(d);

    // 6) the PC forgotten on the device (table without it): ABORT 10
    CHECK(mw_pair_remove(&s_bt, s_bt.pc[0].pc_id));
    cpb1_dev_set_pairs(d, &s_bt);
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK_EQ_INT(pc_hello_paired(&p, "mwpc1", pc_priv, S_pc, s_bt.dev_pub), CPB1_E_PAIR);
    cpb1_dev_disconnect(d);
    // and then the code works as before
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    CHECK_EQ_INT(pc_confirm_feat(&p), CPB1_FEAT_PAIR);
    cpb1_dev_destroy(d);
    memset(&s_bt, 0, sizeof s_bt);
}

// Appendix A.5 (vectors3.py): the paired handshake byte for byte.
MW_TEST(test_ble_pair_vectors) {
    memset(&s_bt, 0, sizeof s_bt);
    mw_pair_new_dev_key(&s_bt, rnd_dev_key);             // dev_priv = 41..60
    uint8_t S_pc[32], want[200], rec[200], t, b[200];
    hx("4d27bcee3135c4944b28d27dd809b07be10c35160d20131caa7e85575498d07c", S_pc, 32);
    CHECK(mw_pair_add(&s_bt, S_pc, (const uint8_t*)"Office", 6));
    cpb1_dev_t* d = new_dev();
    cpb1_dev_set_pairs(d, &s_bt);
    static pc_t p;
    pc_init(&p, d, 247);
    pc_credit(&p);
    size_t w = mw_test_hex("0144000000020144332211a0a1a2a3a4a5a6a7a8a9aaabacadaeafd214723afdfe2cddbdc929b18a5e4301"
                           "7e44445fc5d6c8fcf88b1868c53f395c7085dc15e39492ca056d77706331", want, sizeof want);
    pc_pull(&p);
    CHECK(pc_send(&p, want, w));
    size_t bn;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    rec[0] = t; put32(rec + 1, (uint32_t)bn); memcpy(rec + 5, b, bn);
    w = mw_test_hex("025600000002015869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67bb0b1b2b3b4b5b6b7"
                    "b8b9babbbcbdbebf9d227be29fc3947fd35913fa426b410e0312436f6c6450756e6b20314132422d33433444",
                    want, sizeof want);
    CHECK_EQ_INT(5 + bn, w);
    CHECK_EQ_MEM(rec, want, w);
    w = mw_test_hex("0310000000f8bceae6b7d24a7c224d7a9b93fbf0c5", want, sizeof want);
    CHECK(pc_send(&p, want, w));
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    rec[0] = t; put32(rec + 1, (uint32_t)bn); memcpy(rec + 5, b, bn);
    w = mw_test_hex("102400000000000000000000002032f73bbc9034d718a879027a3dd14191d015bb95eb688fc76f1eb3",
                    want, sizeof want);
    CHECK_EQ_INT(5 + bn, w);
    CHECK_EQ_MEM(rec, want, w);
    cpb1_status_t st;
    cpb1_dev_status(d, &st);
    CHECK(st.paired && st.state == CPB1_S_READY);
    cpb1_dev_destroy(d);
    memset(&s_bt, 0, sizeof s_bt);
}

int main(void) {
    printf("== test_ble ==\n");
    RUN_TEST(test_ble_helpers);
    RUN_TEST(test_ble_vectors_mtu23);
    RUN_TEST(test_ble_close_vector);
    RUN_TEST(test_ble_code_per_connection);
    RUN_TEST(test_ble_big_mtu23);
    RUN_TEST(test_ble_big_mtu247);
    RUN_TEST(test_ble_big_512k);
    RUN_TEST(test_ble_get_512k);
    RUN_TEST(test_ble_logs);
    RUN_TEST(test_ble_refusals);
    RUN_TEST(test_ble_wrong_code_counts);
    RUN_TEST(test_ble_timeouts);
    RUN_TEST(test_ble_no_id);
    RUN_TEST(test_ble_usb_busy);
    RUN_TEST(test_ble_pairing);
    RUN_TEST(test_ble_pair_vectors);
    return mw_test_summary();
}
