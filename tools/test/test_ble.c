// Bluetooth LE link CPB1 (0.3.39, tools/docs/ble_link.md v1.2): the device
// endpoint of src/transfer/cpb1_link.c against the vectors of appendix A and
// a small PC model written here (frames, credits, records, session), with
// MTU 23 and 247, large records both ways, progress, and the checks that
// must end the session (commit, name, flags, seq, credit, counter, tag,
// SEALED before CONFIRMED, second HELLO, zero shared secret, timeouts).
#include "test_framework.h"
#include "crypto/x25519.h"
#include "crypto/aead_chacha.h"
#include "crypto/hash.h"
#include "transfer/cpb1.h"
#include "transfer/link.h"

#include <string.h>
#include <stdlib.h>

static void hx(const char* h, uint8_t* out, size_t n) { (void)mw_test_hex(h, out, n); }
static void put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }

// ------------------------------------------------------------ device port
static uint8_t s_rand[48];
static size_t  s_rand_pos;
static void fixed_random(void* out, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t*)out)[i] = s_rand[(s_rand_pos++) % sizeof s_rand];
}

static size_t s_big_get = 0;      // size of the FILE reply to GET
static size_t s_last_put = 0;
static size_t stub_handle(const uint8_t* msg, size_t len, uint8_t* out, size_t cap) {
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
    for (int i = 0; i < 32; ++i) s_rand[i] = (uint8_t)(0x21 + i);
    for (int i = 0; i < 16; ++i) s_rand[32 + i] = (uint8_t)(0xB0 + i);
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
    uint8_t  stream[400000];             // device -> PC stream
    size_t   slen, spos;                 // parsed up to spos
    bool     closed_frame; uint8_t close_reason;
    bool     transport_err;
    uint8_t  k_pd[32], k_dp[32];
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

static const char* SK_PC = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
static const char* N_PC  = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

// HELLO + REVEAL of appendix A; returns true when the device shows the code.
static bool pc_handshake(pc_t* p, const char* prog) {
    uint8_t sk[32], pk[32], npc[16], cmt[32];
    hx(SK_PC, sk, 32);
    hx(N_PC, npc, 16);
    mw_x25519_base(pk, sk);
    mw_sha256_ctx h;
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"cpb1 commit", 11);
    mw_sha256_update(&h, pk, 32);
    mw_sha256_update(&h, npc, 16);
    mw_sha256_final(&h, cmt);
    uint8_t hello[80];
    const size_t m = strlen(prog);
    hello[0] = 1; hello[1] = 0;
    put32(hello + 2, p->link);
    memcpy(hello + 6, cmt, 32);
    hello[38] = (uint8_t)m;
    memcpy(hello + 39, prog, m);
    pc_pull(p);
    if (!pc_send_record(p, 0x01, hello, 39 + m)) return false;
    uint8_t t, b[200];
    size_t n;
    if (!pc_record(p, &t, b, sizeof b, &n) || t != 0x02) return false;
    uint8_t rev[48];
    memcpy(rev, pk, 32);
    memcpy(rev + 32, npc, 16);
    if (!pc_send_record(p, 0x03, rev, 48)) return false;
    // keys as the PC derives them (§8.3)
    uint8_t sh[32], th[32], prk[32], l4[4];
    mw_x25519(sh, sk, b + 2);
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"ColdPunk-ble-v1", 15);
    put32(l4, (uint32_t)(39 + m)); mw_sha256_update(&h, l4, 4); mw_sha256_update(&h, hello, 39 + m);
    put32(l4, (uint32_t)n);        mw_sha256_update(&h, l4, 4); mw_sha256_update(&h, b, n);
    put32(l4, 48);                 mw_sha256_update(&h, l4, 4); mw_sha256_update(&h, rev, 48);
    mw_sha256_final(&h, th);
    mw_hkdf_extract(prk, th, 32, sh, 32);
    mw_hkdf_expand(p->k_pd, 32, prk, (const uint8_t*)"cpb1 key pc->dev", 16);
    mw_hkdf_expand(p->k_dp, 32, prk, (const uint8_t*)"cpb1 key dev->pc", 16);
    cpb1_status_t st;
    cpb1_dev_status(p->d, &st);
    return st.state == CPB1_S_SAS;
}

static bool pc_confirm(pc_t* p) {
    cpb1_dev_user_answer(p->d, true);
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
    size_t w = mw_test_hex("435042310100030010f70012436f6c6450756e6b20314132422d33433444", want, sizeof want);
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

// Appendix A over MTU 23: HELLO_R, SAS, CONFIRMED, the sealed PING and the
// device's CLOSE are byte for byte the vectors.
MW_TEST(test_ble_vectors_mtu23) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, 23);
    // The device's first frame is its CREDIT (window 32 KiB).
    uint8_t f[64];
    size_t n = cpb1_dev_next_frame(d, f, sizeof f);
    CHECK_EQ_INT(n, 9);
    CHECK_EQ_INT(f[0], CPB1_F_CREDIT);
    CHECK_EQ_INT(get32(f + 5), CPB1_RX_WINDOW);
    p.peer_limit = get32(f + 1) + get32(f + 5);
    pc_credit(&p);

    // HELLO in the three frames of A.3.
    uint8_t want[200];
    const char* fr[3] = { "010000012c0000000100443322112432f0f68937", "010100e4e15030aea21753f380641a7d8abdfe5c",
                          "0102000fc5209909ad0032a2056d77706331" };
    for (int i = 0; i < 3; ++i) {
        uint8_t b[32];
        const size_t k = mw_test_hex(fr[i], b, sizeof b);
        cpb1_dev_on_frame(d, b, k, p.now);
    }
    p.tx_seq = 3; p.sent = 49;
    uint8_t t, b[400], in[400];
    size_t bn, il;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK_EQ_INT(t, 0x02);
    size_t w = mw_test_hex("6c6450756e6b20314132422d33433444", want, sizeof want);   // tail check below
    uint8_t rec[200];
    rec[0] = t; put32(rec + 1, (uint32_t)bn); memcpy(rec + 5, b, bn);
    w = mw_test_hex("024600000001005869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
                    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf0312436f6c6450756e6b20314132422d33433444", want, sizeof want);
    CHECK_EQ_INT(5 + bn, w);
    CHECK_EQ_MEM(rec, want, w);
    // REVEAL
    w = mw_test_hex("033000000007a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
                    "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", want, sizeof want);
    CHECK(pc_send(&p, want, w));
    cpb1_status_t st;
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_SAS);
    CHECK_EQ_STR(st.sas, "791840");
    CHECK_EQ_STR(st.peer_name, "mwpc1");
    // CONFIRMED
    cpb1_dev_user_answer(d, true);
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    rec[0] = t; put32(rec + 1, (uint32_t)bn); memcpy(rec + 5, b, bn);
    w = mw_test_hex("10230000000000000000000000f9a5291452f40214ae71c0420b255a751c02ab6337b3283afb1218", want, sizeof want);
    CHECK_EQ_INT(5 + bn, w);
    CHECK_EQ_MEM(rec, want, w);
    // SEALED{LINK: PING} -> SEALED{LINK: PONG}, ctr 1 from the device.
    w = mw_test_hex("10330000000000000000000000769c6446c6a7e0b56e7daec83ee43e8b26ecc5dace4392a7ca6eee11"
                    "7d4954fafa085d589bd45e117d20db", want, sizeof want);
    CHECK(pc_send(&p, want, w));
    hx("09dcc399e2fce636d5517108b1d78a4a6bdad0903e369603c0179a50286609f3", p.k_pd, 32);
    hx("74675ef5ef5e38a8a5f852a9e458f5fb76088b3fa25c0555921c46d9fe9fb8b0", p.k_dp, 32);
    p.ctr_rx = 1;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK_EQ_INT(in[0], 0x02);
    mw_link_msg_t m;
    CHECK(mw_link_msg_parse(in + 1, il - 1, &m) == MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_PONG);
    CHECK_EQ_INT(m.arg, 0x2A);
    CHECK_EQ_INT(m.len, 2);
    // "Отключить": SEALED{CLOSE(4)} ctr 1 is NOT the vector (ctr 2 now); check the shape.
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

// The device's CLOSE right after CONFIRMED is the vector CLOSE_dev_ctr1.
MW_TEST(test_ble_close_vector) {
    cpb1_dev_t* d = new_dev();
    static pc_t p;
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    CHECK(pc_confirm(&p));
    cpb1_dev_close(d, CPB1_E_SCREEN);
    pc_pull(&p);
    uint8_t want[64];
    const size_t w = mw_test_hex("101a0000000100000000000000a1681ab9399651d3f29a1356b8a49a5b96ce", want, sizeof want);
    CHECK(p.slen - p.spos == w);
    CHECK_EQ_MEM(p.stream + p.spos, want, w);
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
    static uint8_t b[300100], in[300100];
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
    // wrong commit -> ABORT 1
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        uint8_t hello[44] = { 1, 0 };
        put32(hello + 2, 7);
        hello[38] = 5; memcpy(hello + 39, "mwpc1", 5);
        CHECK(pc_send_record(&p, 0x01, hello, 44));
        uint8_t t, b[200]; size_t bn;
        CHECK(pc_record(&p, &t, b, sizeof b, &bn));
        uint8_t rev[48] = { 9 };
        CHECK(pc_send_record(&p, 0x03, rev, 48));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_COMMIT);
        CHECK(cpb1_dev_drop_wanted(d));
        cpb1_dev_destroy(d);
    }
    // flags != 0 -> ABORT 3; version 2 -> ABORT 3
    for (int k = 0; k < 2; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        uint8_t hello[39] = { 1, 0 };
        if (k == 0) hello[1] = 1; else hello[0] = 2;
        put32(hello + 2, 7);
        CHECK(pc_send_record(&p, 0x01, hello, 39));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_VERSION);
        cpb1_dev_destroy(d);
    }
    // program name with a control character -> ABORT 7; link_id 0 -> ABORT 7
    for (int k = 0; k < 2; ++k) {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        uint8_t hello[42] = { 1, 0 };
        put32(hello + 2, k ? 0 : 7);
        hello[38] = 3; memcpy(hello + 39, k ? "abc" : "a\x07" "b", 3);
        CHECK(pc_send_record(&p, 0x01, hello, 42));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_destroy(d);
    }
    // HELLO longer than 71 -> refused from the header, before the body
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        uint8_t hdr[5] = { 0x01 };
        put32(hdr + 1, 72);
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
        uint8_t hello[39] = { 1, 0 };
        put32(hello + 2, 7);
        CHECK(pc_send_record(&p, 0x01, hello, 39));
        CHECK(pc_send_record(&p, 0x01, hello, 39));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_FORMAT);
        cpb1_dev_destroy(d);
    }
    // zero shared secret (pk_pc = 0) -> ABORT 6
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        uint8_t rev[48] = { 0 }, cmt[32];
        mw_sha256_ctx h;
        mw_sha256_init(&h);
        mw_sha256_update(&h, (const uint8_t*)"cpb1 commit", 11);
        mw_sha256_update(&h, rev, 48);
        mw_sha256_final(&h, cmt);
        uint8_t hello[39] = { 1, 0 };
        put32(hello + 2, 7);
        memcpy(hello + 6, cmt, 32);
        CHECK(pc_send_record(&p, 0x01, hello, 39));
        uint8_t t, b[200]; size_t bn;
        CHECK(pc_record(&p, &t, b, sizeof b, &bn));
        CHECK(pc_send_record(&p, 0x03, rev, 48));
        CHECK_EQ_INT(last_abort(&p), CPB1_E_CRYPTO);
        cpb1_dev_destroy(d);
    }
    // "Не совпадает" -> ABORT 2
    {
        cpb1_dev_t* d = new_dev();
        pc_init(&p, d, 247);
        pc_credit(&p);
        CHECK(pc_handshake(&p, "mwpc1"));
        cpb1_dev_user_answer(d, false);
        CHECK_EQ_INT(last_abort(&p), CPB1_E_USER);
        cpb1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPB1_S_ENDED);
        CHECK(!st.confirmed);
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

MW_TEST(test_ble_timeouts) {
    cpb1_status_t st;
    static pc_t p;
    // T_HELLO
    cpb1_dev_t* d = new_dev();
    pc_init(&p, d, 247);
    cpb1_dev_tick(d, p.now + CPB1_T_HELLO_MS - 1);
    cpb1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPB1_S_CONNECTED);
    cpb1_dev_tick(d, p.now + CPB1_T_HELLO_MS + 1);
    CHECK_EQ_INT(last_abort(&p), CPB1_E_TIMEOUT);
    cpb1_dev_destroy(d);
    // T_SAS
    d = new_dev();
    pc_init(&p, d, 247);
    pc_credit(&p);
    CHECK(pc_handshake(&p, "mwpc1"));
    cpb1_dev_tick(d, p.now + CPB1_T_SAS_MS + 1);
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
    CHECK(pc_handshake(&p, ""));
    cpb1_dev_user_answer(d, true);
    uint8_t t, b[200], in[200];
    size_t bn, il;
    CHECK(pc_record(&p, &t, b, sizeof b, &bn));
    CHECK(pc_open(&p, b, bn, in, &il));
    CHECK_EQ_INT(il, 2);
    CHECK_EQ_INT(in[0], 0x01);
    CHECK_EQ_INT(in[1], 0);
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

int main(void) {
    printf("== test_ble ==\n");
    RUN_TEST(test_ble_helpers);
    RUN_TEST(test_ble_vectors_mtu23);
    RUN_TEST(test_ble_close_vector);
    RUN_TEST(test_ble_big_mtu23);
    RUN_TEST(test_ble_big_mtu247);
    RUN_TEST(test_ble_logs);
    RUN_TEST(test_ble_refusals);
    RUN_TEST(test_ble_timeouts);
    RUN_TEST(test_ble_no_id);
    RUN_TEST(test_ble_usb_busy);
    return mw_test_summary();
}
