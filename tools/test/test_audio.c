// Sound link CPA1 (0.3.38, tools/docs/audio_link.md): the crypto it adds
// (X25519, ChaCha20-Poly1305 IETF, HKDF-SHA256) against the RFC vectors, the
// FEC layer against the vectors of Appendix A, and a modem loopback through
// a simple channel (gain, offset, noise). The whole session against the
// Python PC endpoint runs in tools/audio_link (sim_c.py), not here.
#include "test_framework.h"
#include "crypto/x25519.h"
#include "crypto/aead_chacha.h"
#include "transfer/cpa1.h"
#include "crypto/pair.h"
#include "crypto/hash.h"

#include <math.h>
#include <string.h>
#include <stdlib.h>

static void hx(const char* h, uint8_t* out, size_t n) { (void)mw_test_hex(h, out, n); }

// ------------------------------------------------------------ crypto
MW_TEST(test_x25519_rfc7748) {
    uint8_t k[32], u[32], out[32], want[32];
    // RFC 7748 5.2, first vector.
    hx("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k, 32);
    hx("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 32);
    hx("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", want, 32);
    mw_x25519(out, k, u);
    CHECK_EQ_MEM(out, want, 32);
    // RFC 7748 6.1: Alice and Bob.
    uint8_t a[32], b[32], pa[32], pb[32], s1[32], s2[32];
    hx("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a, 32);
    hx("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b, 32);
    mw_x25519_base(pa, a);
    mw_x25519_base(pb, b);
    hx("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", want, 32);
    CHECK_EQ_MEM(pa, want, 32);
    hx("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", want, 32);
    CHECK_EQ_MEM(pb, want, 32);
    mw_x25519(s1, a, pb);
    mw_x25519(s2, b, pa);
    hx("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", want, 32);
    CHECK_EQ_MEM(s1, want, 32);
    CHECK_EQ_MEM(s2, want, 32);
}

MW_TEST(test_aead_rfc8439) {
    // RFC 8439 2.8.2.
    static const char pt_s[] = "Ladies and Gentlemen of the class of '99: If I could offer you "
                               "only one tip for the future, sunscreen would be it.";
    const size_t n = strlen(pt_s);
    uint8_t key[32], nonce[12], aad[12], ct[200], back[200], want[16];
    for (int i = 0; i < 32; ++i) key[i] = (uint8_t)(0x80 + i);
    hx("070000004041424344454647", nonce, 12);
    hx("50515253c0c1c2c3c4c5c6c7", aad, 12);
    mw_aead_chacha_seal(key, nonce, aad, 12, (const uint8_t*)pt_s, n, ct);
    uint8_t c0[16];
    hx("d31a8d34648e60db7b86afbc53ef7ec2", c0, 16);
    CHECK_EQ_MEM(ct, c0, 16);
    hx("1ae10b594f09e26a7e902ecbd0600691", want, 16);
    CHECK_EQ_MEM(ct + n, want, 16);
    CHECK_EQ_INT(mw_aead_chacha_open(key, nonce, aad, 12, ct, n + 16, back), 0);
    CHECK_EQ_MEM(back, pt_s, n);
    ct[5] ^= 1;                                       // any change: rejected
    CHECK(mw_aead_chacha_open(key, nonce, aad, 12, ct, n + 16, back) != 0);
}

MW_TEST(test_hkdf_rfc5869) {
    // RFC 5869 A.1.
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42], want[42];
    memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; ++i) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; ++i) info[i] = (uint8_t)(0xf0 + i);
    mw_hkdf_extract(prk, salt, 13, ikm, 22);
    hx("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", want, 32);
    CHECK_EQ_MEM(prk, want, 32);
    mw_hkdf_expand(okm, 42, prk, info, 10);
    hx("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
       "34007208d5b887185865", want, 42);
    CHECK_EQ_MEM(okm, want, 42);
}

// ------------------------------------------------------------ FEC (Appendix A)
MW_TEST(test_cpa1_crc) {
    CHECK_EQ_INT(cpa1_crc16((const uint8_t*)"123456789", 9), 0x29B1);
    CHECK_EQ_INT(cpa1_crc32((const uint8_t*)"123456789", 9), 0xCBF43926u);
}

MW_TEST(test_cpa1_header_vector) {
    uint8_t h[CPA1_HDR_LEN], want[CPA1_HDR_LEN];
    cpa1_burst_header(h, 0x02, 6, 2, 0, 0x0102, 0x11223344u, 12, 9);
    hx("a10226000201443322110c090000197b", want, 16);
    CHECK_EQ_MEM(h, want, 16);
    CHECK(cpa1_header_ok(h));
    h[7] ^= 0x10;
    CHECK(!cpa1_header_ok(h));
}

static uint32_t s_rng = 12345;
static uint32_t rnd(void) { s_rng = s_rng * 1103515245u + 12345u; return s_rng >> 8; }

MW_TEST(test_cpa1_rs_blocks) {
    uint8_t pay[CPA1_DATA_PAYLOAD], cw[CPA1_DATA_CW], got[CPA1_DATA_PAYLOAD];
    for (int round = 0; round < 20; ++round) {
        const size_t len = 1 + rnd() % CPA1_DATA_PAYLOAD;
        for (size_t i = 0; i < len; ++i) pay[i] = (uint8_t)rnd();
        const unsigned pos = rnd() % 64;
        cpa1_data_block((uint16_t)(round * 7), pay, len, pos, 0, cw);
        for (int e = 0; e < 16; ++e) cw[rnd() % CPA1_DATA_CW] ^= (uint8_t)(1 + rnd() % 255);
        uint16_t idx = 0; uint8_t fl = 0; size_t gl = 0;
        CHECK(cpa1_data_unpack(cw, pos, &idx, &fl, got, &gl));
        CHECK_EQ_INT(idx, round * 7);
        CHECK_EQ_INT(gl, len);
        CHECK_EQ_MEM(got, pay, len);
    }
    // 17 symbol errors and more: the CRC or RS says no, never wrong data.
    cpa1_data_block(1, pay, 100, 3, 0, cw);
    for (int e = 0; e < 40; ++e) cw[(e * 6) % CPA1_DATA_CW] ^= 0x5A;
    uint16_t idx; uint8_t fl; size_t gl;
    CHECK(!cpa1_data_unpack(cw, 3, &idx, &fl, got, &gl));

    uint8_t ack[CPA1_ACK_LEN], ack2[CPA1_ACK_LEN], ccw[CPA1_CTRL_CW];
    for (int i = 0; i < CPA1_ACK_LEN; ++i) ack[i] = (uint8_t)(i * 3 + 1);
    cpa1_ctrl_block(ack, ccw);
    for (int e = 0; e < 8; ++e) ccw[e * 9] ^= 0xFF;
    CHECK(cpa1_ctrl_unpack(ccw, ack2));
    CHECK_EQ_MEM(ack2, ack, CPA1_ACK_LEN);
}

MW_TEST(test_cpa1_max_level) {
    CHECK(fabsf(cpa1_max_level_dbfs(70) - (-9.0f)) < 0.05f);
    CHECK(fabsf(cpa1_max_level_dbfs(100) - (-5.9f)) < 0.05f);
    CHECK(fabsf(cpa1_max_level_dbfs(10) - (-25.9f)) < 0.05f);
}

// ------------------------------------------------------------ modem loopback
static float gauss(void) {
    float u1 = ((float)(rnd() % 1000000) + 1.0f) / 1000001.0f;
    float u2 = (float)(rnd() % 1000000) / 1000000.0f;
    return sqrtf(-2.0f * logf(u1)) * cosf(6.2831853f * u2);
}

static void loopback(unsigned dp, unsigned cp, unsigned nblk, float snr_db, bool expect_all) {
    CHECK(cpa1_modem_init());
    uint8_t hdr[CPA1_HDR_LEN], ack[CPA1_ACK_LEN], ccw[CPA1_CTRL_CW];
    cpa1_burst_header(hdr, 0, (uint8_t)dp, (uint8_t)cp, 0, 77, 0xA5A5A5A5u, (uint8_t)nblk, 0);
    for (int i = 0; i < CPA1_ACK_LEN; ++i) ack[i] = (uint8_t)(rnd());
    cpa1_ctrl_block(ack, ccw);
    uint8_t* blocks = (uint8_t*)malloc(nblk * CPA1_DATA_CW + 1);
    uint8_t (*pay)[CPA1_DATA_PAYLOAD] = malloc(sizeof(*pay) * (nblk + 1));
    for (unsigned b = 0; b < nblk; ++b) {
        for (int i = 0; i < CPA1_DATA_PAYLOAD; ++i) pay[b][i] = (uint8_t)rnd();
        cpa1_data_block((uint16_t)(100 + b), pay[b], CPA1_DATA_PAYLOAD, b, 0,
                        blocks + b * CPA1_DATA_CW);
    }
    cpa1_tx_t t = { hdr, ccw, blocks, nblk, (uint8_t)dp, (uint8_t)cp, NULL, powf(10.f, -12.f / 20.f) };
    const size_t blen = cpa1_burst_len(dp, cp, nblk, CPA1_NDATA);
    const size_t lead = 3000, tail = 6000, n = lead + blen + tail;
    int16_t* x = (int16_t*)calloc(n, sizeof(int16_t));
    void* bw = malloc(cpa1_tx_work(dp, cp, nblk));
    const size_t w = cpa1_tx_burst(&t, x + lead, blen, bw);
    CHECK(w > 0 && w <= blen);
    // Channel: -6 dB, noise at snr_db below the signal RMS.
    double p = 0;
    for (size_t i = 0; i < w; ++i) p += (double)x[lead + i] * x[lead + i];
    const float rms = (float)sqrt(p / (double)w) * 0.5f;
    const float sd = rms * powf(10.f, -snr_db / 20.f);
    for (size_t i = 0; i < n; ++i) {
        float v = (float)x[i] * 0.5f + sd * gauss();
        if (v > 32767.f) v = 32767.f;
        if (v < -32768.f) v = -32768.f;
        x[i] = (int16_t)lrintf(v);
    }
    size_t pos = 0, next = 0;
    CHECK(cpa1_find_burst(x, n, 0, 0.25f, &pos, &next));
    CHECK(pos + 40 > lead && pos < lead + 40);
    void* work = malloc(cpa1_rx_work_size());
    static uint8_t data[CPA1_MAX_BLOCKS][CPA1_DATA_PAYLOAD];
    static cpa1_rx_t r;
    memset(&r, 0, sizeof r);
    r.blk_data = data;
    const uint8_t* masks[256] = { 0 };
    CHECK(cpa1_rx_peek_len(x, n, pos, masks, work) > 0);
    cpa1_receive(x, n, pos, masks, work, &r);
    CHECK(r.ok);
    CHECK_EQ_INT(r.seq, 77);
    CHECK_EQ_INT(r.link_id, 0xA5A5A5A5u);
    CHECK(r.ctrl_ok);
    CHECK_EQ_MEM(r.ack, ack, CPA1_ACK_LEN);
    if (expect_all) {
        CHECK_EQ_INT(r.nblocks_ok, nblk);
        for (unsigned i = 0; i < r.nblocks_ok; ++i) {
            const unsigned b = r.blk_idx[i] - 100u;
            CHECK(b < nblk);
            if (b < nblk) CHECK_EQ_MEM(data[i], pay[b], CPA1_DATA_PAYLOAD);
        }
    }
    free(work); free(bw); free(x); free(blocks); free(pay);
}

MW_TEST(test_cpa1_loopback_a3) { loopback(3, 1, 4, 20.f, true); }
MW_TEST(test_cpa1_loopback_a6) { loopback(6, 2, 8, 24.f, true); }
MW_TEST(test_cpa1_loopback_a0_noisy) { loopback(0, 0, 1, 3.f, true); }

// ------------------------------------------------------------ R frames (v6.0, §6.7)
static void r_channel(int16_t* x, size_t n, float snr_db, size_t lead, size_t w) {
    double p = 0;
    for (size_t i = 0; i < w; ++i) p += (double)x[lead + i] * x[lead + i];
    const float sd = (float)sqrt(p / (double)w) * powf(10.f, -snr_db / 20.f);
    for (size_t i = 0; i < n; ++i) {
        float v = (float)x[i] + sd * gauss();
        x[i] = (int16_t)lrintf(v > 32767.f ? 32767.f : v < -32768.f ? -32768.f : v);
    }
}

MW_TEST(test_cpa1_r_frame_noisy) {
    uint8_t f[CPA1_R_LEN];
    cpa1_r_frame(f, CPA1_R_CALL, 0xDEADBEEFu, 3, -18, 1, 0);
    const size_t lead = 3000, n = lead + CPA1_R_BURST_LEN + 3000;
    int16_t* x = (int16_t*)calloc(n, sizeof(int16_t));
    CHECK_EQ_INT(cpa1_r_burst(f, powf(10.f, -18.f / 20.f), x + lead, CPA1_R_BURST_LEN), CPA1_R_BURST_LEN);
    r_channel(x, n, -3.f, lead, CPA1_R_BURST_LEN);        // below what A0 needs
    size_t pos = 0, next = 0;
    CHECK(cpa1_find_burst(x, n, 0, 0.25f, &pos, &next));
    cpa1_r_t r;
    CHECK(cpa1_r_receive(x, n, pos, &r));
    CHECK_EQ_INT(r.type, CPA1_R_CALL);
    CHECK_EQ_INT(r.link_id, 0xDEADBEEFu);
    CHECK_EQ_INT(r.try_no, 3);
    CHECK_EQ_INT(r.level, -18);
    // an OFDM burst is not a CALL
    memset(x, 0, n * sizeof(int16_t));
    CHECK(!cpa1_r_receive(x, n, lead, &r));
    free(x);
}

// ------------------------------------------------------------ device endpoint
static size_t h_stub(const uint8_t* m, size_t n, uint8_t* o, size_t cap) { (void)m; (void)n; (void)o; (void)cap; return 0; }
static bool   l_stub(uint8_t* lv, char* line, size_t cap) { (void)lv; (void)line; (void)cap; return false; }
static bool   b_stub(void) { return false; }

MW_TEST(test_cpa1_dev_listens_only) {
    cpa1_dev_port_t port = { h_stub, l_stub, b_stub, NULL, NULL, NULL };
    cpa1_dev_t* d = cpa1_dev_create(&port, 70);
    CHECK(d != NULL);
    if (!d) return;
    cpa1_status_t st;
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_LISTEN);
    CHECK(st.level_dbfs <= CPA1_V_START + 0.01f);       // quiet start (§8.4)
    // Nothing heard: no answer (the device never sounds first, §7.1).
    static cpa1_rx_t r;
    memset(&r, 0, sizeof r);
    CHECK(!cpa1_dev_on_burst(d, &r, 1000));
    r.ok = true; r.link_id = 0;                          // link_id 0 is not a call
    CHECK(!cpa1_dev_on_burst(d, &r, 1100));
    r.flags = CPA1_F_DEV; r.link_id = 5;                 // another device's burst
    CHECK(!cpa1_dev_on_burst(d, &r, 1200));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_LISTEN);
    cpa1_dev_destroy(d);
}

MW_TEST(test_cpa1_dev_call) {
    cpa1_dev_port_t port = { h_stub, l_stub, b_stub, NULL, NULL, NULL };
    cpa1_dev_t* d = cpa1_dev_create(&port, 70);
    CHECK(d != NULL);
    if (!d) return;
    cpa1_status_t st;
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.prof_tx, 0);                             // v6.0: starts at A0/C0
    CHECK_EQ_INT(st.ctrl_tx, 0);
    cpa1_r_t c;
    memset(&c, 0, sizeof c);
    c.type = CPA1_R_CALL; c.link_id = 0x1234; c.try_no = 2; c.snr = 20.f;
    uint8_t f[CPA1_R_LEN];
    float lv = 0;
    CHECK(cpa1_dev_on_call(d, &c, 1000, f, &lv));
    CHECK(fabsf(lv - (CPA1_V_START + 2 * CPA1_V_STEP)) < 0.01f);
    CHECK_EQ_INT(f[0], CPA1_R_ANSWER);
    CHECK_EQ_INT(f[6], 2);
    CHECK_EQ_INT((int8_t)f[8], 40);                          // SNR x2
    c.try_no = 9;
    CHECK(cpa1_dev_on_call(d, &c, 1500, f, &lv));
    CHECK(fabsf(lv - CPA1_V_MAX_PRE) < 0.01f);                // never above -12 before the code
    c.type = CPA1_R_ANSWER;
    CHECK(!cpa1_dev_on_call(d, &c, 1600, f, &lv));            // only CALLs are answered
    // the first OFDM burst of the new link starts at the ANSWER's level
    static cpa1_rx_t r;
    memset(&r, 0, sizeof r);
    r.ok = true; r.link_id = 0x1234; r.snr_da = 20;
    cpa1_dev_on_burst(d, &r, 3000);
    cpa1_dev_status(d, &st);
    CHECK(fabsf(st.level_dbfs - CPA1_V_MAX_PRE) < 0.01f);
    CHECK_EQ_INT(st.prof_tx, 0);
    cpa1_dev_destroy(d);
}

// ---- handshake v2 (0.3.40, audio_link.md appendix B): the device checks the code.
// Fixed random: code 181136 (first 4 bytes), then y_dev = 21..40, nonce_dev = b0..bf.
static uint8_t s_ar[52];
static size_t  s_ar_pos;
static void a_random(void* out, size_t n) {
    for (size_t i = 0; i < n; ++i, ++s_ar_pos)                // after the vector bytes: a counter
        ((uint8_t*)out)[i] = s_ar_pos < sizeof s_ar ? s_ar[s_ar_pos] : (uint8_t)(s_ar_pos * 37u + (s_ar_pos >> 8) * 11u + 5u);
}
static uint8_t (*s_blk)[CPA1_DATA_PAYLOAD];

// One PC burst carrying `rec` (a whole record) in data blocks idx0, idx0+1, ...
static bool feed_record(cpa1_dev_t* d, uint32_t link, uint16_t* idx, uint16_t seq,
                        const uint8_t* rec, size_t n, uint32_t now) {
    static cpa1_rx_t r;
    memset(&r, 0, sizeof r);
    if (!s_blk) s_blk = (uint8_t (*)[CPA1_DATA_PAYLOAD])calloc(CPA1_MAX_BLOCKS, CPA1_DATA_PAYLOAD);
    r.ok = true; r.link_id = link; r.seq = seq; r.snr_da = 20; r.blk_data = s_blk;
    for (size_t o = 0; o < n; o += CPA1_DATA_PAYLOAD) {
        const size_t k = n - o < CPA1_DATA_PAYLOAD ? n - o : CPA1_DATA_PAYLOAD;
        memcpy(s_blk[r.nblocks_ok], rec + o, k);
        r.blk_len[r.nblocks_ok] = (uint8_t)k;
        r.blk_idx[r.nblocks_ok++] = (*idx)++;
    }
    return cpa1_dev_on_burst(d, &r, now);
}

static cpa1_dev_t* new_audio_dev(void) {
    s_ar[0] = 0x10; s_ar[1] = 0x32; s_ar[2] = 0x54; s_ar[3] = 0x06;
    for (int i = 0; i < 32; ++i) s_ar[4 + i] = (uint8_t)(0x21 + i);
    for (int i = 0; i < 16; ++i) s_ar[36 + i] = (uint8_t)(0xB0 + i);
    s_ar_pos = 0;
    cpa1_dev_port_t port = { h_stub, l_stub, b_stub, NULL, NULL, a_random };
    return cpa1_dev_create(&port, 70);
}

static const char* A_HELLO = "013c000000020044332211a0a1a2a3a4a5a6a7a8a9aaabacadaeaffb0f6053f1911bcefa04e3ab62978082"
                             "eacf2b74fcabe4898961dbf9f4c5cc76056d77706331";
static const char* A_CONFIRM = "03100000009a9741f8acd36771c1d59f7d9b2e8766";

MW_TEST(test_cpa1_dev_code_v2) {
    cpa1_dev_t* d = new_audio_dev();
    CHECK(d != NULL);
    if (!d) return;
    cpa1_status_t st;
    cpa1_dev_status(d, &st);
    CHECK_EQ_STR(st.code, "181136");                    // on the listen page before any PC calls
    uint8_t rec[128];
    uint16_t idx = 0;
    size_t n = mw_test_hex(A_HELLO, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 1000));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_HANDSHAKE);
    CHECK_EQ_STR(st.peer_name, "mwpc1");
    CHECK_EQ_STR(st.code, "181136");
    // CONFIRM of appendix B: the device derived the same tag_pc as vectors.py
    n = mw_test_hex(A_CONFIRM, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 1, rec, n, 1500));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_READY);
    CHECK_EQ_STR(st.code, "");
    CHECK_EQ_INT(st.fails, 0);
    // after the session: a new code for the next one
    cpa1_dev_reset(d);
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_LISTEN);
    CHECK_EQ_INT(strlen(st.code), 6);
    CHECK(strcmp(st.code, "181136") != 0);
    cpa1_dev_destroy(d);
}

MW_TEST(test_cpa1_dev_wrong_code) {
    cpa1_dev_t* d = new_audio_dev();
    CHECK(d != NULL);
    if (!d) return;
    cpa1_status_t st;
    char prev[8] = "181136";
    for (int k = 0; k < CPA1_N_FAIL; ++k) {
        uint8_t rec[128];
        uint16_t idx = 0;
        const uint32_t link = 0x11223344u + (uint32_t)k;
        size_t n = mw_test_hex(A_HELLO, rec, sizeof rec);
        rec[7] = (uint8_t)link; rec[8] = (uint8_t)(link >> 8);  // HELLO's own link_id
        CHECK(feed_record(d, link, &idx, 0, rec, n, 1000u + 10000u * (uint32_t)k));
        cpa1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPA1_S_HANDSHAKE);
        n = mw_test_hex("0310000000", rec, sizeof rec);
        memset(rec + 5, 0x5A, 16);                           // a CONFIRM made without the code
        CHECK(feed_record(d, link, &idx, 1, rec, 21, 1500u + 10000u * (uint32_t)k));
        cpa1_dev_status(d, &st);
        CHECK_EQ_INT(st.state, CPA1_S_ABORTED);
        CHECK_EQ_INT(st.abort_reason, CPA1_E_CODE);
        CHECK_EQ_INT(st.fails, k + 1);
        CHECK(strcmp(st.code, prev) != 0);                   // a wrong code changes the code
        memcpy(prev, st.code, sizeof prev);
        cpa1_dev_reset(d);                                   // the screen goes back to listening
        cpa1_dev_status(d, &st);
        CHECK_EQ_STR(st.code, prev);                         // ...with the same (new) code
    }
    cpa1_dev_status(d, &st);
    CHECK(st.locked);
    // locked: a new call is not answered at all
    uint8_t rec[128];
    uint16_t idx = 0;
    size_t n = mw_test_hex(A_HELLO, rec, sizeof rec);
    CHECK(!feed_record(d, 0x55, &idx, 0, rec, n, 90000));
    // T_CONFIRM: HELLO_R sent, no CONFIRM -> ABORT 5, also a failed try
    cpa1_dev_destroy(d);
    d = new_audio_dev();
    idx = 0;
    n = mw_test_hex(A_HELLO, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 1000));
    cpa1_dev_tick(d, 1000 + CPA1_T_CONFIRM_MS - 1);
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_HANDSHAKE);
    cpa1_dev_tick(d, 1000 + CPA1_T_CONFIRM_MS + 1);
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_ABORTED);
    CHECK_EQ_INT(st.abort_reason, 5);
    CHECK_EQ_INT(st.fails, 1);
    // an old v1 HELLO -> ABORT 3, no try spent, nothing changes on screen
    cpa1_dev_destroy(d);
    d = new_audio_dev();
    idx = 0;
    memset(rec, 0, sizeof rec);
    rec[0] = 1; rec[1] = 39; rec[5] = 1;                    // type 1, len 39, ver 1
    CHECK(feed_record(d, 7, &idx, 0, rec, 44, 1000));
    cpa1_dev_status(d, &st);
    CHECK(st.state != CPA1_S_ABORTED);                   // silent: the PC's version probe
    CHECK_EQ_INT(st.abort_reason, 0);
    CHECK_EQ_INT(st.fails, 0);
    CHECK_EQ_STR(st.code, "181136");
    // ...and the v2 HELLO that follows on a new link works with the same code
    idx = 0;
    n = mw_test_hex(A_HELLO, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 2000));
    n = mw_test_hex(A_CONFIRM, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 1, rec, n, 2500));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_READY);
    cpa1_dev_destroy(d);
}

// ---- pairing (0.3.41, audio_link.md §10.8): the paired HELLO and its CONFIRM.
// The device's E_dev / nonce_dev come from a_random (21..40, b0..bf), so the
// PC side is computed here without demodulating HELLO_R.
static void akey(uint8_t* o, uint8_t b) { for (int i = 0; i < 32; ++i) o[i] = (uint8_t)(b + i); }
static void a_put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static void a_dev_key(void* out, size_t n) { for (size_t i = 0; i < n; ++i) ((uint8_t*)out)[i] = (uint8_t)(0x41 + i); }

// HELLO record (type 1) of a paired PC; *tag_pc = its CONFIRM if the device has s_dev.
static size_t paired_hello(uint8_t* rec, uint32_t link, const uint8_t pc_priv[32], const uint8_t id_pub[32],
                           const uint8_t s_dev[32], uint8_t tag_pc[16]) {
    uint8_t e[32], *b = rec + 5;
    akey(e, 0x71);
    b[0] = 2; b[1] = 1;
    a_put32(b + 2, link);
    for (int i = 0; i < 16; ++i) b[6 + i] = (uint8_t)(0xA0 + i);
    mw_x25519_base(b + 22, e);
    mw_pair_pc_id(id_pub, b + 54);
    b[62] = 5; memcpy(b + 63, "mwpc1", 5);
    const uint32_t n = 68;
    rec[0] = 1; a_put32(rec + 1, n);
    // the device's answer, as it will be built
    uint8_t edev[32], hr[52], isk[32], th[32], prk[32], l4[4];
    akey(edev, 0x21);
    hr[0] = 2; hr[1] = 1;
    mw_x25519_base(hr + 2, edev);
    for (int i = 0; i < 16; ++i) hr[34 + i] = (uint8_t)(0xB0 + i);
    hr[50] = CPA1_MAX_PROFILE; hr[51] = 3;
    mw_pair_isk_pc(isk, e, pc_priv, hr + 2, s_dev, b + 22, b + 2, 20);
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)"ColdPunk-audio-v2p", 18);
    a_put32(l4, link); mw_sha256_update(&c, l4, 4);
    mw_sha256_update(&c, b, n);
    mw_sha256_update(&c, hr, 52);
    mw_sha256_final(&c, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    mw_hkdf_expand(tag_pc, 16, prk, (const uint8_t*)"cpa2 confirm pc", 15);
    return 5 + n;
}

static mw_pair_table_t s_at;

MW_TEST(test_cpa1_dev_paired) {
    uint8_t pc_priv[32], S_pc[32], other[32], S_o[32], tag[16], rec[128];
    akey(pc_priv, 0x11); mw_x25519_base(S_pc, pc_priv);
    akey(other, 0x12);   mw_x25519_base(S_o, other);
    memset(&s_at, 0, sizeof s_at);
    mw_pair_new_dev_key(&s_at, a_dev_key);
    CHECK(mw_pair_add(&s_at, S_pc, (const uint8_t*)"Office", 6));
    cpa1_status_t st;

    // known PC, right keys: no code, READY, "paired", no try, code unchanged
    cpa1_dev_t* d = new_audio_dev();
    CHECK(d != NULL);
    if (!d) return;
    cpa1_dev_set_pairs(d, &s_at);
    uint16_t idx = 0;
    size_t n = paired_hello(rec, 0x11223344, pc_priv, S_pc, s_at.dev_pub, tag);
    {   // appendix A.10b (vectors3.py): HELLO and tag_pc as the Python reference
        uint8_t want[128];
        size_t w = mw_test_hex("0144000000020144332211a0a1a2a3a4a5a6a7a8a9aaabacadaeafd214723afdfe2cddbdc929b18a5e4301"
                               "7e44445fc5d6c8fcf88b1868c53f395c7085dc15e39492ca056d77706331", want, sizeof want);
        CHECK_EQ_INT(n, w);
        CHECK_EQ_MEM(rec, want, w);
        hx("ed78d0b4416a0290d8eb71b71617fa32", want, 16);
        CHECK_EQ_MEM(tag, want, 16);
    }
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 1000));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_HANDSHAKE);
    CHECK(st.paired);
    CHECK_EQ_STR(st.pair_name, "Office");
    rec[0] = 3; a_put32(rec + 1, 16); memcpy(rec + 5, tag, 16);
    CHECK(feed_record(d, 0x11223344, &idx, 1, rec, 21, 1500));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_READY);
    CHECK(st.paired);
    CHECK(!st.pair_offer);
    CHECK_EQ_INT(st.fails, 0);
    cpa1_dev_reset(d);
    cpa1_dev_status(d, &st);
    CHECK_EQ_STR(st.code, "181136");                     // a paired session uses no code
    cpa1_dev_destroy(d);

    // unknown PC: ABORT 10 sent, but the device keeps listening (no try)
    d = new_audio_dev();
    cpa1_dev_set_pairs(d, &s_at);
    idx = 0;
    n = paired_hello(rec, 0x11223344, other, S_o, s_at.dev_pub, tag);
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 1000));
    cpa1_dev_status(d, &st);
    CHECK(st.state != CPA1_S_ABORTED);
    CHECK(!st.paired);
    CHECK_EQ_INT(st.fails, 0);
    // ...and the code HELLO that follows in the same call works
    n = mw_test_hex(A_HELLO, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 1, rec, n, 1500));
    n = mw_test_hex(A_CONFIRM, rec, sizeof rec);
    CHECK(feed_record(d, 0x11223344, &idx, 2, rec, n, 2000));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_READY);
    CHECK(!st.paired);
    cpa1_dev_destroy(d);

    // the PC's ID without its key: the CONFIRM is refused, ABORT 10, a failed try
    d = new_audio_dev();
    cpa1_dev_set_pairs(d, &s_at);
    idx = 0;
    n = paired_hello(rec, 0x11223344, other, S_pc, s_at.dev_pub, tag);
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 1000));
    rec[0] = 3; a_put32(rec + 1, 16); memcpy(rec + 5, tag, 16);
    CHECK(feed_record(d, 0x11223344, &idx, 1, rec, 21, 1500));
    cpa1_dev_status(d, &st);
    CHECK_EQ_INT(st.state, CPA1_S_ABORTED);
    CHECK_EQ_INT(st.abort_reason, CPA1_E_PAIR);
    CHECK_EQ_INT(st.fails, 1);
    cpa1_dev_destroy(d);

    // no pairs table (pairing off): a paired HELLO is an unknown PC
    d = new_audio_dev();
    idx = 0;
    n = paired_hello(rec, 0x11223344, pc_priv, S_pc, s_at.dev_pub, tag);
    CHECK(feed_record(d, 0x11223344, &idx, 0, rec, n, 1000));
    cpa1_dev_status(d, &st);
    CHECK(!st.paired);
    CHECK(st.state != CPA1_S_ABORTED);
    cpa1_dev_destroy(d);
    memset(&s_at, 0, sizeof s_at);
}

int main(void) {
    printf("== test_audio ==\n");
    RUN_TEST(test_x25519_rfc7748);
    RUN_TEST(test_aead_rfc8439);
    RUN_TEST(test_hkdf_rfc5869);
    RUN_TEST(test_cpa1_crc);
    RUN_TEST(test_cpa1_header_vector);
    RUN_TEST(test_cpa1_rs_blocks);
    RUN_TEST(test_cpa1_max_level);
    RUN_TEST(test_cpa1_loopback_a3);
    RUN_TEST(test_cpa1_loopback_a6);
    RUN_TEST(test_cpa1_loopback_a0_noisy);
    RUN_TEST(test_cpa1_r_frame_noisy);
    RUN_TEST(test_cpa1_dev_listens_only);
    RUN_TEST(test_cpa1_dev_call);
    RUN_TEST(test_cpa1_dev_code_v2);
    RUN_TEST(test_cpa1_dev_wrong_code);
    RUN_TEST(test_cpa1_dev_paired);
    return mw_test_summary();
}
