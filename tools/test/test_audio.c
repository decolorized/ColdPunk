// Sound link CPA1 (0.3.38, tools/docs/audio_link.md): the crypto it adds
// (X25519, ChaCha20-Poly1305 IETF, HKDF-SHA256) against the RFC vectors, the
// FEC layer against the vectors of Appendix A, and a modem loopback through
// a simple channel (gain, offset, noise). The whole session against the
// Python PC endpoint runs in tools/audio_link (sim_c.py), not here.
#include "test_framework.h"
#include "crypto/x25519.h"
#include "crypto/aead_chacha.h"
#include "transfer/cpa1.h"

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

// ------------------------------------------------------------ device endpoint
static size_t h_stub(const uint8_t* m, size_t n, uint8_t* o, size_t cap) { (void)m; (void)n; (void)o; (void)cap; return 0; }
static bool   l_stub(uint8_t* lv, char* line, size_t cap) { (void)lv; (void)line; (void)cap; return false; }
static bool   b_stub(void) { return false; }

MW_TEST(test_cpa1_dev_listens_only) {
    cpa1_dev_port_t port = { h_stub, l_stub, b_stub, NULL, NULL };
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
    RUN_TEST(test_cpa1_dev_listens_only);
    return mw_test_summary();
}
