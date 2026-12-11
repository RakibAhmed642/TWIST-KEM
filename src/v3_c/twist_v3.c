/*
 * twist_v3.c — Constant-Time, Wedderburn-NTT Accelerated C11 Implementation
 * of TWIST-KEM v3.
 *
 * Uses OpenSSL EVP (SHA3-256, SHA3-512, SHAKE-256, RAND_bytes) for standard
 * symmetric primitives and CSPRNG, Barrett modular reduction (no secret-dependent
 * division), in-place radix-2 Cooley-Tukey Wedderburn-NTT, and constant-time
 * comparison / conditional move.
 */
#include "twist_v3.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

const twist_v3_params_t TWIST_V3_512 = {
    "TWIST-v3-512", 0x31, 2, 3, 2, 10, 4, 800, 1632, 768
};
const twist_v3_params_t TWIST_V3_768 = {
    "TWIST-v3-768", 0x32, 3, 2, 2, 10, 4, 1184, 2400, 1088
};
const twist_v3_params_t TWIST_V3_1024 = {
    "TWIST-v3-1024", 0x33, 4, 2, 2, 11, 5, 1568, 3168, 1568
};

/* =========================================================================
 * Constant-Time Helpers & Barrett Modular Reduction
 * ========================================================================= */

static inline uint16_t barrett_reduce_u32(uint32_t x) {
    /* For q = 3329, floor(2^26 / 3329) = 20159; exact for x < 3329^2 * 4 */
    uint32_t t = (uint32_t)(((uint64_t)x * 20158ULL) >> 26);
    int32_t r = (int32_t)x - (int32_t)(t * TWIST_Q);
    /* Constant-time conditional subtraction */
    r -= TWIST_Q;
    r += (r >> 31) & TWIST_Q;
    r -= TWIST_Q;
    r += (r >> 31) & TWIST_Q;
    return (uint16_t)r;
}

static inline uint16_t add_mod(uint16_t a, uint16_t b) {
    int32_t r = (int32_t)a + (int32_t)b - TWIST_Q;
    r += (r >> 31) & TWIST_Q;
    return (uint16_t)r;
}

static inline uint16_t sub_mod(uint16_t a, uint16_t b) {
    int32_t r = (int32_t)a - (int32_t)b;
    r += (r >> 31) & TWIST_Q;
    return (uint16_t)r;
}

static inline uint16_t mul_mod(uint16_t a, uint16_t b) {
    return barrett_reduce_u32((uint32_t)a * (uint32_t)b);
}

int twist_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff; /* 0 if equal, nonzero otherwise */
}

void twist_ct_cmov(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t len, uint8_t cond) {
    /* cond == 1 -> select a; cond == 0 -> select b */
    uint8_t mask = (uint8_t)(-(int8_t)(cond & 1));
    uint8_t inv = (uint8_t)(~mask);
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)((a[i] & mask) | (b[i] & inv));
    }
}

/* =========================================================================
 * Precomputed Wedderburn-NTT Tables (m = 128, q = 3329, psi = 17)
 * ========================================================================= */

static int g_initialized = 0;
static uint16_t g_psi_pow[128];
static uint16_t g_psi_inv_pow[128];
static uint8_t g_bitrev[128];
static uint16_t g_fwd_tw[7][64];
static uint16_t g_inv_tw[7][64];
static uint16_t g_m_inv = 0;

static uint16_t pow_mod_u16(uint16_t base, uint32_t exp) {
    uint32_t res = 1;
    uint32_t b = base % TWIST_Q;
    while (exp > 0) {
        if (exp & 1) res = (res * b) % TWIST_Q;
        b = (b * b) % TWIST_Q;
        exp >>= 1;
    }
    return (uint16_t)res;
}

void twist_v3_init(void) {
    if (g_initialized) return;
    uint16_t psi = 17;
    uint16_t psi_inv = pow_mod_u16(psi, TWIST_Q - 2);
    uint16_t omega = mul_mod(psi, psi);
    uint16_t omega_inv = pow_mod_u16(omega, TWIST_Q - 2);
    g_m_inv = pow_mod_u16(128, TWIST_Q - 2);

    for (int i = 0; i < 128; i++) {
        g_psi_pow[i] = pow_mod_u16(psi, (uint32_t)i);
        g_psi_inv_pow[i] = pow_mod_u16(psi_inv, (uint32_t)i);
        uint8_t rev = 0;
        int x = i;
        for (int b = 0; b < 7; b++) {
            rev = (uint8_t)((rev << 1) | (x & 1));
            x >>= 1;
        }
        g_bitrev[i] = rev;
    }

    int len = 2;
    for (int s = 0; s < 7; s++) {
        int half = len / 2;
        int step = 128 / len;
        uint16_t wf = pow_mod_u16(omega, (uint32_t)step);
        uint16_t wi = pow_mod_u16(omega_inv, (uint32_t)step);
        uint16_t cf = 1, ci = 1;
        for (int j = 0; j < half; j++) {
            g_fwd_tw[s][j] = cf;
            g_inv_tw[s][j] = ci;
            cf = mul_mod(cf, wf);
            ci = mul_mod(ci, wi);
        }
        len *= 2;
    }
    g_initialized = 1;
}

static void ntt_128(uint16_t out[128], const uint16_t in[128]) {
    uint16_t a[128];
    for (int i = 0; i < 128; i++) {
        a[g_bitrev[i]] = mul_mod(in[i], g_psi_pow[i]);
    }
    int len = 2;
    for (int s = 0; s < 7; s++) {
        int half = len / 2;
        for (int base = 0; base < 128; base += len) {
            for (int j = 0; j < half; j++) {
                uint16_t u = a[base + j];
                uint16_t v = mul_mod(a[base + j + half], g_fwd_tw[s][j]);
                a[base + j] = add_mod(u, v);
                a[base + j + half] = sub_mod(u, v);
            }
        }
        len *= 2;
    }
    memcpy(out, a, sizeof(a));
}

static void intt_128(uint16_t out[128], const uint16_t in[128]) {
    uint16_t a[128];
    for (int i = 0; i < 128; i++) {
        a[g_bitrev[i]] = in[i];
    }
    int len = 2;
    for (int s = 0; s < 7; s++) {
        int half = len / 2;
        for (int base = 0; base < 128; base += len) {
            for (int j = 0; j < half; j++) {
                uint16_t u = a[base + j];
                uint16_t v = mul_mod(a[base + j + half], g_inv_tw[s][j]);
                a[base + j] = add_mod(u, v);
                a[base + j + half] = sub_mod(u, v);
            }
        }
        len *= 2;
    }
    for (int i = 0; i < 128; i++) {
        uint16_t t = mul_mod(a[i], g_m_inv);
        out[i] = mul_mod(t, g_psi_inv_pow[i]);
    }
}

/* Wedderburn element: 64 blocks of 2x2 matrices stored flat as [64][4] (row-major: 00,01,10,11) */
typedef struct {
    uint16_t b[64][4];
} wed_elem_t;

/* Standard element in A_{128,3329}: (a0[128], a1[128]) */
typedef struct {
    uint16_t c[2][128];
} alg_elem_t;

static void to_wedderburn(wed_elem_t *out, const alg_elem_t *in) {
    uint16_t h0[128], h1[128];
    ntt_128(h0, in->c[0]);
    ntt_128(h1, in->c[1]);
    for (int j = 0; j < 64; j++) {
        out->b[j][0] = h0[j];
        out->b[j][1] = h1[j];
        out->b[j][2] = h1[127 - j];
        out->b[j][3] = h0[127 - j];
    }
}

static void from_wedderburn(alg_elem_t *out, const wed_elem_t *in) {
    uint16_t h0[128], h1[128];
    for (int j = 0; j < 64; j++) {
        h0[j] = in->b[j][0];
        h1[j] = in->b[j][1];
        h1[127 - j] = in->b[j][2];
        h0[127 - j] = in->b[j][3];
    }
    intt_128(out->c[0], h0);
    intt_128(out->c[1], h1);
}

static void wed_mul_acc(wed_elem_t *acc, const wed_elem_t *a, const wed_elem_t *b) {
    for (int j = 0; j < 64; j++) {
        uint32_t a00 = a->b[j][0], a01 = a->b[j][1], a10 = a->b[j][2], a11 = a->b[j][3];
        uint32_t b00 = b->b[j][0], b01 = b->b[j][1], b10 = b->b[j][2], b11 = b->b[j][3];
        acc->b[j][0] = barrett_reduce_u32(acc->b[j][0] + a00 * b00 + a01 * b10);
        acc->b[j][1] = barrett_reduce_u32(acc->b[j][1] + a00 * b01 + a01 * b11);
        acc->b[j][2] = barrett_reduce_u32(acc->b[j][2] + a10 * b00 + a11 * b10);
        acc->b[j][3] = barrett_reduce_u32(acc->b[j][3] + a10 * b01 + a11 * b11);
    }
}

/* =========================================================================
 * OpenSSL SHA3 / SHAKE-256 Wrappers
 * ========================================================================= */

static void sha3_256(uint8_t out[32], const uint8_t *in, size_t len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL);
    EVP_DigestUpdate(ctx, in, len);
    EVP_DigestFinal_ex(ctx, out, NULL);
    EVP_MD_CTX_free(ctx);
}

static void sha3_512(uint8_t out[64], const uint8_t *in, size_t len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha3_512(), NULL);
    EVP_DigestUpdate(ctx, in, len);
    EVP_DigestFinal_ex(ctx, out, NULL);
    EVP_MD_CTX_free(ctx);
}

static void shake256_xof(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), NULL);
    EVP_DigestUpdate(ctx, in, in_len);
    EVP_DigestFinalXOF(ctx, out, out_len);
    EVP_MD_CTX_free(ctx);
}

/* =========================================================================
 * Sampling, Packing, and Lossy Compression
 * ========================================================================= */

static void sample_uniform_wed(wed_elem_t *out, const uint8_t rho[32], uint8_t dom, uint8_t i, uint8_t j) {
    uint8_t inp[36];
    uint8_t buf[768];
    memcpy(inp, rho, 32);
    inp[32] = dom;
    inp[33] = i;
    inp[34] = j;
    uint8_t ctr = 1;
    inp[35] = ctr++;
    shake256_xof(buf, sizeof(buf), inp, sizeof(inp));

    uint16_t *flat = &out->b[0][0];
    int idx = 0, pos = 0;
    while (idx < 256) {
        if (pos + 3 > (int)sizeof(buf)) {
            inp[35] = ctr++;
            shake256_xof(buf, sizeof(buf), inp, sizeof(inp));
            pos = 0;
        }
        uint16_t d1 = (uint16_t)(buf[pos] | ((buf[pos + 1] & 0x0F) << 8));
        uint16_t d2 = (uint16_t)((buf[pos + 1] >> 4) | (buf[pos + 2] << 4));
        pos += 3;
        if (d1 < TWIST_Q) flat[idx++] = d1;
        if (idx < 256 && d2 < TWIST_Q) flat[idx++] = d2;
    }
}

static void sample_cbd_elem(alg_elem_t *out, const uint8_t seed[32], uint8_t dom, uint8_t nonce, int eta) {
    uint8_t inp[35];
    uint8_t raw[192]; /* max 256 * 2 * 3 / 8 = 192 bytes */
    size_t nbytes = (size_t)((256 * 2 * eta) / 8);
    memcpy(inp, seed, 32);
    inp[32] = dom;
    inp[33] = nonce;
    inp[34] = 0xC3;
    shake256_xof(raw, nbytes, inp, sizeof(inp));

    /* Match numpy.unpackbits (MSB-first within each byte) for exact Python-C parity */
    uint16_t *flat = &out->c[0][0];
    int bit_pos = 0;
    for (int idx = 0; idx < 256; idx++) {
        int a = 0, b = 0;
        for (int t = 0; t < eta; t++) {
            int byte_i = bit_pos >> 3;
            int bit_i = 7 - (bit_pos & 7);
            a += (raw[byte_i] >> bit_i) & 1;
            bit_pos++;
        }
        for (int t = 0; t < eta; t++) {
            int byte_i = bit_pos >> 3;
            int bit_i = 7 - (bit_pos & 7);
            b += (raw[byte_i] >> bit_i) & 1;
            bit_pos++;
        }
        int32_t val = a - b;
        val += (val >> 31) & TWIST_Q;
        flat[idx] = (uint16_t)val;
    }
}

static void pack_12bit(uint8_t *out, const uint16_t *in, size_t n) {
    for (size_t i = 0, p = 0; i < n; i += 2, p += 3) {
        uint16_t a = in[i], b = in[i + 1];
        out[p]     = (uint8_t)(a & 0xFF);
        out[p + 1] = (uint8_t)(((a >> 8) & 0x0F) | ((b & 0x0F) << 4));
        out[p + 2] = (uint8_t)((b >> 4) & 0xFF);
    }
}

static int unpack_12bit(uint16_t *out, const uint8_t *in, size_t n) {
    uint16_t bad = 0;
    for (size_t i = 0, p = 0; i < n; i += 2, p += 3) {
        uint16_t a = (uint16_t)(in[p] | ((in[p + 1] & 0x0F) << 8));
        uint16_t b = (uint16_t)((in[p + 1] >> 4) | (in[p + 2] << 4));
        out[i] = a;
        out[i + 1] = b;
        bad |= (uint16_t)((a >= TWIST_Q) | (b >= TWIST_Q));
    }
    return bad ? -1 : 0;
}

static inline uint16_t comp_d(uint16_t x, int d) {
    uint32_t scale = 1U << d;
    return (uint16_t)((((uint32_t)x * scale + (TWIST_Q / 2)) / TWIST_Q) & (scale - 1));
}

static inline uint16_t decomp_d(uint16_t y, int d) {
    uint32_t scale = 1U << d;
    return (uint16_t)(((uint32_t)y * TWIST_Q + (scale / 2)) >> d);
}

static void pack_comp_d(uint8_t *out, const uint16_t *in, size_t n, int d) {
    if (d == 4) {
        for (size_t i = 0; i < n; i += 2) {
            out[i / 2] = (uint8_t)(comp_d(in[i], 4) | (comp_d(in[i + 1], 4) << 4));
        }
    } else if (d == 10) {
        for (size_t i = 0, p = 0; i < n; i += 4, p += 5) {
            uint16_t c0 = comp_d(in[i], 10), c1 = comp_d(in[i + 1], 10);
            uint16_t c2 = comp_d(in[i + 2], 10), c3 = comp_d(in[i + 3], 10);
            out[p]     = (uint8_t)(c0 & 0xFF);
            out[p + 1] = (uint8_t)(((c0 >> 8) & 0x03) | ((c1 & 0x3F) << 2));
            out[p + 2] = (uint8_t)(((c1 >> 6) & 0x0F) | ((c2 & 0x0F) << 4));
            out[p + 3] = (uint8_t)(((c2 >> 4) & 0x3F) | ((c3 & 0x03) << 6));
            out[p + 4] = (uint8_t)((c3 >> 2) & 0xFF);
        }
    } else if (d == 5) {
        for (size_t i = 0, p = 0; i < n; i += 8, p += 5) {
            uint16_t c[8];
            for (int t = 0; t < 8; t++) c[t] = comp_d(in[i + t], 5);
            out[p]     = (uint8_t)(c[0] | ((c[1] & 0x07) << 5));
            out[p + 1] = (uint8_t)((c[1] >> 3) | (c[2] << 2) | ((c[3] & 0x01) << 7));
            out[p + 2] = (uint8_t)((c[3] >> 1) | ((c[4] & 0x0F) << 4));
            out[p + 3] = (uint8_t)((c[4] >> 4) | (c[5] << 1) | ((c[6] & 0x03) << 6));
            out[p + 4] = (uint8_t)((c[6] >> 2) | (c[7] << 3));
        }
    } else if (d == 11) {
        for (size_t i = 0, p = 0; i < n; i += 8, p += 11) {
            uint16_t c[8];
            for (int t = 0; t < 8; t++) c[t] = comp_d(in[i + t], 11);
            out[p]      = (uint8_t)(c[0] & 0xFF);
            out[p + 1]  = (uint8_t)(((c[0] >> 8) & 0x07) | ((c[1] & 0x1F) << 3));
            out[p + 2]  = (uint8_t)(((c[1] >> 5) & 0x3F) | ((c[2] & 0x03) << 6));
            out[p + 3]  = (uint8_t)((c[2] >> 2) & 0xFF);
            out[p + 4]  = (uint8_t)(((c[2] >> 10) & 0x01) | ((c[3] & 0x7F) << 1));
            out[p + 5]  = (uint8_t)(((c[3] >> 7) & 0x0F) | ((c[4] & 0x0F) << 4));
            out[p + 6]  = (uint8_t)(((c[4] >> 4) & 0x7F) | ((c[5] & 0x01) << 7));
            out[p + 7]  = (uint8_t)((c[5] >> 1) & 0xFF);
            out[p + 8]  = (uint8_t)(((c[5] >> 9) & 0x03) | ((c[6] & 0x3F) << 2));
            out[p + 9]  = (uint8_t)(((c[6] >> 6) & 0x1F) | ((c[7] & 0x07) << 5));
            out[p + 10] = (uint8_t)((c[7] >> 3) & 0xFF);
        }
    }
}

static void unpack_decomp_d(uint16_t *out, const uint8_t *in, size_t n, int d) {
    if (d == 4) {
        for (size_t i = 0; i < n; i += 2) {
            out[i]     = decomp_d((uint16_t)(in[i / 2] & 0x0F), 4);
            out[i + 1] = decomp_d((uint16_t)((in[i / 2] >> 4) & 0x0F), 4);
        }
    } else if (d == 10) {
        for (size_t i = 0, p = 0; i < n; i += 4, p += 5) {
            out[i]     = decomp_d((uint16_t)(in[p] | ((in[p + 1] & 0x03) << 8)), 10);
            out[i + 1] = decomp_d((uint16_t)((in[p + 1] >> 2) | ((in[p + 2] & 0x0F) << 6)), 10);
            out[i + 2] = decomp_d((uint16_t)((in[p + 2] >> 4) | ((in[p + 3] & 0x3F) << 4)), 10);
            out[i + 3] = decomp_d((uint16_t)((in[p + 3] >> 6) | ((uint16_t)in[p + 4] << 2)), 10);
        }
    } else if (d == 5) {
        for (size_t i = 0, p = 0; i < n; i += 8, p += 5) {
            out[i]     = decomp_d((uint16_t)(in[p] & 0x1F), 5);
            out[i + 1] = decomp_d((uint16_t)(((in[p] >> 5) | (in[p + 1] << 3)) & 0x1F), 5);
            out[i + 2] = decomp_d((uint16_t)((in[p + 1] >> 2) & 0x1F), 5);
            out[i + 3] = decomp_d((uint16_t)(((in[p + 1] >> 7) | (in[p + 2] << 1)) & 0x1F), 5);
            out[i + 4] = decomp_d((uint16_t)(((in[p + 2] >> 4) | (in[p + 3] << 4)) & 0x1F), 5);
            out[i + 5] = decomp_d((uint16_t)((in[p + 3] >> 1) & 0x1F), 5);
            out[i + 6] = decomp_d((uint16_t)(((in[p + 3] >> 6) | (in[p + 4] << 2)) & 0x1F), 5);
            out[i + 7] = decomp_d((uint16_t)((in[p + 4] >> 3) & 0x1F), 5);
        }
    } else if (d == 11) {
        for (size_t i = 0, p = 0; i < n; i += 8, p += 11) {
            out[i]     = decomp_d((uint16_t)(in[p] | ((in[p + 1] & 0x07) << 8)), 11);
            out[i + 1] = decomp_d((uint16_t)((in[p + 1] >> 3) | ((in[p + 2] & 0x3F) << 5)), 11);
            out[i + 2] = decomp_d((uint16_t)((in[p + 2] >> 6) | ((uint16_t)in[p + 3] << 2) | ((in[p + 4] & 0x01) << 10)), 11);
            out[i + 3] = decomp_d((uint16_t)((in[p + 4] >> 1) | ((in[p + 5] & 0x0F) << 7)), 11);
            out[i + 4] = decomp_d((uint16_t)((in[p + 5] >> 4) | ((in[p + 6] & 0x7F) << 4)), 11);
            out[i + 5] = decomp_d((uint16_t)((in[p + 6] >> 7) | ((uint16_t)in[p + 7] << 1) | ((in[p + 8] & 0x03) << 9)), 11);
            out[i + 6] = decomp_d((uint16_t)((in[p + 8] >> 2) | ((in[p + 9] & 0x1F) << 6)), 11);
            out[i + 7] = decomp_d((uint16_t)((in[p + 9] >> 5) | ((uint16_t)in[p + 10] << 3)), 11);
        }
    }
}

/* =========================================================================
 * Core IND-CPA PKE
 * ========================================================================= */

static void pke_keygen(uint8_t *pk, uint8_t *sk_pke, const uint8_t d_seed[32], const twist_v3_params_t *p) {
    uint8_t in[34], g[64];
    memcpy(in, d_seed, 32);
    in[32] = p->domain_id;
    in[33] = (uint8_t)p->k;
    sha3_512(g, in, 34);
    const uint8_t *rho = g;
    const uint8_t *sigma = g + 32;

    wed_elem_t s_hat[TWIST_MAX_K], e_hat[TWIST_MAX_K], t_hat[TWIST_MAX_K];
    for (int i = 0; i < p->k; i++) {
        alg_elem_t si, ei;
        sample_cbd_elem(&si, sigma, p->domain_id, (uint8_t)i, p->eta1);
        sample_cbd_elem(&ei, sigma, p->domain_id, (uint8_t)(p->k + i), p->eta1);
        to_wedderburn(&s_hat[i], &si);
        to_wedderburn(&e_hat[i], &ei);
    }

    for (int j = 0; j < p->k; j++) {
        t_hat[j] = e_hat[j];
        for (int i = 0; i < p->k; i++) {
            wed_elem_t Hij;
            sample_uniform_wed(&Hij, rho, p->domain_id, (uint8_t)i, (uint8_t)j);
            wed_mul_acc(&t_hat[j], &s_hat[i], &Hij);
        }
    }

    memcpy(pk, rho, 32);
    for (int i = 0; i < p->k; i++) {
        pack_12bit(pk + 32 + i * 384, &t_hat[i].b[0][0], 256);
        pack_12bit(sk_pke + i * 384, &s_hat[i].b[0][0], 256);
    }
}

static int pke_encrypt(uint8_t *ct, const uint8_t *pk, const uint8_t msg[32], const uint8_t coins[32], const twist_v3_params_t *p) {
    wed_elem_t t_hat[TWIST_MAX_K], r_hat[TWIST_MAX_K];
    for (int i = 0; i < p->k; i++) {
        if (unpack_12bit(&t_hat[i].b[0][0], pk + 32 + i * 384, 256) != 0) return -1;
        alg_elem_t ri;
        sample_cbd_elem(&ri, coins, p->domain_id, (uint8_t)i, p->eta1);
        to_wedderburn(&r_hat[i], &ri);
    }

    const uint8_t *rho = pk;
    size_t u_elem_bytes = (size_t)((256 * p->du) / 8);
    for (int i = 0; i < p->k; i++) {
        wed_elem_t acc;
        memset(&acc, 0, sizeof(acc));
        for (int j = 0; j < p->k; j++) {
            wed_elem_t Hij;
            sample_uniform_wed(&Hij, rho, p->domain_id, (uint8_t)i, (uint8_t)j);
            wed_mul_acc(&acc, &Hij, &r_hat[j]);
        }
        alg_elem_t u_i, e1_i;
        from_wedderburn(&u_i, &acc);
        sample_cbd_elem(&e1_i, coins, p->domain_id, (uint8_t)(p->k + i), p->eta2);
        for (int t = 0; t < 256; t++) {
            (&u_i.c[0][0])[t] = add_mod((&u_i.c[0][0])[t], (&e1_i.c[0][0])[t]);
        }
        pack_comp_d(ct + i * u_elem_bytes, &u_i.c[0][0], 256, p->du);
    }

    wed_elem_t tr_acc;
    memset(&tr_acc, 0, sizeof(tr_acc));
    for (int i = 0; i < p->k; i++) {
        wed_mul_acc(&tr_acc, &t_hat[i], &r_hat[i]);
    }
    alg_elem_t v, e2;
    from_wedderburn(&v, &tr_acc);
    sample_cbd_elem(&e2, coins, p->domain_id, (uint8_t)(2 * p->k), p->eta2);

    uint16_t half_q = (TWIST_Q + 1) / 2;
    uint16_t *v_flat = &v.c[0][0];
    uint16_t *e2_flat = &e2.c[0][0];
    for (int i = 0; i < 256; i++) {
        uint16_t bit = (uint16_t)((msg[i >> 3] >> (i & 7)) & 1);
        uint16_t m_enc = (uint16_t)(-(int16_t)bit & half_q);
        v_flat[i] = add_mod(add_mod(v_flat[i], e2_flat[i]), m_enc);
    }
    pack_comp_d(ct + (size_t)p->k * u_elem_bytes, v_flat, 256, p->dv);
    return 0;
}

static void pke_decrypt(uint8_t msg[32], const uint8_t *sk_pke, const uint8_t *ct, const twist_v3_params_t *p) {
    wed_elem_t s_hat[TWIST_MAX_K], su_acc;
    memset(&su_acc, 0, sizeof(su_acc));
    size_t u_elem_bytes = (size_t)((256 * p->du) / 8);

    for (int i = 0; i < p->k; i++) {
        unpack_12bit(&s_hat[i].b[0][0], sk_pke + i * 384, 256);
        alg_elem_t u_i;
        wed_elem_t u_hat;
        unpack_decomp_d(&u_i.c[0][0], ct + i * u_elem_bytes, 256, p->du);
        to_wedderburn(&u_hat, &u_i);
        wed_mul_acc(&su_acc, &s_hat[i], &u_hat);
    }

    alg_elem_t su, v;
    from_wedderburn(&su, &su_acc);
    unpack_decomp_d(&v.c[0][0], ct + (size_t)p->k * u_elem_bytes, 256, p->dv);

    memset(msg, 0, 32);
    const uint16_t *v_flat = &v.c[0][0];
    const uint16_t *su_flat = &su.c[0][0];
    int32_t half_q = (TWIST_Q + 1) / 2;
    int32_t q4 = TWIST_Q / 4;

    for (int i = 0; i < 256; i++) {
        int32_t w = (int32_t)sub_mod(v_flat[i], su_flat[i]);
        int32_t diff = w - half_q;
        /* Constant-time |diff| */
        int32_t sign = diff >> 31;
        int32_t abs_d = (diff ^ sign) - sign;
        /* Constant-time (abs_d < q4) */
        uint32_t bit = (uint32_t)((abs_d - q4) >> 31) & 1U;
        msg[i >> 3] |= (uint8_t)(bit << (i & 7));
    }
}

/* =========================================================================
 * IND-CCA2 KEM API
 * ========================================================================= */

int twist_v3_keygen_derand(uint8_t *pk, uint8_t *sk, const uint8_t seed_64[64], const twist_v3_params_t *p) {
    twist_v3_init();
    size_t sk_pke_len = (size_t)p->k * 384;
    pke_keygen(pk, sk, seed_64, p);
    memcpy(sk + sk_pke_len, pk, p->pk_bytes);
    sha3_256(sk + sk_pke_len + p->pk_bytes, pk, p->pk_bytes);
    memcpy(sk + sk_pke_len + p->pk_bytes + 32, seed_64 + 32, 32);
    return 0;
}

int twist_v3_keygen(uint8_t *pk, uint8_t *sk, const twist_v3_params_t *p) {
    uint8_t seed[64];
    if (RAND_bytes(seed, sizeof(seed)) != 1) return -1;
    int rc = twist_v3_keygen_derand(pk, sk, seed, p);
    OPENSSL_cleanse(seed, sizeof(seed));
    return rc;
}

int twist_v3_encaps_derand(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t mu[32], const twist_v3_params_t *p) {
    twist_v3_init();
    /* Modulus check on pk */
    wed_elem_t tmp;
    for (int i = 0; i < p->k; i++) {
        if (unpack_12bit(&tmp.b[0][0], pk + 32 + i * 384, 256) != 0) return -1;
    }
    uint8_t buf[65], g[64];
    memcpy(buf, mu, 32);
    sha3_256(buf + 32, pk, p->pk_bytes);
    buf[64] = p->domain_id;
    sha3_512(g, buf, 65);
    memcpy(ss, g, 32);
    int rc = pke_encrypt(ct, pk, mu, g + 32, p);
    OPENSSL_cleanse(g, sizeof(g));
    return rc;
}

int twist_v3_encaps(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const twist_v3_params_t *p) {
    uint8_t mu[32];
    if (RAND_bytes(mu, sizeof(mu)) != 1) return -1;
    int rc = twist_v3_encaps_derand(ct, ss, pk, mu, p);
    OPENSSL_cleanse(mu, sizeof(mu));
    return rc;
}

int twist_v3_decaps(uint8_t ss[32], const uint8_t *sk, const uint8_t *ct, const twist_v3_params_t *p) {
    twist_v3_init();
    size_t sk_pke_len = (size_t)p->k * 384;
    const uint8_t *sk_pke = sk;
    const uint8_t *pk = sk + sk_pke_len;
    const uint8_t *h_pk = sk + sk_pke_len + p->pk_bytes;
    const uint8_t *z = sk + sk_pke_len + p->pk_bytes + 32;

    uint8_t mu_p[32], g_in[65], g_p[64], ct_reenc[TWIST_MAX_CT_BYTES];
    uint8_t rej_in[32 + TWIST_MAX_CT_BYTES + 1], k_rej[32];

    pke_decrypt(mu_p, sk_pke, ct, p);
    memcpy(g_in, mu_p, 32);
    memcpy(g_in + 32, h_pk, 32);
    g_in[64] = p->domain_id;
    sha3_512(g_p, g_in, 65);

    pke_encrypt(ct_reenc, pk, mu_p, g_p + 32, p);

    memcpy(rej_in, z, 32);
    memcpy(rej_in + 32, ct, p->ct_bytes);
    rej_in[32 + p->ct_bytes] = p->domain_id;
    shake256_xof(k_rej, 32, rej_in, 32 + p->ct_bytes + 1);

    int diff = twist_ct_memcmp(ct, ct_reenc, p->ct_bytes);
    uint8_t eq = (uint8_t)((uint32_t)(diff - 1) >> 31); /* 1 iff diff == 0 */
    twist_ct_cmov(ss, g_p, k_rej, 32, eq);

    OPENSSL_cleanse(mu_p, sizeof(mu_p));
    OPENSSL_cleanse(g_p, sizeof(g_p));
    OPENSSL_cleanse(k_rej, sizeof(k_rej));
    return 0;
}
