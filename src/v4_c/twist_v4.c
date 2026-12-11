#include "twist_v4.h"
#include <openssl/evp.h>
#include <string.h>

#define Q TWIST_V4_Q
#define N TWIST_V4_N
#define MAX_K 4

const twist_v4_params_t TWIST_V4_512  = {"TWIST-v4-512",  2, 6, 4, 11, 5,  864, 1760,  864};
const twist_v4_params_t TWIST_V4_768  = {"TWIST-v4-768",  3, 5, 4, 11, 5, 1280, 2592, 1216};
const twist_v4_params_t TWIST_V4_1024 = {"TWIST-v4-1024", 4, 4, 4, 11, 5, 1696, 3424, 1568};

/* Constant-time Barrett reduction for Q = 7681: floor(2^28 / 7681) = 34947 */
static inline int32_t ct_cond_sub_q(int32_t x) {
    int32_t d = x - Q;
    int32_t mask = d >> 31; /* -1 if x < Q, 0 if x >= Q */
    return d + (Q & mask);
}

static inline int32_t barrett_u32(uint32_t x) {
    uint64_t t = ((uint64_t)x * 34947ULL) >> 28;
    int32_t r = (int32_t)(x - (uint32_t)(t * (uint64_t)Q));
    return ct_cond_sub_q(r);
}

static inline int32_t ct_add_q(int32_t a, int32_t b) {
    return ct_cond_sub_q(a + b);
}

static inline int32_t ct_sub_q(int32_t a, int32_t b) {
    int32_t d = a - b;
    int32_t mask = d >> 31;
    return d + (Q & mask);
}

static inline uint8_t ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint32_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint32_t)(a[i] ^ b[i]);
    return (uint8_t)((~diff & (diff - 1U)) >> 31);
}

static inline void ct_cmov(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t len, uint8_t sel) {
    uint8_t mask = (uint8_t)(-(int8_t)(sel & 1U));
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)((a[i] & mask) | (b[i] & (uint8_t)(~mask)));
    }
}

static uint16_t modpow(uint32_t base, uint32_t exp) {
    uint32_t r = 1;
    base %= Q;
    while (exp > 0) {
        if (exp & 1U) r = (r * base) % Q;
        base = (base * base) % Q;
        exp >>= 1;
    }
    return (uint16_t)r;
}

static uint16_t PSI_POW[N];
static uint16_t PSI_INV_POW[N];
static uint16_t BITREV[N];
static uint16_t FWD_TW[8][128];
static uint16_t INV_TW[8][128];
static uint16_t N_INV_Q;
static int TABLES_READY = 0;

void twist_v4_init_tables(void) {
    if (TABLES_READY) return;
    uint16_t psi = TWIST_V4_PSI;
    uint16_t psi_inv = modpow(psi, Q - 2);
    uint16_t omega = modpow(psi, 2);
    uint16_t omega_inv = modpow(omega, Q - 2);
    N_INV_Q = modpow(N, Q - 2);

    for (int i = 0; i < N; i++) {
        PSI_POW[i] = modpow(psi, (uint32_t)i);
        PSI_INV_POW[i] = modpow(psi_inv, (uint32_t)i);
        int r = 0, x = i;
        for (int b = 0; b < 8; b++) { r = (r << 1) | (x & 1); x >>= 1; }
        BITREV[i] = (uint16_t)r;
    }
    for (int s = 0; s < 8; s++) {
        int len = 1 << (s + 1);
        int half = len >> 1;
        uint16_t wf = modpow(omega, (uint32_t)(N / len));
        uint16_t wi = modpow(omega_inv, (uint32_t)(N / len));
        uint32_t pf = 1, pi = 1;
        for (int j = 0; j < half; j++) {
            FWD_TW[s][j] = (uint16_t)pf;
            INV_TW[s][j] = (uint16_t)pi;
            pf = (pf * wf) % Q;
            pi = (pi * wi) % Q;
        }
    }
    TABLES_READY = 1;
}

static void ntt256(int32_t out[N], const int32_t in[N]) {
    int32_t tmp[N];
    for (int i = 0; i < N; i++) tmp[i] = barrett_u32((uint32_t)in[i] * (uint32_t)PSI_POW[i]);
    for (int i = 0; i < N; i++) out[i] = tmp[BITREV[i]];
    for (int s = 0; s < 8; s++) {
        int len = 1 << (s + 1);
        int half = len >> 1;
        for (int start = 0; start < N; start += len) {
            for (int j = 0; j < half; j++) {
                int32_t u = out[start + j];
                int32_t t = barrett_u32((uint32_t)out[start + j + half] * (uint32_t)FWD_TW[s][j]);
                out[start + j]        = ct_add_q(u, t);
                out[start + j + half] = ct_sub_q(u, t);
            }
        }
    }
}

static void intt256(int32_t out[N], const int32_t in[N]) {
    for (int i = 0; i < N; i++) out[i] = in[BITREV[i]];
    for (int s = 0; s < 8; s++) {
        int len = 1 << (s + 1);
        int half = len >> 1;
        for (int start = 0; start < N; start += len) {
            for (int j = 0; j < half; j++) {
                int32_t u = out[start + j];
                int32_t t = barrett_u32((uint32_t)out[start + j + half] * (uint32_t)INV_TW[s][j]);
                out[start + j]        = ct_add_q(u, t);
                out[start + j + half] = ct_sub_q(u, t);
            }
        }
    }
    for (int i = 0; i < N; i++) {
        int32_t sc = barrett_u32((uint32_t)out[i] * (uint32_t)N_INV_Q);
        out[i] = barrett_u32((uint32_t)sc * (uint32_t)PSI_INV_POW[i]);
    }
}

static void sha3_256(uint8_t out[32], const uint8_t *in, size_t len) {
    unsigned int olen = 32;
    EVP_Digest(in, len, out, &olen, EVP_sha3_256(), NULL);
}

static void sha3_512(uint8_t out[64], const uint8_t *in, size_t len) {
    unsigned int olen = 64;
    EVP_Digest(in, len, out, &olen, EVP_sha3_512(), NULL);
}

static void shake_xof(const EVP_MD *md, uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, md, NULL);
    EVP_DigestUpdate(ctx, in, inlen);
    EVP_DigestFinalXOF(ctx, out, outlen);
    EVP_MD_CTX_free(ctx);
}

static void sample_ntt_poly(int32_t out[N], const uint8_t rho[32], uint8_t row, uint8_t col) {
    uint8_t seed[34];
    uint8_t buf[768];
    memcpy(seed, rho, 32);
    seed[32] = row;
    seed[33] = col;
    shake_xof(EVP_shake128(), buf, sizeof(buf), seed, sizeof(seed));
    int idx = 0, pos = 0;
    while (idx < N) {
        uint16_t v = (uint16_t)(((uint16_t)buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0x1FFFU);
        pos += 2;
        if (v < Q) out[idx++] = (int32_t)v;
    }
}

static void sample_cbd_poly(int32_t out[N], const uint8_t seed[32], uint8_t nonce, int eta) {
    uint8_t in[33];
    uint8_t buf[384]; /* max eta=6 -> 256*12/8 = 384 bytes */
    size_t nbytes = (size_t)((N * 2 * eta) / 8);
    memcpy(in, seed, 32);
    in[32] = nonce;
    shake_xof(EVP_shake256(), buf, nbytes, in, 33);

    int bitpos = 0;
    for (int i = 0; i < N; i++) {
        int32_t a = 0, b = 0;
        for (int j = 0; j < eta; j++) {
            a += (buf[bitpos >> 3] >> (bitpos & 7)) & 1;
            bitpos++;
        }
        for (int j = 0; j < eta; j++) {
            b += (buf[bitpos >> 3] >> (bitpos & 7)) & 1;
            bitpos++;
        }
        out[i] = ct_sub_q(a, b);
    }
}

static void pack_bits(uint8_t *out, const int32_t *in, size_t count, int d_bits) {
    uint64_t acc = 0;
    int acc_bits = 0;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        acc |= ((uint64_t)(in[i])) << acc_bits;
        acc_bits += d_bits;
        while (acc_bits >= 8) {
            out[pos++] = (uint8_t)(acc & 0xFFU);
            acc >>= 8;
            acc_bits -= 8;
        }
    }
}

static int unpack_bits(int32_t *out, const uint8_t *in, size_t count, int d_bits, int validate_q) {
    uint64_t acc = 0;
    int acc_bits = 0;
    size_t pos = 0;
    uint32_t mask = (1U << d_bits) - 1U;
    uint32_t invalid = 0;
    for (size_t i = 0; i < count; i++) {
        while (acc_bits < d_bits) {
            acc |= ((uint64_t)in[pos++]) << acc_bits;
            acc_bits += 8;
        }
        uint32_t v = (uint32_t)(acc & mask);
        acc >>= d_bits;
        acc_bits -= d_bits;
        out[i] = (int32_t)v;
        if (validate_q) invalid |= (uint32_t)(v >= Q);
    }
    return invalid ? -1 : 0;
}

static inline int32_t compress_coeff(int32_t x, int d_bits) {
    uint64_t num = (((uint64_t)x) << d_bits) + (uint64_t)(Q / 2);
    return (int32_t)((num / (uint64_t)Q) & ((1ULL << d_bits) - 1ULL));
}

static inline int32_t decompress_coeff(int32_t y, int d_bits) {
    uint64_t num = (uint64_t)y * (uint64_t)Q + (1ULL << (d_bits - 1));
    return barrett_u32((uint32_t)(num >> d_bits));
}

static int pke_encrypt(const twist_v4_params_t *p, uint8_t *ct,
                       const uint8_t *pk, const uint8_t msg[32], const uint8_t coins[32]) {
    int k = p->k;
    int32_t t[MAX_K][N], t_hat[MAX_K][N];
    if (unpack_bits(&t[0][0], pk, (size_t)(k * N), 13, 1) != 0) return -1;
    const uint8_t *rho = pk + (size_t)(k * 416);

    int32_t r[MAX_K][N], r_hat[MAX_K][N], e1[MAX_K][N], e2[N];
    for (int i = 0; i < k; i++) {
        ntt256(t_hat[i], t[i]);
        sample_cbd_poly(r[i], coins, (uint8_t)i, p->eta1);
        ntt256(r_hat[i], r[i]);
        sample_cbd_poly(e1[i], coins, (uint8_t)(k + i), p->eta2);
    }
    sample_cbd_poly(e2, coins, (uint8_t)(2 * k), p->eta2);

    int32_t u_hat[MAX_K][N];
    memset(u_hat, 0, sizeof(u_hat));
    int32_t a_ij[N];
    for (int j = 0; j < k; j++) {
        for (int i = 0; i < k; i++) {
            sample_ntt_poly(a_ij, rho, (uint8_t)j, (uint8_t)i);
            for (int m = 0; m < N; m++) {
                int32_t prod = barrett_u32((uint32_t)a_ij[m] * (uint32_t)r_hat[j][m]);
                u_hat[i][m] = ct_add_q(u_hat[i][m], prod);
            }
        }
    }

    int32_t u_comp[MAX_K * N];
    int32_t u_poly[N];
    for (int i = 0; i < k; i++) {
        intt256(u_poly, u_hat[i]);
        for (int m = 0; m < N; m++) {
            int32_t val = ct_add_q(u_poly[m], e1[i][m]);
            u_comp[i * N + m] = compress_coeff(val, p->du);
        }
    }

    int32_t v_hat[N], v_poly[N], v_comp[N];
    memset(v_hat, 0, sizeof(v_hat));
    for (int i = 0; i < k; i++) {
        for (int m = 0; m < N; m++) {
            int32_t prod = barrett_u32((uint32_t)t_hat[i][m] * (uint32_t)r_hat[i][m]);
            v_hat[m] = ct_add_q(v_hat[m], prod);
        }
    }
    intt256(v_poly, v_hat);
    for (int m = 0; m < N; m++) {
        int32_t bit = (msg[m >> 3] >> (m & 7)) & 1;
        int32_t m_enc = bit * ((Q + 1) / 2);
        int32_t val = ct_add_q(ct_add_q(v_poly[m], e2[m]), m_enc);
        v_comp[m] = compress_coeff(val, p->dv);
    }

    size_t u_bytes = (size_t)((k * N * p->du) / 8);
    pack_bits(ct, u_comp, (size_t)(k * N), p->du);
    pack_bits(ct + u_bytes, v_comp, N, p->dv);
    return 0;
}

int twist_v4_keygen_det(const twist_v4_params_t *p, uint8_t *pk, uint8_t *sk,
                        const uint8_t d[32], const uint8_t z[32]) {
    twist_v4_init_tables();
    int k = p->k;
    uint8_t g[64];
    sha3_512(g, d, 32);
    const uint8_t *rho = g;
    const uint8_t *sigma = g + 32;

    int32_t s[MAX_K][N], s_hat[MAX_K][N], e[MAX_K][N], e_hat[MAX_K][N];
    for (int i = 0; i < k; i++) {
        sample_cbd_poly(s[i], sigma, (uint8_t)i, p->eta1);
        ntt256(s_hat[i], s[i]);
        sample_cbd_poly(e[i], sigma, (uint8_t)(k + i), p->eta1);
        ntt256(e_hat[i], e[i]);
    }

    int32_t t[MAX_K][N], t_hat[N], a_ij[N];
    for (int i = 0; i < k; i++) {
        memcpy(t_hat, e_hat[i], sizeof(t_hat));
        for (int j = 0; j < k; j++) {
            sample_ntt_poly(a_ij, rho, (uint8_t)i, (uint8_t)j);
            for (int m = 0; m < N; m++) {
                int32_t prod = barrett_u32((uint32_t)a_ij[m] * (uint32_t)s_hat[j][m]);
                t_hat[m] = ct_add_q(t_hat[m], prod);
            }
        }
        intt256(t[i], t_hat);
    }

    size_t s_bytes = (size_t)(k * 416);
    pack_bits(pk, &t[0][0], (size_t)(k * N), 13);
    memcpy(pk + s_bytes, rho, 32);

    uint8_t h_pk[32];
    sha3_256(h_pk, pk, p->pk_bytes);
    pack_bits(sk, &s[0][0], (size_t)(k * N), 13);
    memcpy(sk + s_bytes, pk, p->pk_bytes);
    memcpy(sk + s_bytes + p->pk_bytes, h_pk, 32);
    memcpy(sk + s_bytes + p->pk_bytes + 32, z, 32);
    return 0;
}

int twist_v4_encaps_det(const twist_v4_params_t *p, uint8_t *ct, uint8_t ss[32],
                        const uint8_t *pk, const uint8_t m[32]) {
    twist_v4_init_tables();
    uint8_t in[64], g[64], k_in[64];
    memcpy(in, m, 32);
    sha3_256(in + 32, pk, p->pk_bytes);
    sha3_512(g, in, 64);

    if (pke_encrypt(p, ct, pk, m, g + 32) != 0) return -1;

    memcpy(k_in, g, 32);
    sha3_256(k_in + 32, ct, p->ct_bytes);
    shake_xof(EVP_shake256(), ss, 32, k_in, 64);
    return 0;
}

int twist_v4_decaps(const twist_v4_params_t *p, uint8_t ss[32],
                    const uint8_t *sk, const uint8_t *ct) {
    twist_v4_init_tables();
    int k = p->k;
    size_t s_bytes = (size_t)(k * 416);
    int32_t s[MAX_K][N], s_hat[MAX_K][N];
    unpack_bits(&s[0][0], sk, (size_t)(k * N), 13, 0);
    const uint8_t *pk   = sk + s_bytes;
    const uint8_t *h_pk = pk + p->pk_bytes;
    const uint8_t *z    = h_pk + 32;

    size_t u_bytes = (size_t)((k * N * p->du) / 8);
    int32_t u_raw[MAX_K * N], v_raw[N], u_poly[N], u_hat[N];
    unpack_bits(u_raw, ct, (size_t)(k * N), p->du, 0);
    unpack_bits(v_raw, ct + u_bytes, N, p->dv, 0);

    int32_t su_hat[N], su_poly[N];
    memset(su_hat, 0, sizeof(su_hat));
    for (int i = 0; i < k; i++) {
        ntt256(s_hat[i], s[i]);
        for (int m = 0; m < N; m++) u_poly[m] = decompress_coeff(u_raw[i * N + m], p->du);
        ntt256(u_hat, u_poly);
        for (int m = 0; m < N; m++) {
            int32_t prod = barrett_u32((uint32_t)s_hat[i][m] * (uint32_t)u_hat[m]);
            su_hat[m] = ct_add_q(su_hat[m], prod);
        }
    }
    intt256(su_poly, su_hat);

    /* Branchless message bit recovery */
    uint8_t m_prime[32];
    memset(m_prime, 0, 32);
    for (int m = 0; m < N; m++) {
        int32_t v_val = decompress_coeff(v_raw[m], p->dv);
        int32_t w = ct_sub_q(v_val, su_poly[m]);
        /* centered in [-Q/2, Q/2]: bit = 1 iff Q/4 < w < 3Q/4 */
        int32_t ge_lo = (w - (Q / 4 + 1)) >> 31;       /* 0 if w > Q/4, -1 else */
        int32_t le_hi = ((3 * Q / 4) - w) >> 31;       /* 0 if w <= 3Q/4, -1 else */
        uint8_t bit = (uint8_t)((~(ge_lo | le_hi)) & 1);
        m_prime[m >> 3] |= (uint8_t)(bit << (m & 7));
    }

    uint8_t in[64], g_prime[64], ct_prime[2048];
    memcpy(in, m_prime, 32);
    memcpy(in + 32, h_pk, 32);
    sha3_512(g_prime, in, 64);

    pke_encrypt(p, ct_prime, pk, m_prime, g_prime + 32);

    uint8_t h_ct[32], k_in[64], k_ok[32], k_rej[32];
    sha3_256(h_ct, ct, p->ct_bytes);
    memcpy(k_in, g_prime, 32);
    memcpy(k_in + 32, h_ct, 32);
    shake_xof(EVP_shake256(), k_ok, 32, k_in, 64);

    memcpy(k_in, z, 32);
    memcpy(k_in + 32, h_ct, 32);
    shake_xof(EVP_shake256(), k_rej, 32, k_in, 64);

    uint8_t eq = ct_memeq(ct, ct_prime, p->ct_bytes);
    ct_cmov(ss, k_ok, k_rej, 32, eq);
    return 0;
}
