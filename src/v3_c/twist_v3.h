/*
 * twist_v3.h — Constant-Time, Wedderburn-NTT Accelerated C11 Implementation
 * of TWIST-KEM v3 (Non-Commutative Dihedral Group-Ring KEM).
 *
 * Algebraic Platform: A_{128, 3329} = Z_3329[D_256] / <r^128 + 1>
 *   ~= prod_{j=0}^{63} M_2(F_3329) via exact Wedderburn-NTT isomorphism.
 *
 * Security Notice: Experimental research implementation; NOT for production use.
 */
#ifndef TWIST_V3_H
#define TWIST_V3_H

#include <stddef.h>
#include <stdint.h>

#define TWIST_Q 3329
#define TWIST_M 128
#define TWIST_N 256
#define TWIST_SS_BYTES 32
#define TWIST_SEED_BYTES 64

#define TWIST_MAX_K 4
#define TWIST_MAX_PK_BYTES (32 + TWIST_MAX_K * 384)
#define TWIST_MAX_SK_BYTES (TWIST_MAX_K * 384 + TWIST_MAX_PK_BYTES + 64)
#define TWIST_MAX_CT_BYTES ((TWIST_MAX_K * 256 * 11) / 8 + (256 * 5) / 8)

typedef struct {
    const char *name;
    uint8_t domain_id;
    int k;
    int eta1;
    int eta2;
    int du;
    int dv;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
} twist_v3_params_t;

extern const twist_v3_params_t TWIST_V3_512;
extern const twist_v3_params_t TWIST_V3_768;
extern const twist_v3_params_t TWIST_V3_1024;

/* Initialize precomputed NTT twiddle tables (idempotent). */
void twist_v3_init(void);

/* Deterministic & randomized KEM APIs (return 0 on success, -1 on invalid input). */
int twist_v3_keygen_derand(uint8_t *pk, uint8_t *sk, const uint8_t seed_64[64], const twist_v3_params_t *p);
int twist_v3_keygen(uint8_t *pk, uint8_t *sk, const twist_v3_params_t *p);

int twist_v3_encaps_derand(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t mu[32], const twist_v3_params_t *p);
int twist_v3_encaps(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const twist_v3_params_t *p);

int twist_v3_decaps(uint8_t ss[32], const uint8_t *sk, const uint8_t *ct, const twist_v3_params_t *p);

/* Constant-time primitives exposed for audit & testing */
int twist_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);
void twist_ct_cmov(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t len, uint8_t cond);

#endif /* TWIST_V3_H */
