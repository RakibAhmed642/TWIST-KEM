#ifndef TWIST_V4_H
#define TWIST_V4_H

#include <stddef.h>
#include <stdint.h>

#define TWIST_V4_Q 7681
#define TWIST_V4_N 256
#define TWIST_V4_PSI 62
#define TWIST_V4_SS_BYTES 32

typedef struct {
    const char *name;
    int k;
    int eta1;
    int eta2;
    int du;
    int dv;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
} twist_v4_params_t;

extern const twist_v4_params_t TWIST_V4_512;
extern const twist_v4_params_t TWIST_V4_768;
extern const twist_v4_params_t TWIST_V4_1024;

void twist_v4_init_tables(void);
int twist_v4_keygen_det(const twist_v4_params_t *p, uint8_t *pk, uint8_t *sk,
                        const uint8_t d[32], const uint8_t z[32]);
int twist_v4_encaps_det(const twist_v4_params_t *p, uint8_t *ct, uint8_t ss[32],
                        const uint8_t *pk, const uint8_t m[32]);
int twist_v4_decaps(const twist_v4_params_t *p, uint8_t ss[32],
                    const uint8_t *sk, const uint8_t *ct);

#endif
