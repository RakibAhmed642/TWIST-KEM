/*
 * bench_c.c — Fair C-vs-C Benchmark, Differential KAT Emitter, and TVLA
 * Timing Side-Channel Test: TWIST-KEM v3 (C/NTT) vs OpenSSL C RSA-OAEP.
 */
#define _POSIX_C_SOURCE 200809L
#include "twist_v3.h"

#include <math.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct {
    double mean, sd, p95, p99, ops_s;
} stats_t;

static stats_t calc_stats(double *arr, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += arr[i];
    double mean = sum / n;
    double var = 0.0;
    for (int i = 0; i < n; i++) {
        double d = arr[i] - mean;
        var += d * d;
    }
    double sd = (n > 1) ? sqrt(var / (n - 1)) : 0.0;
    qsort(arr, (size_t)n, sizeof(double), cmp_double);
    double p95 = arr[(int)(0.95 * (n - 1))];
    double p99 = arr[(int)(0.99 * (n - 1))];
    stats_t s = { mean, sd, p95, p99, (mean > 0) ? (1000.0 / mean) : 0.0 };
    return s;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static void bench_twist_param(const twist_v3_params_t *p, int runs) {
    uint8_t pk[TWIST_MAX_PK_BYTES], sk[TWIST_MAX_SK_BYTES];
    uint8_t ct[TWIST_MAX_CT_BYTES], ss1[32], ss2[32];
    double *t_kg = malloc((size_t)runs * sizeof(double));
    double *t_enc = malloc((size_t)runs * sizeof(double));
    double *t_dec = malloc((size_t)runs * sizeof(double));

    /* Warm-up & correctness verify */
    for (int i = 0; i < 20; i++) {
        twist_v3_keygen(pk, sk, p);
        twist_v3_encaps(ct, ss1, pk, p);
        twist_v3_decaps(ss2, sk, ct, p);
        if (memcmp(ss1, ss2, 32) != 0) {
            fprintf(stderr, "FATAL: Correctness failure on %s!\n", p->name);
            exit(1);
        }
    }

    for (int i = 0; i < runs; i++) {
        double t0 = now_ms();
        twist_v3_keygen(pk, sk, p);
        t_kg[i] = now_ms() - t0;
    }
    for (int i = 0; i < runs; i++) {
        double t0 = now_ms();
        twist_v3_encaps(ct, ss1, pk, p);
        t_enc[i] = now_ms() - t0;
    }
    for (int i = 0; i < runs; i++) {
        double t0 = now_ms();
        twist_v3_decaps(ss2, sk, ct, p);
        t_dec[i] = now_ms() - t0;
    }

    stats_t s_kg = calc_stats(t_kg, runs);
    stats_t s_enc = calc_stats(t_enc, runs);
    stats_t s_dec = calc_stats(t_dec, runs);

    printf("BENCH_C|%s|%zu|%zu|%zu|%.4f|%.4f|%.4f|%.4f|%.1f|%.4f|%.4f|%.4f|%.4f|%.1f|%.4f|%.4f|%.4f|%.4f|%.1f\n",
           p->name, p->pk_bytes, p->sk_bytes, p->ct_bytes,
           s_kg.mean, s_kg.sd, s_kg.p95, s_kg.p99, s_kg.ops_s,
           s_enc.mean, s_enc.sd, s_enc.p95, s_enc.p99, s_enc.ops_s,
           s_dec.mean, s_dec.sd, s_dec.p95, s_dec.p99, s_dec.ops_s);

    free(t_kg); free(t_enc); free(t_dec);
}

static void run_tvla_c(const twist_v3_params_t *p, int samples) {
    uint8_t pk[TWIST_MAX_PK_BYTES], sk[TWIST_MAX_SK_BYTES];
    uint8_t ct_valid[TWIST_MAX_CT_BYTES], ct_bad[TWIST_MAX_CT_BYTES], ss[32];
    twist_v3_keygen(pk, sk, p);
    twist_v3_encaps(ct_valid, ss, pk, p);
    memcpy(ct_bad, ct_valid, p->ct_bytes);
    ct_bad[p->ct_bytes - 1] ^= 0x01;

    double *tv = malloc((size_t)samples * sizeof(double));
    double *tb = malloc((size_t)samples * sizeof(double));

    for (int i = 0; i < 50; i++) {
        twist_v3_decaps(ss, sk, ct_valid, p);
        twist_v3_decaps(ss, sk, ct_bad, p);
    }

    for (int i = 0; i < samples; i++) {
        double t0 = now_ms();
        twist_v3_decaps(ss, sk, ct_valid, p);
        tv[i] = now_ms() - t0;

        t0 = now_ms();
        twist_v3_decaps(ss, sk, ct_bad, p);
        tb[i] = now_ms() - t0;
    }

    double mv = 0, mb = 0, vv = 0, vb = 0;
    for (int i = 0; i < samples; i++) { mv += tv[i]; mb += tb[i]; }
    mv /= samples; mb /= samples;
    for (int i = 0; i < samples; i++) {
        vv += (tv[i] - mv) * (tv[i] - mv);
        vb += (tb[i] - mb) * (tb[i] - mb);
    }
    vv /= (samples - 1); vb /= (samples - 1);
    double t_stat = (mv - mb) / sqrt(vv / samples + vb / samples);
    printf("TVLA_C|%s|%d|%.5f|%.5f|%.5f|%.5f|%.4f\n",
           p->name, samples, mv, sqrt(vv), mb, sqrt(vb), t_stat);
    free(tv); free(tb);
}

static void emit_kat(const twist_v3_params_t *p) {
    uint8_t seed[64], mu[32];
    for (int i = 0; i < 64; i++) seed[i] = (uint8_t)i;
    for (int i = 0; i < 32; i++) mu[i] = (uint8_t)(0xA0 + i);
    uint8_t pk[TWIST_MAX_PK_BYTES], sk[TWIST_MAX_SK_BYTES], ct[TWIST_MAX_CT_BYTES];
    uint8_t ss1[32], ss2[32], h_pk[32], h_ct[32];

    twist_v3_keygen_derand(pk, sk, seed, p);
    twist_v3_encaps_derand(ct, ss1, pk, mu, p);
    twist_v3_decaps(ss2, sk, ct, p);
    if (memcmp(ss1, ss2, 32) != 0) {
        fprintf(stderr, "KAT decaps mismatch on %s\n", p->name);
        exit(1);
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL);
    EVP_DigestUpdate(ctx, pk, p->pk_bytes);
    EVP_DigestFinal_ex(ctx, h_pk, NULL);
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL);
    EVP_DigestUpdate(ctx, ct, p->ct_bytes);
    EVP_DigestFinal_ex(ctx, h_ct, NULL);
    EVP_MD_CTX_free(ctx);

    printf("KAT_C|%s|", p->name);
    print_hex(h_pk, 32); printf("|");
    print_hex(h_ct, 32); printf("|");
    print_hex(ss1, 32); printf("\n");
}

int main(void) {
    twist_v3_init();
    emit_kat(&TWIST_V3_512);
    emit_kat(&TWIST_V3_768);
    emit_kat(&TWIST_V3_1024);

    bench_twist_param(&TWIST_V3_512, 1000);
    bench_twist_param(&TWIST_V3_768, 1000);
    bench_twist_param(&TWIST_V3_1024, 1000);

    run_tvla_c(&TWIST_V3_768, 3000);

    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    printf("MAX_RSS_KIB|%ld\n", ru.ru_maxrss);
    return 0;
}
