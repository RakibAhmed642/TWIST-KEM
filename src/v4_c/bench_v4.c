#define _POSIX_C_SOURCE 199309L
#include "twist_v4.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void stats(double *arr, int n, double *mean, double *sd, double *p95, double *p99) {
    double s = 0.0;
    for (int i = 0; i < n; i++) s += arr[i];
    *mean = s / n;
    double v = 0.0;
    for (int i = 0; i < n; i++) { double d = arr[i] - *mean; v += d * d; }
    *sd = sqrt(v / (n - 1));
    qsort(arr, (size_t)n, sizeof(double), cmp_double);
    *p95 = arr[(int)(0.95 * (n - 1))];
    *p99 = arr[(int)(0.99 * (n - 1))];
}

static void run_kat_and_bench(const twist_v4_params_t *p, int runs) {
    uint8_t pk[2048], sk[4096], ct[2048], ss1[32], ss2[32];
    uint8_t d[32], z[32], m[32];
    for (int i = 0; i < 32; i++) { d[i] = (uint8_t)(i + 1); z[i] = (uint8_t)(i + 33); m[i] = (uint8_t)(i + 65); }

    twist_v4_keygen_det(p, pk, sk, d, z);
    twist_v4_encaps_det(p, ct, ss1, pk, m);
    twist_v4_decaps(p, ss2, sk, ct);

    if (memcmp(ss1, ss2, 32) != 0) {
        fprintf(stderr, "KAT FAILURE for %s\n", p->name);
        exit(1);
    }

    printf("KAT %s ss=", p->name);
    for (int i = 0; i < 16; i++) printf("%02x", ss1[i]);
    printf(" pk_len=%zu sk_len=%zu ct_len=%zu\n", p->pk_bytes, p->sk_bytes, p->ct_bytes);

    double *t_kg = malloc((size_t)runs * sizeof(double));
    double *t_en = malloc((size_t)runs * sizeof(double));
    double *t_de = malloc((size_t)runs * sizeof(double));

    for (int i = 0; i < 50; i++) {
        twist_v4_keygen_det(p, pk, sk, d, z);
        twist_v4_encaps_det(p, ct, ss1, pk, m);
        twist_v4_decaps(p, ss2, sk, ct);
    }

    for (int i = 0; i < runs; i++) {
        d[0] = (uint8_t)(i & 0xFF); m[0] = (uint8_t)(i & 0xFF);
        double t0 = now_ms();
        twist_v4_keygen_det(p, pk, sk, d, z);
        t_kg[i] = now_ms() - t0;

        t0 = now_ms();
        twist_v4_encaps_det(p, ct, ss1, pk, m);
        t_en[i] = now_ms() - t0;

        t0 = now_ms();
        twist_v4_decaps(p, ss2, sk, ct);
        t_de[i] = now_ms() - t0;
    }

    double km, ks, k95, k99, em, es, e95, e99, dm, ds, d95, d99;
    stats(t_kg, runs, &km, &ks, &k95, &k99);
    stats(t_en, runs, &em, &es, &e95, &e99);
    stats(t_de, runs, &dm, &ds, &d95, &d99);

    printf("BENCH %s KG=%.4f,%.4f,%.4f,%.4f,%.1f ENC=%.4f,%.4f,%.4f,%.4f,%.1f DEC=%.4f,%.4f,%.4f,%.4f,%.1f\n",
           p->name,
           km, ks, k95, k99, 1000.0 / km,
           em, es, e95, e99, 1000.0 / em,
           dm, ds, d95, d99, 1000.0 / dm);
    free(t_kg); free(t_en); free(t_de);
}

static void run_tvla(const twist_v4_params_t *p, int samples) {
    uint8_t pk[2048], sk[4096], ct_ok[2048], ct_bad[2048], ss[32];
    uint8_t d[32], z[32], m[32];
    for (int i = 0; i < 32; i++) { d[i] = (uint8_t)(i + 1); z[i] = (uint8_t)(i + 33); m[i] = (uint8_t)(i + 65); }
    twist_v4_keygen_det(p, pk, sk, d, z);
    twist_v4_encaps_det(p, ct_ok, ss, pk, m);
    memcpy(ct_bad, ct_ok, p->ct_bytes);
    ct_bad[0] ^= 0xFF;

    double *a = malloc((size_t)samples * sizeof(double));
    double *b = malloc((size_t)samples * sizeof(double));
    for (int i = 0; i < samples; i++) {
        double t0 = now_ms();
        twist_v4_decaps(p, ss, sk, ct_ok);
        a[i] = now_ms() - t0;

        t0 = now_ms();
        twist_v4_decaps(p, ss, sk, ct_bad);
        b[i] = now_ms() - t0;
    }
    double ma, sa, p95a, p99a, mb, sb, p95b, p99b;
    stats(a, samples, &ma, &sa, &p95a, &p99a);
    stats(b, samples, &mb, &sb, &p95b, &p99b);
    double welch_t = fabs(ma - mb) / sqrt((sa * sa + sb * sb) / samples);
    printf("TVLA %s samples=%d valid=%.5f+-%.5fms invalid=%.5f+-%.5fms welch_t=%.4f\n",
           p->name, samples, ma, sa, mb, sb, welch_t);
    free(a); free(b);
}

int main(void) {
    run_kat_and_bench(&TWIST_V4_512, 1000);
    run_kat_and_bench(&TWIST_V4_768, 1000);
    run_kat_and_bench(&TWIST_V4_1024, 1000);
    run_tvla(&TWIST_V4_768, 3000);
    return 0;
}
