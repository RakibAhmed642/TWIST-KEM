# Performance Analysis & Fair Benchmarking Methodology

**Testbed:** Intel Xeon Platinum 8481C (2 vCPU, AVX-512/AVX2), 7.8 GiB RAM, GCC 12.2.0 (`-O3 -march=native`), OpenSSL 3.0.22, Python 3.11.2 + NumPy.  
**Full Raw Data:** `Benchmark-Results.csv` (1,000 runs per C11 variant; 100 runs per Python variant; 100 runs per RSA-OAEP variant; warm-up discarded).

---

## 1. Fair Benchmarking Principle: Separating Reference vs. Optimized C-vs-C

Comparing an unoptimized Python prototype against OpenSSL's hand-tuned C/AVX-512 RSA-OAEP creates a misleading cross-language distortion. We strictly separate:
1. **Reference Tier (Python + NumPy):** `TWIST-v2` (Schoolbook) vs. `TWIST-v3` (Wedderburn-NTT).
2. **Optimized Native Tier (C-vs-C):** `TWIST-v3` (Constant-Time C11, GCC `-O3 -march=native`) vs. `RSA-OAEP` (OpenSSL C/AVX-512).

---

## 2. Optimized Native C-vs-C Latency & Throughput

| Algorithm | Implementation | KeyGen Mean ± SD (ms) | KG P99 (ms) | Encaps Mean ± SD (ms) | Decaps Mean ± SD (ms) | Dec Ops/s |
|---|---|---:|---:|---:|---:|---:|
| **TWIST-v3-512** | Constant-Time C11 | **0.0360 ± 0.0044** | 0.0452 | **0.0384 ± 0.0036** | **0.0457 ± 0.0020** | **21,892.5** |
| **RSA-2048-OAEP** | OpenSSL C/AVX-512 | 216.6097 ± 87.6546 | 418.0070 | 0.0348 ± 0.0055 | 0.3828 ± 0.0820 | 2,612.1 |
| **TWIST-v3-768** | Constant-Time C11 | **0.0590 ± 0.0029** | 0.0672 | **0.0588 ± 0.0029** | **0.0687 ± 0.0030** | **14,548.6** |
| **RSA-3072-OAEP** | OpenSSL C/AVX-512 | 607.0784 ± 206.7926 | 1,016.0545 | 0.0571 ± 0.0035 | 1.9583 ± 0.1632 | 510.6 |
| **TWIST-v3-1024** | Constant-Time C11 | **0.0914 ± 0.0036** | 0.1000 | **0.0887 ± 0.0041** | **0.1028 ± 0.0039** | **9,728.7** |
| **RSA-4096-OAEP** | OpenSSL C/AVX-512 | 2,207.6122 ± 1,057.1093 | 3,781.5920 | 0.0864 ± 0.0033 | 4.3827 ± 0.2680 | 228.2 |

### Key Native C-vs-C Speedup Ratios
- **Key Generation:** `TWIST-v3-512` is **6,017× faster** than `RSA-2048`; `TWIST-v3-768` is **10,289× faster** than `RSA-3072`; `TWIST-v3-1024` is **24,153× faster** than `RSA-4096`. Moreover, TWIST-KEM v3 has tight, deterministic P99 tail latency (`0.045–0.100 ms`), whereas RSA probabilistic prime search exhibits massive variance (`418–3,782 ms` P99).
- **Decapsulation / Decryption:** `TWIST-v3-512` is **8.4× faster** than `RSA-2048`; `TWIST-v3-768` is **28.5× faster** than `RSA-3072`; `TWIST-v3-1024` is **42.6× faster** than `RSA-4096`.
- **Encapsulation / Encryption:** Effectively tied with RSA ($e=65537$) across all three tiers (`0.038` vs `0.035 ms`, `0.059` vs `0.057 ms`, `0.089` vs `0.086 ms`), despite TWIST-KEM v3 providing post-quantum security and full SHA3/SHAKE256 FO hashing.

---

## 3. Reference Python Comparison (v2 Schoolbook vs. v3 Wedderburn-NTT)

| Variant | v2 Schoolbook Dec (ms) | v3 Wedderburn-NTT Dec (ms) | C11 Wedderburn-NTT Dec (ms) | C11 Speedup vs. Python v3 |
|---|---:|---:|---:|---:|
| **512 ($k=2$)** | 1.1585 | 1.3362 | 0.0457 | **29.2×** |
| **768 ($k=3$)** | 1.8751 | 1.9428 | 0.0687 | **28.3×** |
| **1024 ($k=4$)** | 3.1123 | 2.8643 | 0.1028 | **27.9×** |

**Engineering Insight:** In Python+NumPy, v2's schoolbook loop delegates inner convolutions to C-compiled NumPy vector ops, whereas v3's 7-stage radix-2 NTT incurs Python loop-dispatch overhead that dominates at $k=2$ and only breaks even at $k=4$ (`2.86` vs `3.11 ms`). Once compiled to C11, however, Wedderburn-NTT eliminates Python dispatch overhead and delivers a **28×–29× speedup** over Python v3 and **25×–30× speedup** over Python v2.

---

## 4. Bandwidth, Memory & Multi-Platform Portability

- **Wire Sizes:** TWIST-KEM v3 achieves byte-for-byte identical key and ciphertext footprints to NIST FIPS 203 ML-KEM (`800/1184/1568 B` PK, `1632/2400/3168 B` SK, `768/1088/1568 B` CT), fitting inside a single Ethernet MTU (1,500 B) for both `TWIST-v3-512` and `TWIST-v3-768`. Compared to RSA-3072 (`422 B` PK, `384 B` CT), `TWIST-v3-768` uses $2.8\times$ larger PKs and $2.8\times$ larger CTs—a modest bandwidth trade-off for post-quantum security and $28.5\times$ faster decapsulation. Compared to HQC-192 (`4,522 B` PK, `8,978 B` CT), `TWIST-v3-768` is **$3.8\times$ smaller in PK and $8.2\times$ smaller in CT**.
- **Memory Footprint:** Constant-time C11 uses $\approx 18\text{ KiB}$ of stack memory and **0 bytes of heap allocation**, making it directly portable to embedded ARM Cortex-M4/M7 microcontrollers (which typically offer 64–256 KiB SRAM).
- **SIMD Roadmap:** Each of the 64 Wedderburn $2\times 2$ blocks is completely independent, allowing trivial 8-wide AVX2 or 16-wide AVX-512 vectorization (`int16_t` Montgomery multiplication), which we estimate would further reduce C11 latencies by $2\times$–$3\times$ (matching published AVX2 ML-KEM speeds of $\approx 15$–$35\;\mu\text{s}$).
