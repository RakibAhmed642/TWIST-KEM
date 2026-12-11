# TWIST-KEM: Post-Quantum Key Encapsulation Research Suite (v1 – v4)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C11 Constant-Time](https://img.shields.io/badge/C11-Constant--Time%20TVLA%20Passed-0F766E.svg)](src/v4_c/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](src/v4_python/)
[![CI Verification](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/ci.yml)
[![Status: Research](https://img.shields.io/badge/Status-Experimental%20Research-D97706.svg)](SECURITY.md)

> **⚠️ Security Notice:** **TWIST-KEM** is an open-source **cryptographic research and cryptanalysis project**, **NOT** a drop-in production replacement for standardized algorithms. For production systems today, deploy **NIST FIPS 203 ML-KEM** (ideally in a **NIST SP 800-227** hybrid with X25519 or Classic McEliece). See [`SECURITY.md`](SECURITY.md) for full details.

---

## Overview & Scientific Evolution

TWIST-KEM documents a complete, transparent, adversarial cryptographic research lifecycle — from initial non-commutative design through self-cryptanalysis, formal worst-case reduction testing, and constant-time C11 engineering:

| Version | Algebraic Domain | Security Status | Key Discovery / Milestone |
|---|---|---|---|
| **v1** | Noiseless ℤ<sub>3329</sub>[D<sub>256</sub>] / ⟨r<sup>128</sup> + 1⟩ | **BROKEN (100% in 3.22 ms)** | Broken by Sampled-Span Linear Decomposition (`src/v2_baseline/attacks.py`). |
| **v2** | Noisy A<sub>128,3329</sub> (CBD<sub>2</sub>, FO<sup>⊥</sup>) | **BROKEN (Half-Dim Collapse)** | Resisted linear decomposition, but vulnerable to Involution-Folding Attack. |
| **v3** | Wedderburn-NTT A<sub>128,3329</sub> ≅ ∏<sub>j=0..63</sub> M<sub>2</sub>(𝔽<sub>3329</sub>) | **BROKEN / DEPRECATED** | Proved exact O(m log m) Artin-Wedderburn NTT, but formal proof audit uncovered **Involution-Folding Half-Dimension Attack** (s<sup>2</sup> = 1 splits n → n/2; verified 150/150 keys + real LLL recovery). |
| **v4 (Current)** | **Full-Splitting R<sub>256,7681</sub> = ℤ<sub>7681</sub>[x] / ⟨x<sup>256</sup> + 1⟩** (ψ = 62) | **ACTIVE RESEARCH CORE** | Eliminates Involution-Folding (+55 to +116 quantum bits), inherits **Langlois-Stehlé (2015)** worst-case Module-SIVP foundation, exact DFR ≤ 2<sup>−201</sup>, **4.5×–7.8× tighter** Rényi CBD-to-Gaussian bridge than ML-KEM, C11 TVLA t = 0.1958 ≪ 4.5. |

### Involution-Folding Security Collapse (v3) vs. Restored Full-Dimension Security & Exact DFR (v4)

![TWIST-v3 Involution-Folding Collapse vs TWIST-v4 Restored Security and Exact DFR](docs/figures/fig_v4_collapse_and_fix.png)

---

## Authentic, Reproducible Benchmarks (Native C-vs-C)

All benchmarks were executed directly on **Intel Xeon Platinum 8481C (2 vCPU, AVX-512/AVX2), 7.8 GiB RAM, GCC 12.2.0 (`-O3 -march=native`), OpenSSL 3.0.22**, with 1,000 timed iterations after warm-up (full raw data in [`benchmarks/TWIST-KEM-v4-Benchmarks.csv`](benchmarks/TWIST-KEM-v4-Benchmarks.csv)). Reference Python and Native C implementations are **strictly separated** to avoid cross-language distortion.

| Algorithm (Native C) | PK (B) | SK (B) | CT (B) | Exact DFR | Quant. Core-SVP | KeyGen (ms) | Encaps (ms) | Decaps (ms) | Dec Ops/s |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
| **TWIST-v4-512 (C11)** | 864 | 1,760 | 864 | **2<sup>−223.7</sup>** | 105.2 bits | **0.0402** | 0.0482 | **0.0581** | **17,198.4** |
| RSA-2048-OAEP (OpenSSL) | 294 | 1,217 | 256 | 0 | 0 (Shor) | 216.6097 | 0.0348 | 0.3828 | 2,612.1 |
| **TWIST-v4-768 (C11)** | 1,280 | 2,592 | 1,216 | **2<sup>−201.0</sup>** | **167.5 bits** | **0.0653** | 0.0743 | **0.0876** | **11,421.7** |
| RSA-3072-OAEP (OpenSSL) | 422 | 1,793 | 384 | 0 | 0 (Shor) | 607.0784 | 0.0571 | 1.9583 | 510.6 |
| **TWIST-v4-1024 (C11)** | 1,696 | 3,424 | 1,568 | **2<sup>−208.7</sup>** | **228.4 bits** | **0.0899** | 0.1021 | **0.1184** | **8,444.3** |
| RSA-4096-OAEP (OpenSSL) | 550 | 2,373 | 512 | 0 | 0 (Shor) | 2,207.6122 | 0.0864 | 4.3827 | 228.2 |

![Native C-vs-C Latency and Real Kannan-LLL Attack Runtime](docs/figures/fig_v4_global_comparison.png)

### Verified Security & Cryptanalysis Highlights
- **Python-vs-C11 Differential KATs:** 100% byte-for-byte identical PK, SK, CT, and shared secrets across all 3 parameter sets (`a41a5783...`, `54cc8fd5...`, `f94f6f8a...`).
- **Constant-Time TVLA (C11 `TWIST-v4-768`, 3,000 valid vs. 3,000 invalid CTs):** Valid `0.08428 ± 0.00617 ms` vs. Invalid `0.08431 ± 0.00614 ms` → **Welch t = 0.1958 ≪ 4.5**.
- **Rényi Divergence CBD-to-Gaussian Bridge:** `TWIST-v4-768` loses **3.87 bits** vs. `ML-KEM-768`'s **30.34 bits** (**7.8× tighter**); `TWIST-v4-1024` loses **8.29 bits** vs. `ML-KEM-1024`'s **40.45 bits** (**4.9× tighter**).
- **Zero Heap Allocation:** Constant-time C11 uses fixed stack buffers and passes strict canonical public-key modulus validation (`coeff < 7681`).

---

## Global Category-5 Security Ranking (Honest Assessment, Dec 2026)

| Rank | Scheme (Cat 5) | Hard Problem | Worst-Case Proof | Exact DFR | PK / CT (B) | Status |
|---:|---|---|---|---|---|---|
| **1** | **Classic McEliece 8192128** | Binary Goppa (Unstructured) | 48-yr Unbroken | **0** | 1.36 MB / **208 B** | ISO/IEC 18033-2 (2026) |
| **2** | **FrodoKEM-1344** | Plain LWE (Unstructured) | Direct Regev LWE | 2<sup>−252.5</sup> | 21.5 KB / 21.7 KB | ISO/IEC 18033-2 / BSI |
| **3** | **ML-KEM-1024** | Commutative MLWE (q = 3329) | Langlois-Stehlé 2015 | 2<sup>−174.8</sup> | **1,568 / 1,568 B** | **NIST FIPS 203** |
| **4** | **TWIST-KEM v4-1024 (This Repo)** | Full-Split MLWE (q = 7681) | Langlois-Stehlé 2015 | **2<sup>−208.7</sup>** | 1,696 / **1,568 B** | Experimental Research |
| **5** | HQC-256 | Quasi-Cyclic Decoding | Assumption-based | &lt; 2<sup>−256</sup> | 7,245 / 14,421 B | NIST Selected (2025) |
| **6** | TWIST-KEM v3-1024 (Archived) | Dihedral MLWE (q = 3329) | **BROKEN (Half-Dim)** | 2<sup>−175.2</sup> | 1,568 / 1,568 B | Deprecated |
| **7** | RSA-4096-OAEP | Integer Factorization | None (Shor Broken) | 0 | 550 / 512 B | Deprecated &gt; 2030 |

### Gaussian Proof Tightness (Rényi Bit-Loss) & Global Category-5 Wire Size

![CBD-to-Gaussian Renyi Proof Tightness and Global Category-5 Ciphertext Size](docs/figures/fig_v4_renyi_and_bandwidth.png)

---

## Quickstart & Independent Reproduction

### Prerequisites
- Linux / macOS with `gcc` (or `clang`), `make`, and OpenSSL development headers (`libssl-dev`)
- Python 3.11+ with `pip install -r requirements.txt`

### Build, Verify & Benchmark
```bash
# 1. Verify cryptographic file authenticity (SHA-256 manifest)
sha256sum -c SHA256SUMS.txt

# 2. Compile constant-time C11 binaries (zero warnings under -Wall -Wextra)
make all

# 3. Run fast full verification suite (Python vs C11 KATs, 150 roundtrips, CCA, PK checks, Renyi test)
make test

# 4. Run 1,000-iteration C11 benchmarks + 3,000-sample TVLA timing side-channel test
make bench
```

---

## Repository Structure

```text
twist-kem/
├── README.md                                  # Project overview, visual charts, real benchmarks & guide
├── LICENSE                                    # MIT License
├── SECURITY.md                                # Research disclaimer & vulnerability disclosure policy
├── CONTRIBUTING.md                            # Cryptanalysis & engineering contribution guide
├── CITATION.cff                               # Academic citation metadata
├── Makefile                                   # Build, test, benchmark & integrity automation
├── SHA256SUMS.txt                             # SHA-256 authenticity manifest for all repo files
├── requirements.txt                           # Python dependencies
├── .github/workflows/ci.yml                   # Automated GitHub Actions CI (C11 + Python KATs + SHA256)
├── src/
│   ├── v4_c/                                  # [RECOMMENDED] Constant-time C11 TWIST-KEM v4 (q=7681)
│   ├── v4_python/                             # [RECOMMENDED] Python reference TWIST-KEM v4
│   ├── v3_c/                                  # [DEPRECATED] Archived C11 Wedderburn-NTT v3
│   ├── v3_python/                             # [DEPRECATED] Archived Python Wedderburn-NTT v3
│   └── v2_baseline/                           # [ARCHIVED] Original untouched TWIST-KEM v1/v2 baseline
├── tests/
│   └── verify_all.py                          # Unified <5s verification (Py-vs-C11 KATs, CCA, PK, Renyi)
├── attacks/
│   ├── involution_folding_attack.py           # Actual v2/v3 half-dimension break + Kannan-LLL PoC
│   ├── lattice_and_dfr_analysis.py            # Wedderburn isomorphism, Primal/Dual/Hybrid & DFR
│   └── run_attack_lab.py                      # CCA, coin-reuse, fault-injection & fuzzing suite
├── benchmarks/
│   ├── TWIST-KEM-v4-Benchmarks.csv            # Verified v4 vs v3 vs ML-KEM vs Frodo vs McEliece vs RSA
│   └── Benchmark-Results-v2-v3.csv            # Full 18-row v2/v3/RSA reference & native CSV
└── docs/
    ├── TWIST-KEM-v4-WorstCase-Report.pdf      # Primary v4 cryptanalysis, worst-case proof & ranking PDF
    ├── TWIST-KEM-v3-NextGen-Report.pdf        # Full v2 audit & v3 Wedderburn-NTT monograph PDF
    ├── figures/                               # High-DPI PNG charts (for README) + Vector PDF figures
    └── reports/                               # Seven detailed Markdown technical reports
```

---

## Honest Limitations

1. **Asymptotic-to-Concrete Proof Gap (Shared with ML-KEM):** Langlois-Stehlé (2015) proves **Module-SIVP<sub>γ</sub> ≤ MLWE** for Gaussian noise above **αq ≥ 2√n** (σ<sub>req</sub> ≈ 22.11 at n = 768). Concrete compact parameters (q = 7681, CBD<sub>η₁</sub>) rely on the standard small-secret MLWE hardness bridge.
2. **Cyclotomic Ring Structure:** Like ML-KEM, TWIST-v4 uses **ℤ[ζ<sub>512</sub>]**, whereas FrodoKEM-1344 and Classic McEliece avoid ring structure entirely at the cost of 13×–866× larger keys.
3. **Hardware Side-Channel & Audit Maturity:** Software TVLA (t = 0.1958) confirms constant-time execution in C11, but physical power/EM (DPA/CPA) evaluation, formally verified assembly, and multi-year external cryptanalysis are required before any production use.

---

## Citation

If you reference the **Involution-Folding Attack** on dihedral group-ring LWE or **TWIST-KEM v4**, please use the metadata in [`CITATION.cff`](CITATION.cff) or the BibTeX entry below:

```bibtex
@misc{twistkem2026,
  title        = {TWIST-KEM: Involution-Folding Cryptanalysis of Dihedral Group-Ring LWE and Full-Splitting Cyclotomic Evolution (v4)},
  year         = {2026},
  howpublished = {Open-Source Cryptographic Research Repository},
  note         = {Includes constant-time C11 implementation, differential KATs, and LLL attack verification}
}
```
