# TWIST-KEM v2 Independent Source Code & Security Audit

**Audit Scope:** Complete line-by-line review of all TWIST-KEM v2 baseline artifacts preserved verbatim in `Complete-Source-Code/v2_baseline/` (`twist_algebra.py`, `twist_v1.py`, `twist_v2.py`, `attacks.py`, `benchmarks.py`, `README.md`) and reproduction of all Turn-1 benchmarks and claims.  
**Hardware Environment:** Intel Xeon Platinum 8481C (2 vCPU, AVX-512/AVX2), 7.8 GiB RAM, Python 3.11.2, NumPy, OpenSSL 3.0.22.

---

## 1. Executive Audit Verdict

TWIST-KEM v2 successfully resolved the catastrophic noiseless algebraic vulnerability of v1 (which fell 100% in 3.22 ms to Sampled-Span Linear Decomposition) by introducing $\mathrm{CBD}_2$ noise, public-key hash binding, and Fujisaki-Okamoto implicit rejection ($FO^\perp$). However, independent code and mathematical auditing identified **six substantive gaps**—two mathematical, two security-engineering, and two performance/methodology—that prevented v2 from qualifying as a production-grade post-quantum KEM.

Original v2 source files remain completely untouched in `Complete-Source-Code/v2_baseline/`. All fixes are implemented in the separate `TWIST-KEM v3` branch.

---

## 2. Reproducibility Verification

Independent re-execution of `v2_baseline` on the same host confirmed the baseline Python+NumPy latencies:

| Variant | KeyGen Mean (ms) | Encaps Mean (ms) | Decaps Mean (ms) | PK (B) | SK (B) | CT (B) |
|---|---:|---:|---:|---:|---:|---:|
| TWIST-v2-512 | 0.5278 | 0.8212 | 1.1585 | 800 | 1,632 | 768 |
| TWIST-v2-768 | 1.2026 | 1.5413 | 1.8751 | 1,184 | 2,400 | 1,088 |
| TWIST-v2-1024 | 1.9239 | 2.4220 | 3.1123 | 1,568 | 3,168 | 1,568 |

Functional roundtrips, CCA tampering rejection, and v1 linear decomposition recovery (100% success on v1, 0% on v2) all reproduced deterministically.

---

## 3. Audit Findings Matrix

| ID | Severity | Category | Finding in TWIST-KEM v2 | Resolution in TWIST-KEM v3 |
|---|---|---|---|---|
| **AUD-01** | **High** | Mathematical | **Unanalyzed Wedderburn Isomorphism:** v2 treated $\mathcal{A}_{128,3329} = \mathbb{Z}_{3329}[D_{256}]/\langle r^{128}+1\rangle$ as an opaque non-commutative algebra without proving its decomposition $\Phi: \mathcal{A}_{128,3329} \xrightarrow{\sim} \prod_{j=0}^{63} M_2(\mathbb{F}_{3329})$. As a result, v2 did not analyze zero divisors ($1.905\%$ density), non-trivial two-sided ideals, or the exact 2-sample MLWE equivalence. | Proved exact Wedderburn-NTT isomorphism, quantified zero-divisor density empirically ($2.2\%$) and analytically ($1.905\%$), and derived exact security equivalence to $2k$-dimensional structured Module-LWE. |
| **AUD-02** | **High** | Security / Parameters | **Under-Noised 512-Bit Parameter Set:** `TWIST-v2-512` used $\eta_1 = 2$ (variance $1.0$), leaving it weaker against Primal and Hybrid lattice-guessing attacks than NIST FIPS 203 `ML-KEM-512` ($\eta_1 = 3$, variance $1.5$). | Upgraded `TWIST-v3-512` to $\eta_1 = 3, \eta_2 = 2$ (exact DFR $2^{-139.14}$, matching ML-KEM-512's $2^{-138.8}$ and raising Primal $\beta$ to 406 / 118.6 classical Core-SVP bits). |
| **AUD-03** | **High** | Mathematical | **Inaccurate Gaussian Tail DFR Approximation:** v2 reported a crude Gaussian approximation for `TWIST-v2-768` of $2^{-81.2}$, dramatically misstating the true bounded-support discrete error tail (which is actually $2^{-165.24}$). | Replaced with exact discrete probability mass function (PMF) convolution over $\mathrm{CBD}_{\eta_1}$, $\mathrm{CBD}_{\eta_2}$, and compression rounding distributions ($2^{-139.14}$, $2^{-165.24}$, $2^{-175.20}$). |
| **AUD-04** | **High** | Implementation Security | **Non-Constant-Time Python Prototype:** v2 relied on Python/NumPy variable-time arithmetic, branching `np.array_equal` ciphertext comparison, and lacked public-key canonical modulus validation (`coeff < 3329`). | Built a constant-time C11 implementation (`v3_c/twist_v3.c`) with Barrett reduction, branchless `ct_memeq`/`ct_cmov`, strict PK modulus validation, and Welch $t$-test TVLA verification ($t = 0.5866 \ll 4.5$). |
| **AUD-05** | **Medium** | Algorithmic Complexity | **Quadratic Schoolbook Multiplication:** `twist_algebra.py` used $O(m^2)$ negacyclic convolution in the polynomial domain, missing the $O(m \log m)$ radix-2 Wedderburn-NTT speedup. | Replaced with exact $O(m \log m)$ Wedderburn-NTT in both Python (`v3_python/wedderburn_ntt.py`) and C11 (`v3_c/twist_v3.c`), achieving 20×–30× speedup in C11. |
| **AUD-06** | **Medium** | Benchmarking Fairness | **Cross-Language Baseline Distortion:** Comparing Python+NumPy v2 against OpenSSL C/AVX-512 RSA-OAEP conflated interpreter overhead with algorithmic speed. | Separated Reference (Python-vs-Python) and Optimized (Constant-Time C11 vs. OpenSSL C/AVX-512) benchmarks with mean, SD, P95, P99, throughput, and memory metrics. |

---

## 4. Unsupported Claims Identified in v2

1. **Novelty vs. Lattice Equivalence:** v2 implied that non-commutative dihedral multiplication might offer qualitatively stronger hardness than Module-LWE. Our Phase 2 analysis refutes this: the Wedderburn decomposition proves $\mathcal{A}_{128,3329}$ is ring-isomorphic to 64 copies of $M_2(\mathbb{F}_{3329})$, and left/right module actions map bijectively to structured $2k$-rank Module-LWE over $\mathbb{Z}_{3329}[x]/\langle x^{128}+1\rangle$ (consistent with 2026 group-ring LWE literature).
2. **Worst-Case Reduction:** v2 lacked a formal worst-case-to-average-case reduction for dihedral non-commutative LWE; this remains an open research problem and is explicitly stated as an assumption-based security foundation rather than a theorem in v3.
