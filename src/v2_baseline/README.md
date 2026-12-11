# TWIST-KEM: Research Prototype & Cryptanalysis Suite

This archive contains the complete, reproducible Python prototype for the **TWIST-KEM** cryptographic research study investigating non-commutative algebraic key encapsulation mechanisms beyond RSA.

## Contents

- `algebra.py` — Finite-field matrix algebra $M_d(\mathbb{F}_p)$ (for v1) and the non-commutative twisted dihedral quotient algebra $\mathcal{A}_{m,q} = \mathbb{Z}_q[D_{2m}]/\langle r^m+1 \rangle$ (for v2).
- `v1_exact.py` — **Design Iteration 1 (TWIST-KEM v1)**: Noiseless two-sided twisted matrix-action KEM. Preserved intentionally to document its polynomial-time break.
- `v2_kem.py` — **Design Iteration 2 (TWIST-KEM v2)**: Noisy non-commutative dihedral group-ring KEM (`TWIST-512`, `TWIST-768`, `TWIST-1024`) with Fujisaki–Okamoto ($FO^\perp$) implicit rejection.
- `attacks.py` — Adversarial cryptanalysis suite (Sampled-Span Linear Decomposition, CCA malleability, CPA indistinguishability, weak-RNG nonce reuse, TVLA Welch's $t$-test timing analysis, and Core-SVP BKZ security estimator).
- `validation.py` — Algebraic axiom verification, multi-trial KEM correctness, post-decryption noise distribution analysis, and statistical entropy/avalanche/collision tests.
- `benchmarks.py` — Multi-run latency, throughput, memory, and artifact-size benchmarks against `RSA-2048`, `RSA-3072`, and `RSA-4096` (RSA-OAEP SHA-256) plus NIST FIPS 203 `ML-KEM` size references.
- `run_all.py` — Master reproducible runner that executes all experiments, writes `results.json`, and generates the four publication PDF figures.
- `results.json` — Raw experimental outputs recorded on Intel Xeon Platinum 8481C (Python 3.11.2, NumPy, cryptography/OpenSSL).

## Reproducing All Experiments

```bash
python3 run_all.py
```

**Requirements**: Python 3.10+, `numpy`, `scipy`, `matplotlib`, `cryptography`.

## Security Notice

**NOT FOR PRODUCTION USE.** `TWIST-KEM v2` is an experimental research prototype written in Python/NumPy without formal constant-time guarantees, and its underlying hardness reduces to Group-Ring LWE (less scrutinized than NIST FIPS 203 ML-KEM).
