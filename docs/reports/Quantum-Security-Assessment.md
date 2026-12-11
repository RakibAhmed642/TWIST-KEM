# Quantum Security Assessment of TWIST-KEM v3

## 1. Threat Model & Evaluation Philosophy

Post-quantum security cannot be claimed merely because Shor's algorithm does not directly apply. We evaluate TWIST-KEM v3 against five distinct quantum cryptanalytic families under conservative (Core-SVP) and realistic (RAM-constrained quantum circuit) models, benchmarked against NIST FIPS 203 (ML-KEM), NIST-selected HQC (March 2025), and NIST IR 8547 (October 2026, deprecating RSA/ECC after 2030 and disallowing them after 2035).

---

## 2. Analysis by Quantum Attack Class

### 2.1 Shor's Algorithm & Abelian Hidden Subgroup Problem (HSP)
- **Applicability:** **Does not apply.** TWIST-KEM v3 does not rely on integer factorization, discrete logarithms, or period finding in abelian groups.
- **Comparison:** RSA-2048/3072/4096 are completely broken in polynomial time $O((\log N)^3)$ by a fault-tolerant quantum computer running Shor's algorithm.

### 2.2 Dihedral Hidden Subgroup Problem (DHSP) & Non-Commutative Algebraic Quantum Attacks
- **Critical Question:** Because TWIST-KEM v3 is defined over the dihedral group ring $\mathbb{Z}_q[D_{256}]/\langle r^{128}+1\rangle$, does Kuperberg's subexponential $2^{O(\sqrt{\log N})}$ quantum algorithm for the Dihedral HSP—or Battarbee et al.'s (PQCrypto 2024) subexponential quantum algorithm for the Semidirect Discrete Logarithm Problem (SDLP)—threaten TWIST-KEM v3?
- **Assessment:** **No known reduction applies.**
  1. Kuperberg's algorithm solves the hidden subgroup problem in a dihedral group of exponential order $2N$ where the hiding oracle is exact (noiseless). In TWIST-KEM v3, $D_{256}$ has fixed small order $256$, and the public key is an additive LWE instance $\mathbf{t} = \mathbf{s}^T \mathbf{H} + \mathbf{e}$ with $\mathrm{CBD}_{\eta_1}$ noise—not a group-action orbit or hiding function.
  2. Battarbee et al.'s subexponential quantum algorithm attacks **noiseless** semidirect group actions (such as Make/SDLP) by reducing them to an abelian group action amenable to Kuperberg's sieve. Additive LWE noise in TWIST-KEM v3 destroys the group-action structure.
  3. **Honest Caveat:** Because $\mathcal{A}_{128,3329}$ has non-commutative dihedral involution symmetry, we cannot formally *rule out* future quantum algebraic algorithms exploiting the dihedral structure (just as cyclic/cyclotomic ideal lattices remain under active scrutiny). This is a key reason TWIST-KEM v3 cannot claim higher quantum confidence than ML-KEM.

### 2.3 Quantum Lattice Reduction (Quantum Sieving & Enumeration)
The dominant known quantum threat to TWIST-KEM v3 is BKZ lattice reduction accelerated by quantum SVP oracles:
- **Grover-Accelerated Sieving (`0.265 β`):** Laarhoven's quantum sieving model reduces the classical BDGL exponent `0.292 β` to `0.265 β`.
- **Chailloux-Loyer Quantum Sieving (`0.257 β`):** The most aggressive asymptotic quantum sieving exponent currently known, requiring exponential QRAM.
- **Quantum Enumeration (`0.187 β log β`):** Superexponential asymptotically; does not beat sieving for $\beta \ge 400$.

| Parameter Set | Primal $\beta$ | Classical (`0.292 β`) | Quantum (`0.265 β`) | Aggressive QRAM (`0.257 β`) | Target NIST Category |
|---|---:|---:|---:|---:|---|
| **TWIST-v3-512** | 406 | 118.6 bits | 107.6 bits | 104.3 bits | Category 1 (AES-128 equiv.) |
| **TWIST-v3-768** | 624 | 182.2 bits | 165.4 bits | 160.4 bits | Category 3 (AES-192 equiv.) |
| **TWIST-v3-1024** | 874 | 255.2 bits | 231.6 bits | 224.6 bits | Category 5 (AES-256 equiv.) |

*Note:* Under realistic MAXDEPTH circuit constraints (NIST's `MAXDEPTH` $\le 2^{40}$ to $2^{96}$) and without free QRAM, practical quantum sieving costs exceed the `0.265 β` Core-SVP lower bound by 15–30+ bits.

### 2.4 Grover's Algorithm on Symmetric Primitives & QROM FO Security
- **SHA3-256 / SHAKE256:** Grover's algorithm halves preimage search to $2^{128}$ quantum evaluations for 256-bit digests (`H(pk)`, `K_reject`), matching NIST Category 1–5 requirements when using SHA3-512 for `(K_bar, r)` derivation (`G`).
- **QROM IND-CCA2 Security:** TWIST-KEM v3 uses the implicit-rejection Fujisaki-Okamoto transform ($FO^\perp$) with public-key hash binding $H(\mathrm{pk})$ inside $G(m \parallel H(\mathrm{pk}))$ and pseudorandom rejection key $K_{\text{reject}} = \mathrm{SHAKE256}(z \parallel H(c))$. By Hofheinz-Hövelmanns-Kiltz (TCC 2017) and Bindel et al. (TCC 2019), this construction achieves tight-ish IND-CCA2 security in the Quantum Random Oracle Model (QROM) provided the underlying PKE is IND-CPA and has negligible DFR ($\le 2^{-139.14}$ for v3-512, $\le 2^{-165.24}$ for v3-768, $\le 2^{-175.20}$ for v3-1024).

---

## 3. Quantum Readiness Verdict

- **TWIST-v3-768** and **TWIST-v3-1024** demonstrate strong resistance against all currently known classical and quantum attacks, with quantum Core-SVP lower bounds of **165.4 bits** and **231.6 bits** respectively.
- **TWIST-v3-512** (107.6 quantum Core-SVP bits) is acceptable only for bandwidth-constrained Category-1 applications; **TWIST-v3-768 is the recommended baseline**.
- For defense-in-depth against unforeseen lattice or dihedral breakthroughs, TWIST-KEM v3 should be deployed inside a **NIST SP 800-227 compliant hybrid KEM combiner** paired with an independent hardness assumption (e.g., X25519 for classical transition or HQC-192 for dual post-quantum diversity).
