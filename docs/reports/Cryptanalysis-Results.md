# Adversarial Cryptanalysis & Attack Lab Results

All cryptanalytic models and executable adversarial tests live in `Attack-Simulation/` (`lattice_and_dfr_analysis.py`, `run_attack_lab.py`) and `Complete-Source-Code/v3_c/bench_c.c` (TVLA timing suite). Every result below was directly executed on the laboratory host.

---

## 1. Algebraic & Structural Attacks

### 1.1 Sampled-Span Linear Decomposition (Roman'kov / 2026 Distribution-Free)
- **Target:** TWIST-KEM v1 (noiseless) vs. TWIST-KEM v2/v3 (noisy).
- **Result:** Breaks TWIST-KEM v1 with **100% key recovery in 3.22 ms** by solving linear span relations in the 256-dimensional vector space $\mathcal{A}_{128,3329}$. On TWIST-KEM v2 and v3, additive $\mathrm{CBD}_{\eta_1}$ noise destroys the exact linear span relation (**0/100 recoveries**).

### 1.2 Wedderburn Block Isolation & Zero-Divisor Probing
- **Hypothesis:** Because $\Phi(\mathcal{A}_{128,3329}) \cong \prod_{j=0}^{63} M_2(\mathbb{F}_{3329})$, can an attacker isolate a single $2\times 2$ block $j$ to solve for $\Phi(\mathbf{s})_j$ independently?
- **Result:** **Blocked by small-noise coupling.** Although multiplication decouples cleanly across the 64 Wedderburn blocks, the secret and error vectors $(\mathbf{s}, \mathbf{e})$ are sampled with small coefficients in the **time (polynomial) domain**. Applying $\Phi$ spreads each small polynomial coefficient densely and uniformly across all 64 blocks via the 128-point NTT. Isolating block $j$ alone yields an underdetermined system with uniformly random mod-$3329$ entries; recovering the smallness constraint requires recombining all 64 blocks simultaneously—which recovers the full $256k$-dimensional lattice problem.
- **Zero-Divisor Density:** Verified $2.2\%$ empirical vs. $1.905\%$ theoretical. Since TWIST-KEM never computes modular inverses of secret or public elements, singular blocks ($\det \Phi(a)_j = 0$) leak at most 1 rank-1 linear constraint in $\mathbb{F}_{3329}^2$ per singular public matrix entry, which is already public information in $\mathbf{H}$.

---

## 2. Structured Lattice Cryptanalysis (Primal, Dual & Hybrid Models)

Because $\mathcal{A}_{128,3329}^k$ embeds into $\mathbb{Z}_{3329}^{256k}$ as a structured $q$-ary lattice of dimension $n = 256k$, we evaluate Primal uSVP (Kannan embedding), Dual-BKZ, and simplified Primal-Hybrid guessing attacks using conservative BKZ Hermite factor $\delta(\beta)$ and Core-SVP exponents (`0.292` classical BDGL sieving, `0.265` Grover-enhanced quantum sieving, `0.257` Chailloux-Loyer quantum sieving):

| Parameter Set | Dim $n$ | $(\eta_1, \eta_2)$ | Primal $\beta$ | Dual $\beta$ | Classical Core-SVP (`0.292`) | Quantum Core-SVP (`0.265`) | Chailloux (`0.257`) | Simplified Hybrid Model* |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| **TWIST-v3-512** | 512 | $(3, 2)$ | 406 | 512 | **118.6 bits** | **107.6 bits** | **104.3 bits** | 96.4 bits ($g=80$) |
| **TWIST-v3-768** | 768 | $(2, 2)$ | 624 | 768 | **182.2 bits** | **165.4 bits** | **160.4 bits** | 146.3 bits ($g=144$) |
| **TWIST-v3-1024** | 1024 | $(2, 2)$ | 874 | 1024 | **255.2 bits** | **231.6 bits** | **224.6 bits** | 213.7 bits ($g=144$) |

*\*Methodology Note:* Core-SVP estimates omit polynomial overhead ($\approx +16$ to $+25$ gate bits in full NIST gate-count models) and are **not** a formal security proof. Conversely, our simplified Hybrid column models combinatorial guessing without Meet-in-the-Middle memory/table-lookup penalties, making it a conservative lower bound on hybrid cost. Even under the most conservative model, **TWIST-v3-768** clears 128-bit post-quantum security comfortably, making it the recommended default over `TWIST-v3-512`.

**Subfield & Subring Attacks:** The cyclotomic polynomial $r^{128}+1 = \Phi_{256}(r)$ has a tower of 2-power subfields $\mathbb{Q}(\zeta_{2^d})$. However, because $q = 3329$ is small (polynomial in $n$, unlike overstretched NTRU where $q \gg n^c$), Albrecht-Bai-Ducas subfield lattice attacks do not outperform direct Primal BKZ on the full $256k$-dimensional lattice.

---

## 3. Executable Adversarial Attack Lab Results

| Attack Experiment | Target | Trials | Outcome | Interpretation |
|---|---|---:|---|---|
| **Chosen-Ciphertext (CCA) Tampering** | TWIST-v3-768 | 100 | **0/100 forgeries** | $FO^\perp$ re-encryption + implicit rejection returns pseudorandom $K_{\text{reject}} = \mathrm{SHAKE256}(z \parallel H(c))$ on every modified ciphertext. |
| **Weak / Repeated Randomness (Coin Reuse)** | TWIST-v3-768 | 50 | **50/50 $\mu_1 \oplus \mu_2$ recovered** | **Expected vulnerability of all deterministic-coin LWE KEMs:** reusing encapsulation seed $m$ cancels $\mathbf{r}, \mathbf{e}_1, e_2$, exposing $\mu_1 \oplus \mu_2$. Requires CSPRNG (`RAND_bytes` / `os.urandom`). |
| **Transient Single-Bit Fault Injection** | TWIST-v3-768 | 100 | **100/100 detected** | Bit-flips in decrypted $\mu'$ fail FO re-encryption check and trigger implicit rejection. (Physical faults targeting the final `ct_cmov` branch still require hardware/redundant-check countermeasures.) |
| **Malformed Ciphertext & PK Fuzzing** | TWIST-v3 (all) | 102 | **102/102 safe** | Truncated CTs and out-of-range PK coefficients ($\ge 3329$) explicitly rejected; random/bit-flipped CTs safely trigger implicit rejection without crashes. |
| **Differential Python-vs-C KAT Audit** | TWIST-v3-512/768/1024 | 3 KATs | **100% byte-for-byte match** | Shared secrets (`5fb25ccd...`, `cd1ecb20...`, `4b17c6b7...`), PKs, SKs, and CTs match identically across Python and C11. |
| **TVLA Timing Side-Channel Test (C11)** | TWIST-v3-768 (`bench_c`) | 3,000 valid vs. 3,000 invalid | **Welch $t = 0.5866$** | Valid: $0.06432 \pm 0.00549\text{ ms}$; Invalid: $0.06424 \pm 0.00540\text{ ms}$. Well below the ISO/NIST TVLA threshold $|t| > 4.5$. |

---

## 4. Remaining Side-Channel Caveats

Passing software TVLA ($t = 0.5866$) demonstrates absence of gross timing leakage in the C11 decapsulation path (including branchless Barrett reduction, `ct_memeq`, and `ct_cmov`). It does **not** certify resistance against physical power analysis (DPA/CPA), electromagnetic emanations (EM), or compiler-induced microarchitectural branch insertion on untested architectures; full production deployment requires assembly inspection and oscilloscope-based power TVLA.
