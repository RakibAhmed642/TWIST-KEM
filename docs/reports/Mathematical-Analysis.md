# Mathematical Analysis of the Dihedral Quotient Algebra $\mathcal{A}_{128, 3329}$

## 1. Algebraic Definition

TWIST-KEM operates over the non-commutative quotient of the dihedral group ring $\mathbb{Z}_q[D_{2m}]$ with parameters $m = 128$ and $q = 3329$:

$$\mathcal{A}_{m, q} = \mathbb{Z}_q[D_{2m}] / \langle r^m + 1 \rangle, \quad D_{2m} = \langle r, s \mid r^{2m} = 1,\; s^2 = 1,\; s r s^{-1} = r^{-1} \rangle.$$

Every element $a \in \mathcal{A}_{m, q}$ has a unique normal form $a = a_0(r) + a_1(r) s$ where $a_0, a_1 \in R_q = \mathbb{Z}_q[r]/\langle r^m + 1 \rangle$. Defining the ring involution $\bar{f}(r) = f(r^{-1}) = f_0 - \sum_{i=1}^{m-1} f_{m-i} r^i \pmod{r^m+1}$, multiplication is given by:

$$(a_0 + a_1 s)(b_0 + b_1 s) = \bigl(a_0 b_0 + a_1 \bar{b}_1\bigr) + \bigl(a_0 b_1 + a_1 \bar{b}_0\bigr) s.$$

Multiplication is associative and unital ($1 = 1 + 0 \cdot s$), but **non-commutative** whenever $a_1 \neq 0$ or $b_1 \neq 0$.

---

## 2. Exact Wedderburn-NTT Decomposition Theorem

**Theorem 1 (Wedderburn-NTT Isomorphism).**  
Because $q = 3329 \equiv 1 \pmod{256}$ and $\psi = 17$ is a primitive $256$-th root of unity in $\mathbb{F}_{3329}$ ($\psi^{128} \equiv -1 \pmod{3329}$), the polynomial $r^{128} + 1$ splits completely over $\mathbb{F}_{3329}$ into $128$ distinct linear factors with roots $\zeta_j = \psi^{2j+1} \pmod{3329}$ for $j \in \{0, \dots, 127\}$. These roots form $64$ exact multiplicative inverse pairs:

$$\zeta_j \cdot \zeta_{127-j} = \psi^{2j+1} \cdot \psi^{2(127-j)+1} = \psi^{256} \equiv 1 \pmod{3329}.$$

Consequently, the map $\Phi: \mathcal{A}_{128, 3329} \to \prod_{j=0}^{63} M_2(\mathbb{F}_{3329})$ defined on each block $j \in \{0, \dots, 63\}$ by

$$\Phi(a_0 + a_1 s)_j = \begin{pmatrix} a_0(\zeta_j) & a_1(\zeta_j) \\ a_1(\zeta_{127-j}) & a_0(\zeta_{127-j}) \end{pmatrix}$$

is an **exact, invertible ring isomorphism** (the Artin-Wedderburn decomposition of the semisimple finite-dimensional algebra $\mathcal{A}_{128, 3329}$).

**Proof Sketch.**  
Since $\zeta_j^{-1} = \zeta_{127-j}$, evaluating the involution satisfies $\bar{f}(\zeta_j) = f(\zeta_j^{-1}) = f(\zeta_{127-j})$ and $\bar{f}(\zeta_{127-j}) = f(\zeta_j)$. Direct $2\times 2$ matrix multiplication yields:

$$\Phi(a)_j \Phi(b)_j = \begin{pmatrix} a_0(\zeta_j)b_0(\zeta_j) + a_1(\zeta_j)b_1(\zeta_{127-j}) & a_0(\zeta_j)b_1(\zeta_j) + a_1(\zeta_j)b_0(\zeta_{127-j}) \\ a_1(\zeta_{127-j})b_0(\zeta_j) + a_0(\zeta_{127-j})b_1(\zeta_{127-j}) & a_1(\zeta_{127-j})b_1(\zeta_j) + a_0(\zeta_{127-j})b_0(\zeta_{127-j}) \end{pmatrix} = \Phi(ab)_j.$$

Because the $128$-point negacyclic NTT $f \mapsto (f(\zeta_0), \dots, f(\zeta_{127}))$ is a bijection $\mathbb{F}_q^{128} \to \mathbb{F}_q^{128}$, $\Phi$ is bijective and invertible via two inverse $128$-point NTTs. $\square$

**Experimental Verification:** Across 500 uniformly random pairs $(a, b) \in \mathcal{A}_{128,3329}^2$ tested in `Attack-Simulation/lattice_and_dfr_analysis.py`, $\Phi^{-1}(\Phi(a)) = a$ held with $100\%$ accuracy (`1.0`), and $\Phi^{-1}(\Phi(a)\Phi(b)) = ab$ matched v2 schoolbook multiplication bit-for-bit in `500/500` trials (`1.0`).

---

## 3. Structural Consequences: Zero Divisors, Ideals, and Representation Leakage

Theorem 1 immediately exposes the complete internal algebraic structure of $\mathcal{A}_{128,3329}$:

1. **Central Idempotents & Two-Sided Ideals:** $\mathcal{A}_{128,3329}$ has $64$ primitive central idempotents $e_0, \dots, e_{63}$ corresponding to the identity matrix $I_2$ in block $j$ and $0$ elsewhere. Every two-sided ideal is a direct sum of a subset of these $64$ simple $M_2(\mathbb{F}_{3329})$ factors.
2. **Zero Divisors:** An element $a \in \mathcal{A}_{128,3329}$ is invertible if and only if $\det(\Phi(a)_j) \not\equiv 0 \pmod{3329}$ for all $64$ blocks. Since $|GL_2(\mathbb{F}_q)| = (q^2-1)(q^2-q)$, the exact probability that a uniformly random element is a zero divisor is:
   $$P(\text{zero divisor}) = 1 - \left(\frac{(q^2-1)(q^2-q)}{q^4}\right)^{64} = 1 - \left(1 - \frac{q^2+q-1}{q^3}\right)^{64} \approx 0.01905\;(1.905\%).$$
   Our 500-trial simulation measured $0.022$ ($2.2\%$), consistent with the theoretical expectation. Crucially, unlike NTRU-type schemes requiring secret invertibility, TWIST-KEM never inverts secret or public ring elements, so zero divisors do not cause key-generation failures or trapdoor leakage.
3. **Exact Linear-Algebraic Equivalence to Structured Module-LWE:** Over $\mathbb{Z}_q$, each element $a \in \mathcal{A}_{128,3329}$ has $2m = 256$ coefficients, and left-multiplication $b \mapsto a \cdot b$ is a $256 \times 256$ negacyclic-block matrix over $\mathbb{Z}_q$. Thus, a rank-$k$ TWIST-KEM public key $\mathbf{t} = \mathbf{s}^T \mathbf{H} + \mathbf{e} \in \mathcal{A}_{128,3329}^k$ yields $256k$ scalar LWE equations in $256k$ secret $\mathrm{CBD}_{\eta_1}$ coefficients—matching the exact lattice dimension $n = 256k \in \{512, 768, 1024\}$ of ML-KEM. As corroborated by recent Group-Ring LWE literature (2026), one dihedral group-ring LWE sample over $D_{2m}$ is structurally equivalent to two correlated Module-LWE samples over $R_q = \mathbb{Z}_q[x]/\langle x^m+1\rangle$.

---

## 4. Exact Decryption Failure Rate (DFR) via Discrete Convolution

In TWIST-KEM v3, decryption computes $w = v - \mathbf{s}^T \mathbf{u} = \lfloor q/2 \rceil \mu + \delta$, where the aggregate noise term is:

$$\delta = \mathbf{e}^T \mathbf{r} - \mathbf{s}^T (\mathbf{e}_1 + \mathbf{c}_u) + e_2 + c_v.$$

Each coordinate of $\delta$ is a sum of $256k$ pairwise products of independent $\mathrm{CBD}_{\eta_1}$ variables (from $\mathbf{e}^T \mathbf{r}$ and $-\mathbf{s}^T \mathbf{e}_1$), $256k$ products of $\mathrm{CBD}_{\eta_1}$ with uniform compression rounding errors $\mathbf{c}_u$ (bit-width $d_u$), plus one $\mathrm{CBD}_{\eta_2}$ term ($e_2$) and one rounding term $c_v$ (bit-width $d_v$).

Rather than using v2's inaccurate Gaussian approximation, we compute the **exact discrete probability mass function (PMF)** of a single coordinate $\delta_0$ via exact discrete convolution (`scipy.signal.fftconvolve` verified against direct integer-support bounds) and apply the union bound over all $256$ message bits ($\Pr[|\delta_0| \ge \lfloor q/4 \rfloor] \times 256$):

| Parameter Set | $(k, \eta_1, \eta_2, d_u, d_v)$ | Exact Noise $\sigma_\delta$ | Single-Bit Fail Prob. | Exact Union-Bound $\log_2(\text{DFR})$ | ML-KEM Reference $\log_2(\text{DFR})$ |
|---|---|---:|---:|---:|---:|
| **TWIST-v3-512** | $(2, 3, 2, 10, 4)$ | 78.983 | $5.10 \times 10^{-45}$ | **$-139.14$** | $-138.8$ |
| **TWIST-v3-768** | $(3, 2, 2, 10, 4)$ | 76.513 | $7.05 \times 10^{-53}$ | **$-165.24$** | $-164.8$ |
| **TWIST-v3-1024** | $(4, 2, 2, 11, 5)$ | 57.837 | $7.12 \times 10^{-56}$ | **$-175.20$** | $-174.8$ |

All three parameter sets achieve $\mathrm{DFR} < 2^{-139}$, eliminating decryption-failure-boosting attacks under standard FO security bounds.

---

## 5. Security Assumptions & Honest Limitations

- **Proven:** Exact ring isomorphism $\Phi$, exact $O(m \log m)$ Wedderburn-NTT correctness, exact discrete-convolution DFR bounds, and IND-CCA2 reduction from IND-CPA + bounded DFR under the Fujisaki-Okamoto $FO^\perp$ transform in the ROM/QROM (Hofheinz-Hövelmanns-Kiltz).
- **Assumption-Based:** IND-CPA security relies on the hardness of **Dihedral Group-Ring Module-LWE (D-MLWE)** over $\mathcal{A}_{128,3329}$.
- **Open Research Gap:** Unlike commutative Module-LWE (Langlois-Stehlé 2015), a formal worst-case-to-average-case reduction from $\mathrm{Module\text{-}SIVP}$ specifically to the non-commutative dihedral involution structure of $\mathcal{A}_{128,3329}$ has **not** been proven. While no dihedral-specific algebraic attack beats general lattice reduction, this missing reduction means TWIST-KEM v3 carries lower formal mathematical confidence than NIST FIPS 203 ML-KEM.
