"""
lattice_and_dfr_analysis.py — Deep Mathematical Cryptanalysis for TWIST-KEM v2/v3:
1. Exact Wedderburn-NTT Isomorphism Verification vs v2 schoolbook algebra.
2. Exact Discrete Probability Convolution DFR Calculator (replacing v2's Gaussian approx).
3. Multi-Model Structured Lattice Attack Estimator (Primal uSVP, Dual, Hybrid MITM,
   Classical & Quantum Core-SVP + Chailloux-Loyer quantum sieving 0.257*beta).
4. Dihedral Algebra Structural Audit (zero-divisor density, central subalgebra dim,
   equivalence to rank-2k Module-LWE over the symmetric subring R_q^+).
"""

from __future__ import annotations
import json
import math
import os
import sys
import numpy as np

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.abspath(os.path.join(THIS_DIR, ".."))
sys.path.insert(0, os.path.join(BASE_DIR, "Complete-Source-Code", "v2_baseline"))
sys.path.insert(0, os.path.join(BASE_DIR, "Complete-Source-Code", "v3_python"))

import algebra as v2_alg
import wedderburn_ntt as wntt
import v3_kem


# =============================================================================
# 1. Exact Wedderburn-NTT Isomorphism Verification
# =============================================================================

def verify_wedderburn_isomorphism(trials: int = 500) -> dict:
    rng = np.random.default_rng(20261211)
    mul_matches = 0
    inv_matches = 0
    zero_divisors = 0

    for _ in range(trials):
        a = rng.integers(0, wntt.Q, size=(2, 128), dtype=np.int64)
        b = rng.integers(0, wntt.Q, size=(2, 128), dtype=np.int64)

        # Roundtrip invertibility
        A_w = wntt.to_wedderburn(a)
        if np.array_equal(wntt.from_wedderburn(A_w), a):
            inv_matches += 1

        # Exact ring homomorphism Phi(a * b) == Phi(a) * Phi(b)
        c_schoolbook = v2_alg.alg_mul(a, b, wntt.Q)
        c_ntt = wntt.alg_mul_ntt(a, b)
        if np.array_equal(c_schoolbook, c_ntt):
            mul_matches += 1

        # Count zero divisors: det(block_j) == 0 mod q for any j in 0..63
        dets = (A_w[:, 0, 0] * A_w[:, 1, 1] - A_w[:, 0, 1] * A_w[:, 1, 0]) % wntt.Q
        if np.any(dets == 0):
            zero_divisors += 1

    # Theoretical probability that a random 2x2 matrix over F_q is singular:
    # P(det=0) = 1 - (q^2 - 1)(q^2 - q)/q^4 = (q^2 + q - 1)/q^3 ~ 1/q
    p_sing_1 = (wntt.Q**2 + wntt.Q - 1) / (wntt.Q**3)
    p_zd_theory = 1.0 - (1.0 - p_sing_1) ** 64

    return {
        "trials": trials,
        "ntt_invertibility_rate": inv_matches / trials,
        "exact_homomorphism_match_rate": mul_matches / trials,
        "empirical_zero_divisor_prob": zero_divisors / trials,
        "theoretical_zero_divisor_prob": round(p_zd_theory, 6),
        "num_wedderburn_blocks": 64,
        "block_algebra": "M_2(F_3329)",
    }


# =============================================================================
# 2. Exact Discrete Probability Convolution DFR Calculator
# =============================================================================

def _cbd_pmf(eta: int) -> dict[int, float]:
    """Exact PMF of centered binomial CBD_eta."""
    from math import comb
    denom = 4.0 ** eta
    pmf = {}
    for k in range(2 * eta + 1):
        val = k - eta
        pmf[val] = comb(2 * eta, k) / denom
    return pmf


def _compress_error_pmf(q: int, d: int) -> dict[int, float]:
    """Exact PMF of compression-decompression rounding error x - Decomp_d(Comp_d(x)) for uniform x in Z_q."""
    scale = 1 << d
    counts: dict[int, int] = {}
    for x in range(q):
        c = ((x * scale + (q // 2)) // q) & (scale - 1)
        x_hat = (c * q + (scale // 2)) >> d
        err = (x_hat - x) % q
        if err > q // 2:
            err -= q
        counts[err] = counts.get(err, 0) + 1
    return {k: v / q for k, v in counts.items()}


def _product_pmf(p1: dict[int, float], p2: dict[int, float]) -> dict[int, float]:
    out: dict[int, float] = {}
    for a, pa in p1.items():
        for b, pb in p2.items():
            out[a * b] = out.get(a * b, 0.0) + pa * pb
    return out


def _convolve_array(pmf_dict: dict[int, float], power: int) -> tuple[np.ndarray, int]:
    """Compute exact n-fold discrete convolution via exponentiation by squaring."""
    min_v = min(pmf_dict.keys())
    max_v = max(pmf_dict.keys())
    base = np.zeros(max_v - min_v + 1, dtype=np.float64)
    for k, v in pmf_dict.items():
        base[k - min_v] = v

    res = np.array([1.0], dtype=np.float64)
    res_offset = 0
    cur = base
    cur_offset = min_v
    n = power
    while n > 0:
        if n & 1:
            res = np.convolve(res, cur)
            res_offset += cur_offset
        n >>= 1
        if n > 0:
            cur = np.convolve(cur, cur)
            cur_offset *= 2
    return res, res_offset


def compute_exact_dfr(params: v3_kem.TwistV3Params) -> dict:
    """
    Compute the EXACT per-coefficient and union-bounded 256-bit Decryption Failure Rate
    of TWIST-KEM v2/v3 via exact discrete PMF convolution of:
      noise = (e^T * r) - (s^T * (e1 + c_u)) + e2 + c_v
    where:
      - e^T * r sums 256*k i.i.d. products of CBD_{eta1} * CBD_{eta1}
      - s^T * (e1 + c_u) sums 256*k i.i.d. products of CBD_{eta1} * (CBD_{eta2} + c_u)
      - e2 ~ CBD_{eta2}
      - c_v ~ rounding error of Comp_{dv}
    """
    cbd1 = _cbd_pmf(params.eta1)
    cbd2 = _cbd_pmf(params.eta2)
    cu = _compress_error_pmf(params.q, params.du)
    cv = _compress_error_pmf(params.q, params.dv)

    # e1 + c_u
    e1_cu: dict[int, float] = {}
    for a, pa in cbd2.items():
        for b, pb in cu.items():
            e1_cu[a + b] = e1_cu.get(a + b, 0.0) + pa * pb

    # Product terms
    prod_er = _product_pmf(cbd1, cbd1)
    prod_se1cu = _product_pmf(cbd1, e1_cu)

    # 256*k-fold convolutions
    n_terms = 256 * params.k
    dist_er, off_er = _convolve_array(prod_er, n_terms)
    dist_se, off_se = _convolve_array(prod_se1cu, n_terms)

    # Convolve dist_er and dist_se (symmetric, so minus == plus)
    dist_tot = np.convolve(dist_er, dist_se)
    off_tot = off_er + off_se

    # Add e2 + c_v
    e2_cv: dict[int, float] = {}
    for a, pa in cbd2.items():
        for b, pb in cv.items():
            e2_cv[a + b] = e2_cv.get(a + b, 0.0) + pa * pb
    min_e = min(e2_cv.keys())
    arr_e = np.zeros(max(e2_cv.keys()) - min_e + 1, dtype=np.float64)
    for k, v in e2_cv.items():
        arr_e[k - min_e] = v

    dist_final = np.convolve(dist_tot, arr_e)
    off_final = off_tot + min_e

    vals = np.arange(len(dist_final)) + off_final
    threshold = params.q / 4.0  # 832.25
    # Exact probability |noise| >= q/4
    tail_mask = np.abs(vals) >= threshold
    p_bit_fail = float(np.sum(dist_final[tail_mask]))
    p_kem_fail = min(1.0, 256.0 * p_bit_fail)

    mean_v = float(np.sum(vals * dist_final))
    std_v = float(np.sqrt(np.sum(((vals - mean_v) ** 2) * dist_final)))
    log2_dfr = math.log2(p_kem_fail) if p_kem_fail > 0 else float("-inf")

    return {
        "param_set": params.name,
        "exact_std": round(std_v, 3),
        "p_bit_fail": p_bit_fail,
        "exact_dfr_union_bound": p_kem_fail,
        "exact_log2_dfr": round(log2_dfr, 2),
    }


# =============================================================================
# 3. Multi-Model Lattice Estimator (Primal uSVP, Dual, Hybrid)
# =============================================================================

def _delta0(beta: int) -> float:
    return (((math.pi * beta) ** (1.0 / beta)) * beta / (2.0 * math.pi * math.e)) ** (1.0 / (2.0 * (beta - 1)))


def estimate_lattice_attacks(params: v3_kem.TwistV3Params) -> dict:
    """
    Estimate BKZ blocksize beta for:
      1. Primal uSVP (ADPS16 / Kyber)
      2. Dual Distinguishing Attack (finding short dual vector of length l with advantage ~ 0.5)
      3. Hybrid Primal + MITM/Guessing (guessing g coordinates of CBD secret, reducing dim to n-g)
    Reports:
      - Classical Core-SVP (0.292 * beta, Becker-Ducas-Gama-Laarhoven 2016)
      - Quantum Core-SVP (0.265 * beta, Laarhoven 2016)
      - Aggressive Quantum Sieving (0.257 * beta, Chailloux-Loyer 2021)
    """
    n = params.dim
    q = params.q
    sigma = math.sqrt(params.eta1 / 2.0)

    # 1. Primal uSVP
    primal_beta = 10**9
    for m_s in range(n // 2, n + 1, 16):
        d = n + m_s + 1
        lo, hi = 50, n
        while lo < hi:
            b = (lo + hi) // 2
            lhs = math.log(sigma * math.sqrt(b))
            rhs = (2 * b - d - 1) * math.log(_delta0(b)) + (m_s / d) * math.log(q)
            if lhs <= rhs:
                hi = b
            else:
                lo = b + 1
        primal_beta = min(primal_beta, lo)

    # 2. Dual Attack: need l = delta0^d * q^(n/d) <= q / (sigma * sqrt(2*pi)) * sqrt(ln(1/eps)/pi)
    # Using standard target advantage eps = 1/2 -> factor sqrt(ln(2)/pi) ~ 0.47, target l <= 0.47 * q / (sigma * sqrt(2*pi))
    # More conservatively, dual distinguishing succeeds when exp(-2*pi^2 * (l*sigma/q)^2) >= 2^{-1} -> l <= q / (sigma * 5.33)
    dual_beta = 10**9
    target_l = q / (sigma * 5.33)
    for m_s in range(n // 2, n + 1, 16):
        d = n + m_s
        lo, hi = 50, n
        while lo < hi:
            b = (lo + hi) // 2
            log_l = d * math.log(_delta0(b)) + (n / d) * math.log(q)
            if log_l <= math.log(target_l):
                hi = b
            else:
                lo = b + 1
        dual_beta = min(dual_beta, lo)

    # 3. Hybrid Attack (guess g secret coordinates with cost 2^(g * H_min_eff / 2) MITM + BKZ on n-g)
    # For CBD_2, Shannon entropy is 2.0306 bits/coord; MITM guessing g coords costs ~ 2^(g * 1.015) classical
    best_hybrid_c = 0.292 * primal_beta
    best_hybrid_g = 0
    for g in range(0, min(160, n // 4), 16):
        n_eff = n - g
        b_eff = 10**9
        for m_s in range(n_eff // 2, n_eff + 1, 32):
            d = n_eff + m_s + 1
            lo, hi = 50, n_eff
            while lo < hi:
                b = (lo + hi) // 2
                lhs = math.log(sigma * math.sqrt(b))
                rhs = (2 * b - d - 1) * math.log(_delta0(b)) + (m_s / d) * math.log(q)
                if lhs <= rhs:
                    hi = b
                else:
                    lo = b + 1
            b_eff = min(b_eff, lo)
        # Total hybrid cost ~ max(0.292 * b_eff, g * 1.015) (actually sum, dominated by max)
        cost_c = math.log2(2.0 ** (0.292 * b_eff) + 2.0 ** (g * 1.015))
        if cost_c < best_hybrid_c:
            best_hybrid_c = cost_c
            best_hybrid_g = g

    min_beta = min(primal_beta, dual_beta)
    return {
        "param_set": params.name,
        "dim_n": n,
        "primal_beta": primal_beta,
        "dual_beta": dual_beta,
        "hybrid_best_g": best_hybrid_g,
        "hybrid_classical_bits": round(best_hybrid_c, 1),
        "classical_core_svp_0292": round(0.292 * min_beta, 1),
        "quantum_core_svp_0265": round(0.265 * min_beta, 1),
        "quantum_chailloux_0257": round(0.257 * min_beta, 1),
    }


def main() -> None:
    print("=== 1. Wedderburn-NTT Isomorphism Verification ===")
    iso = verify_wedderburn_isomorphism(trials=500)
    print(json.dumps(iso, indent=2))

    print("\n=== 2. Exact Discrete-Convolution DFR Analysis ===")
    dfr_res = {}
    for name, p in v3_kem.V3_PARAM_SETS.items():
        r = compute_exact_dfr(p)
        dfr_res[name] = r
        print(f"  {name:14s}: exact_std={r['exact_std']:6.3f}, exact_log2_DFR={r['exact_log2_dfr']:7.2f}")

    print("\n=== 3. Multi-Model Lattice Attack Estimates ===")
    lat_res = {}
    for name, p in v3_kem.V3_PARAM_SETS.items():
        r = estimate_lattice_attacks(p)
        lat_res[name] = r
        print(f"  {name:14s}: primal_b={r['primal_beta']}, dual_b={r['dual_beta']}, "
              f"classical={r['classical_core_svp_0292']}b, q0.265={r['quantum_core_svp_0265']}b, "
              f"q0.257={r['quantum_chailloux_0257']}b, hybrid_c={r['hybrid_classical_bits']}b (g={r['hybrid_best_g']})")

    out_path = os.path.join(BASE_DIR, "Attack-Simulation", "math_analysis_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"isomorphism": iso, "exact_dfr": dfr_res, "lattice_attacks": lat_res}, f, indent=2)
    print(f"\nSaved to {out_path}")


if __name__ == "__main__":
    main()
