"""
validation.py — Mathematical, Correctness, Noise, and Statistical Validation for TWIST-KEM v2.
"""

from __future__ import annotations
import math
import secrets
import numpy as np
from scipy import stats

from algebra import alg_add, alg_mul, alg_sub, alg_vec_dot, alg_left_vec_mat_mul, alg_right_mat_vec_mul
import v2_kem


def test_algebra_axioms(trials: int = 300, m: int = 128, q: int = 3329) -> dict:
    """Verify associativity, distributivity, and non-commutativity of A_{m,q}."""
    rng = np.random.default_rng(20261211)
    assoc_pass = 0
    distrib_pass = 0
    noncomm_count = 0

    for _ in range(trials):
        a = rng.integers(0, q, size=(2, m), dtype=np.int64)
        b = rng.integers(0, q, size=(2, m), dtype=np.int64)
        c = rng.integers(0, q, size=(2, m), dtype=np.int64)

        lhs = alg_mul(alg_mul(a, b, q), c, q)
        rhs = alg_mul(a, alg_mul(b, c, q), q)
        if np.array_equal(lhs, rhs):
            assoc_pass += 1

        dlhs = alg_mul(a, alg_add(b, c, q), q)
        drhs = alg_add(alg_mul(a, b, q), alg_mul(a, c, q), q)
        if np.array_equal(dlhs, drhs):
            distrib_pass += 1

        if not np.array_equal(alg_mul(a, b, q), alg_mul(b, a, q)):
            noncomm_count += 1

    return {
        "trials": trials,
        "associativity_rate": assoc_pass / trials,
        "distributivity_rate": distrib_pass / trials,
        "non_commutativity_rate": noncomm_count / trials,
    }


def test_correctness(trials_per_param: int = 200) -> dict:
    """Run independent KeyGen -> Encaps -> Decaps round-trips for all parameter sets."""
    results = {}
    for name, params in v2_kem.PARAM_SETS.items():
        passes = 0
        for _ in range(trials_per_param):
            pk, sk = v2_kem.kem_keygen(params)
            ct, ss_enc = v2_kem.kem_encaps(pk, params)
            ss_dec = v2_kem.kem_decaps(sk, ct, params)
            if ss_enc == ss_dec and len(ss_enc) == 32:
                passes += 1
        results[name] = {
            "trials": trials_per_param,
            "passes": passes,
            "failure_rate": (trials_per_param - passes) / trials_per_param,
        }
    return results


def analyze_noise_distribution(trials: int = 150, params: v2_kem.TwistV2Params = v2_kem.TWIST_768) -> dict:
    """
    Measure exact post-decryption noise w - Encode(mu) (centered in [-q/2, q/2))
    including ciphertext compression rounding noise, and compare against the
    decoding threshold q/4 = 832.25.
    """
    q = params.q
    all_noise = []
    for _ in range(trials):
        pk, sk_pke = v2_kem.pke_keygen(params)
        msg = secrets.token_bytes(32)
        coins = secrets.token_bytes(32)
        ct = v2_kem.pke_encrypt(pk, msg, coins, params)

        s = v2_kem.unpack_12bit(sk_pke, (params.k, 2, params.m), q)
        u_len = (params.k * 256 * params.du) // 8
        u = v2_kem.decompress(v2_kem.unpack_bits(ct[:u_len], params.k * 256, params.du, (params.k, 2, params.m)), q, params.du)
        v = v2_kem.decompress(v2_kem.unpack_bits(ct[u_len:], 256, params.dv, (2, params.m)), q, params.dv)
        w = alg_sub(v, alg_vec_dot(s, u, q), q)
        enc_m = v2_kem.encode_message(msg, params.m, q)
        err = (w - enc_m) % q
        # Center to [-q/2, q/2)
        err = np.where(err > q // 2, err - q, err)
        all_noise.append(err.reshape(-1))

    noise_vec = np.concatenate(all_noise)
    emp_std = float(np.std(noise_vec))
    emp_max = int(np.max(np.abs(noise_vec)))
    threshold = q / 4.0
    sigma_margin = threshold / emp_std
    # Gaussian tail approximation for 256 coefficients: 256 * erfc(threshold / (sqrt(2) * sigma))
    # Compute log2(DFR) safely via asymptotic bound for large z
    z = sigma_margin
    log2_dfr_approx = math.log2(256.0) - (z * z) / (2.0 * math.log(2.0)) - math.log2(z * math.sqrt(math.pi / 2.0))

    # Histogram bins for plotting
    hist_counts, hist_edges = np.histogram(noise_vec, bins=50, range=(-500, 500), density=True)

    return {
        "param_set": params.name,
        "total_coefficients": int(len(noise_vec)),
        "empirical_mean": float(np.mean(noise_vec)),
        "empirical_std": emp_std,
        "empirical_max_abs": emp_max,
        "decoding_threshold": threshold,
        "margin_in_sigmas": float(sigma_margin),
        "approx_log2_dfr": float(log2_dfr_approx),
        "hist_counts": hist_counts.tolist(),
        "hist_edges": hist_edges.tolist(),
    }


def analyze_statistical_randomness(num_ciphertexts: int = 200, params: v2_kem.TwistV2Params = v2_kem.TWIST_768) -> dict:
    """
    Evaluate byte-level Shannon entropy, min-entropy, chi-squared uniformity,
    avalanche effect, and shared-secret collision uniqueness.
    """
    pk, sk = v2_kem.kem_keygen(params)
    ct_bytes_list = []
    ss_set = set()
    for _ in range(num_ciphertexts):
        ct, ss = v2_kem.kem_encaps(pk, params)
        ct_bytes_list.append(ct)
        ss_set.add(ss)

    raw_ct = np.frombuffer(b"".join(ct_bytes_list), dtype=np.uint8)
    counts = np.bincount(raw_ct, minlength=256)
    probs = counts / counts.sum()
    nz_probs = probs[probs > 0]
    shannon_entropy = float(-np.sum(nz_probs * np.log2(nz_probs)))
    min_entropy = float(-np.log2(np.max(probs)))
    expected = np.full(256, counts.sum() / 256.0)
    chi2_stat, chi2_p = stats.chisquare(counts, expected)

    # Shared secret byte entropy across 1000 encapsulations
    ss_list = list(ss_set)
    for _ in range(1000 - len(ss_list)):
        _, ss = v2_kem.kem_encaps(pk, params)
        ss_set.add(ss)
        ss_list.append(ss)
    raw_ss = np.frombuffer(b"".join(ss_list), dtype=np.uint8)
    ss_counts = np.bincount(raw_ss, minlength=256)
    ss_probs = ss_counts / ss_counts.sum()
    ss_shannon = float(-np.sum(ss_probs[ss_probs > 0] * np.log2(ss_probs[ss_probs > 0])))
    ss_chi2, ss_p = stats.chisquare(ss_counts, np.full(256, ss_counts.sum() / 256.0))

    # Avalanche test: flip 1 bit in plaintext message under FO coins derivation -> ciphertext bit flip %
    avalanche_rates = []
    for _ in range(100):
        mu1 = bytearray(secrets.token_bytes(32))
        mu2 = bytearray(mu1)
        mu2[0] ^= 0x01
        h_pk = v2_kem.hashlib.sha3_256(pk).digest()
        c1 = v2_kem.pke_encrypt(pk, bytes(mu1), v2_kem.hashlib.sha3_512(bytes(mu1) + h_pk).digest()[32:], params)
        c2 = v2_kem.pke_encrypt(pk, bytes(mu2), v2_kem.hashlib.sha3_512(bytes(mu2) + h_pk).digest()[32:], params)
        b1 = np.unpackbits(np.frombuffer(c1, dtype=np.uint8))
        b2 = np.unpackbits(np.frombuffer(c2, dtype=np.uint8))
        avalanche_rates.append(float(np.mean(b1 != b2)))

    return {
        "param_set": params.name,
        "ciphertext_bytes_tested": int(len(raw_ct)),
        "ct_shannon_entropy_bits_per_byte": shannon_entropy,
        "ct_min_entropy_bits_per_byte": min_entropy,
        "ct_chi2_stat": float(chi2_stat),
        "ct_chi2_p_value": float(chi2_p),
        "ct_byte_counts": counts.tolist(),
        "ss_samples": len(ss_list),
        "ss_unique_count": len(ss_set),
        "ss_collisions": len(ss_list) - len(ss_set),
        "ss_shannon_entropy_bits_per_byte": ss_shannon,
        "ss_chi2_p_value": float(ss_p),
        "avalanche_mean_flip_ratio": float(np.mean(avalanche_rates)),
        "avalanche_std_flip_ratio": float(np.std(avalanche_rates)),
    }


def run_all_validations() -> dict:
    return {
        "algebra_axioms": test_algebra_axioms(trials=300),
        "correctness": test_correctness(trials_per_param=200),
        "noise_analysis": analyze_noise_distribution(trials=150, params=v2_kem.TWIST_768),
        "statistical_randomness": analyze_statistical_randomness(num_ciphertexts=200, params=v2_kem.TWIST_768),
    }
