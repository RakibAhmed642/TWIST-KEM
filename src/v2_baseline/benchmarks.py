"""
benchmarks.py — Rigorous Multi-Run Benchmark Suite: TWIST-KEM v2 vs RSA-OAEP (2048/3072/4096)
and Reference Comparison with NIST FIPS 203 ML-KEM.
"""

from __future__ import annotations
import secrets
import time
import tracemalloc
import numpy as np

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import v2_kem


def _summarize_times(times_ms: list[float]) -> dict:
    arr = np.array(times_ms, dtype=np.float64)
    mean_ms = float(np.mean(arr))
    return {
        "runs": len(times_ms),
        "mean_ms": mean_ms,
        "std_ms": float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0,
        "median_ms": float(np.median(arr)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "throughput_ops_s": 1000.0 / mean_ms if mean_ms > 0 else 0.0,
    }


def _measure_peak_mem_kib(fn) -> float:
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / 1024.0


def benchmark_twist_kem(params: v2_kem.TwistV2Params, keygen_runs: int = 50, op_runs: int = 120) -> dict:
    """Benchmark TWIST-KEM v2 keygen, encaps, decaps, memory, and artifact sizes."""
    # Warm-up
    pk, sk = v2_kem.kem_keygen(params)
    ct, ss = v2_kem.kem_encaps(pk, params)
    assert v2_kem.kem_decaps(sk, ct, params) == ss

    kg_times = []
    for _ in range(keygen_runs):
        t0 = time.perf_counter()
        pk, sk = v2_kem.kem_keygen(params)
        kg_times.append((time.perf_counter() - t0) * 1000.0)

    enc_times = []
    cts = []
    for _ in range(op_runs):
        t0 = time.perf_counter()
        ct, _ = v2_kem.kem_encaps(pk, params)
        enc_times.append((time.perf_counter() - t0) * 1000.0)
        cts.append(ct)

    dec_times = []
    for ct_i in cts:
        t0 = time.perf_counter()
        v2_kem.kem_decaps(sk, ct_i, params)
        dec_times.append((time.perf_counter() - t0) * 1000.0)

    mem_kg = _measure_peak_mem_kib(lambda: v2_kem.kem_keygen(params))
    mem_enc = _measure_peak_mem_kib(lambda: v2_kem.kem_encaps(pk, params))
    mem_dec = _measure_peak_mem_kib(lambda: v2_kem.kem_decaps(sk, cts[0], params))

    return {
        "algorithm": params.name,
        "implementation": "Python 3.11 + NumPy (unoptimized reference)",
        "pk_bytes": len(pk),
        "sk_bytes": len(sk),
        "ct_bytes": len(cts[0]),
        "ss_bytes": 32,
        "keygen": _summarize_times(kg_times),
        "encaps": _summarize_times(enc_times),
        "decaps": _summarize_times(dec_times),
        "peak_mem_kib": {
            "keygen": round(mem_kg, 2),
            "encaps": round(mem_enc, 2),
            "decaps": round(mem_dec, 2),
        },
    }


def benchmark_rsa_oaep(key_bits: int, keygen_runs: int = 20, op_runs: int = 120) -> dict:
    """
    Benchmark RSA-OAEP (SHA-256) encapsulating a 32-byte symmetric key
    via Python cryptography (OpenSSL C/assembly backend).
    """
    oaep_pad = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    session_key = secrets.token_bytes(32)

    # Warm-up
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    pub = priv.public_key()
    ct0 = pub.encrypt(session_key, oaep_pad)
    assert priv.decrypt(ct0, oaep_pad) == session_key

    kg_times = []
    for _ in range(keygen_runs):
        t0 = time.perf_counter()
        priv = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
        kg_times.append((time.perf_counter() - t0) * 1000.0)
    pub = priv.public_key()

    enc_times = []
    cts = []
    for _ in range(op_runs):
        sk_msg = secrets.token_bytes(32)
        t0 = time.perf_counter()
        ct = pub.encrypt(sk_msg, oaep_pad)
        enc_times.append((time.perf_counter() - t0) * 1000.0)
        cts.append(ct)

    dec_times = []
    for ct_i in cts:
        t0 = time.perf_counter()
        priv.decrypt(ct_i, oaep_pad)
        dec_times.append((time.perf_counter() - t0) * 1000.0)

    pk_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    sk_der = priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    mem_kg = _measure_peak_mem_kib(lambda: rsa.generate_private_key(public_exponent=65537, key_size=key_bits))
    mem_enc = _measure_peak_mem_kib(lambda: pub.encrypt(session_key, oaep_pad))
    mem_dec = _measure_peak_mem_kib(lambda: priv.decrypt(cts[0], oaep_pad))

    return {
        "algorithm": f"RSA-{key_bits}-OAEP",
        "implementation": "OpenSSL C/AVX-512 via Python cryptography",
        "pk_bytes": len(pk_der),
        "sk_bytes": len(sk_der),
        "ct_bytes": len(cts[0]),
        "ss_bytes": 32,
        "keygen": _summarize_times(kg_times),
        "encaps": _summarize_times(enc_times),
        "decaps": _summarize_times(dec_times),
        "peak_mem_kib": {
            "keygen": round(mem_kg, 2),
            "encaps": round(mem_enc, 2),
            "decaps": round(mem_dec, 2),
        },
    }


def run_all_benchmarks() -> dict:
    results = {}
    for name, params in v2_kem.PARAM_SETS.items():
        results[name] = benchmark_twist_kem(params, keygen_runs=50, op_runs=120)

    # RSA-2048/3072/4096 (adjust keygen_runs for RSA-4096 so runtime stays brisk and reproducible)
    results["RSA-2048"] = benchmark_rsa_oaep(2048, keygen_runs=30, op_runs=150)
    results["RSA-3072"] = benchmark_rsa_oaep(3072, keygen_runs=20, op_runs=150)
    results["RSA-4096"] = benchmark_rsa_oaep(4096, keygen_runs=12, op_runs=150)

    # Exact NIST FIPS 203 ML-KEM reference sizes (published August 13, 2024)
    results["ML-KEM-FIPS203-Reference"] = {
        "ML-KEM-512": {"nist_cat": 1, "pk_bytes": 800, "sk_bytes": 1632, "ct_bytes": 768, "ss_bytes": 32, "dfr": "2^-138.8"},
        "ML-KEM-768": {"nist_cat": 3, "pk_bytes": 1184, "sk_bytes": 2400, "ct_bytes": 1088, "ss_bytes": 32, "dfr": "2^-164.8"},
        "ML-KEM-1024": {"nist_cat": 5, "pk_bytes": 1568, "sk_bytes": 3168, "ct_bytes": 1568, "ss_bytes": 32, "dfr": "2^-174.8"},
    }
    return results
