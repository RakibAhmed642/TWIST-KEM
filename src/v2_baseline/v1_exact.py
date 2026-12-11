"""
v1_exact.py — TWIST-KEM v1 (Design Iteration 1: Noiseless Two-Sided Twisted Matrix-Action KEM).

WARNING: This is Design Iteration 1, intentionally preserved to document our
iterative cryptanalysis process. As demonstrated in attacks.py, this noiseless
construction is COMPLETELY BROKEN in polynomial time by the Sampled-Span
Linear Decomposition Attack (Roman'kov 2015; arXiv:2608.20798).

Construction over M_d(F_p):
  - Public parameters: prime p, dimension d, random matrices H, U, V in M_d(F_p).
  - Secret key: polynomial coefficients f, g in F_p^d defining F = f(U), G = g(V).
  - Public key: P = F * H * G (mod p).
  - Encaps(pk): sample random polynomial coeffs r, s in F_p^d;
      R = r(U), S = s(V);
      C = R * H * S (mod p);
      K_raw = R * P * S (mod p);
      K = SHA3-256(K_raw).
  - Decaps(sk, C):
      K_raw' = F * C * G (mod p) = F * R * H * S * G = R * F * H * G * S = R * P * S;
      K' = SHA3-256(K_raw').
"""

from __future__ import annotations
from dataclasses import dataclass
import hashlib
import secrets
import numpy as np

from algebra import mat_mul_mod, mat_poly_eval


@dataclass(frozen=True)
class TwistV1Params:
    name: str = "TWIST-KEM-v1-Exact"
    d: int = 6          # Matrix dimension (d x d)
    p: int = 65521      # Largest 16-bit prime


@dataclass
class TwistV1PublicKey:
    params: TwistV1Params
    H: np.ndarray
    U: np.ndarray
    V: np.ndarray
    P: np.ndarray


@dataclass
class TwistV1SecretKey:
    params: TwistV1Params
    F: np.ndarray
    G: np.ndarray
    pk: TwistV1PublicKey


def _rand_matrix(d: int, p: int) -> np.ndarray:
    return np.array([[secrets.randbelow(p) for _ in range(d)] for _ in range(d)], dtype=np.int64)


def _rand_poly(d: int, p: int) -> np.ndarray:
    return np.array([secrets.randbelow(p) for _ in range(d)], dtype=np.int64)


def _derive_key(K_raw: np.ndarray) -> bytes:
    return hashlib.sha3_256(K_raw.astype(np.uint16).tobytes()).digest()


def keygen(params: TwistV1Params = TwistV1Params()) -> tuple[TwistV1PublicKey, TwistV1SecretKey]:
    """Generate a TWIST-KEM v1 keypair."""
    H = _rand_matrix(params.d, params.p)
    U = _rand_matrix(params.d, params.p)
    V = _rand_matrix(params.d, params.p)

    f_coeffs = _rand_poly(params.d, params.p)
    g_coeffs = _rand_poly(params.d, params.p)
    F = mat_poly_eval(f_coeffs, U, params.p)
    G = mat_poly_eval(g_coeffs, V, params.p)

    P = mat_mul_mod(mat_mul_mod(F, H, params.p), G, params.p)
    pk = TwistV1PublicKey(params=params, H=H, U=U, V=V, P=P)
    sk = TwistV1SecretKey(params=params, F=F, G=G, pk=pk)
    return pk, sk


def encaps(pk: TwistV1PublicKey) -> tuple[np.ndarray, bytes]:
    """Encapsulate a 32-byte shared secret under pk. Returns (ciphertext_matrix, shared_secret)."""
    p = pk.params.p
    d = pk.params.d
    r_coeffs = _rand_poly(d, p)
    s_coeffs = _rand_poly(d, p)
    R = mat_poly_eval(r_coeffs, pk.U, p)
    S = mat_poly_eval(s_coeffs, pk.V, p)

    C = mat_mul_mod(mat_mul_mod(R, pk.H, p), S, p)
    K_raw = mat_mul_mod(mat_mul_mod(R, pk.P, p), S, p)
    return C, _derive_key(K_raw)


def decaps(sk: TwistV1SecretKey, C: np.ndarray) -> bytes:
    """Decapsulate ciphertext matrix C using secret key sk."""
    p = sk.params.p
    if C.shape != (sk.params.d, sk.params.d):
        raise ValueError("Invalid ciphertext matrix dimensions.")
    K_raw = mat_mul_mod(mat_mul_mod(sk.F, C, p), sk.G, p)
    return _derive_key(K_raw)
