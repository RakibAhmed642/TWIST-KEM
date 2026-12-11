"""
algebra.py — Algebraic foundations for TWIST-KEM v1 and v2.

Provides:
1. Finite-field matrix algebra M_d(F_p) for TWIST-KEM v1 (noiseless two-sided action).
2. Non-commutative twisted dihedral quotient algebra A_{m,q} = Z_q[D_{2m}] / <r^m + 1>
   for TWIST-KEM v2, with vectorized NumPy negacyclic convolution and involution.
"""

from __future__ import annotations
import numpy as np


# =============================================================================
# 1. Finite-Field Matrix Algebra M_d(F_p) — Used by TWIST-KEM v1
# =============================================================================

def mat_mul_mod(A: np.ndarray, B: np.ndarray, p: int) -> np.ndarray:
    """Exact matrix multiplication over F_p using int64 arithmetic."""
    return (A.astype(np.int64) @ B.astype(np.int64)) % p


def mat_poly_eval(coeffs: np.ndarray, M: np.ndarray, p: int) -> np.ndarray:
    """Evaluate polynomial sum_{i=0}^{deg} coeffs[i] * M^i (mod p) via Horner's method."""
    d = M.shape[0]
    res = np.zeros((d, d), dtype=np.int64)
    I = np.eye(d, dtype=np.int64)
    for c in reversed(coeffs):
        res = (res @ M + int(c) * I) % p
    return res


def gf_rref_solve(A: np.ndarray, b: np.ndarray, p: int) -> np.ndarray | None:
    """
    Solve A x = b (mod p) for prime p using exact Gaussian elimination.
    A has shape (rows, cols), b has shape (rows,).
    Returns a solution vector x of shape (cols,) if consistent, else None.
    """
    rows, cols = A.shape
    aug = np.hstack([A.astype(np.int64) % p, b.astype(np.int64).reshape(-1, 1) % p])
    pivot_cols = []
    r = 0
    for c in range(cols):
        if r >= rows:
            break
        # Find nonzero pivot
        piv = -1
        for i in range(r, rows):
            if aug[i, c] != 0:
                piv = i
                break
        if piv == -1:
            continue
        if piv != r:
            aug[[r, piv]] = aug[[piv, r]]
        inv = pow(int(aug[r, c]), p - 2, p)
        aug[r] = (aug[r] * inv) % p
        # Eliminate other rows
        factors = aug[:, c].copy()
        factors[r] = 0
        nz = np.nonzero(factors)[0]
        if len(nz) > 0:
            aug[nz] = (aug[nz] - np.outer(factors[nz], aug[r])) % p
        pivot_cols.append((r, c))
        r += 1

    # Check consistency
    for i in range(r, rows):
        if aug[i, cols] != 0:
            return None

    x = np.zeros(cols, dtype=np.int64)
    for row_idx, col_idx in pivot_cols:
        x[col_idx] = aug[row_idx, cols]
    return x


# =============================================================================
# 2. Twisted Dihedral Algebra A_{m,q} = Z_q[D_{2m}] / <r^m + 1> — Used by v2
# =============================================================================
# Every element a in A_{m,q} is represented as a pair of length-m vectors
# (a0, a1) stored in a (2, m) int64 array, corresponding to a0(r) + a1(r) * s,
# where r^m = -1, s^2 = 1, and s * r = r^{-1} * s = -r^{m-1} * s.
#
# Multiplication law:
#   (a0 + a1*s)(b0 + b1*s) = (a0*b0 + a1*rev(b1)) + (a0*b1 + a1*rev(b0))*s
# where rev(p)(r) = p(r^{-1}) mod (r^m + 1) = p_0 - sum_{j=1}^{m-1} p_{m-j} r^j.

def negacyclic_mul(a: np.ndarray, b: np.ndarray, q: int) -> np.ndarray:
    """
    Negacyclic polynomial multiplication in Z_q[r] / (r^m + 1).
    Uses exact integer convolution via np.convolve (fast C implementation).
    a, b: 1D int64 arrays of length m.
    """
    m = a.shape[0]
    conv = np.convolve(a.astype(np.int64), b.astype(np.int64))
    res = conv[:m].copy()
    res[: m - 1] -= conv[m:]
    return np.mod(res, q)


def dihedral_involution(p: np.ndarray, q: int) -> np.ndarray:
    """
    Compute p(r^{-1}) mod (r^m + 1) over Z_q.
    For p = [p_0, p_1, ..., p_{m-1}]:
      rev(p) = [p_0, -p_{m-1}, -p_{m-2}, ..., -p_1] mod q.
    """
    out = np.empty_like(p)
    out[0] = p[0] % q
    out[1:] = (-p[:0:-1]) % q
    return out


def alg_mul(a: np.ndarray, b: np.ndarray, q: int) -> np.ndarray:
    """
    Non-commutative multiplication in A_{m,q} = Z_q[D_{2m}] / <r^m + 1>.
    a, b: arrays of shape (2, m) with entries in [0, q).
    Returns array of shape (2, m) with entries in [0, q).
    """
    a0, a1 = a[0], a[1]
    b0, b1 = b[0], b[1]
    b0_bar = dihedral_involution(b0, q)
    b1_bar = dihedral_involution(b1, q)
    c0 = (negacyclic_mul(a0, b0, q) + negacyclic_mul(a1, b1_bar, q)) % q
    c1 = (negacyclic_mul(a0, b1, q) + negacyclic_mul(a1, b0_bar, q)) % q
    return np.stack([c0, c1], axis=0)


def alg_add(a: np.ndarray, b: np.ndarray, q: int) -> np.ndarray:
    """Elementwise addition in A_{m,q}."""
    return (a + b) % q


def alg_sub(a: np.ndarray, b: np.ndarray, q: int) -> np.ndarray:
    """Elementwise subtraction in A_{m,q}."""
    return (a - b) % q


def alg_vec_dot(x: np.ndarray, y: np.ndarray, q: int) -> np.ndarray:
    """
    Inner product sum_{i=0}^{k-1} x[i] * y[i] in A_{m,q} (order matters!).
    x, y: shape (k, 2, m). Returns shape (2, m).
    """
    k, _, m = x.shape
    acc = np.zeros((2, m), dtype=np.int64)
    for i in range(k):
        acc = (acc + alg_mul(x[i], y[i], q)) % q
    return acc


def alg_left_vec_mat_mul(s: np.ndarray, H: np.ndarray, q: int) -> np.ndarray:
    """
    Compute s^T * H in A_{m,q} (LEFT action of s on H):
      out[j] = sum_{i=0}^{k-1} s[i] * H[i, j].
    s: shape (k, 2, m), H: shape (k, k, 2, m). Returns shape (k, 2, m).
    """
    k, _, m = s.shape
    out = np.zeros((k, 2, m), dtype=np.int64)
    for j in range(k):
        acc = np.zeros((2, m), dtype=np.int64)
        for i in range(k):
            acc = (acc + alg_mul(s[i], H[i, j], q)) % q
        out[j] = acc
    return out


def alg_right_mat_vec_mul(H: np.ndarray, r: np.ndarray, q: int) -> np.ndarray:
    """
    Compute H * r in A_{m,q} (RIGHT action of r on H):
      out[i] = sum_{j=0}^{k-1} H[i, j] * r[j].
    H: shape (k, k, 2, m), r: shape (k, 2, m). Returns shape (k, 2, m).
    """
    k, _, m = r.shape
    out = np.zeros((k, 2, m), dtype=np.int64)
    for i in range(k):
        acc = np.zeros((2, m), dtype=np.int64)
        for j in range(k):
            acc = (acc + alg_mul(H[i, j], r[j], q)) % q
        out[i] = acc
    return out
