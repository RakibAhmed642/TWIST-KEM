"""
wedderburn_ntt.py — Exact Wedderburn-NTT Isomorphism for A_{128, 3329} = Z_3329[D_256] / <r^128 + 1>.

Theorem (Wedderburn-NTT Decomposition):
  Because q = 3329 == 1 (mod 256) and psi = 17 is a primitive 256th root of unity
  modulo 3329 (psi^128 = -1 mod 3329), the 128 roots of r^128 + 1 are
    zeta_j = psi^(2j + 1) mod 3329,   j = 0, ..., 127,
  which pair into 64 exact inverse pairs (zeta_j, zeta_{127-j}).
  Evaluating a = a0(r) + a1(r)*s at each inverse pair defines an exact,
  invertible ring isomorphism:
    Phi: A_{128, 3329} -> prod_{j=0}^{63} M_2(F_3329)
    Phi(a)_j = [[a0(zeta_j), a1(zeta_j)], [a1(zeta_{127-j}), a0(zeta_{127-j})]].

  Multiplication in A_{128, 3329} therefore reduces to:
    - Two length-128 radix-2 Cooley-Tukey negacyclic NTTs (O(m log m)),
    - 64 independent 2x2 matrix multiplications over F_3329 (256 muls),
    - Two length-128 Gentleman-Sande inverse negacyclic NTTs (O(m log m)).
"""

from __future__ import annotations
import numpy as np

Q = 3329
M = 128
PSI = 17  # Primitive 256th root of unity mod 3329: 17^128 == 3328 == -1 (mod 3329)
PSI_INV = pow(PSI, Q - 2, Q)
M_INV = pow(M, Q - 2, Q)

# Precompute negacyclic twist powers psi^k and psi^{-k} for k = 0..127
_PSI_POW = np.array([pow(PSI, k, Q) for k in range(M)], dtype=np.int64)
_PSI_INV_POW = np.array([pow(PSI_INV, k, Q) for k in range(M)], dtype=np.int64)

# Primitive 128th root of unity omega = psi^2 = 289 (mod 3329)
OMEGA = pow(PSI, 2, Q)
OMEGA_INV = pow(OMEGA, Q - 2, Q)


def _bit_reverse_perm(n: int) -> np.ndarray:
    bits = n.bit_length() - 1
    perm = np.empty(n, dtype=np.int64)
    for i in range(n):
        rev = 0
        x = i
        for _ in range(bits):
            rev = (rev << 1) | (x & 1)
            x >>= 1
        perm[i] = rev
    return perm


_BITREV_128 = _bit_reverse_perm(M)


def _build_twiddles(root: int, n: int) -> list[np.ndarray]:
    """Precompute radix-2 Cooley-Tukey stage twiddle vectors."""
    stages = []
    length = 2
    while length <= n:
        half = length // 2
        step = n // length
        w_step = pow(root, step, Q)
        w = np.array([pow(w_step, j, Q) for j in range(half)], dtype=np.int64)
        stages.append(w)
        length *= 2
    return stages


_FWD_TWIDDLES = _build_twiddles(OMEGA, M)
_INV_TWIDDLES = _build_twiddles(OMEGA_INV, M)


def ntt_128(poly: np.ndarray) -> np.ndarray:
    """
    Forward negacyclic NTT of length 128 over F_3329.
    Computes poly_hat[j] = poly(psi^(2j+1)) mod 3329 in O(m log m).
    """
    # Twist by psi^k so poly(psi * omega^j) becomes standard cyclic NTT
    a = (poly.astype(np.int64) * _PSI_POW) % Q
    a = a[_BITREV_128].copy()
    length = 2
    for w in _FWD_TWIDDLES:
        half = length // 2
        a_view = a.reshape(-1, length)
        u = a_view[:, :half].copy()
        v = (a_view[:, half:] * w) % Q
        a_view[:, :half] = (u + v) % Q
        a_view[:, half:] = (u - v) % Q
        length *= 2
    return a


def intt_128(poly_hat: np.ndarray) -> np.ndarray:
    """
    Inverse negacyclic NTT of length 128 over F_3329.
    Exact inverse of ntt_128.
    """
    a = poly_hat.astype(np.int64)[_BITREV_128].copy()
    length = 2
    for w in _INV_TWIDDLES:
        half = length // 2
        a_view = a.reshape(-1, length)
        u = a_view[:, :half].copy()
        v = (a_view[:, half:] * w) % Q
        a_view[:, :half] = (u + v) % Q
        a_view[:, half:] = (u - v) % Q
        length *= 2
    # Scale by M^{-1} and untwist by psi^{-k}
    return (a * M_INV % Q * _PSI_INV_POW) % Q


def to_wedderburn(elem: np.ndarray) -> np.ndarray:
    """
    Map element a = (a0, a1) of shape (2, 128) in A_{128,3329} to
    64 2x2 matrices of shape (64, 2, 2) via Phi.
    """
    h0 = ntt_128(elem[0])
    h1 = ntt_128(elem[1])
    blocks = np.empty((64, 2, 2), dtype=np.int64)
    blocks[:, 0, 0] = h0[:64]
    blocks[:, 0, 1] = h1[:64]
    blocks[:, 1, 0] = h1[127:63:-1]
    blocks[:, 1, 1] = h0[127:63:-1]
    return blocks


def from_wedderburn(blocks: np.ndarray) -> np.ndarray:
    """Inverse isomorphism Phi^{-1}: (64, 2, 2) -> (2, 128) in A_{128,3329}."""
    h0 = np.empty(128, dtype=np.int64)
    h1 = np.empty(128, dtype=np.int64)
    h0[:64] = blocks[:, 0, 0]
    h1[:64] = blocks[:, 0, 1]
    h1[127:63:-1] = blocks[:, 1, 0]
    h0[127:63:-1] = blocks[:, 1, 1]
    return np.stack([intt_128(h0), intt_128(h1)], axis=0)


def wedderburn_mul(A: np.ndarray, B: np.ndarray) -> np.ndarray:
    """Pointwise 64x (2x2 matrix multiplication) in Wedderburn domain."""
    return np.matmul(A, B) % Q


def alg_mul_ntt(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Exact non-commutative multiplication in A_{128,3329} via Wedderburn-NTT."""
    return from_wedderburn(wedderburn_mul(to_wedderburn(a), to_wedderburn(b)))


def vec_to_wedderburn(v: np.ndarray) -> np.ndarray:
    """Map vector of k elements (k, 2, 128) -> (k, 64, 2, 2)."""
    k = v.shape[0]
    out = np.empty((k, 64, 2, 2), dtype=np.int64)
    for i in range(k):
        out[i] = to_wedderburn(v[i])
    return out


def vec_from_wedderburn(V: np.ndarray) -> np.ndarray:
    """Map vector of k Wedderburn elements (k, 64, 2, 2) -> (k, 2, 128)."""
    k = V.shape[0]
    out = np.empty((k, 2, 128), dtype=np.int64)
    for i in range(k):
        out[i] = from_wedderburn(V[i])
    return out


def wedderburn_left_vec_mat(s_hat: np.ndarray, H_hat: np.ndarray) -> np.ndarray:
    """Compute s_hat^T * H_hat in Wedderburn domain. s_hat:(k,64,2,2), H_hat:(k,k,64,2,2)."""
    # einsum over k and 2x2 matrix inner dimension
    return np.einsum("abij,acbjr->cbir", s_hat, H_hat) % Q


def wedderburn_right_mat_vec(H_hat: np.ndarray, r_hat: np.ndarray) -> np.ndarray:
    """Compute H_hat * r_hat in Wedderburn domain."""
    return np.einsum("acbij,cbjr->abir", H_hat, r_hat) % Q


def wedderburn_dot(x_hat: np.ndarray, y_hat: np.ndarray) -> np.ndarray:
    """Compute sum_i x_hat[i] * y_hat[i] in Wedderburn domain (order-preserving)."""
    return np.einsum("abij,abjr->bir", x_hat, y_hat) % Q
