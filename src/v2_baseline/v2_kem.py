"""
v2_kem.py — TWIST-KEM v2 (Design Iteration 2: Noisy Non-Commutative Twisted Dihedral KEM).

Algebraic platform:
  A_{m,q} = Z_q[D_{2m}] / <r^m + 1>, a non-commutative associative algebra of
  dimension 2m = 256 over Z_q (m = 128, q = 3329).

Parameter sets (total Z_q lattice dimension n = 2*m*k):
  - TWIST-512 : k=2, m=128, q=3329, eta=2  (n = 512,  target ~NIST Cat 1)
  - TWIST-768 : k=3, m=128, q=3329, eta=2  (n = 768,  target ~NIST Cat 3)
  - TWIST-1024: k=4, m=128, q=3329, eta=2  (n = 1024, target ~NIST Cat 5)

Core PKE (IND-CPA under Non-Commutative Dihedral Group-Ring LWE):
  - KeyGen: H = ExpandA(rho) in A_{m,q}^{k x k}; s, e <- CBD_eta(A_{m,q}^k);
            t = s^T * H + e^T (LEFT non-commutative action).
  - Enc(pk, mu; coins): r, e1 <- CBD_eta(A_{m,q}^k); e2 <- CBD_eta(A_{m,q});
            u = H * r + e1 (RIGHT non-commutative action);
            v = t * r + e2 + floor(q/2) * Encode(mu).
  - Dec(sk, (u, v)):
            w = v - s^T * u = e^T * r - s^T * e1 + e2 + floor(q/2) * Encode(mu) (mod q);
            mu' = Decode(w).

IND-CCA2 KEM wrapper:
  Fujisaki-Okamoto transform with implicit rejection (FO^perp) using SHA3-256,
  SHA3-512, SHAKE-256, and constant-time ciphertext verification (hmac.compare_digest).
"""

from __future__ import annotations
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import numpy as np

from algebra import (
    alg_add,
    alg_left_vec_mat_mul,
    alg_right_mat_vec_mul,
    alg_sub,
    alg_vec_dot,
)


@dataclass(frozen=True)
class TwistV2Params:
    name: str
    k: int
    m: int = 128
    q: int = 3329
    eta: int = 2
    du: int = 10   # Compression bits for ciphertext vector u
    dv: int = 4    # Compression bits for ciphertext element v

    @property
    def dim(self) -> int:
        return 2 * self.m * self.k

    @property
    def pk_bytes(self) -> int:
        # 32-byte seed rho + k * 256 coefficients packed at 12 bits each (384 bytes per element)
        return 32 + self.k * 384

    @property
    def sk_bytes(self) -> int:
        # sk_pke (k * 384) + pk_bytes + 32 (H(pk)) + 32 (z)
        return self.k * 384 + self.pk_bytes + 64

    @property
    def ct_bytes(self) -> int:
        # u: k * 256 * du / 8 bytes; v: 256 * dv / 8 bytes
        return (self.k * 256 * self.du) // 8 + (256 * self.dv) // 8


TWIST_512 = TwistV2Params(name="TWIST-KEM-512", k=2, eta=2, du=10, dv=4)
TWIST_768 = TwistV2Params(name="TWIST-KEM-768", k=3, eta=2, du=10, dv=4)
TWIST_1024 = TwistV2Params(name="TWIST-KEM-1024", k=4, eta=2, du=11, dv=5)

PARAM_SETS = {
    "TWIST-512": TWIST_512,
    "TWIST-768": TWIST_768,
    "TWIST-1024": TWIST_1024,
}


# =============================================================================
# Deterministic XOF Sampling & Centered Binomial Distribution (CBD)
# =============================================================================

def _xof_bytes(seed: bytes, domain_sep: bytes, length: int) -> bytes:
    h = hashlib.shake_256(seed + domain_sep)
    return h.digest(length)


def _sample_uniform_element(seed: bytes, i: int, j: int, m: int, q: int) -> np.ndarray:
    """Rejection-sample an element of A_{m,q} (2*m coefficients uniform in [0, q))."""
    needed = 2 * m
    # 12-bit chunks: rejection probability is 1 - 3329/4096 = 18.7%, so 2.5x bytes suffices
    buf = _xof_bytes(seed, bytes([i, j, 0x01]), needed * 3)
    out = np.empty(needed, dtype=np.int64)
    idx = 0
    pos = 0
    blen = len(buf)
    while idx < needed:
        if pos + 3 > blen:
            # Extend stream deterministically if ever exhausted
            buf = _xof_bytes(seed, bytes([i, j, 0x02, pos & 0xFF]), needed * 3)
            pos = 0
            blen = len(buf)
        b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        d1 = b0 | ((b1 & 0x0F) << 8)
        d2 = (b1 >> 4) | (b2 << 4)
        if d1 < q:
            out[idx] = d1
            idx += 1
        if idx < needed and d2 < q:
            out[idx] = d2
            idx += 1
    return out.reshape(2, m)


def expand_matrix_H(rho: bytes, params: TwistV2Params) -> np.ndarray:
    """Expand 32-byte seed rho into public k x k matrix H over A_{m,q}."""
    H = np.empty((params.k, params.k, 2, params.m), dtype=np.int64)
    for i in range(params.k):
        for j in range(params.k):
            H[i, j] = _sample_uniform_element(rho, i, j, params.m, params.q)
    return H


def sample_cbd_element(seed: bytes, nonce: int, m: int, q: int, eta: int) -> np.ndarray:
    """Sample an element of A_{m,q} with coefficients from centered binomial CBD_eta."""
    n_coeffs = 2 * m
    n_bytes = (n_coeffs * 2 * eta + 7) // 8
    raw = _xof_bytes(seed, bytes([nonce, 0xA5]), n_bytes)
    bits = np.unpackbits(np.frombuffer(raw, dtype=np.uint8))[: n_coeffs * 2 * eta]
    bits = bits.reshape(n_coeffs, 2, eta).astype(np.int64)
    coeffs = bits[:, 0, :].sum(axis=1) - bits[:, 1, :].sum(axis=1)
    return np.mod(coeffs, q).reshape(2, m)


def sample_cbd_vector(seed: bytes, start_nonce: int, params: TwistV2Params) -> np.ndarray:
    vec = np.empty((params.k, 2, params.m), dtype=np.int64)
    for i in range(params.k):
        vec[i] = sample_cbd_element(seed, start_nonce + i, params.m, params.q, params.eta)
    return vec


# =============================================================================
# Bit Packing & Lossy Compression (for compact keys and ciphertexts)
# =============================================================================

def pack_12bit(arr: np.ndarray) -> bytes:
    """Pack array of integers in [0, 4096) into 12-bit packed bytes (even length)."""
    flat = arr.reshape(-1).astype(np.uint16)
    a = flat[0::2]
    b = flat[1::2]
    b0 = (a & 0xFF).astype(np.uint8)
    b1 = (((a >> 8) & 0x0F) | ((b & 0x0F) << 4)).astype(np.uint8)
    b2 = ((b >> 4) & 0xFF).astype(np.uint8)
    packed = np.empty(len(a) * 3, dtype=np.uint8)
    packed[0::3] = b0
    packed[1::3] = b1
    packed[2::3] = b2
    return packed.tobytes()


def unpack_12bit(data: bytes, shape: tuple[int, ...], q: int) -> np.ndarray:
    """Unpack 12-bit packed bytes into array of given shape and validate range [0, q)."""
    raw = np.frombuffer(data, dtype=np.uint8).astype(np.uint16)
    b0 = raw[0::3]
    b1 = raw[1::3]
    b2 = raw[2::3]
    a = b0 | ((b1 & 0x0F) << 8)
    b = (b1 >> 4) | (b2 << 4)
    out = np.empty(len(a) * 2, dtype=np.int64)
    out[0::2] = a
    out[1::2] = b
    if np.any(out >= q):
        raise ValueError("Invalid coefficient >= q during 12-bit unpacking.")
    return out.reshape(shape)


def compress(arr: np.ndarray, q: int, d: int) -> np.ndarray:
    """Compress Z_q coefficients to d-bit integers: round((2^d / q) * x) mod 2^d."""
    scale = 1 << d
    return ((arr.astype(np.int64) * scale + (q // 2)) // q) & (scale - 1)


def decompress(arr: np.ndarray, q: int, d: int) -> np.ndarray:
    """Decompress d-bit integers back to Z_q: round((q / 2^d) * y)."""
    scale = 1 << d
    return (arr.astype(np.int64) * q + (scale // 2)) >> d


def pack_bits(arr: np.ndarray, bits_per_val: int) -> bytes:
    """Pack array of d-bit unsigned integers into compact bytes."""
    flat = arr.reshape(-1).astype(np.uint32)
    n = len(flat)
    total_bits = n * bits_per_val
    out = bytearray((total_bits + 7) // 8)
    acc = 0
    acc_bits = 0
    pos = 0
    for val in flat.tolist():
        acc |= val << acc_bits
        acc_bits += bits_per_val
        while acc_bits >= 8:
            out[pos] = acc & 0xFF
            acc >>= 8
            acc_bits -= 8
            pos += 1
    if acc_bits > 0:
        out[pos] = acc & 0xFF
    return bytes(out)


def unpack_bits(data: bytes, count: int, bits_per_val: int, shape: tuple[int, ...]) -> np.ndarray:
    """Unpack compact bytes into array of d-bit unsigned integers."""
    mask = (1 << bits_per_val) - 1
    out = np.empty(count, dtype=np.int64)
    acc = 0
    acc_bits = 0
    pos = 0
    for i in range(count):
        while acc_bits < bits_per_val:
            acc |= data[pos] << acc_bits
            acc_bits += 8
            pos += 1
        out[i] = acc & mask
        acc >>= bits_per_val
        acc_bits -= bits_per_val
    return out.reshape(shape)


def encode_message(msg: bytes, m: int, q: int) -> np.ndarray:
    """Encode 32-byte (256-bit) message into A_{m,q} by scaling bits by floor(q/2)."""
    if len(msg) != 32:
        raise ValueError("Message must be exactly 32 bytes (256 bits).")
    bits = np.unpackbits(np.frombuffer(msg, dtype=np.uint8), bitorder="little")
    half_q = (q + 1) // 2
    return (bits.astype(np.int64) * half_q).reshape(2, m)


def decode_message(w: np.ndarray, q: int) -> bytes:
    """Decode noisy element w in A_{m,q} to 32-byte message via nearest-point rounding."""
    # Map to centered interval [-q/2, q/2) and check if |w| > q/4
    flat = w.reshape(-1) % q
    dist_to_half = np.abs(flat - ((q + 1) // 2))
    bits = (dist_to_half < (q // 4)).astype(np.uint8)
    return np.packbits(bits, bitorder="little").tobytes()


# =============================================================================
# Core IND-CPA Public-Key Encryption (TWIST-PKE v2)
# =============================================================================

def pke_keygen(params: TwistV2Params, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate raw IND-CPA PKE keypair (pk_bytes, sk_pke_bytes)."""
    d_seed = seed if seed is not None else secrets.token_bytes(32)
    if len(d_seed) != 32:
        raise ValueError("Seed must be 32 bytes.")
    digest = hashlib.sha3_512(d_seed + bytes([params.k])).digest()
    rho, sigma = digest[:32], digest[32:]

    H = expand_matrix_H(rho, params)
    s = sample_cbd_vector(sigma, 0, params)
    e = sample_cbd_vector(sigma, params.k, params)

    # Left non-commutative action: t = s^T * H + e^T
    t = alg_add(alg_left_vec_mat_mul(s, H, params.q), e, params.q)

    pk_bytes = rho + pack_12bit(t)
    sk_pke_bytes = pack_12bit(s)
    return pk_bytes, sk_pke_bytes


def pke_encrypt(
    pk_bytes: bytes,
    msg: bytes,
    coins: bytes,
    params: TwistV2Params,
) -> bytes:
    """Deterministic IND-CPA PKE encryption given 32-byte msg and 32-byte coins."""
    if len(pk_bytes) != params.pk_bytes:
        raise ValueError(f"Expected pk of {params.pk_bytes} bytes, got {len(pk_bytes)}.")
    if len(msg) != 32 or len(coins) != 32:
        raise ValueError("Message and coins must each be 32 bytes.")

    rho = pk_bytes[:32]
    t = unpack_12bit(pk_bytes[32:], (params.k, 2, params.m), params.q)
    H = expand_matrix_H(rho, params)

    r = sample_cbd_vector(coins, 0, params)
    e1 = sample_cbd_vector(coins, params.k, params)
    e2 = sample_cbd_element(coins, 2 * params.k, params.m, params.q, params.eta)

    # Right non-commutative action: u = H * r + e1
    u = alg_add(alg_right_mat_vec_mul(H, r, params.q), e1, params.q)
    # Scalar encapsulation: v = t * r + e2 + Encode(msg)
    tr = alg_vec_dot(t, r, params.q)
    v = alg_add(alg_add(tr, e2, params.q), encode_message(msg, params.m, params.q), params.q)

    u_comp = compress(u, params.q, params.du)
    v_comp = compress(v, params.q, params.dv)
    return pack_bits(u_comp, params.du) + pack_bits(v_comp, params.dv)


def pke_decrypt(sk_pke_bytes: bytes, ct: bytes, params: TwistV2Params) -> bytes:
    """Raw IND-CPA PKE decryption."""
    if len(ct) != params.ct_bytes:
        raise ValueError(f"Expected ciphertext of {params.ct_bytes} bytes, got {len(ct)}.")
    s = unpack_12bit(sk_pke_bytes, (params.k, 2, params.m), params.q)
    u_len = (params.k * 256 * params.du) // 8
    u_comp = unpack_bits(ct[:u_len], params.k * 256, params.du, (params.k, 2, params.m))
    v_comp = unpack_bits(ct[u_len:], 256, params.dv, (2, params.m))
    u = decompress(u_comp, params.q, params.du)
    v = decompress(v_comp, params.q, params.dv)

    # w = v - s^T * u (uses associativity: (s^T * H) * r == s^T * (H * r))
    su = alg_vec_dot(s, u, params.q)
    w = alg_sub(v, su, params.q)
    return decode_message(w, params.q)


# =============================================================================
# IND-CCA2 Key Encapsulation Mechanism (TWIST-KEM v2 with FO^perp Transform)
# =============================================================================

def kem_keygen(params: TwistV2Params = TWIST_768) -> tuple[bytes, bytes]:
    """Generate an IND-CCA2 TWIST-KEM v2 keypair (pk, sk)."""
    pk, sk_pke = pke_keygen(params)
    h_pk = hashlib.sha3_256(pk).digest()
    z = secrets.token_bytes(32)
    sk = sk_pke + pk + h_pk + z
    return pk, sk


def kem_encaps(pk: bytes, params: TwistV2Params = TWIST_768) -> tuple[bytes, bytes]:
    """Encapsulate a fresh 32-byte shared secret. Returns (ciphertext, shared_secret)."""
    if len(pk) != params.pk_bytes:
        raise ValueError("Invalid public key length.")
    mu = secrets.token_bytes(32)
    h_pk = hashlib.sha3_256(pk).digest()
    g = hashlib.sha3_512(mu + h_pk).digest()
    k_bar, coins = g[:32], g[32:]
    ct = pke_encrypt(pk, mu, coins, params)
    h_ct = hashlib.sha3_256(ct).digest()
    shared_secret = hashlib.shake_256(k_bar + h_ct).digest(32)
    return ct, shared_secret


def kem_decaps(sk: bytes, ct: bytes, params: TwistV2Params = TWIST_768) -> bytes:
    """
    Decapsulate ciphertext ct using secret key sk with Fujisaki-Okamoto
    re-encryption verification and constant-time implicit rejection.
    """
    if len(sk) != params.sk_bytes:
        raise ValueError("Invalid secret key length.")
    if len(ct) != params.ct_bytes:
        raise ValueError("Invalid ciphertext length.")

    sk_pke_len = params.k * 384
    sk_pke = sk[:sk_pke_len]
    pk = sk[sk_pke_len : sk_pke_len + params.pk_bytes]
    h_pk = sk[sk_pke_len + params.pk_bytes : sk_pke_len + params.pk_bytes + 32]
    z = sk[sk_pke_len + params.pk_bytes + 32 :]

    mu_prime = pke_decrypt(sk_pke, ct, params)
    g_prime = hashlib.sha3_512(mu_prime + h_pk).digest()
    k_bar_prime, coins_prime = g_prime[:32], g_prime[32:]

    ct_reenc = pke_encrypt(pk, mu_prime, coins_prime, params)
    h_ct = hashlib.sha3_256(ct).digest()

    # Compute BOTH real and implicit-rejection keys unconditionally to reduce timing variance
    k_real = hashlib.shake_256(k_bar_prime + h_ct).digest(32)
    k_reject = hashlib.shake_256(z + h_ct).digest(32)

    # Constant-time equality check
    is_valid = hmac.compare_digest(ct, ct_reenc)
    # Branchless bytewise selection
    mask = 0xFF if is_valid else 0x00
    inv_mask = mask ^ 0xFF
    return bytes((a & mask) | (b & inv_mask) for a, b in zip(k_real, k_reject))
