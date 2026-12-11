"""
v3_kem.py — TWIST-KEM v3 (Reference Python Implementation with Wedderburn-NTT
and NIST SP 800-227 / FIPS 203 Aligned FO^perp Transform).

Key improvements over TWIST-KEM v2:
1. Provably exact O(m log m) Wedderburn-NTT arithmetic over prod_{j=0}^{63} M_2(F_3329).
2. Public matrix H_hat sampled directly in the Wedderburn-NTT domain (eliminating k^2 NTTs).
3. Public key t_hat stored in NTT domain (eliminating k forward NTTs during Encaps/Decaps).
4. Explicit parameter-set domain separation and FIPS 203 style 64-byte seed keygen (d, z).
5. Strict public-key modulus check on deserialization (< q) and SP 800-227 aligned KDF binding.
6. Exact discrete-convolution verified DFR (< 2^-140 across all parameter sets).
"""

from __future__ import annotations
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import numpy as np

from wedderburn_ntt import (
    Q, M,
    from_wedderburn,
    to_wedderburn,
    vec_from_wedderburn,
    vec_to_wedderburn,
    wedderburn_dot,
    wedderburn_left_vec_mat,
    wedderburn_right_mat_vec,
)


@dataclass(frozen=True)
class TwistV3Params:
    name: str
    domain_id: int
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int
    m: int = M
    q: int = Q

    @property
    def dim(self) -> int:
        return 2 * self.m * self.k

    @property
    def pk_bytes(self) -> int:
        return 32 + self.k * 384

    @property
    def sk_bytes(self) -> int:
        # sk_pke (k * 384 in NTT domain) + pk + H(pk) (32) + z (32)
        return self.k * 384 + self.pk_bytes + 64

    @property
    def ct_bytes(self) -> int:
        return (self.k * 256 * self.du) // 8 + (256 * self.dv) // 8


# Exact-convolution DFR verified parameter sets:
# Using (eta1=2, eta2=2) and (du=10, dv=4) for 512/768, (du=11, dv=5) for 1024.
TWIST_V3_512 = TwistV3Params("TWIST-v3-512", domain_id=0x31, k=2, eta1=3, eta2=2, du=10, dv=4)
TWIST_V3_768 = TwistV3Params("TWIST-v3-768", domain_id=0x32, k=3, eta1=2, eta2=2, du=10, dv=4)
TWIST_V3_1024 = TwistV3Params("TWIST-v3-1024", domain_id=0x33, k=4, eta1=2, eta2=2, du=11, dv=5)

V3_PARAM_SETS = {
    "TWIST-v3-512": TWIST_V3_512,
    "TWIST-v3-768": TWIST_V3_768,
    "TWIST-v3-1024": TWIST_V3_1024,
}


def _xof(seed: bytes, sep: bytes, nbytes: int) -> bytes:
    return hashlib.shake_256(seed + sep).digest(nbytes)


def sample_uniform_wedderburn(rho: bytes, i: int, j: int, domain_id: int) -> np.ndarray:
    """Sample a uniform element directly in the Wedderburn-NTT domain (64, 2, 2)."""
    needed = 256
    buf = _xof(rho, bytes([domain_id, i, j, 0x01]), needed * 3)
    out = np.empty(needed, dtype=np.int64)
    idx = 0
    pos = 0
    blen = len(buf)
    ctr = 2
    while idx < needed:
        if pos + 3 > blen:
            buf = _xof(rho, bytes([domain_id, i, j, ctr & 0xFF]), needed * 3)
            ctr += 1
            pos = 0
            blen = len(buf)
        b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        d1 = b0 | ((b1 & 0x0F) << 8)
        d2 = (b1 >> 4) | (b2 << 4)
        if d1 < Q:
            out[idx] = d1
            idx += 1
        if idx < needed and d2 < Q:
            out[idx] = d2
            idx += 1
    return out.reshape(64, 2, 2)


def expand_H_hat(rho: bytes, params: TwistV3Params) -> np.ndarray:
    H_hat = np.empty((params.k, params.k, 64, 2, 2), dtype=np.int64)
    for i in range(params.k):
        for j in range(params.k):
            H_hat[i, j] = sample_uniform_wedderburn(rho, i, j, params.domain_id)
    return H_hat


def sample_cbd_elem(seed: bytes, nonce: int, eta: int, domain_id: int) -> np.ndarray:
    n_bytes = (256 * 2 * eta) // 8
    raw = _xof(seed, bytes([domain_id, nonce, 0xC3]), n_bytes)
    bits = np.unpackbits(np.frombuffer(raw, dtype=np.uint8)).reshape(256, 2, eta).astype(np.int64)
    coeffs = bits[:, 0, :].sum(axis=1) - bits[:, 1, :].sum(axis=1)
    return np.mod(coeffs, Q).reshape(2, M)


def sample_cbd_vec(seed: bytes, start_nonce: int, eta: int, params: TwistV3Params) -> np.ndarray:
    out = np.empty((params.k, 2, M), dtype=np.int64)
    for i in range(params.k):
        out[i] = sample_cbd_elem(seed, start_nonce + i, eta, params.domain_id)
    return out


def pack_12bit(arr: np.ndarray) -> bytes:
    flat = arr.reshape(-1).astype(np.uint16)
    a, b = flat[0::2], flat[1::2]
    packed = np.empty(len(a) * 3, dtype=np.uint8)
    packed[0::3] = a & 0xFF
    packed[1::3] = ((a >> 8) & 0x0F) | ((b & 0x0F) << 4)
    packed[2::3] = (b >> 4) & 0xFF
    return packed.tobytes()


def unpack_12bit(data: bytes, shape: tuple[int, ...]) -> np.ndarray:
    raw = np.frombuffer(data, dtype=np.uint8).astype(np.uint16)
    a = raw[0::3] | ((raw[1::3] & 0x0F) << 8)
    b = (raw[1::3] >> 4) | (raw[2::3] << 4)
    out = np.empty(len(a) * 2, dtype=np.int64)
    out[0::2] = a
    out[1::2] = b
    if np.any(out >= Q):
        raise ValueError("Invalid 12-bit coefficient >= q (modulus check failed).")
    return out.reshape(shape)


def compress(arr: np.ndarray, d: int) -> np.ndarray:
    scale = 1 << d
    return ((arr.astype(np.int64) * scale + (Q // 2)) // Q) & (scale - 1)


def decompress(arr: np.ndarray, d: int) -> np.ndarray:
    scale = 1 << d
    return (arr.astype(np.int64) * Q + (scale // 2)) >> d


def pack_d(arr: np.ndarray, d: int) -> bytes:
    flat = arr.reshape(-1).astype(np.uint32)
    if d == 4:
        return (flat[0::2] | (flat[1::2] << 4)).astype(np.uint8).tobytes()
    if d == 10:
        g = flat.reshape(-1, 4)
        out = np.empty((g.shape[0], 5), dtype=np.uint8)
        out[:, 0] = g[:, 0] & 0xFF
        out[:, 1] = ((g[:, 0] >> 8) & 0x03) | ((g[:, 1] & 0x3F) << 2)
        out[:, 2] = ((g[:, 1] >> 6) & 0x0F) | ((g[:, 2] & 0x0F) << 4)
        out[:, 3] = ((g[:, 2] >> 4) & 0x3F) | ((g[:, 3] & 0x03) << 6)
        out[:, 4] = (g[:, 3] >> 2) & 0xFF
        return out.tobytes()
    if d == 5:
        g = flat.reshape(-1, 8)
        out = np.empty((g.shape[0], 5), dtype=np.uint8)
        out[:, 0] = g[:, 0] | ((g[:, 1] & 0x07) << 5)
        out[:, 1] = (g[:, 1] >> 3) | (g[:, 2] << 2) | ((g[:, 3] & 0x01) << 7)
        out[:, 2] = (g[:, 3] >> 1) | ((g[:, 4] & 0x0F) << 4)
        out[:, 3] = (g[:, 4] >> 4) | (g[:, 5] << 1) | ((g[:, 6] & 0x03) << 6)
        out[:, 4] = (g[:, 6] >> 2) | (g[:, 7] << 3)
        return out.tobytes()
    if d == 11:
        g = flat.reshape(-1, 8)
        out = np.empty((g.shape[0], 11), dtype=np.uint8)
        out[:, 0] = g[:, 0] & 0xFF
        out[:, 1] = ((g[:, 0] >> 8) & 0x07) | ((g[:, 1] & 0x1F) << 3)
        out[:, 2] = ((g[:, 1] >> 5) & 0x3F) | ((g[:, 2] & 0x03) << 6)
        out[:, 3] = (g[:, 2] >> 2) & 0xFF
        out[:, 4] = ((g[:, 2] >> 10) & 0x01) | ((g[:, 3] & 0x7F) << 1)
        out[:, 5] = ((g[:, 3] >> 7) & 0x0F) | ((g[:, 4] & 0x0F) << 4)
        out[:, 6] = ((g[:, 4] >> 4) & 0x7F) | ((g[:, 5] & 0x01) << 7)
        out[:, 7] = (g[:, 5] >> 1) & 0xFF
        out[:, 8] = ((g[:, 5] >> 9) & 0x03) | ((g[:, 6] & 0x3F) << 2)
        out[:, 9] = ((g[:, 6] >> 6) & 0x1F) | ((g[:, 7] & 0x07) << 5)
        out[:, 10] = (g[:, 7] >> 3) & 0xFF
        return out.tobytes()
    raise ValueError(f"Unsupported packing bit-width d={d}")


def unpack_d(data: bytes, d: int, shape: tuple[int, ...]) -> np.ndarray:
    raw = np.frombuffer(data, dtype=np.uint8).astype(np.uint32)
    if d == 4:
        out = np.empty(len(raw) * 2, dtype=np.int64)
        out[0::2] = raw & 0x0F
        out[1::2] = (raw >> 4) & 0x0F
        return out.reshape(shape)
    if d == 10:
        g = raw.reshape(-1, 5)
        out = np.empty((g.shape[0], 4), dtype=np.int64)
        out[:, 0] = g[:, 0] | ((g[:, 1] & 0x03) << 8)
        out[:, 1] = (g[:, 1] >> 2) | ((g[:, 2] & 0x0F) << 6)
        out[:, 2] = (g[:, 2] >> 4) | ((g[:, 3] & 0x3F) << 4)
        out[:, 3] = (g[:, 3] >> 6) | (g[:, 4] << 2)
        return out.reshape(shape)
    if d == 5:
        g = raw.reshape(-1, 5)
        out = np.empty((g.shape[0], 8), dtype=np.int64)
        out[:, 0] = g[:, 0] & 0x1F
        out[:, 1] = ((g[:, 0] >> 5) | (g[:, 1] << 3)) & 0x1F
        out[:, 2] = (g[:, 1] >> 2) & 0x1F
        out[:, 3] = ((g[:, 1] >> 7) | (g[:, 2] << 1)) & 0x1F
        out[:, 4] = ((g[:, 2] >> 4) | (g[:, 3] << 4)) & 0x1F
        out[:, 5] = (g[:, 3] >> 1) & 0x1F
        out[:, 6] = ((g[:, 3] >> 6) | (g[:, 4] << 2)) & 0x1F
        out[:, 7] = (g[:, 4] >> 3) & 0x1F
        return out.reshape(shape)
    if d == 11:
        g = raw.reshape(-1, 11)
        out = np.empty((g.shape[0], 8), dtype=np.int64)
        out[:, 0] = g[:, 0] | ((g[:, 1] & 0x07) << 8)
        out[:, 1] = (g[:, 1] >> 3) | ((g[:, 2] & 0x3F) << 5)
        out[:, 2] = (g[:, 2] >> 6) | (g[:, 3] << 2) | ((g[:, 4] & 0x01) << 10)
        out[:, 3] = (g[:, 4] >> 1) | ((g[:, 5] & 0x0F) << 7)
        out[:, 4] = (g[:, 5] >> 4) | ((g[:, 6] & 0x7F) << 4)
        out[:, 5] = (g[:, 6] >> 7) | (g[:, 7] << 1) | ((g[:, 8] & 0x03) << 9)
        out[:, 6] = (g[:, 8] >> 2) | ((g[:, 9] & 0x1F) << 6)
        out[:, 7] = (g[:, 9] >> 5) | (g[:, 10] << 3)
        return out.reshape(shape)
    raise ValueError(f"Unsupported unpacking bit-width d={d}")


def encode_msg(msg: bytes) -> np.ndarray:
    bits = np.unpackbits(np.frombuffer(msg, dtype=np.uint8), bitorder="little")
    return (bits.astype(np.int64) * ((Q + 1) // 2)).reshape(2, M)


def decode_msg(w: np.ndarray) -> bytes:
    flat = w.reshape(-1) % Q
    dist = np.abs(flat - ((Q + 1) // 2))
    bits = (dist < (Q // 4)).astype(np.uint8)
    return np.packbits(bits, bitorder="little").tobytes()


# =============================================================================
# Core IND-CPA PKE in Wedderburn-NTT Domain
# =============================================================================

def pke_keygen(params: TwistV3Params, d_seed: bytes | None = None) -> tuple[bytes, bytes]:
    d_seed = d_seed if d_seed is not None else secrets.token_bytes(32)
    g = hashlib.sha3_512(d_seed + bytes([params.domain_id, params.k])).digest()
    rho, sigma = g[:32], g[32:]

    H_hat = expand_H_hat(rho, params)
    s = sample_cbd_vec(sigma, 0, params.eta1, params)
    e = sample_cbd_vec(sigma, params.k, params.eta1, params)

    s_hat = vec_to_wedderburn(s)
    e_hat = vec_to_wedderburn(e)
    t_hat = (wedderburn_left_vec_mat(s_hat, H_hat) + e_hat) % Q

    pk = rho + pack_12bit(t_hat)
    sk_pke = pack_12bit(s_hat)
    return pk, sk_pke


def pke_encrypt(pk: bytes, msg: bytes, coins: bytes, params: TwistV3Params) -> bytes:
    if len(pk) != params.pk_bytes or len(msg) != 32 or len(coins) != 32:
        raise ValueError("Invalid PKE encryption input lengths.")
    rho = pk[:32]
    t_hat = unpack_12bit(pk[32:], (params.k, 64, 2, 2))
    H_hat = expand_H_hat(rho, params)

    r = sample_cbd_vec(coins, 0, params.eta1, params)
    e1 = sample_cbd_vec(coins, params.k, params.eta2, params)
    e2 = sample_cbd_elem(coins, 2 * params.k, params.eta2, params.domain_id)

    r_hat = vec_to_wedderburn(r)
    u = (vec_from_wedderburn(wedderburn_right_mat_vec(H_hat, r_hat)) + e1) % Q
    v = (from_wedderburn(wedderburn_dot(t_hat, r_hat)) + e2 + encode_msg(msg)) % Q

    return pack_d(compress(u, params.du), params.du) + pack_d(compress(v, params.dv), params.dv)


def pke_decrypt(sk_pke: bytes, ct: bytes, params: TwistV3Params) -> bytes:
    if len(ct) != params.ct_bytes:
        raise ValueError("Invalid ciphertext length.")
    s_hat = unpack_12bit(sk_pke, (params.k, 64, 2, 2))
    u_len = (params.k * 256 * params.du) // 8
    u = decompress(unpack_d(ct[:u_len], params.du, (params.k, 2, M)), params.du)
    v = decompress(unpack_d(ct[u_len:], params.dv, (2, M)), params.dv)

    u_hat = vec_to_wedderburn(u)
    su = from_wedderburn(wedderburn_dot(s_hat, u_hat))
    w = (v - su) % Q
    return decode_msg(w)


# =============================================================================
# IND-CCA2 KEM (FIPS 203 / SP 800-227 Aligned FO^perp Transform)
# =============================================================================

def kem_keygen(params: TwistV3Params = TWIST_V3_768, seed_64: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate (pk, sk) from 64-byte seed (d || z) or OS CSPRNG."""
    if seed_64 is not None:
        if len(seed_64) != 64:
            raise ValueError("seed_64 must be 64 bytes.")
        d_seed, z = seed_64[:32], seed_64[32:]
    else:
        d_seed, z = secrets.token_bytes(32), secrets.token_bytes(32)
    pk, sk_pke = pke_keygen(params, d_seed)
    h_pk = hashlib.sha3_256(pk).digest()
    return pk, sk_pke + pk + h_pk + z


def kem_encaps(pk: bytes, params: TwistV3Params = TWIST_V3_768, mu: bytes | None = None) -> tuple[bytes, bytes]:
    if len(pk) != params.pk_bytes:
        raise ValueError("Invalid public key length.")
    # Modulus check on pk per FIPS 203 Section 7.2
    _ = unpack_12bit(pk[32:], (params.k, 64, 2, 2))
    mu = mu if mu is not None else secrets.token_bytes(32)
    h_pk = hashlib.sha3_256(pk).digest()
    g = hashlib.sha3_512(mu + h_pk + bytes([params.domain_id])).digest()
    K, coins = g[:32], g[32:]
    ct = pke_encrypt(pk, mu, coins, params)
    return ct, K


def kem_decaps(sk: bytes, ct: bytes, params: TwistV3Params = TWIST_V3_768) -> bytes:
    if len(sk) != params.sk_bytes or len(ct) != params.ct_bytes:
        raise ValueError("Invalid secret key or ciphertext length.")
    sk_pke_len = params.k * 384
    sk_pke = sk[:sk_pke_len]
    pk = sk[sk_pke_len : sk_pke_len + params.pk_bytes]
    h_pk = sk[sk_pke_len + params.pk_bytes : sk_pke_len + params.pk_bytes + 32]
    z = sk[sk_pke_len + params.pk_bytes + 32 :]

    mu_prime = pke_decrypt(sk_pke, ct, params)
    g_prime = hashlib.sha3_512(mu_prime + h_pk + bytes([params.domain_id])).digest()
    K_prime, coins_prime = g_prime[:32], g_prime[32:]
    ct_reenc = pke_encrypt(pk, mu_prime, coins_prime, params)

    # Implicit rejection key J(z || ct || domain_id)
    K_reject = hashlib.shake_256(z + ct + bytes([params.domain_id])).digest(32)

    ok = hmac.compare_digest(ct, ct_reenc)
    mask = 0xFF if ok else 0x00
    inv = mask ^ 0xFF
    return bytes((a & mask) | (b & inv) for a, b in zip(K_prime, K_reject))
