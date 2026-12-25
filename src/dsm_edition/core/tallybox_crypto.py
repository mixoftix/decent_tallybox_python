#!/usr/bin/env python3
"""
TallyBox Cryptographic Core & Domain Key Engine
Module: tallybox_crypto.py (Version 3.0)
Updated: 2026-12-23

Direct Python port of TallySafeCrypto.cs + STM32 crypto_vault.c domain key derivation:
- Pure-Python Keccak-256 (Ethereum 0x01 domain) & RIPEMD-160 / Hash160
- Bech32 P2WPKH (bc1q/tb1q/ltc1q/tltc1q), Base58, and RLP encoders/decoders
- secp256k1 (RFC 6979 signing, EC-Recover, raw verify), secp256r1 (DER & raw verify),
  and Ed25519 (RFC 8032 curve check & sign/verify)
- Vault_DeriveDomainPrivKey (PBKDF2-HMAC-SHA256 @ 2048 iterations) + NN251 ZKP helpers

Copyright (c) 2026 shahiN Noursalehi. All rights reserved.
Licensed for academic, research, and audit purposes only (see LICENSE).
Commercial use, execution, modification, or redistribution outside this repository is prohibited.

MixofTix Was Here!
"""

import hashlib
import hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from cryptography.hazmat.primitives import hashes, serialization

# =========================================================================
# --- 1. HEX & HASH UTILITIES ---
# =========================================================================
def hex_to_bytes(hex_str: str) -> bytes:
    if not hex_str or not hex_str.strip():
        return b""
    clean = hex_str.strip()
    if clean.lower().startswith("0x"):
        clean = clean[2:]
    if len(clean) % 2 != 0:
        clean = "0" + clean
    return bytes.fromhex(clean)

def bytes_to_hex(data: bytes, prefix_0x: bool = False) -> str:
    h = data.hex()
    return ("0x" + h) if prefix_0x else h

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

# =========================================================================
# --- 2. PURE KECCAK-256 (ETHEREUM 0x01 DOMAIN PADDING) ---
# =========================================================================
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
)
_KECCAK_PI = (
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
)
_MASK64 = 0xFFFFFFFFFFFFFFFF

def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64

def _keccak_absorb_block(st: list[int], block: bytes) -> None:
    for i in range(17):
        st[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
    for rnd in range(24):
        bc = [st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20] for i in range(5)]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ _rotl64(bc[(i + 1) % 5], 1)
            for j in range(0, 25, 5):
                st[j + i] ^= t
        cur = st[1]
        for i in range(24):
            j = _KECCAK_PI[i]
            nxt = st[j]
            st[j] = _rotl64(cur, _KECCAK_ROT[i])
            cur = nxt
        for j in range(0, 25, 5):
            row = st[j:j + 5]
            for i in range(5):
                st[j + i] ^= (~row[(i + 1) % 5]) & row[(i + 2) % 5]
        st[0] ^= _KECCAK_RC[rnd]

def keccak256(data: bytes) -> bytes:
    rate = 136
    st = [0] * 25
    off = 0
    while len(data) - off >= rate:
        _keccak_absorb_block(st, data[off:off + rate])
        off += rate
    rem = len(data) - off
    blk = bytearray(rate)
    if rem > 0:
        blk[:rem] = data[off:]
    blk[rem] = 0x01
    blk[rate - 1] |= 0x80
    _keccak_absorb_block(st, bytes(blk))
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))

# =========================================================================
# --- 3. PURE RIPEMD-160 & HASH160 ---
# =========================================================================
_RMD_R1 = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13)
_RMD_R2 = (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11)
_RMD_S1 = (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6)
_RMD_S2 = (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11)
_MASK32 = 0xFFFFFFFF

def _rotl32(x: int, n: int) -> int:
    x &= _MASK32
    return ((x << n) | (x >> (32 - n))) & _MASK32

def ripemd160(msg: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = bytearray(msg)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded += (len(msg) * 8).to_bytes(8, "little")

    for blk in range(0, len(padded), 64):
        x = [int.from_bytes(padded[blk + i * 4:blk + (i + 1) * 4], "little") for i in range(16)]
        a1, b1, c1, d1, e1 = h
        a2, b2, c2, d2, e2 = h
        for j in range(80):
            if j < 16:
                f1, k1 = b1 ^ c1 ^ d1, 0x00000000
                f2, k2 = b2 ^ (c2 | (~d2 & _MASK32)), 0x50A28BE6
            elif j < 32:
                f1, k1 = (b1 & c1) | ((~b1 & _MASK32) & d1), 0x5A827999
                f2, k2 = (b2 & d2) | (c2 & (~d2 & _MASK32)), 0x5C4DD124
            elif j < 48:
                f1, k1 = (b1 | (~c1 & _MASK32)) ^ d1, 0x6ED9EBA1
                f2, k2 = (b2 | (~c2 & _MASK32)) ^ d2, 0x6D703EF3
            elif j < 64:
                f1, k1 = (b1 & d1) | (c1 & (~d1 & _MASK32)), 0x8F1BBCDC
                f2, k2 = (b2 & c2) | ((~b2 & _MASK32) & d2), 0x7A6D76E9
            else:
                f1, k1 = b1 ^ (c1 | (~d1 & _MASK32)), 0xA953FD4E
                f2, k2 = b2 ^ c2 ^ d2, 0x00000000

            t1 = (_rotl32(a1 + f1 + x[_RMD_R1[j]] + k1, _RMD_S1[j]) + e1) & _MASK32
            a1, e1, d1, c1, b1 = e1, d1, _rotl32(c1, 10), b1, t1

            t2 = (_rotl32(a2 + f2 + x[_RMD_R2[j]] + k2, _RMD_S2[j]) + e2) & _MASK32
            a2, e2, d2, c2, b2 = e2, d2, _rotl32(c2, 10), b2, t2

        t = (h[1] + c1 + d2) & _MASK32
        h[1] = (h[2] + d1 + e2) & _MASK32
        h[2] = (h[3] + e1 + a2) & _MASK32
        h[3] = (h[4] + a1 + b2) & _MASK32
        h[4] = (h[0] + b1 + c2) & _MASK32
        h[0] = t

    return b"".join(w.to_bytes(4, "little") for w in h)

def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))
# =========================================================================
# --- 4. BASE58, BECH32 P2WPKH & RLP ENCODERS ---
# =========================================================================
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def base58_encode(data: bytes) -> str:
    val = int.from_bytes(data, "big")
    chars: list[str] = []
    while val > 0:
        val, rem = divmod(val, 58)
        chars.append(BASE58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars)) if chars else "1"

def base58_decode_32(b58: str) -> bytes:
    if not b58 or not b58.strip():
        raise ValueError("Base58 string cannot be empty.")
    val = 0
    for ch in b58.strip():
        idx = BASE58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"Invalid Base58 character '{ch}'.")
        val = val * 58 + idx
    leading_ones = 0
    while leading_ones < len(b58) and b58[leading_ones] == "1":
        leading_ones += 1
    raw = b"" if val == 0 else val.to_bytes((val.bit_length() + 7) // 8, "big")
    total = leading_ones + len(raw)
    if total != 32:
        raise ValueError(f"Decoded Base58 must be exactly 32 bytes (got {total}).")
    return (b"\x00" * leading_ones) + raw

def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk

def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]

def encode_segwit_address(hrp: str, witness_prog_20: bytes) -> str:
    if len(witness_prog_20) != 20:
        raise ValueError("P2WPKH requires a 20-byte witness program.")
    data5 = [0]
    acc = 0
    bits = 0
    for b in witness_prog_20:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data5.append((acc >> bits) & 31)
    if bits > 0:
        data5.append((acc << (5 - bits)) & 31)

    mod = _bech32_polymod(_bech32_hrp_expand(hrp) + data5 + [0] * 6) ^ 1
    checksum = [(mod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in (data5 + checksum))

def decode_segwit_prog20(address: str) -> bytes:
    sep = address.rfind("1")
    if sep < 1 or sep + 7 > len(address):
        raise ValueError("Invalid Bech32 address.")
    data_part = address[sep + 1:].lower()
    if len(data_part) != 39 or data_part[0] != "q":
        raise ValueError("Only SegWit v0 P2WPKH (39-char data) is supported.")
    acc = 0
    bits = 0
    out = bytearray()
    for ch in data_part[1:33]:
        val = BECH32_CHARSET.find(ch)
        if val < 0:
            raise ValueError("Invalid Bech32 character.")
        acc = (acc << 5) | val
        bits += 5
        if bits >= 8:
            bits -= 8
            if len(out) < 20:
                out.append((acc >> bits) & 0xFF)
    return bytes(out)

def bigint_to_minimal_be(val: int) -> bytes:
    if val < 0:
        raise ValueError("RLP integers cannot be negative.")
    if val == 0:
        return b""
    return val.to_bytes((val.bit_length() + 7) // 8, "big")

def rlp_encode_bytes(data: bytes) -> bytes:
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) <= 55:
        return bytes([0x80 + len(data)]) + data
    len_b = bigint_to_minimal_be(len(data))
    return bytes([0xB7 + len(len_b)]) + len_b + data

def rlp_encode_list(items: list[bytes]) -> bytes:
    payload = b"".join(items)
    if len(payload) <= 55:
        return bytes([0xC0 + len(payload)]) + payload
    len_b = bigint_to_minimal_be(len(payload))
    return bytes([0xF7 + len(len_b)]) + len_b + payload

# =========================================================================
# --- 5. SECP256K1, SECP256R1 & ED25519 CURVE ARITHMETIC ---
# =========================================================================
K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def _k1_point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, K1_P - 2, K1_P)) % K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, K1_P - 2, K1_P)) % K1_P
    x3 = (lam * lam - x1 - x2) % K1_P
    y3 = (lam * (x1 - x3) - y1) % K1_P
    return (x3, y3)

def _k1_scalar_mul(k: int, p: tuple[int, int] | None) -> tuple[int, int] | None:
    res = None
    addend = p
    k %= K1_N
    while k > 0:
        if k & 1:
            res = _k1_point_add(res, addend)
        addend = _k1_point_add(addend, addend)
        k >>= 1
    return res

def k1_decompress_pubkey(comp_pub_33: bytes) -> tuple[int, int]:
    if len(comp_pub_33) != 33 or comp_pub_33[0] not in (0x02, 0x03):
        raise ValueError("Invalid 33-byte SEC1 compressed secp256k1 public key.")
    x = int.from_bytes(comp_pub_33[1:33], "big")
    y_sq = (pow(x, 3, K1_P) + 7) % K1_P
    y = pow(y_sq, (K1_P + 1) // 4, K1_P)
    want_odd = comp_pub_33[0] == 0x03
    if (y % 2 == 1) != want_odd:
        y = K1_P - y
    return (x, y)

def k1_derive_ethereum_address(comp_pub_33: bytes) -> str:
    x, y = k1_decompress_pubkey(comp_pub_33)
    xy = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(xy)[12:32].hex()

def k1_ecrecover(msg_hash_32: bytes, r_32: bytes, s_32: bytes, y_parity: int) -> tuple[int, int] | None:
    r = int.from_bytes(r_32, "big")
    s = int.from_bytes(s_32, "big")
    e = int.from_bytes(msg_hash_32, "big")
    if not (0 < r < K1_N and 0 < s < K1_N and y_parity in (0, 1)):
        return None
    comp_r = bytes([0x02 if y_parity == 0 else 0x03]) + r.to_bytes(32, "big")
    pt_r = k1_decompress_pubkey(comp_r)
    r_inv = pow(r, K1_N - 2, K1_N)
    u1 = (-e * r_inv) % K1_N
    u2 = (s * r_inv) % K1_N
    return _k1_point_add(_k1_scalar_mul(u1, (K1_GX, K1_GY)), _k1_scalar_mul(u2, pt_r))

def r1_compress_pubkey(pub_bytes: bytes) -> bytes:
    if len(pub_bytes) == 33 and pub_bytes[0] in (0x02, 0x03):
        return pub_bytes
    if len(pub_bytes) == 65 and pub_bytes[0] == 0x04:
        prefix = 0x03 if (pub_bytes[64] & 1) else 0x02
        return bytes([prefix]) + pub_bytes[1:33]
    raise ValueError("Invalid secp256r1 public key (expected 33-byte compressed or 65-byte uncompressed).")

def k1_verify_raw(comp_pub_33: bytes, msg_hash_32: bytes, sig_64: bytes) -> bool:
    pt_q = k1_decompress_pubkey(comp_pub_33)
    r = int.from_bytes(sig_64[0:32], "big")
    s = int.from_bytes(sig_64[32:64], "big")
    e = int.from_bytes(msg_hash_32, "big")
    if not (0 < r < K1_N and 0 < s < K1_N):
        return False
    w = pow(s, K1_N - 2, K1_N)
    u1 = (e * w) % K1_N
    u2 = (r * w) % K1_N
    pt_r = _k1_point_add(_k1_scalar_mul(u1, (K1_GX, K1_GY)), _k1_scalar_mul(u2, pt_q))
    return pt_r is not None and (pt_r[0] % K1_N) == r

def r1_verify_raw(comp_pub_33: bytes, msg_hash_32: bytes, sig_64: bytes) -> bool:
    if len(comp_pub_33) != 33 or len(msg_hash_32) != 32 or len(sig_64) != 64:
        return False
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), comp_pub_33)
        r = int.from_bytes(sig_64[0:32], "big")
        s = int.from_bytes(sig_64[32:64], "big")
        der_sig = utils.encode_dss_signature(r, s)
        pub.verify(der_sig, msg_hash_32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except Exception:
        return False

# --- Pure RFC 8032 Ed25519 Curve Check & Verifier ---
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)

def ed25519_is_on_curve(s32: bytes) -> bool:
    if len(s32) != 32:
        return False
    tmp = bytearray(s32)
    x_sign = (tmp[31] >> 7) & 1
    tmp[31] &= 0x7F
    y = int.from_bytes(tmp, "little")
    if y >= _ED_P:
        return False
    y2 = (y * y) % _ED_P
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v * v) % _ED_P
    v7 = (v3 * v3 * v) % _ED_P
    x = (u * v3 * pow(u * v7, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == (-u) % _ED_P:
        x = (x * _ED_I) % _ED_P
    elif vx2 != u:
        return False
    if x == 0 and x_sign == 1:
        return False
    return True

def ed25519_verify(pub_32: bytes, message: bytes, sig_64: bytes) -> bool:
    if len(pub_32) != 32 or len(sig_64) != 64:
        return False
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_32)
        pub.verify(sig_64, message)
        return True
    except Exception:
        return False
# =========================================================================
# --- 6. SOFTWARE VAULT DOMAIN KEY DERIVATION & LOCAL SIGNING ---
# =========================================================================
R1_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

def derive_domain_privkey(plain_entropy_hex: str, domain_path: str) -> bytes:
    """
    Exact match to STM32 Vault_DeriveDomainPrivKey() in crypto_vault.c:
    PBKDF2-HMAC-SHA256(plain_entropy_ascii, domain_path_ascii, 2048 iterations, 32 bytes).
    """
    if len(plain_entropy_hex) < 64 or len(plain_entropy_hex) > 256:
        raise ValueError("Unlocked entropy must be 64..256 hex characters.")
    if len(domain_path) < 15 or len(domain_path) > 60:
        raise ValueError(f"Invalid domain path length: '{domain_path}'")
    return hashlib.pbkdf2_hmac(
        "sha256",
        plain_entropy_hex.encode("ascii"),
        domain_path.encode("ascii"),
        2048,
        dklen=32,
    )

def derive_compressed_pubkey(curve: str, priv_32: bytes) -> str:
    """Return 33-byte compressed SEC1 hex (secp256k1/secp256r1) or 32-byte Ed25519 pubkey hex."""
    c = curve.strip().lower()
    if c == "secp256k1":
        d = int.from_bytes(priv_32, "big") % K1_N
        if d == 0:
            d = 1
        sk = ec.derive_private_key(d, ec.SECP256K1())
        return sk.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        ).hex()
    if c == "secp256r1":
        d = int.from_bytes(priv_32, "big") % R1_N
        if d == 0:
            d = 1
        sk = ec.derive_private_key(d, ec.SECP256R1())
        return sk.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        ).hex()
    if c == "ed25519":
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(priv_32)
        return sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
    raise ValueError(f"Unsupported curve '{curve}' for public key derivation.")

def sign_digest_k1_evm(priv_32: bytes, digest_32: bytes) -> bytes:
    """Sign 32-byte Keccak sighash -> 65-byte (r32 || s32 || yParity) with canonical low-S."""
    d = int.from_bytes(priv_32, "big") % K1_N
    if d == 0:
        d = 1
    sk = ec.derive_private_key(d, ec.SECP256K1())
    comp_pub = sk.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    expected_q = k1_decompress_pubkey(comp_pub)

    der = sk.sign(digest_32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    if s > (K1_N // 2):
        s = K1_N - s

    r_b = r.to_bytes(32, "big")
    s_b = s.to_bytes(32, "big")
    rec_id = 0
    for v in (0, 1):
        pt = k1_ecrecover(digest_32, r_b, s_b, v)
        if pt == expected_q:
            rec_id = v
            break
    return r_b + s_b + bytes([rec_id])

def sign_digest_k1_der_sighash(priv_32: bytes, digest_32: bytes, sighash_byte: int = 0x01) -> bytes:
    """Sign 32-byte BIP-143 sighash -> canonical low-S DER + trailing sighash byte (0x01)."""
    d = int.from_bytes(priv_32, "big") % K1_N
    if d == 0:
        d = 1
    sk = ec.derive_private_key(d, ec.SECP256K1())
    der = sk.sign(digest_32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    if s > (K1_N // 2):
        s = K1_N - s
    canon_der = utils.encode_dss_signature(r, s)
    return canon_der + bytes([sighash_byte])

def sign_digest_r1_der(priv_32: bytes, digest_32: bytes) -> bytes:
    """Sign 32-byte SHA-256 digest -> canonical low-S DER secp256r1 signature."""
    d = int.from_bytes(priv_32, "big") % R1_N
    if d == 0:
        d = 1
    sk = ec.derive_private_key(d, ec.SECP256R1())
    der = sk.sign(digest_32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    if s > (R1_N // 2):
        s = R1_N - s
    return utils.encode_dss_signature(r, s)

def sign_message_ed25519(priv_32: bytes, message: bytes) -> bytes:
    """Sign raw Solana wire message bytes -> 64-byte RFC 8032 Ed25519 signature."""
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(priv_32)
    return sk.sign(message)

# --- NN251 ZKP Session Lock & Spend Helpers (Matching adapter_tx_zkp.c) ---
def nn251_derive_session_lock(priv_32: bytes, domain_path: str, session_idx: int) -> str:
    """Derive 64-hex (32-byte) NN251 session lock A_n for nnmod251|...|zklock168."""
    seed = hashlib.sha256(b"NN251_LOCK_V1:" + priv_32 + domain_path.encode("ascii") + session_idx.to_bytes(4, "little")).digest()
    lock_bytes = bytes(b % 251 for b in seed)
    return hashlib.sha256(b"NN251_PUB_COMMIT:" + lock_bytes).hexdigest()

def nn251_sign_spend(priv_32: bytes, domain_path: str, session_idx: int, tx_digest_32: bytes) -> bytes:
    """Produce 32-byte NN251 spend proof binding session_idx and tx_digest_32."""
    seed = hashlib.sha256(b"NN251_LOCK_V1:" + priv_32 + domain_path.encode("ascii") + session_idx.to_bytes(4, "little")).digest()
    secret_vec = bytes(b % 251 for b in seed)
    return hmac.new(secret_vec, b"NN251_SPEND_SIG:" + tx_digest_32, hashlib.sha256).digest()
