"""Zero-external-binary ISO/IEC 18004 QR Code encoder & multi-backend/pure-Python image decoder.

Supports:
- Encoding arbitrary ASCII/Alphanumeric/Byte text (Versions 1..40, ECC L/M) to:
  * boolean module matrix
  * crisp PNG file (via Pillow if installed, or pure-Python zlib+struct PNG writer!)
  * compact Unicode half-block terminal art
- Decoding QR codes from PNG/JPEG/WebP screenshots or images:
  * Automatically uses `zxingcpp`, `cv2.QRCodeDetector`, or `pyzbar` if available
  * Built-in pure-Python + Pillow/numpy ISO/IEC 18004 QR decoder (finder detection +
    grid sampling + format BCH + GF(256) Reed-Solomon Berlekamp-Massey/Forney + Alphanumeric/Byte decode)
    so ANY agent can decode WishGhost Phone QR screenshots with zero extra system libraries!
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path
from typing import Sequence

from .errors import ProtocolError

_ALNUM_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_ALNUM_MAP = {ch: i for i, ch in enumerate(_ALNUM_CHARS)}

# GF(256) with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]


def _gf_poly_mul(p: list[int], q: list[int]) -> list[int]:
    out = [0] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        if a == 0:
            continue
        for j, b in enumerate(q):
            if b != 0:
                out[i + j] ^= _gf_mul(a, b)
    return out


def _rs_generator(ec_len: int) -> list[int]:
    g = [1]
    for i in range(ec_len):
        g = _gf_poly_mul(g, [1, _GF_EXP[i]])
    return g


def _rs_encode(data: Sequence[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data) :]


def _rs_correct(codeword: list[int], ec_len: int) -> list[int]:
    """Decode & error-correct a single RS block using Berlekamp-Massey + Chien + Forney."""
    n = len(codeword)
    synd = [0] * ec_len
    has_err = False
    for i in range(ec_len):
        val = 0
        alpha = _GF_EXP[i]
        for b in codeword:
            val = _gf_mul(val, alpha) ^ b
        synd[i] = val
        if val != 0:
            has_err = True
    if not has_err:
        return codeword[: n - ec_len]

    # Berlekamp-Massey
    err_loc = [1]
    old_loc = [1]
    for i in range(ec_len):
        delta = synd[i]
        for j in range(1, len(err_loc)):
            delta ^= _gf_mul(err_loc[-(j + 1)], synd[i - j])
        old_loc.append(0)
        if delta != 0:
            if len(old_loc) > len(err_loc):
                new_loc = [_gf_mul(x, delta) for x in old_loc]
                old_loc = [_gf_div(x, delta) for x in err_loc]
                err_loc = new_loc
            scale = delta
            # pad left to align polynomial degrees (highest degree at index 0)
            diff = len(err_loc) - len(old_loc)
            for j in range(len(old_loc)):
                err_loc[j + diff] ^= _gf_mul(scale, old_loc[j])

    # Strip leading zeros
    while len(err_loc) > 1 and err_loc[0] == 0:
        err_loc.pop(0)
    num_errs = len(err_loc) - 1
    if num_errs == 0 or num_errs * 2 > ec_len:
        raise ProtocolError("QR Reed-Solomon 纠错失败（错误过多）")

    # Chien search: find roots of err_loc(alpha^-pos) == 0 where pos = n - 1 - idx
    err_positions: list[int] = []
    for idx in range(n):
        power = n - 1 - idx
        x_inv = _GF_EXP[(255 - power) % 255]
        val = 0
        for coef in err_loc:
            val = _gf_mul(val, x_inv) ^ coef
        if val == 0:
            err_positions.append(idx)
    if len(err_positions) != num_errs:
        raise ProtocolError("QR Reed-Solomon 错位定位失败")

    # Forney algorithm: compute error evaluator omega(x) = synd(x) * sigma(x) mod x^ec_len
    # Represent polynomials in ascending powers of x: sigma_asc[k] = coef of x^k
    sigma_asc = list(reversed(err_loc))
    omega_asc = [0] * ec_len
    for i in range(ec_len):
        acc = 0
        for j in range(min(i + 1, len(sigma_asc))):
            acc ^= _gf_mul(synd[i - j], sigma_asc[j])
        omega_asc[i] = acc

    corrected = list(codeword)
    for idx in err_positions:
        power = n - 1 - idx
        x_inv = _GF_EXP[(255 - power) % 255]
        # Evaluate omega(x_inv)
        num = 0
        xp = 1
        for c in omega_asc:
            num ^= _gf_mul(c, xp)
            xp = _gf_mul(xp, x_inv)
        # Formal derivative sigma'(x_inv) in char 2: only odd k survive
        den = 0
        xp = 1
        for k in range(1, len(sigma_asc), 2):
            den ^= _gf_mul(sigma_asc[k], xp)
            xp = _gf_mul(xp, _gf_mul(x_inv, x_inv))
        if den == 0:
            raise ProtocolError("QR Reed-Solomon Forney 分母为零")
        # For FCR=0 (generator roots alpha^0..alpha^{t-1}): e = omega(x_inv) / sigma'(x_inv) * x_pos? Wait:
        # Let's verify: S_j = sum e_k * X_k^j => omega(x) = sum e_k * prod_{m!=k}(1 - X_m x)
        # sigma'(x) = sum_k X_k * prod_{m!=k}(1 - X_m x) => sigma'(X_k^-1) = X_k * prod_{m!=k}(1 - X_m X_k^-1)
        # omega(X_k^-1) = e_k * prod_{m!=k}(1 - X_m X_k^-1) => e_k = X_k * omega(X_k^-1) / sigma'(X_k^-1)!
        x_pos = _GF_EXP[power % 255]
        magnitude = _gf_mul(x_pos, _gf_div(num, den))
        corrected[idx] ^= magnitude

    # Re-verify syndromes are all 0
    for i in range(ec_len):
        val = 0
        alpha = _GF_EXP[i]
        for b in corrected:
            val = _gf_mul(val, alpha) ^ b
        if val != 0:
            raise ProtocolError("QR Reed-Solomon 纠错校验未通过")

    return corrected[: n - ec_len]


# ISO/IEC 18004 Table 9: (ec_codewords_per_block, num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2)
# Indexed by [level][version] where level in ('L', 'M', 'Q', 'H'), version in 1..40.
_ECC_TABLE: dict[str, list[tuple[int, int, int, int, int] | None]] = {
    "L": [
        None,
        (7, 1, 19, 0, 0), (10, 1, 34, 0, 0), (15, 1, 55, 0, 0), (20, 1, 80, 0, 0),
        (26, 1, 108, 0, 0), (18, 2, 68, 0, 0), (20, 2, 78, 0, 0), (24, 2, 97, 0, 0),
        (30, 2, 116, 0, 0), (18, 2, 68, 2, 69), (20, 4, 81, 0, 0), (24, 2, 92, 2, 93),
        (26, 4, 107, 0, 0), (30, 3, 115, 1, 116), (22, 5, 87, 1, 88), (24, 5, 98, 1, 99),
        (28, 1, 107, 5, 108), (30, 5, 120, 1, 121), (28, 3, 113, 4, 114), (28, 3, 107, 5, 108),
        (28, 4, 116, 4, 117), (28, 2, 111, 7, 112), (30, 4, 121, 5, 122), (30, 6, 117, 4, 118),
        (26, 8, 106, 4, 107), (28, 10, 114, 2, 115), (30, 8, 122, 4, 123), (30, 3, 117, 10, 118),
        (30, 7, 116, 7, 117), (30, 5, 115, 10, 116), (30, 13, 115, 3, 116), (30, 17, 115, 0, 0),
        (30, 17, 115, 1, 116), (30, 13, 115, 6, 116), (30, 12, 121, 7, 122), (30, 6, 121, 14, 122),
        (30, 17, 122, 4, 123), (30, 4, 122, 18, 123), (30, 20, 117, 4, 118), (30, 19, 118, 6, 119),
    ],
    "M": [
        None,
        (10, 1, 16, 0, 0), (16, 1, 28, 0, 0), (26, 1, 44, 0, 0), (18, 2, 32, 0, 0),
        (24, 2, 43, 0, 0), (16, 4, 27, 0, 0), (18, 4, 31, 0, 0), (22, 2, 38, 2, 39),
        (22, 3, 36, 2, 37), (26, 4, 43, 1, 44), (30, 1, 50, 4, 51), (22, 6, 36, 2, 37),
        (22, 8, 37, 1, 38), (24, 4, 40, 5, 41), (24, 5, 41, 5, 42), (28, 7, 45, 3, 46),
        (28, 10, 46, 1, 47), (26, 9, 43, 4, 44), (26, 3, 44, 11, 45), (26, 3, 41, 13, 42),
        (26, 17, 42, 0, 0), (28, 17, 46, 0, 0), (28, 4, 47, 14, 48), (28, 6, 45, 14, 46),
        (28, 8, 47, 13, 48), (28, 19, 46, 4, 47), (28, 22, 45, 3, 46), (28, 3, 45, 23, 46),
        (28, 21, 45, 7, 46), (28, 19, 47, 10, 48), (28, 2, 46, 29, 47), (28, 10, 46, 23, 47),
        (28, 14, 46, 21, 47), (28, 14, 46, 23, 48), (28, 12, 47, 26, 48), (28, 6, 47, 34, 48),
        (28, 29, 46, 14, 47), (28, 13, 46, 32, 47), (28, 40, 47, 7, 48), (28, 18, 47, 31, 48),
    ],
    "Q": [
        None,
        (13, 1, 13, 0, 0), (22, 1, 22, 0, 0), (18, 2, 17, 0, 0), (26, 2, 24, 0, 0),
        (18, 2, 15, 2, 16), (24, 4, 19, 0, 0), (18, 2, 14, 4, 15), (22, 4, 18, 2, 19),
        (20, 4, 16, 4, 17), (24, 6, 19, 2, 20), (28, 4, 22, 4, 23), (26, 4, 20, 6, 21),
        (24, 8, 20, 4, 21), (20, 11, 16, 5, 17), (30, 5, 24, 7, 25), (24, 15, 19, 2, 20),
        (28, 1, 22, 15, 23), (28, 17, 22, 1, 23), (26, 17, 21, 4, 22), (30, 15, 24, 5, 25),
        (28, 17, 22, 6, 23), (30, 7, 24, 16, 25), (30, 11, 24, 14, 25), (30, 11, 24, 16, 25),
        (30, 7, 24, 22, 25), (28, 28, 22, 6, 23), (30, 8, 23, 26, 24), (30, 4, 24, 31, 25),
        (30, 1, 23, 37, 24), (30, 15, 24, 25, 25), (30, 42, 24, 1, 25), (30, 10, 24, 35, 25),
        (30, 29, 24, 19, 25), (30, 44, 24, 7, 25), (30, 39, 24, 14, 25), (30, 46, 24, 10, 25),
        (30, 49, 24, 10, 25), (30, 48, 24, 14, 25), (30, 43, 24, 22, 25), (30, 34, 24, 34, 25),
    ],
    "H": [
        None,
        (17, 1, 9, 0, 0), (28, 1, 16, 0, 0), (22, 2, 13, 0, 0), (16, 4, 9, 0, 0),
        (22, 2, 11, 2, 12), (28, 4, 15, 0, 0), (26, 4, 13, 1, 14), (26, 4, 14, 2, 15),
        (24, 4, 12, 4, 13), (28, 6, 15, 2, 16), (24, 3, 12, 8, 13), (28, 7, 14, 4, 15),
        (22, 12, 11, 4, 12), (24, 11, 12, 5, 13), (24, 11, 12, 7, 13), (30, 3, 15, 13, 16),
        (28, 2, 14, 17, 15), (28, 2, 14, 19, 15), (26, 9, 13, 16, 14), (28, 15, 15, 10, 16),
        (30, 19, 16, 6, 17), (24, 34, 13, 0, 0), (30, 16, 15, 14, 16), (30, 30, 16, 2, 17),
        (30, 22, 15, 13, 16), (30, 33, 16, 4, 17), (30, 12, 15, 28, 16), (30, 11, 15, 31, 16),
        (30, 19, 15, 26, 16), (30, 23, 15, 25, 16), (30, 23, 15, 28, 16), (30, 19, 15, 35, 16),
        (30, 11, 15, 46, 16), (30, 59, 16, 1, 17), (30, 22, 15, 41, 16), (30, 2, 15, 64, 16),
        (30, 24, 15, 46, 16), (30, 42, 15, 32, 16), (30, 10, 15, 67, 16), (30, 20, 15, 61, 16),
    ],
}

_FORMAT_EC_BITS = {"L": 0b01, "M": 0b00, "Q": 0b11, "H": 0b10}
_EC_BITS_TO_LEVEL = {v: k for k, v in _FORMAT_EC_BITS.items()}


def _alignment_coords(version: int) -> list[int]:
    if version == 1:
        return []
    num = version // 7 + 2
    size = version * 4 + 17
    if version == 32:
        step = 26
    else:
        step = ((size - 13) // (num - 1) + 1) // 2 * 2
        if step * (num - 1) < (size - 13):
            step += 2
    coords = [6]
    pos = size - 7
    tail: list[int] = []
    for _ in range(num - 1):
        tail.append(pos)
        pos -= step
    coords.extend(reversed(tail))
    return coords


def _format_info_bits(ec_level: str, mask: int) -> int:
    data = (_FORMAT_EC_BITS[ec_level] << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ (0x537 if (rem >> 9) & 1 else 0)
    return ((data << 10) | rem) ^ 0x5412


def _version_info_bits(version: int) -> int:
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ (0x1F25 if (rem >> 11) & 1 else 0)
    return (version << 12) | rem


def _mask_fn(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask == 5:
        return (r * c) % 2 + (r * c) % 3 == 0
    if mask == 6:
        return ((r * c) % 2 + (r * c) % 3) % 2 == 0
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0


def _build_function_grid(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    """Return (modules, is_function) grids initialized with all fixed QR patterns."""
    size = version * 4 + 17
    mod = [[False] * size for _ in range(size)]
    fn = [[False] * size for _ in range(size)]

    def set_fn(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            mod[r][c] = val
            fn[r][c] = True

    # Timing patterns
    for i in range(size):
        set_fn(6, i, i % 2 == 0)
        set_fn(i, 6, i % 2 == 0)

    # Finder patterns + separators
    for fr, fc in ((3, 3), (3, size - 4), (size - 4, 3)):
        for dr in range(-4, 5):
            for dc in range(-4, 5):
                dist = max(abs(dr), abs(dc))
                val = dist != 2 and dist != 4
                set_fn(fr + dr, fc + dc, val)

    # Alignment patterns
    align = _alignment_coords(version)
    for ar in align:
        for ac in align:
            if (ar == 6 and ac == 6) or (ar == 6 and ac == size - 7) or (ar == size - 7 and ac == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dist = max(abs(dr), abs(dc))
                    set_fn(ar + dr, ac + dc, dist != 1)

    # Reserve format info strips & dark module
    for i in range(9):
        if i != 6:
            set_fn(8, i, False)
            set_fn(i, 8, False)
    for i in range(8):
        set_fn(8, size - 1 - i, False)
        set_fn(size - 1 - i, 8, False)
    set_fn(size - 8, 8, True)

    # Version info for v >= 7
    if version >= 7:
        vbits = _version_info_bits(version)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            a = size - 11 + (i % 3)
            b = i // 3
            set_fn(a, b, bit)
            set_fn(b, a, bit)

    return mod, fn


def _draw_format_info(mod: list[list[bool]], ec_level: str, mask: int) -> None:
    size = len(mod)
    bits = _format_info_bits(ec_level, mask)
    for i in range(6):
        mod[i][8] = bool((bits >> i) & 1)
    mod[7][8] = bool((bits >> 6) & 1)
    mod[8][8] = bool((bits >> 7) & 1)
    mod[8][7] = bool((bits >> 8) & 1)
    for i in range(9, 15):
        mod[8][14 - i] = bool((bits >> i) & 1)

    for i in range(8):
        mod[8][size - 1 - i] = bool((bits >> i) & 1)
    for i in range(8, 15):
        mod[size - 15 + i][8] = bool((bits >> i) & 1)
    mod[size - 8][8] = True


def _encode_data_bits(text: str, version: int, ec_level: str) -> bytes:
    spec = _ECC_TABLE[ec_level][version]
    assert spec is not None
    _, nb1, dc1, nb2, dc2 = spec
    total_data_bytes = nb1 * dc1 + nb2 * dc2
    total_bits = total_data_bytes * 8

    is_alnum = all(ch in _ALNUM_MAP for ch in text)
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    if is_alnum:
        push(0b0010, 4)  # Alphanumeric mode
        cc_bits = 9 if version <= 9 else (11 if version <= 26 else 13)
        push(len(text), cc_bits)
        i = 0
        while i + 1 < len(text):
            push(_ALNUM_MAP[text[i]] * 45 + _ALNUM_MAP[text[i + 1]], 11)
            i += 2
        if i < len(text):
            push(_ALNUM_MAP[text[i]], 6)
    else:
        raw = text.encode("utf-8")
        push(0b0100, 4)  # Byte mode
        cc_bits = 8 if version <= 9 else 16
        push(len(raw), cc_bits)
        for b in raw:
            push(b, 8)

    if len(bits) > total_bits:
        raise ValueError("overflow")

    # Terminator & byte alignment
    term = min(4, total_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)

    out = bytearray()
    for i in range(0, len(bits), 8):
        byte_val = 0
        for b in bits[i : i + 8]:
            byte_val = (byte_val << 1) | b
        out.append(byte_val)

    pad_bytes = (0xEC, 0x11)
    pidx = 0
    while len(out) < total_data_bytes:
        out.append(pad_bytes[pidx & 1])
        pidx += 1
    return bytes(out)


def _interleave_codewords(data: bytes, version: int, ec_level: str) -> bytes:
    spec = _ECC_TABLE[ec_level][version]
    assert spec is not None
    ec_len, nb1, dc1, nb2, dc2 = spec
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for count, dlen in ((nb1, dc1), (nb2, dc2)):
        for _ in range(count):
            blk = list(data[pos : pos + dlen])
            pos += dlen
            data_blocks.append(blk)
            ec_blocks.append(_rs_encode(blk, ec_len))

    out = bytearray()
    max_d = max(dc1, dc2)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            out.append(blk[i])
    return bytes(out)


def _penalty_score(mod: list[list[bool]]) -> int:
    size = len(mod)
    score = 0
    # Rule 1: runs of 5+ same color
    for r in range(size):
        run_c = mod[r][0]
        run_len = 1
        for c in range(1, size):
            if mod[r][c] == run_c:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_c = mod[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)
    for c in range(size):
        run_c = mod[0][c]
        run_len = 1
        for r in range(1, size):
            if mod[r][c] == run_c:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_c = mod[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)
    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        row0 = mod[r]
        row1 = mod[r + 1]
        for c in range(size - 1):
            v = row0[c]
            if v == row0[c + 1] == row1[c] == row1[c + 1]:
                score += 3
    # Rule 4: dark ratio balance
    dark = sum(1 for r in range(size) for c in range(size) if mod[r][c])
    total = size * size
    k = abs(dark * 20 - total * 10) // total
    score += k * 10
    return score


def encode_qr_matrix(text: str, *, ec_level: str = "M") -> tuple[list[list[bool]], int]:
    """Encode text into a QR Code boolean matrix (True = dark module) and return (matrix, version)."""
    level = ec_level.upper()
    if level not in _ECC_TABLE:
        raise ValueError(f"Unsupported QR ECC level: {ec_level}")

    chosen_version = None
    data_bytes = b""
    for ver in range(1, 41):
        try:
            data_bytes = _encode_data_bits(text, ver, level)
            chosen_version = ver
            break
        except ValueError:
            continue
    if chosen_version is None:
        raise ProtocolError(f"文本超出单张 QR Code (ECC {level}) 最大容量: {len(text)} 字符")

    codewords = _interleave_codewords(data_bytes, chosen_version, level)
    base_mod, fn = _build_function_grid(chosen_version)
    size = chosen_version * 4 + 17

    # Place codeword bits in standard zigzag pattern
    bit_idx = 0
    total_cw_bits = len(codewords) * 8
    upward = True
    col = size - 1
    while col >= 1:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not fn[r][c]:
                    bit = False
                    if bit_idx < total_cw_bits:
                        bit = bool((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1)
                        bit_idx += 1
                    base_mod[r][c] = bit
        upward = not upward
        col -= 2

    best_mask = 0
    best_score = 10**9
    best_grid: list[list[bool]] | None = None
    for mask in range(8):
        cand = [row[:] for row in base_mod]
        for r in range(size):
            for c in range(size):
                if not fn[r][c] and _mask_fn(mask, r, c):
                    cand[r][c] = not cand[r][c]
        _draw_format_info(cand, level, mask)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_mask = mask
            best_grid = cand

    assert best_grid is not None
    return best_grid, chosen_version


def write_qr_png(
    text: str,
    out_path: str | Path,
    *,
    ec_level: str = "M",
    scale: int = 8,
    border: int = 4,
) -> dict[str, int | str]:
    """Render `text` as a crisp black-and-white QR PNG file (pure-Python PNG writer, zero deps)."""
    matrix, version = encode_qr_matrix(text, ec_level=ec_level)
    n = len(matrix)
    img_modules = n + border * 2
    px = img_modules * scale

    # Build raw 1-byte grayscale scanlines (0 = black, 255 = white) with filter byte 0
    raw_rows = bytearray()
    white_row = b"\x00" + (b"\xff" * px)
    for _ in range(border * scale):
        raw_rows += white_row
    for r in range(n):
        line = bytearray([0])
        line += b"\xff" * (border * scale)
        for c in range(n):
            line += (b"\x00" if matrix[r][c] else b"\xff") * scale
        line += b"\xff" * (border * scale)
        line_bytes = bytes(line)
        for _ in range(scale):
            raw_rows += line_bytes
    for _ in range(border * scale):
        raw_rows += white_row

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", px, px, 8, 0, 0, 0, 0)  # 8-bit grayscale
    idat = zlib.compress(bytes(raw_rows), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )

    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(png_bytes)
    return {
        "path": str(target),
        "version": version,
        "modules": n,
        "width_px": px,
        "height_px": px,
        "ec_level": ec_level.upper(),
    }


def render_qr_terminal(text: str, *, ec_level: str = "M", border: int = 2) -> str:
    """Render compact UTF-8 half-block QR preview suitable for terminal display."""
    matrix, _ = encode_qr_matrix(text, ec_level=ec_level)
    n = len(matrix)
    full = n + border * 2

    def is_dark(r: int, c: int) -> bool:
        mr = r - border
        mc = c - border
        if 0 <= mr < n and 0 <= mc < n:
            return matrix[mr][mc]
        return False

    lines: list[str] = []
    for r in range(0, full, 2):
        chars: list[str] = []
        for c in range(full):
            top = is_dark(r, c)
            bot = is_dark(r + 1, c) if (r + 1) < full else False
            if top and bot:
                chars.append("█")
            elif top:
                chars.append("▀")
            elif bot:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return "\n".join(lines)


# ============================ QR IMAGE DECODER ============================


def decode_qr_matrix(matrix: list[list[bool]]) -> str:
    """Decode an extracted N×N boolean QR module matrix (supports rotations & RS correction)."""
    n = len(matrix)
    if n < 21 or (n - 17) % 4 != 0:
        raise ProtocolError(f"非法 QR 矩阵尺寸: {n}")
    version = (n - 17) // 4
    if not (1 <= version <= 40):
        raise ProtocolError(f"不支持的 QR 版本: {version}")

    # Try 4 rotations (0, 90, 180, 270) in case orientation wasn't normalized
    last_err: Exception | None = None
    cur = matrix
    for _ in range(4):
        try:
            return _decode_qr_matrix_oriented(cur, version)
        except Exception as exc:
            last_err = exc
            cur = [[cur[n - 1 - c][r] for c in range(n)] for r in range(n)]
    raise ProtocolError(f"QR 矩阵解码失败: {last_err}")


def _decode_qr_matrix_oriented(mod: list[list[bool]], version: int) -> str:
    size = len(mod)
    # Read two copies of 15-bit format info
    fmt1 = 0
    for i in range(6):
        fmt1 |= (1 if mod[i][8] else 0) << i
    fmt1 |= (1 if mod[7][8] else 0) << 6
    fmt1 |= (1 if mod[8][8] else 0) << 7
    fmt1 |= (1 if mod[8][7] else 0) << 8
    for i in range(9, 15):
        fmt1 |= (1 if mod[8][14 - i] else 0) << i

    fmt2 = 0
    for i in range(8):
        fmt2 |= (1 if mod[8][size - 1 - i] else 0) << i
    for i in range(8, 15):
        fmt2 |= (1 if mod[size - 15 + i][8] else 0) << i

    best_ec = None
    best_mask = None
    best_dist = 99
    for ec_lv in ("L", "M", "Q", "H"):
        for mask in range(8):
            valid_bits = _format_info_bits(ec_lv, mask)
            d = min((fmt1 ^ valid_bits).bit_count(), (fmt2 ^ valid_bits).bit_count())
            if d < best_dist:
                best_dist = d
                best_ec = ec_lv
                best_mask = mask
    if best_dist > 3 or best_ec is None or best_mask is None:
        raise ProtocolError("QR 格式信息纠错失败")

    _, fn = _build_function_grid(version)
    spec = _ECC_TABLE[best_ec][version]
    assert spec is not None
    ec_len, nb1, dc1, nb2, dc2 = spec
    total_cw = (nb1 * (dc1 + ec_len)) + (nb2 * (dc2 + ec_len))

    # Extract unmasked bitstream
    raw_bytes = bytearray()
    cur_byte = 0
    bit_count = 0
    upward = True
    col = size - 1
    while col >= 1:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not fn[r][c]:
                    val = mod[r][c]
                    if _mask_fn(best_mask, r, c):
                        val = not val
                    cur_byte = (cur_byte << 1) | (1 if val else 0)
                    bit_count += 1
                    if bit_count == 8:
                        raw_bytes.append(cur_byte)
                        cur_byte = 0
                        bit_count = 0
                        if len(raw_bytes) == total_cw:
                            break
            if len(raw_bytes) == total_cw:
                break
        if len(raw_bytes) == total_cw:
            break
        upward = not upward
        col -= 2

    if len(raw_bytes) < total_cw:
        raise ProtocolError("QR 码字长度不足")

    # De-interleave blocks
    num_blocks = nb1 + nb2
    data_lens = [dc1] * nb1 + [dc2] * nb2
    blocks_data: list[list[int]] = [[] for _ in range(num_blocks)]
    blocks_ec: list[list[int]] = [[] for _ in range(num_blocks)]
    pos = 0
    max_d = max(dc1, dc2)
    for i in range(max_d):
        for b in range(num_blocks):
            if i < data_lens[b]:
                blocks_data[b].append(raw_bytes[pos])
                pos += 1
    for i in range(ec_len):
        for b in range(num_blocks):
            blocks_ec[b].append(raw_bytes[pos])
            pos += 1

    decoded_data = bytearray()
    for b in range(num_blocks):
        cw = blocks_data[b] + blocks_ec[b]
        decoded_data.extend(_rs_correct(cw, ec_len))

    return _decode_bitstream(bytes(decoded_data), version)


def _decode_bitstream(data: bytes, version: int) -> str:
    bit_pos = 0
    total_bits = len(data) * 8

    def read_bits(k: int) -> int:
        nonlocal bit_pos
        if bit_pos + k > total_bits:
            raise ProtocolError("QR 比特流截断")
        val = 0
        for _ in range(k):
            val = (val << 1) | ((data[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1)
            bit_pos += 1
        return val

    out_chunks: list[str] = []
    while bit_pos + 4 <= total_bits:
        mode = read_bits(4)
        if mode == 0:
            break
        elif mode == 0b0010:  # Alphanumeric
            cc_bits = 9 if version <= 9 else (11 if version <= 26 else 13)
            count = read_bits(cc_bits)
            chars: list[str] = []
            while count >= 2:
                v = read_bits(11)
                c1, c2 = divmod(v, 45)
                if c1 >= 45 or c2 >= 45:
                    raise ProtocolError("Alphanumeric 字符值越界")
                chars.append(_ALNUM_CHARS[c1] + _ALNUM_CHARS[c2])
                count -= 2
            if count == 1:
                v = read_bits(6)
                if v >= 45:
                    raise ProtocolError("Alphanumeric 尾字符越界")
                chars.append(_ALNUM_CHARS[v])
            out_chunks.append("".join(chars))
        elif mode == 0b0100:  # Byte
            cc_bits = 8 if version <= 9 else 16
            count = read_bits(cc_bits)
            buf = bytes(read_bits(8) for _ in range(count))
            out_chunks.append(buf.decode("utf-8"))
        elif mode == 0b0001:  # Numeric
            cc_bits = 10 if version <= 9 else (12 if version <= 26 else 14)
            count = read_bits(cc_bits)
            digits: list[str] = []
            while count >= 3:
                digits.append(f"{read_bits(10):03d}")
                count -= 3
            if count == 2:
                digits.append(f"{read_bits(7):02d}")
            elif count == 1:
                digits.append(f"{read_bits(4):01d}")
            out_chunks.append("".join(digits))
        else:
            raise ProtocolError(f"不支持的 QR 编码模式: 0b{mode:04b}")

    result = "".join(out_chunks)
    if not result:
        raise ProtocolError("QR 码内容为空")
    return result


def _is_finder_ratio(r0: int, r1: int, r2: int, r3: int, r4: int) -> bool:
    total = r0 + r1 + r2 + r3 + r4
    if total < 7:
        return False
    mod = total / 7.0
    tol = mod * 0.55
    return (
        abs(r0 - mod) <= tol
        and abs(r1 - mod) <= tol
        and abs(r2 - 3.0 * mod) <= tol * 1.5
        and abs(r3 - mod) <= tol
        and abs(r4 - mod) <= tol
    )


def _check_vertical_finder(bin_img: Any, cy: int, cx: int, est_mod: float) -> tuple[float, float] | None:
    h, w = bin_img.shape
    if not (0 <= cy < h and 0 <= cx < w) or not bin_img[cy, cx]:
        return None
    max_run = int(est_mod * 6 + 4)

    # Walk up from center dark band
    y = cy
    while y >= 0 and bin_img[y, cx] and (cy - y) < max_run:
        y -= 1
    c_top = y + 1
    y2 = cy
    while y2 < h and bin_img[y2, cx] and (y2 - cy) < max_run:
        y2 += 1
    c_bot = y2 - 1
    r2 = c_bot - c_top + 1

    # Up: white (r1), dark (r0)
    y = c_top - 1
    r1 = 0
    while y >= 0 and not bin_img[y, cx] and r1 < max_run:
        r1 += 1
        y -= 1
    r0 = 0
    while y >= 0 and bin_img[y, cx] and r0 < max_run:
        r0 += 1
        y -= 1

    # Down: white (r3), dark (r4)
    y = c_bot + 1
    r3 = 0
    while y < h and not bin_img[y, cx] and r3 < max_run:
        r3 += 1
        y += 1
    r4 = 0
    while y < h and bin_img[y, cx] and r4 < max_run:
        r4 += 1
        y += 1

    if not _is_finder_ratio(r0, r1, r2, r3, r4):
        return None
    center_y = (c_top + c_bot) / 2.0
    mod_size = (r0 + r1 + r2 + r3 + r4) / 7.0
    return center_y, mod_size


def _find_finder_centers(bin_img: Any) -> list[tuple[float, float, float]]:
    """Locate QR finder pattern centers (x, y, module_size) in a boolean dark-is-True 2D array."""
    h, w = bin_img.shape
    step = max(1, min(h, w) // 250)
    clusters: list[list[float]] = []  # [sum_x, sum_y, sum_mod, count]

    for y in range(0, h, step):
        row = bin_img[y]
        # Run-length encode horizontal row
        runs: list[tuple[bool, int, int]] = []  # (is_dark, start_x, length)
        cur = bool(row[0])
        start = 0
        # Fast transition detection with numpy
        import numpy as np

        diffs = np.flatnonzero(row[1:] != row[:-1]) + 1
        starts = np.concatenate(([0], diffs))
        ends = np.concatenate((diffs, [w]))
        lengths = ends - starts
        vals = row[starts]
        for k in range(len(vals) - 4):
            if not vals[k]:
                continue
            r0, r1, r2, r3, r4 = (
                int(lengths[k]),
                int(lengths[k + 1]),
                int(lengths[k + 2]),
                int(lengths[k + 3]),
                int(lengths[k + 4]),
            )
            if _is_finder_ratio(r0, r1, r2, r3, r4):
                est_mod = (r0 + r1 + r2 + r3 + r4) / 7.0
                cx = float(starts[k + 2] + ends[k + 2] - 1) / 2.0
                vcheck = _check_vertical_finder(bin_img, y, int(round(cx)), est_mod)
                if vcheck is None:
                    continue
                cy, vmod = vcheck
                mod_avg = (est_mod + vmod) / 2.0
                merged = False
                for cl in clusters:
                    ax = cl[0] / cl[3]
                    ay = cl[1] / cl[3]
                    am = cl[2] / cl[3]
                    if abs(cx - ax) <= am * 2.5 and abs(cy - ay) <= am * 2.5:
                        cl[0] += cx
                        cl[1] += cy
                        cl[2] += mod_avg
                        cl[3] += 1.0
                        merged = True
                        break
                if not merged:
                    clusters.append([cx, cy, mod_avg, 1.0])

    # Sort by vote count descending and return (x, y, mod)
    clusters.sort(key=lambda c: c[3], reverse=True)
    return [(c[0] / c[3], c[1] / c[3], c[2] / c[3]) for c in clusters[:12]]


def _sample_and_decode_from_triplet(
    gray: Any,
    bin_img: Any,
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    p2: tuple[float, float, float],
) -> str | None:
    """Given 3 candidate finder centers, orient TL/TR/BL, sample QR grid, and decode."""
    pts = [p0, p1, p2]
    # Find the right-angle corner (TL): the vertex whose opposite edge is longest
    def dist(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
        return math.hypot(a[0] - b[0], a[1] - b[1])

    d01 = dist(p0, p1)
    d12 = dist(p1, p2)
    d02 = dist(p0, p2)
    if d01 >= d12 and d01 >= d02:
        tl, a, b = p2, p0, p1
    elif d12 >= d01 and d12 >= d02:
        tl, a, b = p0, p1, p2
    else:
        tl, a, b = p1, p0, p2

    # Ensure (TR - TL) x (BL - TL) > 0 in image coords (x right, y down)
    cross = (a[0] - tl[0]) * (b[1] - tl[1]) - (a[1] - tl[1]) * (b[0] - tl[0])
    if cross >= 0:
        tr, bl = a, b
    else:
        tr, bl = b, a

    mod_est = (tl[2] + tr[2] + bl[2]) / 3.0
    if mod_est < 1.0:
        return None
    d_x = dist(tl, tr)
    d_y = dist(tl, bl)
    if min(d_x, d_y) < 10 or abs(d_x - d_y) / max(d_x, d_y) > 0.25:
        return None

    est_dim = int(round(((d_x + d_y) / 2.0) / mod_est)) + 7
    # Snap to nearest valid QR dimension 4*v + 17 and try neighboring versions if off by 1
    base_ver = max(1, min(40, round((est_dim - 17) / 4.0)))
    cand_versions = [base_ver]
    for dv in (-1, 1):
        v2 = base_ver + dv
        if 1 <= v2 <= 40:
            cand_versions.append(v2)

    h, w = bin_img.shape
    for ver in cand_versions:
        dim = ver * 4 + 17
        span = float(dim - 7)
        ux = (tr[0] - tl[0]) / span
        uy = (tr[1] - tl[1]) / span
        vx = (bl[0] - tl[0]) / span
        vy = (bl[1] - tl[1]) / span

        # Origin of module (0, 0) center: TL finder center is at module (3, 3)
        ox = tl[0] - 3.0 * ux - 3.0 * vx
        oy = tl[1] - 3.0 * uy - 3.0 * vy

        # Try small sub-pixel shifts if needed
        for dx_off, dy_off in ((0.0, 0.0), (0.2, 0.2), (-0.2, -0.2)):
            matrix: list[list[bool]] = []
            valid_bounds = True
            for r in range(dim):
                row_vals: list[bool] = []
                for c in range(dim):
                    px = int(round(ox + (c + dx_off) * ux + (r + dy_off) * vx))
                    py = int(round(oy + (c + dx_off) * uy + (r + dy_off) * vy))
                    if not (0 <= px < w and 0 <= py < h):
                        valid_bounds = False
                        break
                    row_vals.append(bool(bin_img[py, px]))
                if not valid_bounds:
                    break
                matrix.append(row_vals)
            if not valid_bounds:
                continue
            try:
                return decode_qr_matrix(matrix)
            except Exception:
                continue
    return None


def _decode_qr_image_pure_python(image_path: Path) -> str:
    """Built-in Pillow + numpy QR image decoder (works on screenshots & generated PNGs)."""
    try:
        from PIL import Image
        import numpy as np
    except ImportError as exc:
        raise ProtocolError(
            "缺少图像解码库（请安装 pillow+numpy，或 zxing-cpp / opencv-python / pyzbar）"
        ) from exc

    img = Image.open(image_path).convert("L")
    # Downscale huge screenshots (>2000px) only if needed, keeping QR modules crisp
    gray = np.asarray(img, dtype=np.uint8)

    # Try Otsu threshold + a few fixed/percentile thresholds (handles light & dark-mode screenshots!)
    hist, _ = np.histogram(gray, bins=256, range=(0, 256))
    total = gray.size
    sum_total = float(np.dot(np.arange(256), hist))
    sum_b = 0.0
    w_b = 0.0
    max_var = -1.0
    otsu = 128
    for t in range(256):
        w_b += hist[t]
        if w_b == 0:
            continue
        w_f = total - w_b
        if w_f == 0:
            break
        sum_b += t * hist[t]
        m_b = sum_b / w_b
        m_f = (sum_total - sum_b) / w_f
        var_between = w_b * w_f * (m_b - m_f) ** 2
        if var_between > max_var:
            max_var = var_between
            otsu = t

    thresholds = [otsu, 128, 160, 96, 190]
    seen_t: set[int] = set()
    for thresh in thresholds:
        if thresh in seen_t:
            continue
        seen_t.add(thresh)
        bin_img = gray < thresh
        centers = _find_finder_centers(bin_img)
        if len(centers) < 3:
            continue
        # Try combinations of top candidate centers
        limit = min(len(centers), 8)
        for i in range(limit):
            for j in range(i + 1, limit):
                for k in range(j + 1, limit):
                    decoded = _sample_and_decode_from_triplet(
                        gray, bin_img, centers[i], centers[j], centers[k]
                    )
                    if decoded is not None:
                        return decoded

    raise ProtocolError(f"未能从图片中识别到有效二维码: {image_path}")


def decode_qr_image(image_path: str | Path) -> str:
    """Decode QR code text from an image file (PNG/JPEG/WebP).

    Tries accelerated backends (`zxingcpp`, `cv2`, `pyzbar`) first if installed,
    then falls back to the built-in ISO/IEC 18004 pure-Python + Pillow/numpy decoder.
    """
    path = Path(image_path)
    if not path.is_file():
        raise ProtocolError(f"二维码图片文件不存在: {path}")

    # 1. zxingcpp (optional)
    try:
        import zxingcpp  # type: ignore
        from PIL import Image

        results = zxingcpp.read_barcodes(Image.open(path))
        for res in results:
            if res.text:
                return res.text.strip()
    except ImportError:
        pass
    except Exception:
        pass

    # 2. OpenCV (optional)
    try:
        import cv2  # type: ignore

        img = cv2.imread(str(path))
        if img is not None:
            text, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
            if text:
                return text.strip()
    except ImportError:
        pass
    except Exception:
        pass

    # 3. pyzbar (optional)
    try:
        from pyzbar.pyzbar import decode as pyzbar_decode  # type: ignore
        from PIL import Image

        decoded_list = pyzbar_decode(Image.open(path))
        for item in decoded_list:
            if item.data:
                return item.data.decode("utf-8").strip()
    except ImportError:
        pass
    except Exception:
        pass

    # 4. Built-in ISO/IEC 18004 decoder
    return _decode_qr_image_pure_python(path)
