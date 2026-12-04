"""A small QR code encoder for the agent pairing link: byte mode, error correction level M, versions 1 to 10
(up to 213 bytes). Standard library only, so the web service needs no new dependency.

Follows ISO/IEC 18004: Reed-Solomon over GF(256) with polynomial 0x11D, the eight data masks, and BCH-coded
format and version information. The mask is chosen by the usual penalty score (rules 1, 2 and 4; rule 3 only
affects how pretty the code is, never whether it decodes).
"""

# (data codewords per block, ...), EC codewords per block: level M, versions 1-10.
_BLOCKS = {
    1: ((16,), 10), 2: ((28,), 16), 3: ((44,), 26), 4: ((32, 32), 18), 5: ((43, 43), 24),
    6: ((27, 27, 27, 27), 16), 7: ((31, 31, 31, 31), 18), 8: ((38, 38, 39, 39), 22),
    9: ((36, 36, 36, 37, 37), 22), 10: ((43, 43, 43, 43, 44), 26),
}
_ALIGN = {1: (), 2: (6, 18), 3: (6, 22), 4: (6, 26), 5: (6, 30), 6: (6, 34), 7: (6, 22, 38), 8: (6, 24, 42),
          9: (6, 26, 46), 10: (6, 28, 50)}
_REMAINDER_BITS = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}
_MASKS = (
    lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_ec(data: list[int], degree: int) -> list[int]:
    divisor = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            divisor[j] = _gf_mul(divisor[j], root)
            if j + 1 < degree:
                divisor[j] ^= divisor[j + 1]
        root = _gf_mul(root, 2)
    result = [0] * degree
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _codewords(payload: bytes) -> tuple[int, list[int]]:
    for version in range(1, 11):
        blocks, _ = _BLOCKS[version]
        capacity = sum(blocks)
        count_bits = 8 if version < 10 else 16
        if 4 + count_bits + 8 * len(payload) <= capacity * 8:
            break
    else:
        raise ValueError(f"{len(payload)} bytes do not fit in a version 10-M QR code")
    bits = [0, 1, 0, 0] + [(len(payload) >> i) & 1 for i in reversed(range(count_bits))]
    for byte in payload:
        bits += [(byte >> i) & 1 for i in reversed(range(8))]
    bits += [0] * min(4, capacity * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(data) < capacity:
        data.append(pad)
        pad ^= 0xEC ^ 0x11
    blocks, ec_len = _BLOCKS[version]
    split, pos = [], 0
    for n in blocks:
        split.append(data[pos:pos + n])
        pos += n
    ecs = [_rs_ec(b, ec_len) for b in split]
    out = [b[i] for i in range(max(blocks)) for b in split if i < len(b)]
    out += [e[i] for i in range(ec_len) for e in ecs]
    return version, out


def matrix(text: str) -> list[list[bool]]:
    """Dark modules of the QR code for `text`, as rows of booleans (no quiet zone)."""
    version, words = _codewords(text.encode("utf-8"))
    size = 17 + 4 * version
    grid = [[False] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def put(x: int, y: int, dark: bool) -> None:
        grid[y][x] = dark
        func[y][x] = True

    for i in range(size):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= cx + dx < size and 0 <= cy + dy < size:
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    align = _ALIGN[version]
    for i, ax in enumerate(align):
        for j, ay in enumerate(align):
            if (i, j) in ((0, 0), (0, len(align) - 1), (len(align) - 1, 0)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    put(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)

    def put_format(mask: int) -> None:
        data = (0 << 3) | mask  # level M is 00
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = ((data << 10) | rem) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 == 1  # noqa: E731
        for i in range(6):
            put(8, i, bit(i))
        put(8, 7, bit(6))
        put(8, 8, bit(7))
        put(7, 8, bit(8))
        for i in range(9, 15):
            put(14 - i, 8, bit(i))
        for i in range(8):
            put(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            put(8, size - 15 + i, bit(i))
        put(8, size - 8, True)

    put_format(0)  # reserves the format area before data placement
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = (version << 12) | rem
        for i in range(18):
            dark = (bits >> i) & 1 == 1
            a, b = size - 11 + i % 3, i // 3
            put(a, b, dark)
            put(b, a, dark)

    stream = [(w >> (7 - k)) & 1 == 1 for w in words for k in range(8)] + [False] * _REMAINDER_BITS[version]
    i = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                upward = ((right + 1) & 2) == 0
                y = size - 1 - vert if upward else vert
                if not func[y][x] and i < len(stream):
                    grid[y][x] = stream[i]
                    i += 1
        right -= 2

    best, best_score = None, None
    for m, fn in enumerate(_MASKS):
        cand = [[grid[y][x] ^ (not func[y][x] and fn(x, y)) for x in range(size)] for y in range(size)]
        score = _penalty(cand)
        if best_score is None or score < best_score:
            best, best_score, best_mask = cand, score, m
    grid[:] = best
    put_format(best_mask)
    return grid


def _penalty(g: list[list[bool]]) -> int:
    size = len(g)
    score = 0
    for lines in (g, [list(col) for col in zip(*g)]):
        for line in lines:
            run = 1
            for a, b in zip(line, line[1:]):
                if a == b:
                    run += 1
                else:
                    score += run - 2 if run >= 5 else 0
                    run = 1
            score += run - 2 if run >= 5 else 0
    for y in range(size - 1):
        for x in range(size - 1):
            if g[y][x] == g[y][x + 1] == g[y + 1][x] == g[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, g))
    score += abs(dark * 20 - size * size * 10) // (size * size) * 10
    return score


def svg(text: str, module: int = 4) -> str:
    """The QR code as an SVG with a 4-module quiet zone. Dark modules use currentColor on a white background,
    because a scanner needs dark-on-light whatever the page theme is."""
    g = matrix(text)
    n = len(g) + 8
    path = "".join(f"M{x + 4} {y + 4}h1v1h-1z" for y, row in enumerate(g) for x, dark in enumerate(row) if dark)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" width="{n * module}" '
            f'height="{n * module}" shape-rendering="crispEdges" role="img" aria-label="Pairing QR code">'
            f'<rect width="{n}" height="{n}" fill="#fff"/><path d="{path}" fill="#000"/></svg>')
