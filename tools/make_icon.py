"""Genera el icono de Net Don't Lie sin dependencias: cuadrado redondeado, siglas NDL y pulso de red.
Uso: python3 tools/make_icon.py src/NetDontLie/ndl.ico [variante] [png_256]
Variantes: verde (siglas y pulso verdes) | bicolor (siglas claras, pulso verde).
En 16 y 24 px las letras no se leerían, así que esos tamaños llevan solo el pulso, más grueso.
"""
import struct, zlib, sys, math

BG_TOP, BG_BOT = (18, 38, 64), (12, 24, 44)
GREEN, LIGHT = (46, 214, 140), (232, 238, 246)


def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def arc(cx, cy, r, a0, a1, n=14):
    return [(cx + r * math.cos(a0 + (a1 - a0) * i / n), cy + r * math.sin(a0 + (a1 - a0) * i / n)) for i in range(n + 1)]


# Siglas NDL dibujadas con trazos (mismo estilo redondeado que el pulso)
T, B = 0.21, 0.49                     # arriba y abajo de las letras
N = [(0.17, B), (0.17, T), (0.34, B), (0.34, T)]
D = [(0.42, B), (0.42, T), (0.47, T)] + arc(0.47, (T + B) / 2, (B - T) / 2, -math.pi / 2, math.pi / 2)[1:] + [(0.42, B)]
L = [(0.66, T), (0.66, B), (0.83, B)]
PULSE_BIG = [(0.13, 0.71), (0.36, 0.71), (0.44, 0.59), (0.54, 0.85), (0.62, 0.71), (0.87, 0.71)]
PULSE_ONLY = [(0.12, 0.58), (0.34, 0.58), (0.43, 0.30), (0.55, 0.80), (0.64, 0.50), (0.88, 0.50)]


def strokes(variant, small):
    if small:
        return [(PULSE_ONLY, 0.075, GREEN)]
    letters = GREEN if variant == "verde" else LIGHT
    return [(N, 0.038, letters), (D, 0.038, letters), (L, 0.038, letters), (PULSE_BIG, 0.04, GREEN)]


def pixel(x, y, shapes):
    r = 0.2  # radio de las esquinas
    cx, cy = min(max(x, r), 1 - r), min(max(y, r), 1 - r)
    if math.hypot(x - cx, y - cy) > r or not (0 <= x <= 1 and 0 <= y <= 1):
        return None
    for pts, w, col in shapes:
        if min(seg_dist(x, y, *pts[i], *pts[i + 1]) for i in range(len(pts) - 1)) < w:
            return col
    return tuple(int(BG_TOP[i] * (1 - y) + BG_BOT[i] * y) for i in range(3))


def render(n, variant, ss=4):
    shapes = strokes(variant, n < 32)
    rows = []
    for j in range(n):
        row = bytearray([0])
        for i in range(n):
            acc = [0, 0, 0, 0]
            for sj in range(ss):
                for si in range(ss):
                    c = pixel((i + (si + .5) / ss) / n, (j + (sj + .5) / ss) / n, shapes)
                    if c:
                        acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; acc[3] += 1
            a = acc[3]
            row += bytes([acc[0] // a, acc[1] // a, acc[2] // a, a * 255 // (ss * ss)]) if a else bytes(4)
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    variant = sys.argv[2] if len(sys.argv) > 2 else "bicolor"
    sizes = [16, 24, 32, 48, 64, 256]
    imgs = [render(s, variant) for s in sizes]
    out = struct.pack("<HHH", 0, 1, len(sizes))
    off = 6 + 16 * len(sizes)
    for s, im in zip(sizes, imgs):
        out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(im), off)
        off += len(im)
    open(sys.argv[1], "wb").write(out + b"".join(imgs))
    if len(sys.argv) > 3:
        open(sys.argv[3], "wb").write(imgs[-1])
