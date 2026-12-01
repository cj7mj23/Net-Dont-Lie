"""Genera src/NetDontLie/ndl.ico (16..256 px) sin dependencias: cuadrado redondeado y pulso."""
import struct, zlib, sys, math

def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))

PULSE = [(0.12, 0.58), (0.34, 0.58), (0.43, 0.30), (0.55, 0.80), (0.64, 0.50), (0.88, 0.50)]
BG_TOP, BG_BOT, LINE = (18, 38, 64), (12, 24, 44), (46, 214, 140)

def pixel(x, y):
    r = 0.2  # radio de las esquinas
    cx, cy = min(max(x, r), 1 - r), min(max(y, r), 1 - r)
    if math.hypot(x - cx, y - cy) > r or not (0 <= x <= 1 and 0 <= y <= 1):
        return None
    d = min(seg_dist(x, y, *PULSE[i], *PULSE[i + 1]) for i in range(len(PULSE) - 1))
    if d < 0.055:
        return LINE
    k = y
    return tuple(int(BG_TOP[i] * (1 - k) + BG_BOT[i] * k) for i in range(3))

def render(n, ss=4):
    rows = []
    for j in range(n):
        row = bytearray([0])
        for i in range(n):
            acc = [0, 0, 0, 0]
            for sj in range(ss):
                for si in range(ss):
                    c = pixel((i + (si + .5) / ss) / n, (j + (sj + .5) / ss) / n)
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

sizes = [16, 24, 32, 48, 64, 256]
imgs = [render(s) for s in sizes]
out = struct.pack("<HHH", 0, 1, len(sizes))
off = 6 + 16 * len(sizes)
for s, im in zip(sizes, imgs):
    out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(im), off)
    off += len(im)
open(sys.argv[1], "wb").write(out + b"".join(imgs))
