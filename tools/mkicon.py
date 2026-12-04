#!/usr/bin/env python3
# Generate src/wg.ico — XP-era shield with a tunnel ring.
# 32x32 and 16x16, 32bpp BGRA DIB (XP-compatible ICO).

import math, struct

W, H = 32, 32

def px(ix, iy):
    # returns (b,g,r,a)
    cx, cy = 15.5, 16.5
    dx, dy = ix - cx, iy - cy
    d = math.sqrt(dx*dx + dy*dy)
    # shield outline: rounded top, pointed bottom
    in_shield = (iy >= 4 and iy <= 27
                 and abs(dx) <= (13.0 if iy < 18 else 13.0 - (iy - 18) * 1.1))
    if not in_shield:
        return (0, 0, 0, 0)
    # shield edge (1px darker rim)
    edge = abs(dx) > (12.0 if iy < 18 else 12.0 - (iy - 18) * 1.1) or iy == 4
    if edge:
        return (0x1c, 0x2d, 0x4f, 255)          # dark navy rim
    # tunnel ring
    if 7.2 <= d <= 9.6:
        return (0xff, 0xff, 0xff, 255)         # silver ring (wire)
    if 5.6 <= d < 7.2:
        return (0x8a, 0xd2, 0x54, 255)         # green halo
    if d < 5.6:
        # tunnel core: deep green gradient, lighter toward top
        t = max(0.0, min(1.0, (iy - 11) / 10))
        g = int(0x52 + (0xa8 - 0x52) * t)
        return (0x10, g, 0x28, 255)
    # shield body: XP blue vertical gradient
    t = (iy - 4) / 23.0
    r = int(0x3a + (0x1c - 0x3a) * t)
    g = int(0x6e + (0x3f - 0x6e) * t)
    b = int(0xa5 + (0x7c - 0xa5) * t)
    # gloss streak upper-left
    if iy < 12 and dx < -2 and abs(dx + 4 - (iy - 5) * 0.4) < 1.2:
        r, g, b = min(255, r + 60), min(255, g + 60), min(255, b + 45)
    return (b, g, r, 255)

def dib(w, h, scale):
    rows = []
    for iy in range(h):
        src_y = int(iy / scale)
        row = bytearray()
        for ix in range(w):
            b, g, r, a = px(int(ix / scale), src_y)
            row += bytes((b, g, r, a))
        rows.append(bytes(row))
    # DIB is bottom-up
    rows.reverse()
    pix = b"".join(rows)
    hdr = struct.pack("<IIIHHIIIIII", 40, w, h * 2, 1, 32, 0,
                      len(pix), 0, 0, 0, 0)
    and_mask = b"\x00" * (((w + 31) // 32) * 4 * h)
    return hdr + pix + and_mask

def icon_dir_entry(w, h, data):
    return struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(data), 0)

d32 = dib(32, 32, 1)
d16 = dib(16, 16, 2)
e1 = icon_dir_entry(32, 32, d32)
e2 = icon_dir_entry(16, 16, d16)
off = 6 + 16 * 2
e1 = e1[:12] + struct.pack("<I", off)
e2 = e2[:12] + struct.pack("<I", off + len(d32))
ico = struct.pack("<HHH", 0, 1, 2) + e1 + e2 + d32 + d16
open("src/wg.ico", "wb").write(ico)

# also emit a PNG-ish preview as PPM for eyeballing
with open("/tmp/icon.ppm", "wb") as f:
    f.write(b"P6\n32 32\n255\n")
    for iy in range(32):
        for ix in range(32):
            b, g, r, a = px(ix, iy)
            f.write(bytes((r, g, b)))
print("wrote src/wg.ico")
