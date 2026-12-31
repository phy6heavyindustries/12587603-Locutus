#!/usr/bin/env python3
"""Convert the flat 1 MiB image to a Motorola S-record file at base address 0.

Campaign-side probe: Locutus binary_overview has a native segmented-image reader
(`image_format`: auto | raw | ihex | srec), so this tests whether an SREC
container gives Locutus a base address / memory map / vector table for the
image. No bytes are changed; addresses are the image file offsets.

usage: make_srec.py <in.bin> <out.srec> [base_address_hex]
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
base = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0
entry_val = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0
img = open(src, "rb").read()

def rec(t, addr, data):
    addr = addr.to_bytes(4, "big")  # S3 = 32-bit address
    payload = addr + data
    count = len(payload) + 1
    chk = (~(count + sum(payload))) & 0xFF
    return f"S3{count:02X}{payload.hex().upper()}{chk:02X}\n"

out = ["S0030000FC\n"]
for off in range(0, len(img), 16):
    out.append(rec(3, base + off, img[off:off + 16]))
# S7 termination with entry point 0 (unknown/not an entry claim)
entry = entry_val.to_bytes(4, "big")
cnt = 5
chk = (~(cnt + sum(entry))) & 0xFF
out.append(f"S7{cnt:02X}{entry.hex().upper()}{chk:02X}\n")
open(dst, "w").write("".join(out))
print("wrote", dst, "records", len(out), "base", hex(base))
