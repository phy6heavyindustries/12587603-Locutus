#!/usr/bin/env python3
"""Create tiny synthetic fixtures for the general flat-firmware / CPU32 gaps.

These contain no target bytes beyond generic instruction encodings and a
synthetic reset vector. Used by inbox/flat-firmware-m68k-cpu32 evidence and
reproducible from this script.

usage: make_synthetic_fixtures.py <out_dir>
"""
import os, sys, struct

out = sys.argv[1] if len(sys.argv) > 1 else "campaign/work/fixtures"
os.makedirs(out, exist_ok=True)
ZERO26 = bytes([0]) * 26

# 1. flat image with a big-endian M68k reset vector: SP=0x00FFCE00, PC=0x00000440
vec = struct.pack(">II", 0x00FFCE00, 0x00000440) + bytes([0]) * 56
open(os.path.join(out, "flat_vector.bin"), "wb").write(vec)

# 2. CPU32 TBLU that the MC68020 spec silently decodes as FPU fmove
#    f8 12 61 40 = tblu.w (a2),d6 ; 4e 75 = rts
open(os.path.join(out, "cpu32_tbl_misdecode.bin"), "wb").write(
    bytes.fromhex("f81261404e75") + ZERO26)

# 3. CPU32 TBLUN form that fails with 'Unable to resolve constructor'
#    f8 10 05 40 = tblun.w (a0),d0 ; 4e 75 = rts
open(os.path.join(out, "cpu32_tbl_error.bin"), "wb").write(
    bytes.fromhex("f81005404e75") + ZERO26)

# 4. two valid NOPs followed by an invalid word -> disassemble aborts whole call
open(os.path.join(out, "range_partial.bin"), "wb").write(
    bytes.fromhex("4e714e71" + "f8100540") + bytes([0]) * 24)

# 5. exact two NOPs (4 bytes) for the range-end 16-byte lookahead failure
open(os.path.join(out, "range_end.bin"), "wb").write(bytes.fromhex("4e714e71"))

# 6. SREC at base 0 for the segmented-image base-0 collision
def srec_rec(t, addr, data):
    a = addr.to_bytes(4, "big")
    payload = a + data
    cnt = len(payload) + 1
    chk = (~(cnt + sum(payload))) & 0xFF
    return f"S3{cnt:02X}{payload.hex().upper()}{chk:02X}\n"

lines = ["S0030000FC\n"]
for off in range(0, len(vec), 16):
    lines.append(srec_rec(3, off, vec[off:off + 16]))
entry = (0x440).to_bytes(4, "big")
chk = (~(5 + sum(entry))) & 0xFF
lines.append(f"S705{entry.hex().upper()}{chk:02X}\n")
open(os.path.join(out, "flat_base0.srec"), "w").write("".join(lines))

print("wrote fixtures in", out)

# 7. tiny ELF32 BE m68k with one STT_FUNC symbol (for symbols vs function_scan)
def make_mini_elf(path):
    import struct
    text = bytes.fromhex("4e754e71")  # rts; nop
    hdr_off = 0x80
    strtab = b"\x00tiny_func\x00"
    while len(strtab) % 4:
        strtab += b"\x00"
    symtab = bytes(16) + struct.pack(">IIIBBH", 1, 0, len(text),
                                     (1 << 4) | 2, 0, 1)
    shstr = b"\x00.text\x00.strtab\x00.symtab\x00.shstrtab\x00"
    str_off = hdr_off + len(text)
    sym_off = str_off + len(strtab)
    while sym_off % 4:
        sym_off += 1
    shstr_off = sym_off + len(symtab)
    shoff = shstr_off + len(shstr)
    while shoff % 4:
        shoff += 1
    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + bytes([0]) * 8
    ehdr = struct.pack(">16sHHIIIIIHHHHHH", ident, 2, 4, 1, 0,
                       52, shoff, 0, 52, 32, 1, 40, 5, 4)
    phdr = struct.pack(">IIIIIIII", 1, hdr_off, 0, 0, len(text), len(text), 5, 0x80)
    def sh(name, typ, flags, off, size, link=0, info=0, align=1, entsize=0):
        return struct.pack(">IIIIIIIIII", name, typ, flags, 0, off, size,
                           link, info, align, entsize)
    sects = b"".join([
        sh(0, 0, 0, 0, 0),
        sh(1, 1, 6, hdr_off, len(text), align=2),
        sh(7, 3, 0, str_off, len(strtab)),
        sh(15, 2, 0, sym_off, len(symtab), link=2, info=1, align=4, entsize=16),
        sh(23, 3, 0, shstr_off, len(shstr)),
    ])
    out = bytearray(hdr_off)
    out[:52] = ehdr
    out[52:84] = phdr
    pad1 = str_off - (hdr_off + len(text))
    pad2 = sym_off - (str_off + len(strtab))
    pad3 = shoff - (shstr_off + len(shstr))
    out += text + bytes([0]) * pad1 + strtab + bytes([0]) * pad2 + symtab + shstr + bytes([0]) * pad3 + sects
    open(path, "wb").write(out)

make_mini_elf(os.path.join(out, "mini_m68k_sym.elf"))
