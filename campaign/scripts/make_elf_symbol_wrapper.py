#!/usr/bin/env python3
"""Wrap the image in an ELF32 BE m68k with a .symtab built from IDA MakeFunction.

Campaign-side probe for stages 3/4: can Locutus's ELF symtab path bootstrap the
1,406 reference function starts/names for an M68k ELF (while `symbols` refuses
ELF32 m68k)? Names come from the IDA MakeName map, with sub_<HEX> fallback.

usage: make_elf_symbol_wrapper.py <in.bin> <out.elf>
"""
import json, os, re, struct, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
src, dst = sys.argv[1], sys.argv[2]
img = open(src, "rb").read()
HDR_OFF = 0x1000

idc = open(os.path.join(ROOT, "ida-legacy",
                        "12587603-2004-Corvette-M6.sanitized.idc"),
           encoding="utf-8-sig", errors="replace").read()
names = {int(a, 16): n for a, n in
         re.findall(r'MakeName\s*\(0X([0-9A-Fa-f]+),\s*"([^"]*)"', idc)}
funcs = [(int(a, 16), int(b, 16)) for a, b in
         re.findall(r'MakeFunction\s*\((0X[0-9A-Fa-f]+),(0X[0-9A-Fa-f]+)\)', idc)]

# .strtab
strtab = bytearray(b"\x00")
symtab = bytearray(16)  # null symbol
for start, end in sorted(funcs):
    name = names.get(start) or f"sub_{start:X}"
    off = len(strtab)
    strtab += name.encode() + b"\x00"
    info = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
    symtab += struct.pack(">IIIBBH", off, start, max(end - start, 1), info, 0, 1)
while len(strtab) % 4:
    strtab += b"\x00"

SHSTR = b"\x00.text\x00.strtab\x00.symtab\x00.shstrtab\x00"
# shstrtab offsets
n_text, n_str, n_sym, n_shstr = 1, 7, 15, 23

STRTAB_OFF = HDR_OFF + len(img)
SYMTAB_OFF = STRTAB_OFF + len(strtab)
while SYMTAB_OFF % 4:
    SYMTAB_OFF += 1
pad_sym = SYMTAB_OFF - (STRTAB_OFF + len(strtab))
SHSTR_OFF = SYMTAB_OFF + len(symtab)
SHOFF = SHSTR_OFF + len(SHSTR)
while SHOFF % 4:
    SHOFF += 1
pad_sh = SHOFF - (SHSTR_OFF + len(SHSTR))

e_ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
ehdr = struct.pack(
    ">16sHHIIIIIHHHHHH", e_ident, 2, 4, 1, 0x440,
    52, SHOFF, 0, 52, 32, 1, 40, 5, 4)
phdr = struct.pack(">IIIIIIII", 1, HDR_OFF, 0, 0, len(img), len(img), 5, HDR_OFF)

def sh(name, typ, flags, addr, off, size, link=0, info=0, align=1, entsize=0):
    return struct.pack(">IIIIIIIIII", name, typ, flags, addr, off, size,
                       link, info, align, entsize)

sects = b"".join([
    sh(0, 0, 0, 0, 0, 0),
    sh(n_text, 1, 6, 0, HDR_OFF, len(img), align=2),
    sh(n_str, 3, 0, 0, STRTAB_OFF, len(strtab)),
    sh(n_sym, 2, 0, 0, SYMTAB_OFF, len(symtab), link=2, info=1, align=4, entsize=16),
    sh(n_shstr, 3, 0, 0, SHSTR_OFF, len(SHSTR)),
])

out = bytearray(HDR_OFF)
out[:52] = ehdr
out[52:84] = phdr
out += img + strtab + bytes(pad_sym) + symtab + SHSTR + bytes(pad_sh) + sects
open(dst, "wb").write(out)
print("wrote", dst, len(out), "bytes; symbols", len(funcs))
