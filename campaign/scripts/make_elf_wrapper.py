#!/usr/bin/env python3
"""Wrap the flat 1 MiB image in a minimal ELF32 big-endian m68k container.

Campaign-side probe, not a Locutus feature: it tests whether the ELF m68k path
(e_machine 4 -> 68000:BE:32:default) gets further than the raw-binary path.
Image bytes sit at vaddr 0 (file offset 0x1000); the ELF header page is
prepended. Minimal section table: .text + .shstrtab (function_scan requires a
section header table on ELF). No symbol table. e_entry = 0x440 (reference
Reset vector PC).

usage: make_elf_wrapper.py <in.bin> <out.elf>
"""
import struct, sys

src, dst = sys.argv[1], sys.argv[2]
img = open(src, "rb").read()
HDR_OFF = 0x1000
SHSTR = b"\x00.text\x00.shstrtab\x00"
SHSTR_OFF = HDR_OFF + len(img)

e_ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
e_shoff = SHSTR_OFF + len(SHSTR)
ehdr = struct.pack(
    ">16sHHIIIIIHHHHHH",
    e_ident,
    2,        # ET_EXEC
    4,        # EM_68K
    1,        # EV_CURRENT
    0x440,    # e_entry
    52,       # e_phoff
    e_shoff,  # e_shoff
    0,        # e_flags
    52,       # e_ehsize
    32,       # e_phentsize
    1,        # e_phnum
    40,       # e_shentsize
    3,        # e_shnum
    2,        # e_shstrndx
)
phdr = struct.pack(">IIIIIIII", 1, HDR_OFF, 0, 0, len(img), len(img), 5, HDR_OFF)

sh_null = b"\x00" * 40
sh_text = struct.pack(">IIIIIIIIII",
                      1,          # sh_name -> ".text"
                      1,          # SHT_PROGBITS
                      6,          # SHF_ALLOC | SHF_EXECINSTR
                      0,          # sh_addr
                      HDR_OFF,    # sh_offset
                      len(img),   # sh_size
                      0, 0, 2, 0)
sh_str = struct.pack(">IIIIIIIIII",
                     7,             # sh_name -> ".shstrtab"
                     3,             # SHT_STRTAB
                     0, 0,
                     SHSTR_OFF, len(SHSTR), 0, 0, 1, 0)

out = bytearray(HDR_OFF)
out[:52] = ehdr
out[52:84] = phdr
out += img + SHSTR + sh_null + sh_text + sh_str
open(dst, "wb").write(out)
print("wrote", dst, len(out), "bytes")
