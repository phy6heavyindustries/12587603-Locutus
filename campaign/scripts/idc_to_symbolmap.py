#!/usr/bin/env python3
"""Build a decompile --symbol_map JSON from the IDA MakeName label map.

Campaign-side conversion probe for stage 4/7: decompile accepts a workspace
JSON address->name map (`symbol_map`), so this tests whether the 5,326 IDA
label names can be bootstrapped into decompiled output.

usage: idc_to_symbolmap.py [out.json]
"""
import json, os, re, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "campaign", "work", "ida-symbol-map.json")
idc = open(os.path.join(ROOT, "ida-legacy",
                        "12587603-2004-Corvette-M6.sanitized.idc"),
           encoding="utf-8-sig", errors="replace").read()
names = [(int(a, 16), n) for a, n in
         re.findall(r'MakeName\s*\(0X([0-9A-Fa-f]+),\s*"([^"]*)"', idc)]
# object form: {"0xaddr": "name"}
sm = {hex(a): n for a, n in names}
json.dump(sm, open(out, "w"))
print("wrote", out, "entries", len(sm))
