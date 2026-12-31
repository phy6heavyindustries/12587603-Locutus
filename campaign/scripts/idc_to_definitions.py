#!/usr/bin/env python3
"""Convert the IDA MakeName label map to a Locutus definitions JSON sidecar.

Campaign-side conversion probe for stage 4: can the 5,326 IDA label names be
bootstrapped into Locutus as annotations via binary_overview --definitions_path?
CSV covers 4,796 addresses; this converter uses every MakeName(address,name) in
the sanitized IDC (5,326), length 1 each (IDC does not carry lengths here).

usage: idc_to_definitions.py [out.json]
"""
import json, os, re, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "campaign", "work", "ida-definitions.json")
idc = open(os.path.join(ROOT, "ida-legacy",
                        "12587603-2004-Corvette-M6.sanitized.idc"),
           encoding="utf-8-sig", errors="replace").read()
names = [(int(a, 16), n) for a, n in
         re.findall(r'MakeName\s*\(0X([0-9A-Fa-f]+),\s*"([^"]*)"', idc)]
ann = [{"name": n, "address": hex(a), "length": 1} for a, n in names]
json.dump({"schema": "locutus.definitions.v1", "annotations": ann}, open(out, "w"))
print("wrote", out, "annotations", len(ann))
