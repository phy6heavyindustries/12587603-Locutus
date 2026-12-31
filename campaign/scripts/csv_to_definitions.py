#!/usr/bin/env python3
"""Convert data/12587603.csv to a Locutus `locutus.definitions.v1` JSON sidecar.

Campaign-side conversion probe: Locutus has no CSV/XDF importer, but
binary_overview accepts --definitions_path (a JSON descriptor set). This
measures how much calibration metadata the sidecar can carry. CSV gives no
length, so each annotation is 1 byte; units are carried; comments/scaling are
not present in the CSV columns.

usage: csv_to_definitions.py [out.json]
"""
import csv, json, os, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "campaign", "work", "csv-definitions.json")
rows = list(csv.DictReader(open(os.path.join(ROOT, "data", "12587603.csv"),
                                newline="", encoding="utf-8-sig")))
ann = []
for r in rows:
    a = {
        "name": f"{r['MODULE']}_{r['LABEL']}",
        "address": "0x" + r["ADDRESS"].lower(),
        "length": 1,
    }
    if r.get("UNITS"):
        a["unit"] = r["UNITS"]
    ann.append(a)
json.dump({"schema": "locutus.definitions.v1", "annotations": ann}, open(out, "w"))
print("wrote", out, "annotations", len(ann))
