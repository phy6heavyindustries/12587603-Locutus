#!/usr/bin/env python3
"""Extract the answer-key statistics from the read-only reference artifacts.

Outputs campaign/reference-stats.json and prints a summary. Pure stdlib.
Sources (all read-only):
  data/12587603.csv
  data/12587603.xdf
  data/12587603.csv.xdf
  ida-legacy/12587603-2004-Corvette-M6.sanitized.idc
  ida-legacy/12587603-2004-Corvette-M6.sanitized.asm
  ida-legacy/Segments.idc
  binaries/12587603-2004-Corvette-M6.bin
"""
import csv, hashlib, json, os, re, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
def p(*a): return os.path.join(ROOT, *a)

out = {}

# --- CSV calibration catalog -------------------------------------------------
rows = list(csv.DictReader(open(p("data/12587603.csv"), newline="", encoding="utf-8-sig")))
csv_addr = {}
for r in rows:
    csv_addr[int(r["ADDRESS"], 16)] = r
out["csv"] = {
    "entries": len(rows),
    "unique_addresses": len(csv_addr),
    "address_min": hex(min(csv_addr)),
    "address_max": hex(max(csv_addr)),
    "modules": len({r["MODULE"] for r in rows}),
}

# --- XDF definitions ---------------------------------------------------------
for fn, key in (("data/12587603.xdf", "xdf"),
                ("data/12587603.csv.xdf", "xdf_csv")):
    s = open(p(fn), encoding="utf-8", errors="replace").read()
    out[key] = {t: s.count("<" + t) for t in
                ("XDFTABLE", "XDFCONSTANT", "XDFFLAG", "XDFAXIS", "XDFFUNCTION", "XDFDTC")}
    if key == "xdf":
        addr_counts = {}
        for tag in ("XDFTABLE", "XDFCONSTANT", "XDFFLAG"):
            blocks = re.findall(rf"<{tag}\b.*?</{tag}>", s, re.S)
            addr_counts[tag] = {
                "blocks": len(blocks),
                "with_mmedaddress": sum(1 for b in blocks if "mmedaddress=" in b),
                "with_units": sum(1 for b in blocks if "<units>" in b),
                "with_non_x_math": sum(1 for b in blocks if re.search(r'<MATH[^>]*equation="(?!X")', b)),
            }
        out[key]["mmedaddress_blocks"] = addr_counts
        eqs = re.findall(r'equation="([^"]*)"', s)
        out[key]["equations_unique"] = len(set(eqs))
        out[key]["equations_total"] = len(eqs)

# --- IDA label map (MakeName) ------------------------------------------------
idc = open(p("ida-legacy/12587603-2004-Corvette-M6.sanitized.idc"),
           encoding="utf-8-sig", errors="replace").read()
names = [(int(a, 16), n) for a, n in
         re.findall(r'MakeName\s*\(0X([0-9A-Fa-f]+),\s*"([^"]*)"', idc)]
name_by_addr = dict(names)

# --- IDA function definitions (MakeFunction start,end) -----------------------
funcs = [(int(a, 16), int(b, 16)) for a, b in
         re.findall(r'MakeFunction\s*\((0X[0-9A-Fa-f]+),(0X[0-9A-Fa-f]+)\)', idc)]
func_by_start = {a: b for a, b in funcs}

# --- asm sub_ labels ---------------------------------------------------------
asm_path = p("ida-legacy/12587603-2004-Corvette-M6.sanitized.asm")
subs = set()
loc = 0
code_xref_lines = 0
data_xref_lines = 0
fn_label = {name_by_addr.get(a, f"sub_{a:X}"): a for a in func_by_start}
fn_with_tbl = set()
cur_fn = None
cur_tbl = False
with open(asm_path, encoding="utf-8-sig", errors="replace") as f:
    for line in f:
        m = re.match(r'^sub_[0-9A-Fa-f]+:', line)
        if m:
            subs.add(int(line[4:line.index(":")], 16))
        lm = re.match(r'^([A-Za-z_][A-Za-z0-9_]*):', line)
        if lm and lm.group(1) in fn_label:
            cur_fn = fn_label[lm.group(1)]
            cur_tbl = False
        if cur_fn is not None and re.match(r'^\s+tbl[us]', line):
            cur_tbl = True
        if cur_fn is not None and line.startswith("; End of function"):
            if cur_tbl:
                fn_with_tbl.add(cur_fn)
            cur_fn = None
        code_xref_lines += line.count("CODE XREF")
        data_xref_lines += line.count("DATA XREF")

# --- cross-match idc labels vs CSV ------------------------------------------
csv_addrs = set(csv_addr)
label_addrs = set(name_by_addr)
csv_named_in_idc = len(csv_addrs & label_addrs)
mod_prefix_match = 0
for a in csv_addrs & label_addrs:
    r = csv_addr[a]
    if name_by_addr[a] == r["MODULE"] + "_" + r["LABEL"]:
        mod_prefix_match += 1

# --- segments ----------------------------------------------------------------
seg_src = open(p("ida-legacy/Segments.idc"), encoding="utf-8-sig", errors="replace").read()
segs = []
slines = seg_src.splitlines()
for i, line in enumerate(slines):
    m = re.match(r'\s*SegCreate\((0X[0-9A-Fa-f]+|0),([0-9A-Fa-fXx]+)', line)
    if m:
        r = re.search(r'SegRename\([^,]+,\s*"([^"]*)"\)', slines[i + 1] if i + 1 < len(slines) else "")
        segs.append((int(m.group(1), 16), int(m.group(2), 16), r.group(1) if r else ""))
out["ida"] = {
    "labels_total": len(names),
    "labels_unique_addr": len(label_addrs),
    "functions_makefunction": len(funcs),
    "functions_unique_start": len(func_by_start),
    "sub_labels_asm": len(subs),
    "sub_labels_without_makefunction": len(subs - set(func_by_start)),
    "makefunction_without_sub_label": len(set(func_by_start) - subs),
    "csv_addresses_with_ida_label": csv_named_in_idc,
    "csv_addresses_missing_ida_label": len(csv_addrs - label_addrs),
    "ida_labels_not_in_csv": len(label_addrs - csv_addrs),
    "csv_label_equals_module_prefix": mod_prefix_match,
    "asm_code_xref_lines": code_xref_lines,
    "asm_data_xref_lines": data_xref_lines,
    "segments": segs,
    "bin_sha256": hashlib.sha256(open(p("binaries/12587603-2004-Corvette-M6.bin"), "rb").read()).hexdigest(),
    "vector_table_first8_hex": open(p("binaries/12587603-2004-Corvette-M6.bin"), "rb").read(8).hex(),
}
_b = open(p("binaries/12587603-2004-Corvette-M6.bin"), "rb").read()
out["strings"] = {
    "ascii_runs_min4": len(re.findall(rb"[ -~]{4,}", _b)),
    "ascii_chars_min4": sum(len(m.group()) for m in re.finditer(rb"[ -~]{4,}", _b)),
}
_asm = open(asm_path, encoding="utf-8-sig", errors="replace").read()
out["cpu32"] = {
    "tbl_instruction_lines": len(re.findall(r"^\s+tbl[us]", _asm, re.M)),
    "functions_with_tbl": len(fn_with_tbl),
}

json.dump(out, open(p("campaign/reference-stats.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
