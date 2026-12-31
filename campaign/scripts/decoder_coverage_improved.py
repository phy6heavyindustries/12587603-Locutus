#!/usr/bin/env python3
"""Measure the improved CPU32 SLEIGH decoder (arch=cpu32) against every IDA function boundary.

Reference: MakeFunction(start,end) in the sanitized IDC (1,406 functions) and
the per-function instruction list in the sanitized ASM (serves as the expected
instruction count so the decoder stops at the reference body end instead of
running into the next function or data).

For each function call `locutus call disassemble` (raw offset mode, arch=m68k)
with count = number of ASM instruction lines in that function and
length = body size + 32 bytes of slack. Success means the decoder returned
instructions without failing. Failures are bucketed by message.

Writes campaign/traces/decoder-coverage.json and prints a summary.
"""
import concurrent.futures as cf
import json, os, re, subprocess
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LOC = os.environ.get("LOCUTUS_BIN",
                     "I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe")
BIN_REL = "binaries/12587603-2004-Corvette-M6.bin"
BIN_LEN = os.path.getsize(os.path.join(ROOT, BIN_REL))

idc = open(os.path.join(ROOT, "ida-legacy",
    "12587603-2004-Corvette-M6.sanitized.idc"),
    encoding="utf-8-sig", errors="replace").read()
funcs = [(int(a, 16), int(b, 16)) for a, b in
         re.findall(r'MakeFunction\s*\((0X[0-9A-Fa-f]+),(0X[0-9A-Fa-f]+)\)', idc)]
name_by_addr = {int(a, 16): n for a, n in
                re.findall(r'MakeName\s*\(0X([0-9A-Fa-f]+),\s*"([^"]*)"', idc)}

asm = open(os.path.join(ROOT, "ida-legacy",
    "12587603-2004-Corvette-M6.sanitized.asm"),
    encoding="utf-8-sig", errors="replace").read().splitlines()
label_line = {}
for i, l in enumerate(asm):
    m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*):', l)
    if m and m.group(1) not in label_line:
        label_line[m.group(1)] = i

def asm_stats(start, end):
    label = name_by_addr.get(start) or f"sub_{start:X}"
    i = label_line.get(label)
    if i is None:
        # fall back to a label defined by address text anywhere in the file
        return None, None, None
    n = 0
    ndc = 0
    tbl = 0
    for l in asm[i + 1:]:
        if l.startswith("; End of function"):
            break
        if l.lstrip().startswith(";"):
            continue
        if re.match(r'^\s+dc\.[bwl]', l):
            ndc += 1
            continue
        if re.match(r'^\t\t[!-~]', l):
            n += 1
            if re.match(r'^\s+tbl[us]', l):
                tbl += 1
    return n, ndc, tbl

def run_one(fn):
    start, end = fn
    size = max(end - start, 2)
    n_asm, n_dc, n_tbl = asm_stats(start, end)
    if not n_asm:
        return {"start": start, "end": end, "size": size, "status": "no_asm_count",
                "n_asm": n_asm, "n_dc": n_dc, "n_tbl": n_tbl}
    length = min(size + 32, BIN_LEN - start)
    args = {"path": BIN_REL, "arch": "cpu32", "offset": start,
            "length": length, "base_address": start, "count": n_asm}
    try:
        cp = subprocess.run([LOC, "call", "disassemble", json.dumps(args)],
                            cwd=ROOT, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"start": start, "end": end, "size": size, "status": "timeout",
                "n_asm": n_asm, "n_dc": n_dc, "n_tbl": n_tbl}
    txt = cp.stdout.decode("utf-8", "replace").strip()
    try:
        d = json.loads(txt)
    except Exception:
        return {"start": start, "end": end, "size": size, "status": "bad_json",
                "n_asm": n_asm, "n_dc": n_dc, "n_tbl": n_tbl, "raw": txt[:200]}
    if "error" in d:
        return {"start": start, "end": end, "size": size, "status": "error",
                "n_asm": n_asm, "n_dc": n_dc, "n_tbl": n_tbl,
                "error": d["error"].get("message", "")}
    ins = d.get("instructions", [])
    covered = 0
    for x in ins:
        if x["address"] + x["length"] <= end:
            covered += x["length"]
    dec_tbl = sum(1 for x in ins if x.get("text", "").lower().startswith("tbl"))
    return {"start": start, "end": end, "size": size, "status": "ok",
            "n_asm": n_asm, "n_dc": n_dc, "n_tbl": n_tbl,
            "n_ins": len(ins), "covered_bytes": covered,
            "full": covered >= size,
            "decoded_tbl": dec_tbl,
            "silent_misdecode": bool(n_tbl and dec_tbl == 0),
            "last_addr": ins[-1]["address"] + ins[-1]["length"] if ins else start}

def main():
    res = []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for i, r in enumerate(ex.map(run_one, funcs)):
            res.append(r)
            if (i + 1) % 200 == 0:
                print(f"{i+1}/{len(funcs)}", flush=True)
    json.dump({"functions": len(funcs), "rows": res},
              open(os.path.join(ROOT, "campaign", "traces",
                                "improved-decoder-coverage.json"), "w"))
    ok = [r for r in res if r["status"] == "ok"]
    full = [r for r in ok if r.get("full")]
    err = [r for r in res if r["status"] == "error"]
    other = [r for r in res if r["status"] not in ("ok", "error")]
    print(f"functions={len(funcs)} ok={len(ok)} full_body={len(full)} "
          f"errors={len(err)} other={len(other)}")
    c = Counter()
    for r in err:
        m = r["error"]
        if "Unable to resolve constructor" in m:
            c["sleigh: Unable to resolve constructor"] += 1
        elif "Unable to load" in m:
            c["sleigh: Unable to load bytes"] += 1
        else:
            c[m[:90]] += 1
    for k, v in c.most_common(10):
        print(f"  {v:4d}  {k}")
    # TBL correlation
    for label, f in (("has_tbl", lambda r: r["n_tbl"] > 0),
                     ("no_tbl", lambda r: not r["n_tbl"])):
        sub = [r for r in res if f(r)]
        s_ok = [r for r in sub if r["status"] == "ok"]
        print(f"{label}: n={len(sub)} ok={len(s_ok)} err={len(sub)-len(s_ok)}")
    sm = [r for r in ok if r.get("silent_misdecode")]
    print(f"silent_misdecode (TBL decoded as another instruction): {len(sm)}")
    for r in sm:
        print("  ", hex(r["start"]), r.get("n_tbl"), r.get("n_ins"))

if __name__ == "__main__":
    main()
