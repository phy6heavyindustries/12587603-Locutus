#!/usr/bin/env python3
"""Decompile every IDA function start through the m68k ELF wrapper.

The raw image cannot be decompiled (no flat loader), so this campaign probe
wraps it in a minimal ELF32 BE m68k container (make_elf_wrapper.py) and calls
`locutus call decompile` with skip_inventory=true in batches. It measures the
decompiler's m68k/CPU32 behaviour, not a Locutus raw-image feature.

Reads campaign/traces/decoder-coverage.json (from decoder_coverage.py) for the
function starts and their TBL classification.

Writes campaign/traces/decompile-coverage.json and prints a summary.
"""
import json, os, subprocess, sys
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LOC = os.environ.get("LOCUTUS_BIN",
                     "I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe")
ELF = "campaign/work/wrapped-m68k.elf"
BATCH = int(os.environ.get("BATCH", "48"))

rows = json.load(open(os.path.join(ROOT, "campaign", "traces",
                                   "decoder-coverage.json")))["rows"]
# refresh TBL flag: decoder script sets n_tbl with tbl[us]
work = [(r["start"], r["n_tbl"]) for r in rows]
out = []
for i in range(0, len(work), BATCH):
    batch = work[i:i + BATCH]
    sel = [hex(s) for s, _ in batch]
    args = {"path": ELF, "selectors": sel, "skip_inventory": True,
            "max_wall_seconds": 300}
    cp = subprocess.run([LOC, "call", "decompile", json.dumps(args)],
                        cwd=ROOT, capture_output=True, timeout=600)
    try:
        d = json.loads(cp.stdout)
    except Exception:
        print("bad json batch", i, cp.stdout[:200], cp.stderr[:200])
        continue
    if "error" in d:
        print("error batch", i, d["error"].get("message", "")[:200])
        continue
    by_sel = {it.get("selector"): it for it in d.get("items", [])}
    for s, tbl in batch:
        it = by_sel.get(hex(s), {})
        pc = it.get("pseudocode") or ""
        out.append({
            "start": s, "n_tbl": tbl,
            "status": it.get("status"),
            "error_code": it.get("error_code"),
            "error_message": it.get("error_message"),
            "signature": it.get("signature"),
            "pseudocode_len": len(pc),
            "halt_baddata": pc.count("halt_baddata"),
            "bad_instruction_warning": pc.count("bad instruction"),
            "has_warning_header": "WARNING" in pc,
        })
    if (i // BATCH) % 5 == 0:
        print(f"{min(i+BATCH, len(work))}/{len(work)}", flush=True)

json.dump({"functions": len(work), "rows": out},
          open(os.path.join(ROOT, "campaign", "traces",
                            "decompile-coverage.json"), "w"))

def outcome(r):
    if r.get("error_code") == "ENGINE_ERROR":
        return "engine_error"
    if not r.get("pseudocode_len"):
        return "empty"
    if r.get("halt_baddata", 0) > 0:
        return "truncated_bad_instruction"
    return "clean"

def stat(sub, name):
    found = [r for r in sub if r["status"] == "found"]
    from collections import Counter as C
    c = C(outcome(r) for r in sub)
    print(f"{name}: n={len(sub)} found={len(found)} clean={c['clean']} "
          f"truncated_bad_instruction={c['truncated_bad_instruction']} "
          f"engine_error={c['engine_error']} empty={c['empty']}")

stat(out, "all")
stat([r for r in out if r["n_tbl"] > 0], "has_tbl")
stat([r for r in out if not r["n_tbl"]], "no_tbl")
print(Counter(r["status"] for r in out))
