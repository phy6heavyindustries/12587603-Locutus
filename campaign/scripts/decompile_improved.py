#!/usr/bin/env python3
"""Decompile every IDA function start on the improved Locutus build.

Raw flat-image CPU32 adapter (arch=cpu32) + inventory_path + 6,700-entry
symbol_map. Batches run in parallel; rows append to JSONL so a rerun resumes.
Writes campaign/traces/improved-decompile-coverage.json on completion.
"""
import concurrent.futures as cf
import json, os, subprocess, threading
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LOC = os.environ.get("LOCUTUS_BIN",
                     "I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe")
BIN = "binaries/12587603-2004-Corvette-M6.bin"
INV = "campaign/traces/wrap-symtab-function_scan.json"
SYMS = "campaign/work/ida-symbol-map-full.json"
BATCH = int(os.environ.get("BATCH", "64"))
WORKERS = int(os.environ.get("WORKERS", "4"))
ROWS = os.path.join(ROOT, "campaign/traces/improved-decompile-rows.jsonl")
OUT = os.path.join(ROOT, "campaign/traces/improved-decompile-coverage.json")

starts = [r["start"] for r in
          json.load(open(os.path.join(ROOT, "campaign/traces/decoder-coverage.json")))["rows"]]
done = {}
if os.path.exists(ROWS):
    for line in open(ROWS):
        try:
            r = json.loads(line)
            done[r["start"]] = r
        except Exception:
            pass
todo = [s for s in starts if s not in done]
batches = [todo[i:i + BATCH] for i in range(0, len(todo), BATCH)]
lock = threading.Lock()

def run_batch(sel_starts):
    sel = [hex(s) for s in sel_starts]
    args = {"path": BIN, "selectors": sel, "inventory_path": INV,
            "symbol_map": SYMS, "arch": "cpu32", "max_wall_seconds": 300}
    cp = subprocess.run([LOC, "call", "decompile", json.dumps(args)],
                        cwd=ROOT, capture_output=True, timeout=900)
    try:
        d = json.loads(cp.stdout)
    except Exception:
        return [{"start": s, "status": "bad_json", "error_message": cp.stdout[:200].decode("utf-8", "replace")} for s in sel_starts]
    if "error" in d:
        return [{"start": s, "status": "batch_error", "error_message": d["error"].get("message", "")[:200]} for s in sel_starts]
    by_sel = {it.get("selector"): it for it in d.get("items", [])}
    rows = []
    for s in sel_starts:
        it = by_sel.get(hex(s), {})
        pc = it.get("pseudocode") or ""
        rows.append({
            "start": s, "status": it.get("status"),
            "error_code": it.get("error_code"),
            "error_message": it.get("error_message"),
            "pseudocode_len": len(pc),
            "halt_baddata": pc.count("halt_baddata"),
            "bad_instruction_warning": pc.count("bad instruction"),
        })
    return rows

with cf.ThreadPoolExecutor(max_workers=WORKERS) as ex:
    futures = [ex.submit(run_batch, b) for b in batches]
    for k, fut in enumerate(cf.as_completed(futures)):
        rows = fut.result()
        with lock:
            with open(ROWS, "a") as f:
                for r in rows:
                    f.write(json.dumps(r) + "\n")
                    done[r["start"]] = r
            print(f"{len(done)}/{len(starts)}", flush=True)

out = [done[s] for s in starts if s in done]

def outcome(r):
    if r.get("error_code") == "ENGINE_ERROR":
        return "engine_error"
    if not r.get("pseudocode_len"):
        return "empty"
    if r.get("halt_baddata", 0) > 0:
        return "truncated_bad_instruction"
    return "clean"

json.dump({"functions": len(starts), "rows": out, "engine": "raw m68k-cpu32",
           "command": {"path": BIN, "inventory_path": INV, "symbol_map": SYMS,
                       "arch": "cpu32"}},
          open(OUT, "w"))
print("all:", len(out), dict(Counter(outcome(r) for r in out)))
