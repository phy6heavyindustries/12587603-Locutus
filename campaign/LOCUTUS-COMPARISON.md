# Locutus dogfood — results and comparison with standard Ghidra / REA usage

This is the secondary page for the **Locutus** side of the campaign. The reference work
itself lives in the repo root README and under `docs/`, `data/`, `ida-legacy/`, `ghidra/`
and `binaries/`.

## What the campaign measured

The hand-built Ghidra/IDA campaign is the ground truth: **4,796 calibration labels,
1,406 functions, 13 memory segments, 488 XDF tables / 793 constants / 57 flags**. Locutus
was run against the same 1 MiB raw image in place of Ghidra, using the campaign's dedicated
detached worktree of Locutus `62e9bb8c`.

| | Reference Ghidra/IDA answer key | Locutus baseline (`62e9bb8c`) | Locutus + CPU32 / raw-decompile worktree |
|---|---|---|---|
| Raw flat image intake | manual Ghidra loader + base 0 + processor selection | `file_identify: data`; `binary_overview: unknown`; arch/entry refused | raw `decompile` accepts `arch=cpu32`, optional `base_address` |
| Function inventory | 1,406 curated `MakeFunction` starts | 0 on raw (PE/ELF-gated tools); embedded m68k decoder: 1,177/1,406 OK | **1,406/1,406 decode OK, 0 errors, 0 silent misdecodes** (`disassemble`, CPU32) |
| CPU32 `TBL*` instructions | present in the 64-bit reference listing | 234 functions affected: 229 abort, 5 silently decode `tblu` as FPU `fmove` | `tblu.w (A2),D6`, `tblun.w (A0),D0`; all 234 TBL functions decode and decompile |
| Decompilation | Ghidra C pseudocode, 1,406 functions | raw: refused; via an ELF wrapper: 1,111 clean, 234 TBL functions fail | **1,399/1,406 clean** raw CPU32, with 3 truncated + 4 engine errors named (inventory + symbol map seeded) |
| Labels / symbols | 5,326 IDA labels (4,769 CSV entries mapped) | 0 automatic; manual `annotate` probe only | ELF symtab → `function_scan` 1,406 named starts; `symbol_map` → 6,700 names applied in pseudocode |
| Evidence / limits | project state, screenshots, narrative | JSON claims with coverage denominators and named refusals | same, plus deterministic repro scripts and traces for every stage |
| Calibration file | 4,796 CSV entries + 488 XDF tables | no CSV/XDF parser; JSON `definitions` sidecar accepts annotation-only metadata | 4,796 CSV annotations carried through sidecar; XDF XML still unparsed |
| Strings | manual `strings` | **5,014/5,014 ASCII runs ≥ 4, exact set match** (23,355 chars) | unchanged full parity; honest truncation on limit |

**The before/after is the point.** On the stock build Locutus was honest but blocked at the
first PE-only checkpoint; the embedded M68k decoder also inherited the stock flag-blind
68040 default and silently mis-decoded CPU32 `TBLU` as an FPU `fmove`. The worktree
changes are general, not target-specific:

- **ELF `e_flags` CPU32 selection** — `EF_M68K_CPU32` (`0x00810000`) in an EM_68K header
  resolves `68000:BE:32:CPU32`; other flags keep the upstream 68040 default, little-endian
  m68k refuses by name. Unit test: `inproc::tests::m68k_cpu32_eflags_resolves_cpu32`.
- **Raw CPU32 disassembly** — `disassemble` raw arch tokens `cpu32` / `m68k-cpu32` /
  `mc68332` select `68000:BE:32:CPU32` (existing `m68k` stays MC68020). Unit test:
  `disassemble::tests::raw_m68k_cpu32_arch_selects_cpu32_spec`.
- **Flat-image decompile adapter** — `decompile` wraps a flat raw MC68k CPU32 image in a
  minimal ELF32 BE container with `EF_M68K_CPU32`, enters at the vector PC at offset 4
  when in range, and returns `raw_image` + an adapter limitation row. No target names or
  constants in Locutus: the rule is arch + base address + honest limits.

Exact before/after traces and commands are in [REPORT.md](REPORT.md) and
[scripts/](scripts/). The proposed Locutus diff is staged for the main Locutus lane in the
Locutus checkout under `inbox/flat-firmware-m68k-cpu32/evidence/proposed-cpu32-raw-decompile.patch`
with remaining blockers in `inbox/flat-firmware-m68k-cpu32/STATUS.md` (raw loader not yet
wired to all tools, no raw MC68k function discovery, xref/ELF32 symbol surfaces, 7 residual
decompiler failures, segmented/raw helper arch gaps, disassembly partial-range semantics).

### Why this matters next to standard REA / Ghidra use

- **Truthful failure beats a plausible listing.** A missing engine, a refused file and a
  clean scan are separate outcomes; the baseline campaign found 13 defects instead of
  quietly returning `0`. Stock tools often cannot say what they did not run.
- **The processor variant is an argument, not a hidden opinion.** Locutus now reads the
  ELF `e_flags` CPU32 bit and exposes CPU32 on raw input, so a table lookup is a table
  lookup — never a mis-decoded FPU instruction.
- **Everything is repeatable offline.** Rust, vendored crates, no network, no JVM; every
  stage has a script, a JSON trace and a coverage denominator. Re-run the campaign on any
  build and diff the numbers.
- **The evidence layer is the product.** Ghidra gives you deep engines and a project;
  Locutus gives you claims with source, limits and sealed accepts on top of those engines.
  The campaign is the dogfood proof, not a demo slide.
- **Human knowledge still wins where it exists.** The Ghidra/IDA labels, XDF definitions
  and subsystem docs remain the answer key. Locutus can ingest them through JSON sidecars
  (`definitions_path`, `symbol_map`, inventory) without pretending it discovered them
  from bytes alone.

## Campaign artifacts

| Artifact | What it shows |
|---|---|
| [REPORT.md](REPORT.md) | stage-by-stage results, divergences, post-improvement dogfood |
| [defects.md](defects.md) | 13 numbered defects with minimal repro, observed vs expected, severity |
| [scorecard.json](scorecard.json) | machine-readable per-stage counts + improved-build block |
| [reference-stats.json](reference-stats.json) | answer-key counts extracted from the read-only reference |
| [scripts/](scripts/) | `run_all.sh` and every probe: decoder coverage, ELF/SREC wrappers, decompile coverage, definitions/CSV converters |
| [traces/](traces/) | raw Locutus JSON outputs for every stage and both builds |

## Quick start — dogfood Locutus yourself

Baseline campaign build (detached worktree of Locutus `62e9bb8c`):

```bash
cargo build --offline -p locutus-cli
./target/debug/locutus.exe tools --count          # 161 tools
```

Reproduce every stage from the campaign repo root:

```bash
LOCUTUS=../locutus-wt-campaign/target/debug/locutus.exe \
  bash campaign/scripts/run_all.sh
```

Reproduce the improved-build dogfood (with the staged patch applied to the worktree):

```bash
python campaign/scripts/decoder_coverage_improved.py   # 1,406/1,406 CPU32 decode OK
python campaign/scripts/decompile_improved.py          # 1,399 clean / 3 truncated / 4 engine errors
```

The reference answer-key quick start (the original Ghidra route) is on the repo root
README.