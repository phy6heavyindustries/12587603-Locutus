# 12587603-Locutus

<img src="campaign/assets/hero-ecu-archangel.png" alt="An archangel drives a luminous sword into a car ECU on a cracked stone altar, in the dark engraved style of Locutus" width="100%">

*Locutus does not guess. It descends on the black box with a blade of evidence — and leaves a proof you can re-check.*

**Locutus dogfood campaign on GM P59 PCM, OS 12587603** — 1 MiB flash image, MC68332 / CPU32
(M68k, 68000 mode, big-endian). This repo keeps the completed Ghidra/IDA campaign as the
read-only **answer key**, and records how far **Locutus** (PHY6's own RE workbench) gets on
the same target: what it proves, where it diverges, what refuses by name, and what changed
after two general Locutus improvements.

Campaign brief: [CAMPAIGN-LOCUTUS.md](CAMPAIGN-LOCUTUS.md) ·
Full report: [campaign/REPORT.md](campaign/REPORT.md) ·
Defects: [campaign/defects.md](campaign/defects.md) ·
Scorecard: [campaign/scorecard.json](campaign/scorecard.json)

---

## What Locutus adds over a stock Ghidra/REA workflow

The hand-built Ghidra/IDA campaign is still the ground truth: **4,796 calibration labels,
1,406 functions, 13 memory segments, 488 XDF tables / 793 constants / 57 flags**. It took
years of community work, a Ghidra project setup, and an imported 4,796-label CSV to get
there. Locutus attacks the same image from the raw bytes with an evidence-first contract
and shows exactly where automation stands today:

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

Exact before/after traces and commands are in
[campaign/REPORT.md](campaign/REPORT.md) and
[campaign/scripts/](campaign/scripts/). The proposed Locutus diff is staged for the main
Locutus lane at
`I:/phy6-code/locutus/inbox/flat-firmware-m68k-cpu32/evidence/proposed-cpu32-raw-decompile.patch`
with remaining blockers in `STATUS.md` (raw loader not yet wired to all tools, no raw
MC68k function discovery, xref/ELF32 symbol surfaces, 7 residual decompiler failures,
segmented/raw helper arch gaps, disassembly partial-range semantics).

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

---

## Campaign artifacts

| Artifact | What it shows |
|---|---|
| [campaign/REPORT.md](campaign/REPORT.md) | stage-by-stage results, divergences, post-improvement dogfood |
| [campaign/defects.md](campaign/defects.md) | 13 numbered defects with minimal repro, observed vs expected, severity |
| [campaign/scorecard.json](campaign/scorecard.json) | machine-readable per-stage counts + improved-build block |
| [campaign/reference-stats.json](campaign/reference-stats.json) | answer-key counts extracted from the read-only reference |
| [campaign/scripts/](campaign/scripts/) | `run_all.sh` and every probe: decoder coverage, ELF/SREC wrappers, decompile coverage, definitions/CSV converters |
| [campaign/traces/](campaign/traces/) | raw Locutus JSON outputs for every stage and both builds |
| [campaign/assets/hero-ecu-archangel.png](campaign/assets/hero-ecu-archangel.png) | campaign hero: the ECU taking the archangel's sword, in the Locutus visual idiom |

Hero image generated for this campaign in the dark engraved Locutus visual language
(charcoal paper, stone green-gray, violet wings, mint blade-light, circuit altars); it is
not part of the reference trunk.

---

## Quick start — dogfood Locutus yourself

Baseline campaign build (detached worktree of Locutus `62e9bb8c`):

```bash
cd I:/phy6-code/locutus-wt-campaign
cargo build --offline -p locutus-cli
./target/debug/locutus.exe tools --count          # 161 tools
```

Reproduce every stage from this repo:

```bash
cd F:/phy6-code/ecu/12587603-Locutus
LOCUTUS=I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe \
  bash campaign/scripts/run_all.sh
```

Reproduce the improved-build dogfood (with the staged patch applied to the worktree):

```bash
python campaign/scripts/decoder_coverage_improved.py   # 1,406/1,406 CPU32 decode OK
python campaign/scripts/decompile_improved.py          # 1,399 clean / 3 truncated / 4 engine errors
```

Reference answer-key quick start (the original Ghidra route, retained):

```bash
analyzeHeadless <project_dir> P59_12587603 \
  -import binaries/12587603-2004-Corvette-M6.bin \
  -processor "68000:BE:32:default" \
  -loader BinaryLoader -loader-baseAddr 0x0 \
  -postScript Import12587603.java
```

---

## Reference answer key (read-only ground truth)

The original campaign artifacts stay untouched under `docs/`, `data/`, `ida-legacy/`,
`ghidra/` and `binaries/`:

- **4,796 labeled calibration entries** — `data/12587603.csv`
- **488 XDF tables / 793 constants / 57 flags** — `data/12587603.xdf`
- **938,208-line disassembly + IDA naming script** — `ida-legacy/`
- **50 subsystem docs** — `docs/` (see [docs/README.md](docs/README.md))
- **Ghidra importer** — `ghidra/Import12587603.java`

### Segment map

| Segment | Range | Size | Purpose |
|---|---|---|---|
| Boot | 0x000000–0x003FFF | 16 KB | Reset vectors (SP `0x00FFCE00`, PC `0x000440`) |
| Param1 | 0x004000–0x005FFF | 8 KB | FREE |
| Param2 | 0x006000–0x007FFF | 8 KB | Partially used |
| Calibration | 0x008000–0x01FFFF | 96 KB | 4,796 entries |
| OS1–OS4 | 0x020000–0x08FFFF | 448 KB | OS code |
| OS5–OS7 | 0x0A0000–0x0EFFFF | 192 KB | FREE — custom code |

### Key addresses

| Label | Address | Purpose |
|---|---|---|
| `K_MAIN_VOLUMETRIC_EFFICIENCY` | 0x00008442 | Main VE table |
| `KA_MAIN_OT_HIGH_OCTANE` | 0x00010890 | High-octane spark |
| `KV_ENGINE_SPEED_LIMIT` | 0x00009A82 | RPM limiter |
| `KE_PN_ENGINE_OVERSPEED_HIGH` | 0x0000BAE2 | Fuel-cut limit (6200 RPM) |

### Binary provenance

`binaries/12587603-2004-Corvette-M6.bin` is the original stock image from the LegacyNsfw
fork history (initial commit `1b0c7ea`, 2020-04-18; relocated to `binaries/` in
`ba19853`). It is tracked as part of the reference answer key and is already public in
the upstream fork; `binaries/*.bin` ignores any *new* drops, and `campaign/work/` ignores
generated target-derived adapters, SREC copies and tool caches.

---

## Credits

- **LegacyNsfw** — original reverse engineering, IDA scripts, 4,796-entry CSV catalog
- **Anonymous hero** — dumpster-dive calibration data
- **PCM Hammer team** — flash kernel, VPW protocol documentation
- **turbo_v6 / bubba2533** — Boost OS V3.4 custom operating system
  ([YouTube](https://www.youtube.com/@turbo_v6) · [Patreon](https://www.patreon.com/turbo_v6) · [pcmhacking.net](https://pcmhacking.net/forums/viewtopic.php?t=8172))
- **Ghidra community** — free reverse engineering for everyone
- **PHY6 Heavy Industries** — Locutus, the evidence-first RE workbench and this dogfood run

## License

MIT License — see [LICENSE](LICENSE). Locutus itself is dual Apache-2.0 / MIT; this campaign
repo's reference material remains under its original MIT license.