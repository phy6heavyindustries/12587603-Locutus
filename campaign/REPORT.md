# L2 Campaign 12587603 — Locutus dogfood report

**Target:** GM P59 PCM, OS 12587603, 1 MiB flash image, MC68332 / CPU32 (M68k, 68000 mode,
big-endian). Image `binaries/12587603-2004-Corvette-M6.bin`, 1,048,576 bytes, sha256
`3817697c53d79b42f9eb492921d6f5bc8cd1a0a0e116b51d30c8ab06edd022da`.

**Locutus under test:** dedicated detached worktree `I:/phy6-code/locutus-wt-campaign`,
commit `62e9bb8c4e10f95467d16d0f85286fe006f9ae1d` (`62e9bb8c ARC-6: r1cs negative/non-digit
public output regression test`), built offline with rustc 1.91.1; exe sha256
`59606dfc1bd434d78be82662e0138c48841bbec5a42d10b9a5297a2d7780c070`
(`campaign/locutus-build-info.json`). No Locutus source was edited; the reference artifacts
were not edited. All campaign artifacts are under `campaign/`.

**Deliverables:** this report, `campaign/defects.md`, `campaign/scorecard.json`,
`campaign/scripts/` (repro), `campaign/traces/` (raw outputs), `campaign/reference-stats.json`.

---

## Reference baseline (answer key)

All numbers below come from `campaign/scripts/extract_reference.py` →
`campaign/reference-stats.json`, which reads the read-only reference files directly.

| What | Count | Source |
|---|---:|---|
| Calibration CSV entries (unique addresses) | 4,796 (4,796) | `data/12587603.csv` (216 MODULEs, 0x8000–0x1FEF0) |
| XDF tables / constants / flags / axes | 488 / 793 / 57 / 1,464 | `data/12587603.xdf` (`<XDFTABLE>` etc.) |
| CSV-derived XDF constants | 4,796 | `data/12587603.csv.xdf` |
| IDA `MakeName` label map | 5,326 (unique addresses/names) | `ida-legacy/...sanitized.idc` |
| CSV addresses carrying an IDA label | 4,769 of 4,796 (all `MODULE_LABEL`) | idc vs CSV |
| CSV addresses missing from IDA map / IDA labels outside CSV | 27 / 557 | idc vs CSV |
| IDA functions (`MakeFunction`) | 1,406 (unique starts) | idc `Functions_0()` |
| `sub_*` labels in asm | 1,374 (all inside the 1,406) | `ida-legacy/...sanitized.asm` |
| Named functions without `sub_*` label | 32 | idc vs asm |
| Functions containing a CPU32 `TBL*` instruction | 234 | asm (642 TBL instruction lines total) |
| IDA memory segments | 13 (Boot, Param1, Param2, Calibration, OS1–4, OS5–7, RAM_00, RAM_FF) | `ida-legacy/Segments.idc` |
| XREF annotations in asm | 20,746 CODE + 11,122 DATA | `ida-legacy/...sanitized.asm` |
| ASCII runs ≥ 4 chars in the image | 5,014 (23,355 chars) | independent scan of the `.bin` |

Vector table at file offset 0: bytes `00ffce00 00000440` = SP `0x00FFCE00`, PC `0x000440`
(`docs/00-boot-and-scheduler.md`; `Reset:` at 0x440 in the asm).

---

## Scorecard (quick view)

Machine-readable: `campaign/scorecard.json`.

| Stage | Reference | Locutus on raw `.bin` | Locutus via workaround probes (ELF wrapper / SREC) | Verdict |
|---|---|---:|---:|---|
| 1 Discovery / intake | CPU32 M68k, SP/PC vectors | `data`; format unknown; arch/entry refused; 3/13 triage fields proved; 0 vector-table | arch m68k / bits 32 / entry 0x440; SREC loader: arch `segmented`, 1 segment, endian default little, no arch recognition | **blocked at intake** |
| 2 Segmentation / map | 13 segments | 0 sections, no map, no base-address loader | 3 synthetic sections (`.text`, `.shstrtab`); SREC: 1 segment 0..0x100000, base_address null | **blocked** |
| 3 Function boundaries | 1,406 functions | 0 (tools refuse raw) | 1 start (entry only); decoder: 1,177/1,406 decode, 229 TBL aborts, 5 silent misdecode; SREC base 0x1000: 5 x86-derived starts, 0 match ref | **blocked; decoder 83.7 % on TBL-free bodies** |
| 4 Labels / symbols | 5,326 IDA labels / 4,796 CSV | 0 symbols auto; manual `annotate` probe 1 name; JSON sidecar carries 5,326 IDA labels (5,325 in range), symbol_map 6,700 names applied in pseudocode; ELF symtab carries 1,406 function names (function_scan), `symbols` refuses same file (D-013) | — | **no auto mapping; campaign-built bootstrap works** |
| 5 Xrefs | 20,746 code + 11,122 data | 0 (`xref_scan` refuses raw) | `xref_scan` refuses ELF32 m68k (`e_machine 0x4`); SREC base 0 returns 877 x86-64 decodes, 0 valid M68k | **not possible** |
| 6 Data typing | 488 tables / 793 constants / 57 flags | 0 auto; `annotate set_type` stores a C decl verbatim (1 probe); JSON `definitions` sidecar carries annotations/units/scaling/records/checksum regions (annotation-only) | — | **no table/struct typing** |
| 7 Decompilation | 1,406 functions | 0 (refuses raw; `decompile_bulk` ok=0, engine_error=1) | 1,406/1,406 found; 1,111 clean; 241 truncated; 54 engine errors (51 at f8xx/TBL); 0 of 234 TBL functions clean | **raw blocked; decompiler works on m68k ELF, CPU32 TBL breaks it** |
| 8 Calibration mapping | 4,796 CSV + 488 XDF tables | 0 parsed; campaign converter carries 4,796 CSV entries as JSON sidecar annotations (4,796 in_range, length 1, units carried) | — | **no XDF/CSV parser; annotation-only sidecar route** |
| 9 Strings recovery | 5,014 ASCII runs | **5,014/5,014 exact match** (offset+value), not truncated | — | **full match** |

---

## Stage-by-stage

### Stage 1 — Discovery / intake

Commands (all from the campaign repo root; `$LOCUTUS` = the worktree exe):

```bash
$LOCUTUS doctor                                  # exit 1: 1/7 engines resolved
$LOCUTUS tools --json > campaign/tools-manifest.json   # count 161
$LOCUTUS call file_identify '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call binary_overview '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call triage '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS investigate binaries/12587603-2004-Corvette-M6.bin --budget 8 --json
```

Findings (`campaign/traces/01-*.json`, `00-doctor.txt`, `00-providers.txt`):

- `file_identify` → `data` (provider `file`; system `file` magic match only).
- `binary_overview` → `format: "unknown"`, `provider: "magic-fallback"`, `arch: null`,
  `bits: null`, `container: null`, `parsed_sections elements_considered: 0`,
  `magic_hex: "00ffce0000000440"`, note `unrecognised container (magic 0x4004000000ceff00)`.
  No flat-binary loader; no vector-table/entry heuristic.
- `triage`: 13 fields — **3 proved** (identity, entropy 4.3407 whole-file, strings sample),
  **7 refused** (container, architecture, entrypoint, imports, packer, symbols, signature),
  **3 not collected** (fast_decomp, provenance, relationships).
- `investigate --budget 8` builds the `generic` frame plan `[digest, file_identify,
  binary_overview, firmware, entropy, strings]` and stops `complete`; 18 questions left. It
  never reaches disassembly or function scanning because the frame is chosen from
  `file-identify` = `data`.
- The reference vector table (SP `0x00FFCE00` at offset 0, PC `0x000440` at offset 4) is not
  extracted by any tool. `disassemble` at offset 0 with `arch=m68k` fails with
  `r0x00000000: Unable to resolve constructor` — the vectors are data, and there is no vector
  reader.
- Segmented-image loader probe: `binary_overview` has a native `image_format`
  (`auto|raw|ihex|srec`) reader. Converting the flat image to Motorola S-record
  (`campaign/scripts/make_srec.py` → `campaign/work/image-entry440.srec`) yields
  `format: srec`, `arch: segmented`, `bits: null`, `endian: little` (default, not inferred),
  `entry: 0x440` (from the S7 record when encoded), one segment `0..0x100000`,
  `base_address: null`, `mapped_bytes: 1048576`, `checksum_valid: true`, `gap_count: 0`
  (`campaign/traces/wrap-binary_overview-srec-entry440.json`). It still does not recognise
  CPU32/M68k or a vector table (see D-008/D-009/D-010).
- Other loaders on the raw image: `firmware` reports 0 squashfs trees / 0 entries / 0 identified
  bytes of 1,048,576; `firmware_carve` (binwalk, clean exit) completes with **0 signature
  hits** (`campaign/traces/01-firmware_carve.json`); `image_unpack` refuses
  `unsupported [unknown_magic]: no recognisable image signature (1048576 bytes; sparse/LP/ext4/
  EPK/squashfs/EROFS/jffs2/gvffs all absent)`; `ihex_image` on the binary fails
  `ihex read: stream did not contain valid UTF-8` (D-011).
- `doctor` reports 1 of 7 external engines resolved (binwalk found; ghidra-rust-worker,
  fast-decomp, innoextract, adb, aapt, apksigner absent) — not a raw-loader issue, but
  `ghidra-rust` decompile engine is absent, so decompile falls to the in-process decompiler.

### Stage 2 — Segmentation / address map

- Reference: 13 segments in `ida-legacy/Segments.idc` (11 flash regions including Boot/Param1/
  Param2/Calibration/OS1–OS7, plus RAM_00 and RAM_FF); `docs/01-segment-map.md` documents the
  same layout.
- Locutus on the raw image: `binary_overview` parsed **0 sections** (`empty_ceiling` text is
  explicit that no structured parser accepted the container). No tool in the manifest accepts a
  flat image + segment table or a base address for analysis; `disassemble` accepts
  `base_address` only to label displayed addresses.
- Via the native SREC reader (`make_srec.py`): one address-mapped segment `0..0x100000`, entry
  `0x440` if the S7 carries it, `gap_count: 0`, `checksum_valid: true`, `base_address: null`,
  `endian: little` default. It does not know the 13-segment factory split (Boot/Param1/Param2/
  Calibration/OS1–OS7/RAM), and no vector table is read. Addresses are the file offsets only
  because the SREC records were generated at base 0 (or 0x1000 for the base-0-collision
  workaround, D-008).
- **Not possible.** Blocked by D-001 (raw path) and D-008/D-009 (segmented path is x86-only and
  cannot load base 0).

### Stage 3 — Function boundaries

```bash
$LOCUTUS call function_scan '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'   # rc 1
$LOCUTUS call callgraph     '{"path":"...bin"}'                                  # rc 1
$LOCUTUS call analyze_function '{"path":"...bin","selector":"0x440"}'            # rc 1
$LOCUTUS call ir_detect     '{"path":"...bin"}'                                  # rc 1
python campaign/scripts/decoder_coverage.py                                      # 1,406 disassemble probes
```

- `function_scan`/`callgraph`/`analyze_function`/`plan` refuse: `not a PE image: the file does
  not start with the DOS 'MZ' signature`; `ir_detect` fails in `goblin pe`; `xref_scan` and
  `symbols` refuse as non-container images. `function_scan` returns **0 of 1,406** reference
  function starts.

Because `disassemble` is the only raw-capable path, the campaign measured the embedded M68k
decoder against the reference function bodies (per-function `count` from the asm and `length`
= body + 32 slack; `campaign/scripts/decoder_coverage.py`,
`campaign/traces/decoder-coverage.json`):

| Population | n | decode OK | abort (`Unable to resolve constructor`) | silent misdecode |
|---|---:|---:|---:|---:|
| all IDA functions | 1,406 | **1,177 (83.7 %)** | 229 (16.3 %) | 5 |
| contains TBL (`tbls`/`tblu`) | 234 | 0 | 229 | 5 |
| no TBL | 1,172 | **1,172 (100 %)** | 0 | 0 |

Every failure is a CPU32 TBL instruction; the 5 "OK" TBL functions silently decode `tblu` as
FPU `fmove` (e.g. 0x63F66 `f8126140` → `fmove.l FP2,(A2)` vs reference `tblu.w (a2),d6`). The
reference has 642 TBL instruction lines across those 234 functions. See D-002.

ELF-wrapper workaround (campaign probe, not a Locutus raw feature; see below):
`function_scan` returns **1** start (`0x440`, source `entry`) with the evidence-only guard
`machine Motorola MC68000 (0x0004) ... the recursive descent that follows calls is x86/x64 and
was not run`; `callgraph` returns 1 node / 0 edges but sets `refused: true` with a coverage
contradiction (D-004). With symbols absent (wrapper has no symtab), no other starts exist.
Adding a `.symtab` built from the IDA label map (`campaign/scripts/make_elf_symbol_wrapper.py`
→ `campaign/work/wrapped-m68k-symtab.elf`, 1,406 `STT_FUNC` symbols with names):
`function_scan` returns **1,407 starts** — `symtab: 1406`, `entry: 1`, **1,406/1,406
MakeFunction starts matched, 0 missing**, plus the `Reset` entry at `0x440` (named, not a
MakeFunction); names come through (`sub_54C`, `sub_57E`, ...), all `high` confidence. No
prologue/descent discovery exists for m68k (`descent: 0`, `heuristic: 0`), so this measures
symbol bootstrap, not discovery (`campaign/traces/wrap-symtab-function_scan.json`). The
separate `symbols` tool refuses the same file (D-013).

Segmented-loader path (native `image_format=srec`, campaign conversion): at base 0
(`campaign/work/image.srec`, `image-entry440.srec`) `function_scan`, `callgraph` and
`decompile` all fail with `segment at 0x0 falls inside the synthetic PE header area (0x200);
cannot preserve its absolute address in a PE adapter` (D-008). Shifted to base `0x1000`
(`campaign/work/image-base1000.srec`) `function_scan` runs the synthetic-PE x86-64 path
(guards mention `.pdata`, COFF, RSDS/PDB) and returns **5 starts**: `0x1000` (entry) plus
`0x2525f`, `0x672fa`, `0x67304`, `0x863c0` (heuristic low-confidence). Subtracting the
`0x1000` base gives `0x0`, `0x2425f`, `0x662fa`, `0x66304`, `0x853c0` — **0 of 5 are in the
1,406 reference function set**. `callgraph` on that file refuses with
`empty_population_unproven` (0 call sites). This is x86 analysis of M68k bytes (D-009); it is
not a second source of M68k function starts.

### Stage 4 — Labels / symbols

```bash
$LOCUTUS call symbols '{"path":"binaries/...bin"}'        # rc 1 unsupported format
$LOCUTUS call annotate '{"path":"binaries/...bin","op":"set_name","address":"0x8442",
  "name":"K_MAIN_VOLUMETRIC_EFFICIENCY","project":"campaign/traces/annotate-probe.json","dry_run":false}'
$LOCUTUS call annotate '{"path":"binaries/...bin","op":"export","format":"ida",
  "project":"campaign/traces/annotate-probe.json","out":"campaign/traces/annotate-export.idc","dry_run":false}'
```

- `symbols` refuses the raw image: `symbol recovery supports PE and ELF64 x86-64 images`.
  Automatic label recovery: **0 of 5,326 IDA labels; 0 of 4,796 CSV labels**.
- `annotate` can store analyst-supplied names/comments/types per address in a sidecar overlay
  (sha256-bound to the image) and export them (probe stored
  `K_MAIN_VOLUMETRIC_EFFICIENCY` at 0x8442 and emitted `idc.set_name`). It is one address per
  call — no bulk CSV/IDC import, no mapping of the 4,796 entries, no module/units/comment
  semantics.
- Bootstrap route 1 — `binary_overview --definitions_path` JSON annotations
  (`campaign/scripts/idc_to_definitions.py` → `campaign/work/ida-definitions.json`): all
  **5,326** IDA `MakeName` labels loaded (`annotations_total: 5326`, `unsupported: []`),
  **5,325 in raw file range, 1 out of range** — `EngineVehicleSpeedRatio` at `0xFFFFA3BC`
  (`out_of_range_samples`; it is a RAM address, outside the 1 MiB artifact). This carries
  address+name only (length 1, no units/lengths).
- Bootstrap route 2 — ELF `.symtab` (`campaign/scripts/make_elf_symbol_wrapper.py`):
  `function_scan` reads all 1,406 reference function symbols and their names on the m68k ELF
  wrapper (`symtab: 1406`, counts above), while `symbols` refuses the same ELF32 m68k file
  (`e_machine 0x4 ... not a covered image`, D-013) — inconsistent symbol surfaces.
- Bootstrap route 3 — `decompile --symbol_map` (`campaign/scripts/idc_to_symbolmap.py` plus the
  1,374 `sub_*` names from the asm = `campaign/work/ida-symbol-map-full.json`, **6,700
  entries**): accepted (`annotation_index_total: 6700`) and applied inside pseudocode —
  `sub_30566` references named data `TRANS_IO_KE_TRANSMISSION_TYPE` and
  `FUEL_CU_KE_CLUTCH_THROTTLE_DECREASE`, `sub_3A754` calls `SurfaceTableLookup()`, `Reset`
  calls `sub_138E()`/`sub_E52()`/`sub_29320()` (`campaign/traces/07-decompile-spotcheck.json`,
  `07-decompile-440-symbolmap-full.json`). The selector root item reports `name: "Reset"` /
  `name_source: symbol_annotation`, though its C declaration still prints
  `func_0x00000440` rather than `Reset`.
- Reference cross-match for stage 4: 4,769 of 4,796 CSV addresses exist in the IDA label map
  with the `MODULE_LABEL` spelling; 27 CSV entries have no IDA `MakeName`; 557 IDA labels are
  not in the CSV (e.g. `Reset`, checksum constants, generated curve/constant/flag labels).

### Stage 5 — Xrefs

```bash
$LOCUTUS call xref_scan '{"path":"binaries/...bin"}'            # rc 1: not a PE or ELF image
$LOCUTUS call xref_scan '{"path":"campaign/work/wrapped-m68k.elf"}'  # rc 1: e_machine 0x4 ELF32 not covered
```

- Locutus finds **0** xrefs against the reference's **20,746 CODE + 11,122 DATA** xref
  annotations in the sanitized asm.
- `xref_scan` refuses the raw image and also refuses an ELF32 m68k wrapper: `e_machine 0x4 on
  ELF32 is not a covered image: symbol recovery and xref-scan on ELF decode ELF64 x86-64,
  ELF32 MIPS and ELF32 ARM only`. `disassemble` output carries no xref fields, and the ELF
  wrapper's `callgraph` produces 0 edges (and refuses, D-004).
- Address-context probe: `inspect_address_context` refuses both the raw image and the ELF32
  m68k wrapper with `not a PE image` (`campaign/traces/inspect-ctx-*.json`), so the
  "native inventories" context/xref view is unavailable for this target.
- Via the native SREC reader (`campaign/work/image-entry440.srec`, base 0): `xref_scan`
  returns rc 1 (`truncated: true`), **count 877**, `analysed_bytes: 22446` — x86-64 decodes
  such as `js short 0000000000000411h` on M68k bytes — under the guard `segmented map decoded
  as x86-64; IHEX/SREC carry no machine metadata, so the caller's arch choice is an
  assumption, not a fact from the image`. Valid M68k xrefs: **0** (D-009).

### Stage 6 — Data typing

- Reference: 488 XDF tables, 793 constants, 57 flags (1,464 axes) plus per-entry units/comments
  in the CSV (`data/12587603.xdf`, `data/12587603.csv`).
- Locutus: no data-typing or structure-recovery capability for raw images; `annotate set_type`
  stores a caller-supplied C declaration verbatim (probe at 0x8442 stored `int
  K_MAIN_VOLUMETRIC_EFFICIENCY;`), but there is no table/array/axis/struct model and no XDF
  reader.
- `binary_overview` `definitions_path` sidecar (JSON, schema `locutus.definitions.v1`,
  `crates/locutus-providers/src/definitions.rs`) carries analyst-supplied annotations
  (`address`/`range`/`length`, `unit`, `scaling{factor,offset,unit}`, `layout`/`fields` record
  layouts), `records`, and `checksums` regions (`algo`, `regions[{start,end,store{start,len}}]`;
  `status: annotation-only`, `executed: false`). Unsupported constructs (`TRANSFORMER`,
  `FORM`/`RAT_FUNC`, `plugin_ref`/DLL) are named refusals and nothing is executed. A small
  probe (`campaign/work/definitions-small.json`, `campaign/traces/06-definitions-small.json`)
  loaded 2 annotations (unit + factor scaling, range) and 1 checksum region: `unsupported: []`,
  `artifact_mapping.checksum_regions: 1`, `annotations_with_address: 2`, `in_range: 2`.
- `records` layout probe (`campaign/work/definitions-records.json`,
  `campaign/traces/06-definitions-records.json`): a 2-field record (`rpm_axis` offset 0 length
  2 unit RPM factor 0.25; `advance_deg` offset 2 length 2 unit deg factor 0.3515625) is parsed
  and returned verbatim with address, per-field offsets/lengths/units/scaling. That expresses
  a linear record/table layout as metadata only; table row/column axes and `MATH` equations
  have no representation, and a records-only file reports `annotations_total: 0` — record
  addresses are not range-checked by `artifact_mapping` (an out-of-range record at `0xFFFF0000`
  is returned with `out_of_range: 0`, D-012).
- **0 of 488 tables / 0 of 793 constants / 0 of 57 flags typed automatically.** The sidecar can
  hold per-address unit/scaling/field-layout metadata if a converter supplies it, but it does
  not type bytes, walk tables, or read values.

### Stage 7 — Decompilation on CPU32 / M68k

```bash
$LOCUTUS call decompile '{"path":"binaries/...bin","selectors":["0x440"]}'      # rc 1: not a PE image
$LOCUTUS call decompile_bulk '{"path":"binaries/...bin","addresses":["0x440"]}' # ok:0, engine_error:1
```

- Raw image: decompile refuses before running (`analysis inventory: not a PE image ... The
  decompile did NOT run; this is not an empty result.`). `decompile_bulk` records
  `engine_error: 1` honestly. **0 of 1,406.**
- ELF-wrapper probe: `decompile` target language is `68000:BE:32:default:default` (engine block
  in `campaign/traces/wrap-decompile-440.json`); the in-process Ghidra-derived decompiler runs
  on m68k. Wrapper `Reset` (0x440) decompiles to readable pseudocode (SP/CS init, `FUN_138E()`,
  `stop()`, etc.) with a `bad instruction` warning where linear flow runs into data.
- Full probe (`campaign/scripts/decompile_coverage.py`,
  `campaign/traces/decompile-coverage.json`, `skip_inventory:true`, 1,406 selectors). Outcomes:
  `clean` = pseudocode returned with no `halt_baddata`; `truncated` = pseudocode returned but
  truncated with `halt_baddata`; `engine_error` = `error_code: ENGINE_ERROR` with no pseudocode
  (e.g. `Bad instruction count exceeded: ... r0x00031550: Unable to resolve constructor`):

| Population | n | clean | truncated (`halt_baddata`) | engine_error (no pseudocode) |
|---|---:|---:|---:|---:|
| all IDA functions | 1,406 | **1,111 (79.0 %)** | 241 | 54 |
| contains TBL | 234 | **0** | **227** | 7 |
| no TBL | 1,172 | 1,111 | 14 | 47 |

  All 234 TBL functions fail (227 truncated, 7 engine errors). The 54 engine errors are 51 at
  bytes starting `f8xx` (TBL family), 1 at `0x1B206` (`00ff0000`, data reached by flow), and 2
  generic decompiler errors (`Instruction at 0x1b096 overlaps instruction at 0x1b094`;
  `Could not finish collapsing block structure`). Of the 47 engine errors in TBL-free
  functions, 44 cascade into a TBL instruction reached through a jump table or callee — e.g.
  `sub_2639A` is a 3-instruction jump-table thunk (`movea.l off_89F2C(d0.w*4),a2; jmp (a2)`)
  and fails at `r0x00031550: Unable to resolve constructor` (bytes `f8393140`, TBL family).
  The 14 non-TBL truncated cases are decompile extent/data boundaries (e.g. `sub_54C` runs into
  the next bytes, long functions hit bad-instruction data) rather than TBL.
- Notable documented functions broken by TBL (from the same probe, all TBL-containing):
  `sub_30368` fuel-cut limiter (697 chars, 3 `halt_baddata`), `sub_79B10` Dyna-Air main
  airflow (15,762 chars, 4 `halt_baddata`), `sub_3BDC4` launch spark (1,227 chars, 4),
  `sub_21094` ETC governor (644 chars, 1), `sub_2FC1E` flat-foot shift spark (189 chars, 1),
  `sub_2CC22` CCP handler (4,743 chars, 3), `sub_16D6` interpolation utility (188 chars, 1
  — the function is only a TBL lookup wrapper and decompiles to `halt_baddata()` alone).
- Decompiler fidelity spot-check (TBL-free documented functions, `skip_inventory:true` with the
  6,700-entry symbol map, `campaign/traces/07-decompile-spotcheck.json`):

| Function | Reference doc claim (`docs/05-function-reference.md`) | Locutus output (ELF wrapper + symbol map) |
|---|---|---|
| `sub_30566` | clutch/DFCO logic | 1,906-char pseudocode, 0 `halt_baddata`; references `TRANS_IO_KE_TRANSMISSION_TYPE`, `FUEL_CU_KE_CLUTCH_THROTTLE_DECREASE` |
| `sub_39F12` | base spark advance from high/low octane tables | 3,965 chars, 0 `halt_baddata`; calls `sub_3CD16()` and branches on `DAT_ffff984e`/`DAT_ffff98d0` etc. |
| `sub_3A754` | MBT spark calculation | 1,161 chars, 0 `halt_baddata`; calls `SurfaceTableLookup()` and `sub_2696E()` |
| `sub_83986` | PRNDL / clutch / range reads, sets `FFFFA3AB`/`FFFFA3AF` | 11,452 chars, 0 `halt_baddata` |
| `sub_AA0` | main loop dispatcher, calls DoLoopA–G | 2,424 chars, 0 `halt_baddata`; calls `sub_7E2()`, `sub_D6E()`, `sub_54C()` and an indirect `(*pcVar1)()`; no `DoLoop*` names appear in this selector's output (indirect/jump-table dispatch) |

  Output shape is plausible m68k C pseudocode and the caller/global annotations land in it;
  root function declarations still use `func_0x...` (`Reset` reported as name but printed
  `func_0x00000440`).
- **Not possible on the raw image**; possible through the ELF wrapper, with CPU32 TBL a
  systematic decompiler failure (all 234 TBL functions fail, plus cascading failures into
  44 TBL-free functions).

### Stage 8 — Calibration mapping

- Direct parsing: Locutus has no XDF parser and no CSV calibration importer in the 161-tool
  manifest or source tree (`grep` for XDF finds only unrelated `0x44..` byte lists and the
  cipher magic list `b"XDF"`; no tool description mentions XDF or calibration). Fed the XDF
  itself, `file_identify` reports `exported SGML document, ASCII text, with very long lines
  (736), with CRLF line terminators` and `binary_overview` reports `format: unknown`,
  `parsed_sections elements_considered: 0` (`campaign/traces/08-xdf-file_identify.json`,
  `08-xdf-binary_overview.json`). Only per-address manual `annotate` names/types exist — 1
  probe stored.
- Reference XDF address metadata exists (all in `campaign/reference-stats.json` →
  `xdf.mmedaddress_blocks`): `mmedaddress` appears in 485 of 488 `XDFTABLE` blocks, 792 of 793
  `XDFCONSTANT` blocks, and 57 of 57 `XDFFLAG` blocks; 442 tables and 664 constants carry
  `<units>`, and 417 tables / 714 constants carry a non-`X` `<MATH equation>` (115 unique
  equations such as `X/160`, `(X*0.0703125)+32`, and other expressions). Locutus parses
  **0/488 tables, 0/793 constants, 0/57 flags** from it, and the definitions sidecar's
  `scaling{factor,offset,unit}` cannot represent general `MATH` equations or axis labels.
- Sidecar route (`locutus.definitions.v1`, see stage 6): a campaign converter
  (`campaign/scripts/csv_to_definitions.py` → `campaign/work/csv-definitions.json`,
  `campaign/traces/08-definitions-csv.json`) turned all 4,796 CSV rows into annotations
  (`name = MODULE_LABEL`, `address`, `length: 1`, `unit = UNITS`). `binary_overview` loaded all
  4,796: `annotations_total: 4796`, `annotations_with_address: 4796`, `in_range: 4796`,
  `out_of_range: 0`, `no_address: 0`, `max_end: 130801`, `unsupported: []`. That carries
  addresses, names and units as labelled facts only; CSV has no lengths/scaling/comments, the
  tool reads no values (`note: no values are read, computed or invented from equations`), and
  the converter is campaign code, not a Locutus CSV/XDF feature. XDF table/axis math
  (`MATH equation`, row/column strides) has no direct representation beyond record
  `layout`/field arrays and scaling metadata.
- So: **directly parsed 0 of 4,796 CSV entries / 0 of 488 XDF tables / 793 constants / 57
  flags; via a campaign-side JSON sidecar, 4,796 of 4,796 CSV address entries carried as
  annotation-only metadata.** XDF definitions are not parseable by Locutus at all.

### Stage 9 — Strings recovery

```bash
$LOCUTUS call strings '{"path":"binaries/...bin"}'
# default: limit 10000, min_length 4 → count 5014, truncated false, rc 0
$LOCUTUS call strings '{"path":"binaries/...bin","limit":1000000,"min_length":4}'
$LOCUTUS call stack_string_scan '{"path":"binaries/...bin"}'
```

- `strings` returns **5,014 ASCII runs ≥ 4**, identical to an independent Python printable-run
  scan: exact set match 5,014/5,014 by `(offset, value)` (23,355 chars).
- Setting a smaller limit (e.g. 2,000) returns `truncated: true` and exit 1, with the skipped
  byte population named — the honest truncation contract works.
- `encoding: "all"` returns 10,000 (truncated; ASCII 5,014 + UTF-16LE 3,215 + UTF-16BE 1,770 +
  UTF-32LE 1) — the wide hits are CJK/control garbage from byte pairs (e.g. `氆ü渆F渆F洆...`),
  confirming ASCII default is the right one for this 8-bit image; the wide surface still
  behaves honestly with `truncated: true`.
- `stack_string_scan` on the same raw image silently decodes **443,889 x86-64 instructions**
  (`bits: 64`, `format: raw`, no refusal) — see D-005.

---

## ELF-wrapper probe (campaign-side workaround, not Locutus output for the raw image)

To separate the missing raw loader from actual M68k/CPU32 capability, the campaign wraps the
1 MiB image in a minimal ELF32 big-endian m68k container
(`campaign/scripts/make_elf_wrapper.py` → `campaign/work/wrapped-m68k.elf`, 1,052,809 bytes):
one PT_LOAD mapping image offset 0 at vaddr 0, `e_machine=4` (EM_68K), `e_entry=0x440`, and a
synthetic `.text` + `.shstrtab` section pair (needed because `function_scan` refuses ELF with
`e_shoff/e_shnum=0`). No symbol table is injected — the image bytes are unmodified at
vaddr 0..0xFFFFF.

What it proves:

- The container reader can recognise `arch: m68k`, `bits: 32`, `endian: big`, `entry: 0x440`,
  format `elf`.
- `function_scan` returns only the entry point (1/1,406) because m68k descent is not
  implemented (evidence-only guard).
- `xref_scan`/`symbols` still refuse ELF32 m68k (`e_machine 0x4` not covered).
- The decompiler's m68k language (`68000:BE:32:default:default`) does run and produces
  pseudocode, but truncates on CPU32 TBL (241 functions).
- The raw-image blockers are therefore loader-level for decompilation, and decoder/coverage
  gaps exist even when a container is supplied.

---

## Top divergences (summary)

1. **Intake stops at `data`.** No processor recognition, no vector table, no entry point;
   triage proves 3 of 13 fields (identity, entropy, strings). Investigate's generic plan never
   reaches disassembly.
2. **Only `disassemble` accepts raw bytes.** `function_scan`, `callgraph`, `analyze_function`,
   `xref_scan`, `symbols`, `decompile`, `decompile_bulk`, `ir_detect` and `plan` all refuse the
   raw image with PE/ELF-centric errors → stages 2–8 are unreachable without a workaround.
3. **The M68k decoder is MC68020, not CPU32.** 234 reference functions contain TBL; 229 abort
   (`Unable to resolve constructor`) and 5 silently misdecode `tblu` as FPU `fmove`. All 1,172
   TBL-free functions decode OK. The decompiler fails on all 234 TBL functions (227 truncated
   with `halt_baddata`, 7 engine errors) and 44 more TBL-free functions cascade into TBL via
   jump tables/callees.
4. **`disassemble` is all-or-nothing.** A single bad byte or a `length` ending on an
   instruction boundary aborts the call and returns no instructions (plus a 16-byte lookahead
   requirement), so naïve linear sweeps never complete.
5. **ELF32 m68k is half-wired.** `binary_overview` reads it, `function_scan` returns only
   `e_entry`, `callgraph` self-refuses on coverage accounting, `xref_scan`/`symbols` refuse the
   machine, and `decompile` runs the m68k language but fails on CPU32 TBL.
6. **Calibration definitions are out of scope today.** No XDF or CSV parser, no table/axis
   semantics; only manual per-address `annotate`. The JSON `definitions` sidecar can carry
   annotation metadata if a campaign converter builds it (all 4,796 CSV entries loaded as
   annotation-only facts; XDF XML not parseable; nothing executes or reads values).
7. **Strings are exact.** The only stage with full parity: 5,014/5,014 ASCII runs, matching
   the independent scan, with honest truncation semantics. `stack_string_scan`, by contrast,
   silently decodes the raw M68k bytes as x86-64.
8. **The segmented-image loader is x86-only and rejects base 0.** Converting the flat image to
   SREC gives a native 1-segment `0..0x100000` map with entry from S7, but base 0 collides with
   the synthetic PE header (`segment at 0x0 falls inside the synthetic PE header area (0x200)`,
   D-008), a `0x1000` shift makes `function_scan` return 5 x86-derived starts (0 matching the
   reference, D-009), and `xref_scan` returns 877 x86-64 decodes on M68k bytes; no m68k arch
   choice exists (`arch` enum only `x86-64|x86-32`).

## Defects

See `campaign/defects.md` for minimal repro commands and observed-vs-expected output. Summary:

| ID | Defect | Severity |
|---|---|---|
| D-001 | No flat/raw firmware loader; structural tools refuse with PE/ELF errors | Critical |
| D-002 | m68k SLEIGH spec lacks CPU32 TBL (229 abort, 5 silent misdecode) | Critical |
| D-003 | `disassemble` returns zero instructions on any bad byte / range end (16-byte lookahead) | High |
| D-004 | `callgraph` self-refuses valid 1-node m68k ELF with coverage-contradiction | Medium |
| D-005 | `stack_string_scan` silently decodes raw M68k as x86-64 (443,889 instructions) | High |
| D-006 | `function_scan` refuses valid sectionless ELF32 m68k even though `e_entry` is in the header | Low/Medium |
| D-007 | `triage` blames fast-decomp `unsupported_arch` when architecture itself is unresolved | Low |
| D-011 | `ihex_image` on a binary file fails with `stream did not contain valid UTF-8` instead of a not-Intel-HEX refusal | Low |
| D-012 | `definitions_path` `records` are not range-checked in `artifact_mapping` (out-of-range record passes) | Low |
| D-013 | `symbols` refuses ELF32 m68k while `function_scan` reads the same `.symtab` (1,406 names) | Low/Medium |
| D-008 | Base-0 SREC/IHEX image collides with synthetic PE header area 0x200 | Medium |
| D-009 | Segmented-image analysis defaults to x86-64 on M68k bytes (877 xrefs, 5 bogus starts) | High |
| D-010 | Segmented `function_scan`/`callgraph` report segment base as `entry_point`, not S7 entry | Low |

## Post-improvement dogfood (worktree diff, not landed on main)

After the baseline campaign, the campaign-side worktree implemented the two changes those
gaps called for, in `I:/phy6-code/locutus-wt-campaign` (base `62e9bb8c`; 3 files, +229/-8;
patch staged at `I:/phy6-code/locutus/inbox/flat-firmware-m68k-cpu32/evidence/
proposed-cpu32-raw-decompile.patch`):

1. `crates/locutus-pcode/src/inproc.rs` — EM_68K ELF headers read GNU binutils
   `EF_M68K_CPU32` (`0x00810000`) from `e_flags` and resolve `68000:BE:32:CPU32`
   instead of the flag-blind `68000:BE:32:default` (68040); other e_flags keep the
   upstream default; LE m68k refuses by name.
2. `crates/locutus-cli/src/tools/disassemble.rs` — raw arch tokens `cpu32`,
   `m68k-cpu32`, `mc68332` select `68000:BE:32:CPU32` (existing `m68k` stays MC68020).
3. `crates/locutus-cli/src/tools/decompile.rs` — flat raw-image adapter for MC68k
   CPU32 (`arch` accepts the CPU32 tokens, optional `base_address` default 0): wraps
   the raw image in a minimal ELF32 BE container carrying `EF_M68K_CPU32` and a
   `.text` section at `base_address`; entry comes from the big-endian vector PC at
   offset 4 when in range; response carries `raw_image` and a limitation naming the
   adapter.

Measured on the same image (same reference baseline):

| Probe | Baseline (`62e9bb8c`) | Improved worktree |
|---|---:|---:|
| `disassemble` per-function decode (`decoder_coverage.py`) | 1,177/1,406 OK; 229 abort; 5 silent misdecode | **1,406/1,406 OK; 0 abort; 0 silent misdecode** (1,404 full body; same 2 extent-only cases) |
| CPU32 TBL fixture decode | `f8126140` → `fmove.l FP2,(A2)` (silent wrong); `f8100540` → unresolved constructor | `tblu.w (A2),D6` and `tblun.w (A0),D0` |
| `decompile` all 1,406 starts | via ELF wrapper: 1,111 clean, 241 truncated, 54 engine errors; 0/234 TBL functions clean | **raw adapter `arch=cpu32` + inventory_path + 6,700-name symbol_map: 1,399 clean, 3 truncated, 4 engine_error** (`campaign/traces/improved-decompile-coverage.json`) |
| `decompile` TBL function `sub_16D6` | `halt_baddata()` only (188 chars) | 520-char clean pseudocode with `tableLookup`/`interpolate`, 0 `halt_baddata` (`improved-decompile-16d6.json`) |
| `decompile` `sub_30368` / `sub_79B10` | truncated at TBL (697 / 15,762 chars, 3 / 4 `halt_baddata`) | 3,407 / 18,563 chars, 0 `halt_baddata` (`improved-decompile-30368-79b10.json`) |

Residual failures (7/1,406): 4 `ENGINE_ERROR` (2 instruction-overlap at a different decode
alignment, 1 block-structure collapse, 1 `Lowlevel("Bad data-type size")`) and 3 truncated
where decompiled flow runs into data/adjacent code. Unit tests added and passing:
`inproc::tests::m68k_cpu32_eflags_resolves_cpu32`,
`disassemble::tests::raw_m68k_cpu32_arch_selects_cpu32_spec`.

Remaining blockers written to the inbox
(`I:/phy6-code/locutus/inbox/flat-firmware-m68k-cpu32/STATUS.md`): raw loader is wired
into `decompile` only (not `binary_overview`/`function_scan`/`xref_scan`/`symbols`/
`triage`/`inspect_address_context`); no raw MC68k function discovery (full decompile still
needs `inventory_path` + `symbol_map` from the analyst/answer key); M68k xref decoder and
ELF32 m68k `symbols`/`xref_scan` coverage remain missing; residual 7 decompiler failures;
`disassemble` partial/range-end semantics; segmented IHEX/SREC base-0/x86-only issues;
wrong-arch `stack_string_scan`; minor `ihex_image`/records range diagnostics.

## Reproduce

- `campaign/scripts/run_all.sh` — every stage's exact Locutus invocation and trace output path.
- `campaign/scripts/extract_reference.py` — reference counts → `campaign/reference-stats.json`.
- `campaign/scripts/decoder_coverage.py` — 1,406 `disassemble` probes →
  `campaign/traces/decoder-coverage.json`.
- `campaign/scripts/make_elf_wrapper.py` + `campaign/scripts/decompile_coverage.py` — ELF
  wrapper and 1,406 decompile probes → `campaign/traces/decompile-coverage.json`.
- `campaign/scripts/make_elf_symbol_wrapper.py` — ELF32 m68k wrapper with `.symtab` built from
  1,406 IDA function names → `campaign/traces/wrap-symtab-function_scan.json`,
  `wrap-symtab-symbols.json`.
- `campaign/scripts/make_srec.py` — flat image → Motorola S-record (`campaign/work/image.srec`,
  `image-entry440.srec`, `image-base1000.srec`) for the native segmented-image loader probes →
  `campaign/traces/wrap-binary_overview-srec*.json`, `srec-*.json`, `srec1000-*.json`.
- `campaign/scripts/csv_to_definitions.py` — CSV → `locutus.definitions.v1` JSON sidecar
  (`campaign/work/csv-definitions.json`) →
  `campaign/traces/08-definitions-csv.json`, `06-definitions-small.json`.
- `campaign/scripts/make_synthetic_fixtures.py` — target-neutral fixtures also staged in the
  Locutus inbox brief below (`campaign/work/fixtures/`).

- `campaign/scripts/decoder_coverage_improved.py` — CPU32 `disassemble` probe →
  `campaign/traces/improved-decoder-coverage.json`.
- `campaign/scripts/decompile_improved.py` — raw CPU32 decompile probe (parallel,
  resumable JSONL) → `campaign/traces/improved-decompile-coverage.json`.
- Build worktree: `I:/phy6-code/locutus-wt-campaign` (detached at
  `62e9bb8c4e10f95467d16d0f85286fe006f9ae1d`); binary
  `I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe`.

## Contribution to the Locutus inbox (target-neutral)

Lessons were written back to the L2 lane's inbox as a general capability brief at
`I:/phy6-code/locutus/inbox/flat-firmware-m68k-cpu32/BRIEF.md` with six synthetic fixtures and
a generator under `inbox/flat-firmware-m68k-cpu32/evidence/` (flat vector image, two CPU32
TBL forms, two disassemble-range forms, base-0 SREC). The brief contains no target identifiers
and no target bytes; it covers: flat/raw firmware loader, CPU32 TBL decoding, disassemble
partial-result/range-end semantics, segmented IHEX/SREC base/arch handling, raw wrong-arch
defaults, callgraph coverage refusal, and the `ihex_image` diagnostic. `/verify`-style
redaction check: `grep -rniE "p59|12587603|corvette|\bgm\b|2004"` over the inbox directory
returns no matches.