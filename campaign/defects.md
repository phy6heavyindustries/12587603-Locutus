# Locutus defects found by L2 Campaign 12587603

**Locutus build under test:** worktree commit `62e9bb8c4e10f95467d16d0f85286fe006f9ae1d`, exe
sha256 `59606dfc1bd434d78be82662e0138c48841bbec5a42d10b9a5297a2d7780c070`
(`campaign/locutus-build-info.json`). Run every command from the campaign repo root with
`LOCUTUS=I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe` (the build worktree is
detached; no Locutus source was edited).

Target image: `binaries/12587603-2004-Corvette-M6.bin`, 1,048,576 bytes,
sha256 `3817697c53d79b42f9eb492921d6f5bc8cd1a0a0e116b51d30c8ab06edd022da`.
No defect below was patched in Locutus; all are recorded only.

---

## D-001 — no flat/raw firmware image loader; structural tools refuse with PE/ELF errors
**Severity: Critical (blocks stages 2–8 on the raw image)**

Repro (each line is a single call, expected to run from the campaign repo root):

```bash
$LOCUTUS call function_scan '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call xref_scan     '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call symbols       '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call decompile     '{"path":"binaries/12587603-2004-Corvette-M6.bin","selectors":["0x440"]}'
$LOCUTUS call callgraph     '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call analyze_function '{"path":"binaries/12587603-2004-Corvette-M6.bin","selector":"0x440"}'
$LOCUTUS call ir_detect     '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
$LOCUTUS call plan          '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
```

Observed (rc 1 on every call):

- `function_scan` / `callgraph` / `analyze_function` / `plan`: `not a PE image: the file does not start with the DOS 'MZ' signature`
- `xref_scan`: `not a PE or ELF image; xref-scan v1 scans PE and ELF64 x86-64, ELF32 MIPS and ELF32 ARM only`
- `symbols`: `unsupported format: symbol recovery supports PE and ELF64 x86-64 images; this is an unrecognised container (magic 0x4004000000ceff00)`
- `decompile`: `analysis inventory: not a PE image: the file does not start with the DOS 'MZ' signature. The decompile did NOT run; this is not an empty result.`
- `ir_detect`: `goblin pe: Malformed entity: DOS header is malformed (signature 0xff00)`
- Meanwhile `binary_overview` says `format: "unknown"`, `provider: "magic-fallback"`, `arch: null`; `triage` refuses container/architecture/entrypoint; and `disassemble` **can** decode the same bytes when given `arch=m68k` and a `base_address`.

Expected: a raw/flat image loader (`arch` + base address 0x0) that feeds the same reading of a
flat binary into `function_scan`, `xref_scan`, `symbols`, `decompile`, `callgraph` and
`analyze_function`; at minimum, those tools should recognise an unparsed raw image and name the
raw-loader gap instead of emitting PE-only diagnostics. The image is a flat 1 MiB firmware with a
valid M68k vector table (`00ffce00 00000440` at offsets 0 and 4).

---

## D-002 — m68k SLEIGH spec does not implement CPU32 TBL instructions; 229 functions abort, 5 silently misdecode
**Severity: Critical for CPU32 targets**

Repro A (abort):

```bash
$LOCUTUS call disassemble '{"path":"binaries/12587603-2004-Corvette-M6.bin","arch":"m68k","offset":5846,"length":64,"base_address":5846,"count":12}'
```

Observed: rc 1, `sleigh-disasm-failed: upstream error: r0x000016e0: Unable to resolve constructor`.
Reference: `ida-legacy/...sanitized.asm` `sub_16D6` at 0x16D6 has `tblun.w (a0),d0` at 0x16E0 (bytes `f812...` family).

Repro B (silent misdecode — worse than an error):

```bash
$LOCUTUS call disassemble '{"path":"binaries/12587603-2004-Corvette-M6.bin","arch":"m68k","offset":409446,"length":32,"base_address":409446,"count":4}'
```

Observed: bytes at 0x63F66 `f8126140` decode as `fmove.l FP2, (A2)`.
Reference: the same 4 bytes are `tblu.w (a2),d6` (`sub_63E94` in
`ida-legacy/12587603-2004-Corvette-M6.sanitized.asm`, lines 254356 and 254373).
The decoder has no error and no warning — it reports a valid FPU instruction for a CPU32 table lookup.

Scope measured by `campaign/scripts/decoder_coverage.py` (1,406 IDA `MakeFunction` starts):

| Population | n | decode OK | abort | silent misdecode |
|---|---:|---:|---:|---:|
| all reference functions | 1,406 | 1,177 | 229 | 5 |
| functions containing a TBL (`tbls/tblu`) instruction | 234 | 0 | 229 | 5 |
| functions with no TBL instruction | 1,172 | 1,172 | 0 | 0 |

Reference asm contains 642 TBL instruction lines (430 `tblu.w`, 119 `tbls.w`, 53 `tblu.b`,
12 `tblun.w`, 9 `tbls.b`, 6 `tblu.l`, 5 `tbls.l`, 4 `tblun.b`, 4 `tblsn.w`; grep of
`ida-legacy/12587603-2004-Corvette-M6.sanitized.asm`).

Decompiler consequence measured through the ELF-m68k wrapper
(`campaign/scripts/decompile_coverage.py`, `campaign/traces/decompile-coverage.json`, 1,406
selectors, `skip_inventory:true`): 1,111 clean, 241 truncated (`halt_baddata`), 54
`engine_error` with no pseudocode. Of the 234 direct-TBL functions, 0 are clean (227 truncated,
7 engine errors), and 44 TBL-free functions cascade into a TBL instruction reached through a
jump table or callee (e.g. `sub_2639A` is `movea.l off_89F2C(d0.w*4),a2; jmp (a2)` and fails at
`r0x00031550: Unable to resolve constructor`, bytes `f8393140`). Of the 54 engine errors, 51
name an instruction whose first byte is `f8xx` (TBL family).

Root cause pointer: `crates/locutus-cli/src/tools/disassemble.rs:411` maps `"m68k"` to
`68000:BE:32:MC68020`, and the decompiler path resolves ELF `e_machine 4` to
`68000:BE:32:default:default` (`campaign/traces/wrap-decompile-440.json` engine block). Neither
specification is a CPU32 variant: F8xx is decoded as 68040 FPU `fmove` instead of CPU32 `TBLU`,
and some forms hit an unresolved constructor. A CPU32/MC68332 SLEIGH spec (or a CPU32 overlay)
is needed.

Expected: `tblu/tblun/tbls/tblsn` decode to table lookup instructions with CPU32 semantics;
an unsupported encoding errors at that instruction rather than being silently re-decoded as FPU.

---

## D-003 — `disassemble` returns zero instructions on any undecodable byte or at the end of the requested range
**Severity: High**

Repro A (one bad byte aborts everything already decoded):

```bash
$LOCUTUS call disassemble '{"path":"binaries/12587603-2004-Corvette-M6.bin","arch":"m68k","offset":1088,"length":600,"base_address":1088,"count":400}'
```

Observed: rc 1 `sleigh-disasm-failed: upstream error: r0x00000506: Unable to resolve constructor`; no `instructions` array in stdout (the error JSON only). The bytes from 0x440 to 0x4FD (Reset's 43 instructions) were perfectly decodable but are discarded because the linear run reaches the data word at 0x4FE/0x506.

Repro B (range ending on an instruction boundary aborts):

```bash
$LOCUTUS call disassemble '{"path":"binaries/12587603-2004-Corvette-M6.bin","arch":"m68k","offset":1088,"length":178,"base_address":1088,"count":100}'
```

Observed: rc 1 `sleigh-disasm-failed: upstream error: Unable to load 16 bytes at r0x000004f2`
(0x440+178 = 0x4F2, an instruction boundary). The decoder requires 16 bytes of lookahead at the end of the requested window; there is no "end of range" stop. Adding a 16-byte tail and a small `count` works, which is why the campaign's decoder probe had to pass an exact instruction count per function.

Expected: a bounded linear sweep returns the decoded prefix with a structured stop reason
(`truncated: true`, error address, exit 1 like other truncated scans), or a per-instruction
partial result; reaching the end of `length` is a normal stop, not an error.

Related observation: `offset:0,length:128` on the vector table fails with
`r0x00000000: Unable to resolve constructor` because the reset vector is data, not an instruction —
consistent with the lack of a vector-table reader (part of D-001), but it should produce a
`0`-instruction result with a data/undecodable marker, not the same hard failure.

---

## D-004 — `callgraph` self-refuses a valid 1-node m68k ELF graph with a coverage-accounting contradiction
**Severity: Medium**

Workaround input: `campaign/work/wrapped-m68k.elf` (generated by
`python campaign/scripts/make_elf_wrapper.py binaries/12587603-2004-Corvette-M6.bin campaign/work/wrapped-m68k.elf`).

```bash
$LOCUTUS call callgraph '{"path":"campaign/work/wrapped-m68k.elf"}'
```

Observed:
```json
"coverage": {
  "refusal_code": "not_provable_complete_claim",
  "refusal_detail": "population `nodes`: not_provable coexists with proved == considered (1) — a complete claim and an unbounded claim on the same population; the unbounded claim must go or the numbers must not be complete",
  "refused": true
},
"node_count": 1, "edge_count": 0, "roots": [1088]
```

The same image's `function_scan` returns the entry start cleanly with an evidence-only guard
(`machine Motorola MC68000 (0x0004): starts come from the image's own evidence only ... the
recursive descent that follows calls is x86/x64 and was not run`).

Expected: return the 1-node graph with the evidence-only guard (and `refused: false` or a
refusal that names the missing m68k descent), not a coverage-consistency refusal that hides a
valid graph.

---

## D-005 — `stack_string_scan` silently decodes a raw M68k image as x86-64
**Severity: High (fabricated analysis on the wrong architecture)**

```bash
$LOCUTUS call stack_string_scan '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
```

Observed:
```json
{"format":"raw","bits":64,"instructions_decoded":443889,"candidates":[],"candidates_truncated":false}
```
`raw_bits` accepts only 32 or 64 (`campaign/tools-manifest.json` schema for
`stack_string_scan`). Nothing in the response flags that the image is big-endian CPU32/M68k and
that 443,889 "instructions" are x86-64 reads of non-code bytes.

Expected: an architecture selector / detection path for raw images (including m68k), or a
refusal by name ("raw fallback decodes x86 only; image architecture unknown/unrecognised") so a
zero-candidate run is never presented as an x86-64 analysis of M68k bytes.

---

## D-006 — minor: raw ELF32 m68k refused by `function_scan` when the ELF has no section headers
**Severity: Low/Medium (affects valid program-header-only ELF images)**

A minimal ELF32 BE m68k with one PT_LOAD and `e_entry=0x440` but `e_shoff=0/e_shnum=0` is refused:
`ELF image has no section header table (e_shoff/e_shnum are 0); function-scan v1 discovers ELF
functions from symtab, .eh_frame and the entry point, all named by sections`.
Since `e_entry` is in the ELF header (no section needed), a valid sectionless ELF could at least
yield the entry point. The wrapper used for this campaign had to add a synthetic `.text` +
`.shstrtab` section pair to proceed.

---

## D-007 — minor: `triage` blames fast-decomp for the signature-field refusal when architecture itself is unresolved
**Severity: Low**

From `campaign/traces/01-triage.json`: field `architecture` is `refused` (`unrecognised
container`), while field `signature` is `refused` with
`{"capability":"fast_decomp","engine":"fast-decomp","health":"unsupported_arch","supported_architectures":["x86_64"]}`.
The refusal shape implies an architecture was known and found unsupported; here no architecture
was established at all. Expected: signature refusal keyed on the unresolved container/architecture
(or on the absent fast-decomp engine only after architecture is known).
---

## D-008 — base-0 SREC/IHEX image collides with the synthetic PE header area in the segmented-image adapter
**Severity: Medium (blocks the only flat-image loader path at the natural flash base)**

Repro (build the SREC with `campaign/scripts/make_srec.py`, which is a campaign-side
conversion exercising Locutus's native `image_format=srec` support):

```bash
python campaign/scripts/make_srec.py binaries/12587603-2004-Corvette-M6.bin campaign/work/image-entry440.srec 0 440
$LOCUTUS call function_scan '{"path":"campaign/work/image-entry440.srec"}'
$LOCUTUS call callgraph     '{"path":"campaign/work/image-entry440.srec"}'
$LOCUTUS call decompile     '{"path":"campaign/work/image-entry440.srec","selectors":["0x440"]}'
```

Observed (rc 1 on all three):
`segment at 0x0 falls inside the synthetic PE header area (0x200); cannot preserve its
absolute address in a PE adapter`

The same SREC with a `0x1000` base works (`campaign/work/image-base1000.srec`) — the adapter
internally maps segmented images into a synthetic PE whose header occupies the first 0x200
bytes, so image base 0 is unrepresentable. Expected: a segmented-image adapter that does not
occupy image address space with a fake PE header (or an explicit base-offset option), so a
flash image mapped at 0x000000 can be analysed without shifting every address.

---

## D-009 — segmented-image (IHEX/SREC) analysis silently defaults to x86-64 on M68k bytes
**Severity: High (wrong-architecture analysis returned as valid counts)**

Repro:

```bash
python campaign/scripts/make_srec.py binaries/12587603-2004-Corvette-M6.bin campaign/work/image.srec 0 440
$LOCUTUS call xref_scan '{"path":"campaign/work/image.srec"}'
# and, at a 0x1000-shifted base so the PE adapter accepts it:
python campaign/scripts/make_srec.py binaries/12587603-2004-Corvette-M6.bin campaign/work/image-base1000.srec 1000 1440
$LOCUTUS call function_scan '{"path":"campaign/work/image-base1000.srec"}'
```

Observed:

- `xref_scan` (base 0): rc 1 (`truncated: true`), **count 877**, `analysed_bytes 22446`,
  xrefs such as `js short 0000000000000411h`; guard: `segmented map decoded as x86-64;
  IHEX/SREC carry no machine metadata, so the caller's arch choice is an assumption, not a
  fact from the image`. The caller has no m68k choice: the `arch` enum for `function_scan`,
  `xref_scan` and `callgraph` is `["x86-64","x86-32"]` (`campaign/tools-manifest.json`), and the
  limitation says other architectures are not decoded.
- `function_scan` (base 0x1000): rc 0, **count 5**, functions at `0x1000` (entry),
  `0x2525f`, `0x672fa`, `0x67304`, `0x863c0` (four `heuristic` low-confidence). Subtract the
  `0x1000` base: `0x0`, `0x2425f`, `0x662fa`, `0x66304`, `0x853c0` — **0 of 5** are in the
  1,406-reference function set. The synthetic-PE guards on the response talk about `.pdata`,
  COFF symbol tables, RSDS/PDB — an x86 PE analysis applied to big-endian M68k bytes.
- `callgraph` on the same SREC returns `refused: true` with `refusal_code:
  empty_population_unproven` (0 call sites) and `entry_point: 0x1000`.

Expected: an m68k architecture option for segmented maps (or detection from the vector
table / user-supplied arch), and a refusal rather than an x86-64 decode when the only
available decoder does not match the image. Returning 877 x86-64 xrefs / 5 x86 heuristic
function starts for M68k bytes is the same class of failure as D-005.

---

## D-010 — minor: segmented-image `function_scan`/`callgraph` report `entry_point` as the segment base, not the S7 entry address
**Severity: Low**

Repro: `campaign/work/image-base1000.srec` has S7 entry `0x1440` and is mapped at base `0x1000`.

```bash
$LOCUTUS call binary_overview '{"path":"campaign/work/image-base1000.srec","image_format":"srec"}'
$LOCUTUS call function_scan   '{"path":"campaign/work/image-base1000.srec"}'
```

Observed: `binary_overview` reports `entry: 5184` (`0x1440`) and
`segmented_image.entry_address: 5184`; `function_scan` and `callgraph` report
`entry_point: 4096` (`0x1000`, the segment base). Expected: the entry address from the
S-record (or a refusal if the entry lies outside the mapped segment), consistent with
`binary_overview`.

---

## D-011 — minor: `ihex_image` on a binary file reports a UTF-8 read error instead of "not an Intel HEX file"
**Severity: Low**

Repro:

```bash
$LOCUTUS call ihex_image '{"path":"binaries/12587603-2004-Corvette-M6.bin"}'
```

Observed: rc 1, `tool ihex_image via provider file: execution failed: ihex read: stream did
not contain valid UTF-8`. The input is a binary flash image, not an Intel HEX text file.

Expected: a format refusal that names the file as not Intel HEX (missing `:` record syntax /
start code), consistent with the tool's own description ("Static Intel HEX parser ... refuses
by line on malformed records") rather than a text-encoding error that gives no hint about the
format. Severity low: the refusal is honest, only the diagnostic is misleading.


---

## D-012 — minor: `definitions_path` `records` are not range-checked in `artifact_mapping`
**Severity: Low**

Repro:

```bash
cat > campaign/work/definitions-record-oor.json <<'JSON'
{"schema":"locutus.definitions.v1","records":[{"name":"OutOfRangeRecord","address":"0xFFFF0000","layout":[{"name":"f","offset":0,"length":4}]}]}
JSON
$LOCUTUS call binary_overview '{"path":"binaries/12587603-2004-Corvette-M6.bin","definitions_path":"campaign/work/definitions-record-oor.json"}'
```

Observed: the record is returned (`address: 4294901760`, layout `{name:f, offset:0, length:4}`)
while `definitions.artifact_mapping` reports `annotations_total: 0`, `in_range: 0`,
`out_of_range: 0` — the record address lies far outside the 1 MiB artifact and is not counted
or flagged (contrast annotations and `checksum_regions_out_of_range`, which are checked).

Expected: `artifact_mapping` should account for record addresses too (total/in_range/out_of_range
or a `records_total` field with range status), or a record outside the artifact should be a
named refusal.


---

## D-013 — `symbols` refuses ELF32 m68k while `function_scan` reads the same `.symtab`
**Severity: Low/Medium (inconsistent symbol surface on a supported-parser file)**

Repro (campaign-side wrapper with 1,406 reference `STT_FUNC` symbols, generated by
`campaign/scripts/make_elf_symbol_wrapper.py`):

```bash
$LOCUTUS call function_scan '{"path":"campaign/work/wrapped-m68k-symtab.elf"}'
$LOCUTUS call symbols       '{"path":"campaign/work/wrapped-m68k-symtab.elf"}'
```

Observed:

- `function_scan`: rc 0, `count: 1407`, `totals.symtab: 1406`, `totals.entry: 1`,
  `evidenced: 1407`; symbols returned with names (`0x54c` → `sub_54C`, etc.); 1,406/1,406
  reference `MakeFunction` starts matched plus `Reset` at `0x440` as entry.
- `symbols`: rc 1, `e_machine 0x4 on ELF32 is not a covered image: symbol recovery and
  xref-scan on ELF decode ELF64 x86-64, ELF32 MIPS and ELF32 ARM only`.

Expected: the ELF symbol-listing surface should cover the same `e_machine` the ELF
`function_scan` path already parses (or both should refuse consistently); a shared ELF32 m68k
with a valid `.symtab` should not have one tool list 1,406 named functions and the other say
the machine is unsupported.


---

## Post-improvement status (worktree diff, not landed on main)

Worktree `I:/phy6-code/locutus-wt-campaign` (base `62e9bb8c`, 3 files +229/-8, patch in
`I:/phy6-code/locutus/inbox/flat-firmware-m68k-cpu32/evidence/proposed-cpu32-raw-decompile.patch`)
addressed the two Critical blockers:

- **D-002 (CPU32 TBL)** — fixed in worktree: EM_68K ELF `e_flags` `EF_M68K_CPU32` resolves
  `68000:BE:32:CPU32`; raw disassemble accepts `cpu32`/`m68k-cpu32`/`mc68332`. Per-function
  decode probe now 1,406/1,406 OK, 0 abort, 0 silent misdecode. TBL functions decompile
  (e.g. `sub_16D6` 520-char clean pseudocode with `tableLookup`/`interpolate`).
- **D-001 (flat/raw loader)** — partially fixed in worktree: `decompile` now accepts a flat
  raw MC68k CPU32 image (`arch=cpu32`, optional `base_address`) via a minimal ELF32 BE
  adapter with `EF_M68K_CPU32`. Full `decompile` probe: 1,399 clean, 3 truncated, 4
  `ENGINE_ERROR` out of 1,406 (was 1,111 clean with 234/234 TBL functions failing via an
  ELF wrapper). Still open: raw loader is not wired into `binary_overview`, `triage`,
  `function_scan`, `callgraph`, `analyze_function`, `xref_scan`, `symbols`, `plan`,
  `inspect_address_context`; raw MC68k function discovery is absent (decompile needs
  `inventory_path` + `symbol_map`); M68k xref decoder and ELF32 m68k `symbols`/`xref_scan`
  are absent; residual 7 engine/extent failures; P3/P4/P5/D-012/D-011 items remain.
