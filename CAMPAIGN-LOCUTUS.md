# Locutus dogfood campaign — GM P59 OS 12587603

**Status:** open, 2026-12-31
**Repo:** `phy6heavyindustries/12587603-Locutus` (fork of `phy6heavyindustries/12587603-Ghidra`)
**Local clone:** `F:\phy6-code\ecu\12587603-Locutus`

## Objective

Stress-test **Locutus** (PHY6's own reverse-engineering engine) by re-running this
project's P59 / OS 12587603 campaign with Locutus in place of Ghidra.

This repo already contains the completed Ghidra/IDA campaign, so it doubles as the
answer key. The question is not "can Locutus open the binary" — it is how far
through the campaign Locutus can get on its own, where its output diverges from
the reference work, and what breaks.

## Target

- GM P59 PCM — OS **12587603** — 1 MiB flash image — MC68332 / CPU32 (M68k, 68000 mode).
- Image (working copy): `binaries/12587603-2004-Corvette-M6.bin`, 1,048,576 bytes.
  Note: `binaries/*.bin` is gitignored — the image is on disk, not in git.

## Reference material in this repo (answer key — read-only)

| Artifact | What it is |
|---|---|
| `data/12587603.csv` | 4,796 calibration entries (MODULE, LABEL, ADDRESS, ACCESS, UNITS, COMMENT) |
| `data/12587603.xdf`, `data/12587603.csv.xdf` | XDF definitions — 488 tables, 793 constants, 57 flags |
| `docs/00..37*.md` (50 files) | Subsystem reference, addresses verified against the disassembly |
| `ida-legacy/12587603-2004-Corvette-M6.sanitized.asm` | 938,208-line IDA disassembly |
| `ida-legacy/12587603-2004-Corvette-M6.sanitized.idc` | IDA naming/comment script — the address → label map |
| `ghidra/Import12587603.java` | Ghidra importer used to build the Ghidra project |
| `docs/archive/upstream-README.md` | Original upstream (NatePlaysWithCars/12587603) README |

## Rules of engagement

1. Do not edit the Ghidra artifacts, docs, or data files — they are the ground truth.
2. Campaign outputs (reports, scripts, traces, intermediate artifacts) go under `campaign/`.
3. Every claim about a Locutus defect needs a repro command and observed-vs-expected output.
4. Numbers taken from the reference must be cited to the file they came from.

## Deliverables

1. **Coverage & divergence report** — what Locutus produces vs the reference: function
   boundaries, label coverage, xrefs, data typing, string recovery, decompiler output.
2. **Defect list** — each failure with a minimal repro and severity.
3. **Scorecard** — quantitative comparison against the answer key (counts per stage).
4. **Repro commands** — exact Locutus invocations used, so the run is repeatable.

## Where Locutus lives

- Source (Gitea origin `truenas.cognami.arpa:30008/phy6/locutus.git`): `I:\phy6-code\locutus`
- Agent build/gate rules: `docs/agents/README.md`; machine setup: `docs/agents/setup.md`
- Campaign workspace: `I:\phy6-code\locutus-workspace` (see `campaign9-botslab/` for the runbook pattern)