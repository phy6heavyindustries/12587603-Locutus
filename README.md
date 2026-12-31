# 12587603-Locutus

<img src="campaign/assets/hero-ecu-archangel.png" alt="An archangel drives a luminous sword into a car ECU on a cracked stone altar" width="100%">

*The open reverse-engineering reference for GM P59 OS 12587603 — the universal donor
LS1/LS2 operating system — plus a Locutus dogfood campaign that took the same firmware
apart with PHY6's evidence-first RE workbench.*

## What this is

This repo is the community reference for the **GM P59 PCM running OS 12587603** — the
universal donor 1 MB operating system found in 2004+ Corvette, Silverado, Escalade, GTO,
and swaps. The original purpose is tuning and custom-code development: know what the
factory code actually does, where every table and scalar lives, what units and layouts it
uses, and which hooks are safe to touch. It is built on **LegacyNsfw's** 4,796-entry label
catalog, IDA disassembly and naming scripts, ported to free open-source Ghidra and extended
with 50 verified subsystem docs whose addresses are checked against the 68k disassembly.

**One-paragraph Locutus note:** this repo also runs a **Locutus dogfood campaign** on the
same image. On the stock build Locutus refused the raw flat image; after a general CPU32
ELF-flag fix and a raw flat-image decompile adapter, it now decodes **1,406/1,406
functions** with zero errors and decompiles **1,399/1,406 clean** (with the reference
inventory and symbol map), versus 1,111 clean and 234 CPU32-TBL failures through an ELF
workaround. Same image, same answer key, evidence-carrying JSON instead of a manual
project: see **[campaign/LOCUTUS-COMPARISON.md](campaign/LOCUTUS-COMPARISON.md)** for the
full compared numbers, defects, scorecard, traces and repro scripts.

---

## What was discovered here — and what is new beyond the upstream forks

The original LegacyNsfw fork shipped the label catalog, IDA scripts, sanitized asm and a
template XDF, and noted that real-world conversions and Ghidra support were still missing
("no information yet to convert the ROM values to real-world units"; "[when] Ghidra has
CPU32 support …"). The PHY6 Ghidra campaign added the verified reference below: every
address cross-checked against the disassembly, the subsystem behaviour traced, and raw
values extracted from the stock binary.

### Calibration tables, formulas and extracted values

| Discovery | What you get | Read |
|---|---|---|
| Full calibration catalog | **4,796 labels**, 488 tables / 793 constants / 57 flags in CSV + XDF | [data/](data/), [docs/03-calibration-addresses.md](docs/03-calibration-addresses.md) |
| Verified conversion formulas | RPM (`raw / 5.12`), MAP, spark (`raw × 0.3515625 − 22.5`), VE (`raw / 655.36`), IAT/ECT (`°C = raw/64 − 40`), TPS, VSS, AFR/lambda, injector ms, MAF, knock, gear bytes | [docs/13-tuning-formulas.md](docs/13-tuning-formulas.md) |
| Internal formula traces | `sub_16D6` interpolation (`tblu.w`/`tblun.w` + mulu/adda + bias `0x80`), VE lookup row/column axes, baro reference register `FFFFB292`, RPM clamp `0x800..0xA000` with `>>3`, column step 400 RPM, stride `0x28` | [docs/99-internal-formulas.md](docs/99-internal-formulas.md) |
| Actual stock values extracted | Main VE table 17×20 (680 B at `0x8442`, `raw/655.36`), high-octane spark 17×20 at `0x10890`, RPM limiters, fan thresholds, stoich table, AC thresholds, COT levels, EGR flag, shift light, idle targets | [docs/43-extracted-tables.md](docs/43-extracted-tables.md) |
| Limits and protection schedule | Fuel-cut redline at 6,200 RPM (`KE_PN_ENGINE_OVERSPEED_HIGH/LOW` at `0xBAE2`/`0xBAE0`, raw `0x7BFB`/`0x7C00`), cold-engine protection 4,000 RPM, ETC governor 9,000 RPM at `0x9A82`, overspeed lamp at `0x9A96` | [docs/10-fuel-cut-limiter.md](docs/10-fuel-cut-limiter.md), [docs/33-engine-protection.md](docs/33-engine-protection.md) |
| Fan / AC / COT / O2 / EGR / EVAP / AIR / shift-light setpoints | Verified labels, thresholds and behaviour for the emissions and body-control subsystems | [docs/22-egr.md](docs/22-egr.md) through [docs/29-cot-converter.md](docs/29-cot-converter.md) |

### How the original code works

Every chapter is traced from the 68k listing, not guessed from XDF names:

- **Control flow & scheduler** — reset vector (`SP 0x00FFCE00`, `PC 0x000440`), reset
  chip-select setup, `sub_AA0` main loop, `DoLoopA–G` task dispatcher:
  [docs/00-boot-and-scheduler.md](docs/00-boot-and-scheduler.md),
  [docs/04-data-flow.md](docs/04-data-flow.md),
  [docs/05-function-reference.md](docs/05-function-reference.md).
- **Fuel, spark, air and idle** — VE / Dyna-Air chain, injector pulse, PE mode, fuel trim,
  base spark, knock retard, launch spark (`sub_3BDC4`), flat-foot-shift spark
  (`sub_2FC1E`), idle/IAC and ETC throttle follower:
  [docs/07-fuel-system.md](docs/07-fuel-system.md),
  [docs/08-etc-control.md](docs/08-etc-control.md),
  [docs/08-idle-and-sensors.md](docs/08-idle-and-sensors.md),
  [docs/09-spark-calculation.md](docs/09-spark-calculation.md),
  [docs/11-knock-control.md](docs/11-knock-control.md),
  [docs/11-flex-fuel.md](docs/11-flex-fuel.md).
- **Limiters & protection** — overspeed fuel cut with hysteresis (`sub_30368`), clutch
  DFCO (`sub_30566`), torque management (BTM/TCS/abuse), misfire detection by crank
  acceleration, overheat/cylinder-deactivation shutdown:
  [docs/10-fuel-cut-limiter.md](docs/10-fuel-cut-limiter.md),
  [docs/30-misfire-detection.md](docs/30-misfire-detection.md),
  [docs/32-torque-management.md](docs/32-torque-management.md),
  [docs/33-engine-protection.md](docs/33-engine-protection.md).
- **Comms & diagnostics** — J1850 VPW/68HC58 DLC registers, mode dispatcher, flash kernel
  modes, DTC/MIL storage, C2 serial message catalog and QADC scan queue, diagnostic module
  reference: [docs/12-vpw-protocol.md](docs/12-vpw-protocol.md),
  [docs/18-dtc-and-mil.md](docs/18-dtc-and-mil.md),
  [docs/37-diagnostic-modules.md](docs/37-diagnostic-modules.md),
  [docs/42-c2-messages-qadc.md](docs/42-c2-messages-qadc.md).
- **Engine mechanics** — cranking and power management, EOIT injector timing,
  piston-slap/speedometer/fuel-pump logic, cruise control PID, automatic transmission
  scheduling, Corvette-specific features:
  [docs/20-cranking-power.md](docs/20-cranking-power.md),
  [docs/21-piston-slap-speedo-fuelpump.md](docs/21-piston-slap-speedo-fuelpump.md),
  [docs/31-cruise-control.md](docs/31-cruise-control.md),
  [docs/34-eoit.md](docs/34-eoit.md),
  [docs/35-transmission.md](docs/35-transmission.md),
  [docs/36-corvette-features.md](docs/36-corvette-features.md).

### Hardware, checksums and custom-code hooks

- **Memory layout & free space** — 13 segments (Boot, Param1/2, Calibration, OS1–OS4,
  OS5–OS7, RAM_00, RAM_FF), ~340 KB free: OS5 `0x0A0000` 64 KB, OS6 `0x0C0000` 64 KB, OS7
  `0x0E0000` 64 KB, Param1 `0x4000` 8 KB. OS5/OS6/OS7 are **not checksummed**, which is why
  Boost OS puts custom code there:
  [docs/01-segment-map.md](docs/01-segment-map.md),
  [docs/40-checksum-and-final.md](docs/40-checksum-and-final.md).
- **Hardware & boot** — MC68332/CPU32 specs, 256-entry interrupt vector table, chip-select
  map, TPU/QADC init, boot ROM, 68332 bus/pinout:
  [docs/39-hardware-register-map.md](docs/39-hardware-register-map.md),
  [docs/41-boot-rom-and-tpu.md](docs/41-boot-rom-and-tpu.md),
  [docs/44-architecture-and-emulation.md](docs/44-architecture-and-emulation.md),
  [docs/06-sensor-inputs.md](docs/06-sensor-inputs.md).
- **Boost OS V3.4 decoded** — binary diff of stock vs Boost OS: 9,267 changed bytes,
  51 regions, 6 JSR hook sites, ~9.2 KB custom code in OS5 gap, ~7.6 KB data in OS7. Three
  VE lookup sites `0x079B92`, `0x07A176`, `0x07A95E` replace `lea 0x8442,a0` with a JSR to
  `0x0D0558`, which swaps the VE table pointer above MAP thresholds. EGR solenoid is
  repurposed for boost control and the EGR ADC for a wideband input:
  [docs/15-boost-os-analysis.md](docs/15-boost-os-analysis.md),
  [docs/16-boost-os-community.md](docs/16-boost-os-community.md),
  [docs/17-open12587603-plan.md](docs/17-open12587603-plan.md).
- **Rebuild plan & open patcher** — `tools/open12587603.py` and the `OPEN12587603.md`
  charter define the open, auditable feature set (VE expansion, launch control, FFS,
  2-step, flex fuel, boost spark, wideband CL) with exact byte offsets and rationale:
  [OPEN12587603.md](OPEN12587603.md), [tools/](tools/).
- **Software ecosystem** — every PCM Hammer / TunerPro / PCMLogger / Universal Patcher /
  flash tool and where it fits: [docs/45-software-ecosystem.md](docs/45-software-ecosystem.md).
- **Deep-dive tail** — remaining subsystems, OS infrastructure, VATS/security, CCP/EVAP,
  air pump, AC, fans, O2, diagnosis modules:
  [docs/19-remaining-subsystems.md](docs/19-remaining-subsystems.md),
  [docs/38-os-infrastructure.md](docs/38-os-infrastructure.md) and the full
  [docs/README.md](docs/README.md) index.

---

## What this unlocks for custom ECU tuners

1. **Build or repair an XDF from the bytes.** The CSV gives all 4,796 labels and addresses;
   the XDFs give table/constant structure; [docs/13-tuning-formulas.md](docs/13-tuning-formulas.md)
   gives the verified raw-to-engineering conversions; [docs/99-internal-formulas.md](docs/99-internal-formulas.md)
   gives the exact axis math and stride (for example VE: 17×20 words, stride `0x28`,
   `raw/655.36`, pressure row index from baro/MAP `FFFFB292`, RPM columns from `FFFFA562`
   clamped `0x800..0xA000`, step 400 RPM). Use [docs/43-extracted-tables.md](docs/43-extracted-tables.md)
   to sanity-check your XDF against the real stock values.
2. **Change the limits you actually want.** Fuel-cut redline is the `0xBAE2`/`0xBAE0`
   pair at 6,200 RPM; the 9,000 RPM ETC governor at `0x9A82` is a safety cap, not the
   rev limit; cold-engine protection sits at 4,000 RPM. Fan thresholds, AC cutoffs, COT
   levels, idle targets and shift-light flags are all mapped with units and side effects
   in the subsystem docs.
3. **Enable factory features with calibration only.** Launch-control spark (`sub_3BDC4`),
   flat-foot-shift spark (`sub_2FC1E`), two-step/fuel-cut limiters and flex-fuel enable
   (`KE_FLEX_FUEL_EQUIPPED` at `0xB7AC`) already exist in the stock OS; the docs tell you
   which calibrations to change and why. See
   [docs/11-flex-fuel.md](docs/11-flex-fuel.md),
   [docs/17-open12587603-plan.md](docs/17-open12587603-plan.md) and
   [OPEN12587603.md](OPEN12587603.md).
4. **Write safe custom 68k code.** Use the hook map, `sub_16D6` interpolation routine,
   VE lookup sites at `0x079B92`/`0x07A176`/`0x07A95E` and the `0x0D0558` VE-expansion
   pattern from Boost OS, then place code in checksum-free OS5/OS6/OS7 (`0x0A0000`,
   `0x0C0000`, `0x0E0000`) and tables in the 64 KB gaps; reserve `0x4000` Param1 for
   small patches. Hardware reuse options (EGR solenoid → boost control, EGR ADC →
   wideband) come from the Boost OS diff and hardware map.
5. **Log and verify.** Verified RAM addresses for RPM (`FFFFA562`), MAP/baro
   (`FFFFB296`/`FFFFB292`), VSS (`FFFFAEC0`), gear (`FFFFA3AF`), clutch (`FFFFA3AB`) and
   fuel-cut state (`FFFFA93C`) are in
   [docs/02-ram-address-map.md](docs/02-ram-address-map.md); the
   [data flow doc](docs/04-data-flow.md) shows what feeds what, so you can confirm a
   calibration change reaches the intended output.
6. **Use AI agents or scripts as collaborators.** `docs/` is structured markdown so an
   agent can load the reference and answer "which table feeds VE" or "what is the hook
   at 0x79B92"; `tools/open12587603.py` is the open patcher, and the Locutus campaign
   shows how an evidence-first tool documents its own limits.

---

## Repository map

| Path | Contents |
|---|---|
| [docs/](docs/) | 50 verified subsystem reference chapters (start with [docs/README.md](docs/README.md)) |
| [data/](data/) | `12587603.csv` (4,796 labels), `.xdf` (488 tables / 793 constants / 57 flags), PID lists |
| [ida-legacy/](ida-legacy/) | LegacyNsfw IDA database script + 938,208-line sanitized disassembly |
| [ghidra/](ghidra/) | `Import12587603.java` — apply the 4,796 labels in Ghidra |
| [binaries/](binaries/) | stock 1 MiB image (`12587603-2004-Corvette-M6.bin`) |
| [tools/](tools/) | `open12587603.py`, CSV↔XDF and PID-label scripts |
| [campaign/](campaign/) | Locutus dogfood report, defects, scorecard, traces, hero; see [LOCUTUS-COMPARISON.md](campaign/LOCUTUS-COMPARISON.md) |
| [CAMPAIGN-LOCUTUS.md](CAMPAIGN-LOCUTUS.md) | binding rules for the Locutus dogfood lane |

### Ghidra quick start (original answer-key route)

```bash
analyzeHeadless <project_dir> P59_12587603 \
  -import binaries/12587603-2004-Corvette-M6.bin \
  -processor "68000:BE:32:default" \
  -loader BinaryLoader -loader-baseAddr 0x0 \
  -postScript Import12587603.java
```

Or load the pre-built `P59_12587603.gar` from Releases in Ghidra 11+.

### Key calibration addresses

| Label | Address | Purpose |
|---|---|---|
| `K_MAIN_VOLUMETRIC_EFFICIENCY` | `0x00008442` | Main VE table (17×20 words, raw/655.36) |
| `KA_MAIN_OT_HIGH_OCTANE` | `0x00010890` | High-octane spark table |
| `KA_MAIN_OT_LOW_OCTANE` | `0x00010E3A` | Low-octane spark table |
| `KV_ENGINE_SPEED_LIMIT` | `0x00009A82` | ETC governor RPM limit |
| `KE_PN_ENGINE_OVERSPEED_HIGH` | `0x0000BAE2` | Fuel-cut entry (~6,200 RPM) |
| `KE_PN_ENGINE_OVERSPEED_LOW` | `0x0000BAE0` | Fuel-cut re-enable (~6,200 RPM) |

### Binary provenance & license

`binaries/12587603-2004-Corvette-M6.bin` is the original stock image from the LegacyNsfw
fork (initial commit `1b0c7ea`, 2020-04-18; relocated to `binaries/` in `ba19853`). It is
tracked as the reference image and is already public upstream; `binaries/*.bin` ignores any
new binary drops and `campaign/work/` ignores generated adapters and caches.

MIT License — see [LICENSE](LICENSE).

## Credits

- **LegacyNsfw** — original reverse engineering, IDA scripts, 4,796-entry CSV catalog and
  sanitized disassembly
- **Anonymous hero** — the dumpster-dive calibration label data
- **PCM Hammer team** — flash kernel, VPW/J1850 documentation
- **turbo_v6 / bubba2533** — Boost OS V3.4, the reference custom OS
  ([YouTube](https://www.youtube.com/@turbo_v6) · [Patreon](https://www.patreon.com/turbo_v6) · [pcmhacking.net](https://pcmhacking.net/forums/viewtopic.php?t=8172))
- **pcmhacking.net community** — years of tuning knowledge
- **Ghidra community** — free reverse engineering for everyone
- **PHY6 Heavy Industries** — the verified subsystem reference, Ghidra port and Locutus
  dogfood campaign