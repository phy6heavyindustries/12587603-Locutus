# Campaign outputs — L2 Campaign 12587603 (Locutus dogfood)

Campaign outputs land here. The reference material above the `campaign/` folder is read-only
ground truth — see `../CAMPAIGN-LOCUTUS.md`.

| File | Contents |
|---|---|
| `REPORT.md` | Stage-by-stage report, scorecard table, divergences |
| `defects.md` | Defect list with minimal repro, observed vs expected, severity |
| `scorecard.json` | Machine-readable per-stage counts |
| `reference-stats.json` | Answer-key statistics extracted from `data/`, `ida-legacy/`, `binaries/` |
| `locutus-build-info.json` | Locutus build identity under test |
| `tools-manifest.json` | `locutus tools --json` snapshot (161 tools) |
| `scripts/` | Repro scripts and `run_all.sh` |
| `traces/` | Raw Locutus outputs for every stage |
| `work/` | Generated workaround input (`wrapped-m68k.elf`) |