# Campaign outputs — L2 Campaign 12587603 (Locutus dogfood)

Campaign outputs land here. The reference material above the `campaign/` folder is read-only
ground truth — see `../CAMPAIGN-LOCUTUS.md`.

| File | Contents |
|---|---|
| `LOCUTUS-COMPARISON.md` | Locutus vs stock REA/Ghidra comparison, improvements, before/after, repro |
| `REPORT.md` | Stage-by-stage report, scorecard table, divergences |
| `defects.md` | Defect list with minimal repro, observed vs expected, severity |
| `scorecard.json` | Machine-readable per-stage counts |
| `reference-stats.json` | Answer-key statistics extracted from `data/`, `ida-legacy/`, `binaries/` |
| `locutus-build-info.json` | Locutus build identity under test |
| `tools-manifest.json` | `locutus tools --json` snapshot (161 tools) |
| `assets/hero-ecu-archangel.png` | Campaign hero image (archangel's sword piercing the ECU) |
| `scripts/` | Repro scripts and `run_all.sh` |
| `traces/` | Raw Locutus outputs for every stage |
| `work/` | Ignored generated adapters/caches (regenerable; never committed) |