#!/usr/bin/env bash
# L2 Campaign 12587603 — exact repro commands for every stage.
# Run from the campaign repo root: F:/phy6-code/ecu/12587603-Locutus
#
# LOCUTUS is the campaign's own detached-worktree build:
#   commit 62e9bb8c4e10f95467d16d0f85286fe006f9ae1d
#   exe sha256 59606dfc1bd434d78be82662e0138c48841bbec5a42d10b9a5297a2d7780c070
set -u
LOCUTUS=${LOCUTUS:-I:/phy6-code/locutus-wt-campaign/target/debug/locutus.exe}
BIN=binaries/12587603-2004-Corvette-M6.bin
T=campaign/traces
mkdir -p "$T" campaign/work

# --- build identity / reference baseline ------------------------------------
"$LOCUTUS" --version
"$LOCUTUS" build_info > campaign/locutus-build-info.json
"$LOCUTUS" tools --json > campaign/tools-manifest.json
"$LOCUTUS" doctor > "$T/00-doctor.txt"; echo "doctor exit=$?"
python campaign/scripts/extract_reference.py > /dev/null

# --- stage 1: discovery / intake --------------------------------------------
"$LOCUTUS" call file_identify   "{\"path\":\"$BIN\"}" > "$T/01-file_identify.json"
"$LOCUTUS" call binary_overview "{\"path\":\"$BIN\"}" > "$T/01-binary_overview.json"
"$LOCUTUS" call triage          "{\"path\":\"$BIN\"}" > "$T/01-triage.json"
"$LOCUTUS" investigate "$BIN" --budget 8 --json > "$T/01-investigate-budget8.json"
# vector table as code fails (it is data); no vector-table reader exists
"$LOCUTUS" call disassemble "{\"path\":\"$BIN\",\"arch\":\"m68k\",\"offset\":0,\"length\":128,\"base_address\":0,\"count\":40}" > "$T/02-disasm-vectors.json"
# bytes 0..7 of the image: 00ffce00 00000440 (SP 0x00FFCE00, PC 0x000440)

# --- stage 2: segmentation / address map ------------------------------------
# binary_overview parsed_sections elements_considered=0 for the raw image;
# no segment/base-address import tool. Manual base only:
"$LOCUTUS" call disassemble "{\"path\":\"$BIN\",\"arch\":\"m68k\",\"offset\":1088,\"length\":64,\"base_address\":1088,\"count\":12}" > "$T/02-disasm-reset.json"

# --- stage 3: function boundaries -------------------------------------------
"$LOCUTUS" call function_scan "{\"path\":\"$BIN\"}" > "$T/03-function_scan.json" 2>/dev/null
"$LOCUTUS" call callgraph     "{\"path\":\"$BIN\"}" > "$T/03-callgraph.json" 2>/dev/null
"$LOCUTUS" call analyze_function "{\"path\":\"$BIN\",\"selector\":\"0x440\"}" > "$T/03-analyze_function.json" 2>/dev/null
"$LOCUTUS" call ir_detect     "{\"path\":\"$BIN\"}" > "$T/03-ir_detect.json" 2>/dev/null
python campaign/scripts/decoder_coverage.py

# --- ELF-wrapper workaround probes (campaign-side, not a Locutus feature) ----
python campaign/scripts/make_elf_wrapper.py "$BIN" campaign/work/wrapped-m68k.elf
"$LOCUTUS" call binary_overview "{\"path\":\"campaign/work/wrapped-m68k.elf\"}" > "$T/wrap-binary_overview.json"
"$LOCUTUS" call function_scan   "{\"path\":\"campaign/work/wrapped-m68k.elf\"}" > "$T/wrap-function_scan.json"
"$LOCUTUS" call callgraph       "{\"path\":\"campaign/work/wrapped-m68k.elf\"}" > "$T/wrap-callgraph.json"

# --- stage 4: labels / symbols ----------------------------------------------
"$LOCUTUS" call symbols "{\"path\":\"$BIN\"}" > "$T/04-symbols.json" 2>/dev/null
"$LOCUTUS" call annotate "{\"path\":\"$BIN\",\"op\":\"set_name\",\"address\":\"0x8442\",\"name\":\"K_MAIN_VOLUMETRIC_EFFICIENCY\",\"project\":\"campaign/traces/annotate-probe.json\",\"dry_run\":false}" > "$T/04-annotate-set_name.json"
"$LOCUTUS" call annotate "{\"path\":\"$BIN\",\"op\":\"export\",\"format\":\"ida\",\"project\":\"campaign/traces/annotate-probe.json\",\"out\":\"campaign/traces/annotate-export.idc\",\"dry_run\":false}" > "$T/04-annotate-export.json"

# --- stage 5: xrefs ---------------------------------------------------------
"$LOCUTUS" call xref_scan "{\"path\":\"$BIN\"}" > "$T/05-xref_scan.json" 2>/dev/null
"$LOCUTUS" call xref_scan "{\"path\":\"campaign/work/wrapped-m68k.elf\"}" > "$T/wrap-xref_scan.json" 2>/dev/null

# --- stage 6: data typing ---------------------------------------------------
"$LOCUTUS" call annotate "{\"path\":\"$BIN\",\"op\":\"set_type\",\"address\":\"0x8442\",\"name\":\"K_MAIN_VOLUMETRIC_EFFICIENCY\",\"declaration\":\"int K_MAIN_VOLUMETRIC_EFFICIENCY;\",\"project\":\"campaign/traces/annotate-probe.json\",\"dry_run\":false}" > "$T/06-annotate-set_type.json"

# --- stage 7: decompilation -------------------------------------------------
"$LOCUTUS" call decompile "{\"path\":\"$BIN\",\"selectors\":[\"0x440\"]}" > "$T/07-decompile-raw.json" 2>/dev/null
"$LOCUTUS" call decompile_bulk "{\"path\":\"$BIN\",\"addresses\":[\"0x440\"]}" > "$T/07-decompile_bulk-raw.json"
"$LOCUTUS" call decompile "{\"path\":\"campaign/work/wrapped-m68k.elf\",\"selectors\":[\"0x440\"],\"max_wall_seconds\":120}" > "$T/wrap-decompile-440.json"
python campaign/scripts/decompile_coverage.py

# --- stage 8: calibration mapping -------------------------------------------
# No XDF/CSV parser tool exists: search the manifest
python - <<'PY'
import json
d=json.load(open('campaign/tools-manifest.json'))
hits=[t['name'] for t in d['tools'] if 'xdf' in json.dumps(t).lower() or 'calibration' in json.dumps(t).lower()]
print('tools mentioning xdf/calibration:', hits)
PY

# --- stage 9: strings recovery ----------------------------------------------
"$LOCUTUS" call strings "{\"path\":\"$BIN\"}" > "$T/09-strings-default.json"
"$LOCUTUS" call strings "{\"path\":\"$BIN\",\"limit\":1000000,\"min_length\":4}" > "$T/09-strings-full.json"
"$LOCUTUS" call stack_string_scan "{\"path\":\"$BIN\"}" > "$T/09-stack_string_scan.json" 2>/dev/null
python - <<'PY'
import json, re
b = open('binaries/12587603-2004-Corvette-M6.bin','rb').read()
ref = {(m.start(), m.group().decode()) for m in re.finditer(rb'[\x20-\x7e]{4,}', b)}
d = json.load(open('campaign/traces/09-strings-default.json'))
loc = {(s['offset'], s['value']) for s in d['strings']}
print('strings ref', len(ref), 'locutus', len(loc), 'exact_match', len(ref & loc))
PY
# --- segmented-image loader probes (native image_format=srec) ----------------
python campaign/scripts/make_srec.py "$BIN" campaign/work/image.srec 0 0
python campaign/scripts/make_srec.py "$BIN" campaign/work/image-entry440.srec 0 440
python campaign/scripts/make_srec.py "$BIN" campaign/work/image-base1000.srec 1000 1440
"$LOCUTUS" call binary_overview '{"path":"campaign/work/image-entry440.srec","image_format":"srec"}' > "$T/wrap-binary_overview-srec-entry440.json"
"$LOCUTUS" call function_scan '{"path":"campaign/work/image-entry440.srec"}' > "$T/srec-function_scan.json" 2>/dev/null
"$LOCUTUS" call callgraph '{"path":"campaign/work/image-entry440.srec"}' > "$T/srec-callgraph.json" 2>/dev/null
"$LOCUTUS" call xref_scan '{"path":"campaign/work/image-entry440.srec"}' > "$T/srec-xref_scan.json" 2>/dev/null
"$LOCUTUS" call symbols '{"path":"campaign/work/image-entry440.srec"}' > "$T/srec-symbols.json" 2>/dev/null
"$LOCUTUS" call decompile '{"path":"campaign/work/image-entry440.srec","selectors":["0x440"]}' > "$T/srec-decompile.json" 2>/dev/null
"$LOCUTUS" call binary_overview '{"path":"campaign/work/image-base1000.srec","image_format":"srec"}' > "$T/wrap-binary_overview-srec-base1000.json"
"$LOCUTUS" call function_scan '{"path":"campaign/work/image-base1000.srec"}' > "$T/srec1000-function_scan.json"
"$LOCUTUS" call callgraph '{"path":"campaign/work/image-base1000.srec"}' > "$T/srec1000-callgraph.json"

# --- definitions sidecar probe (definitions_path) ----------------------------
cat > campaign/work/definitions-small.json <<'JSON'
{"annotations":[
 {"name":"K_MAIN_VOLUMETRIC_EFFICIENCY","address":"0x8442","length":1,"unit":"gm*K/kPa","scaling":{"factor":0.1,"offset":0,"unit":"gm*K/kPa"}},
 {"name":"KA_MAIN_OT_HIGH_OCTANE","range":{"start":"0x10890","end":"0x10E3A"},"unit":"degrees"}
],"checksums":[{"id":"cal_checksum","algo":"sum16","regions":[{"start":"0x8000","end":"0x1FFFF","store":{"start":"0x500","len":4}}]}]}
JSON
"$LOCUTUS" call binary_overview '{"path":"'"$BIN"'","definitions_path":"campaign/work/definitions-small.json"}' > "$T/06-definitions-small.json"
python campaign/scripts/csv_to_definitions.py
"$LOCUTUS" call binary_overview '{"path":"'"$BIN"'","definitions_path":"campaign/work/csv-definitions.json"}' > "$T/08-definitions-csv.json"
"$LOCUTUS" call file_identify '{"path":"data/12587603.xdf"}' > "$T/08-xdf-file_identify.json"
"$LOCUTUS" call binary_overview '{"path":"data/12587603.xdf"}' > "$T/08-xdf-binary_overview.json"

# --- additional loader / label bootstrap probes -----------------------------
"$LOCUTUS" call firmware_carve '{"path":"'"$BIN"'"}' > "$T/01-firmware_carve.json"
"$LOCUTUS" call image_unpack '{"image":"'"$BIN"'"}' > "$T/01-image_unpack.json" 2>/dev/null
"$LOCUTUS" call ihex_image '{"path":"'"$BIN"'"}' > "$T/01-ihex_image.json" 2>/dev/null
python campaign/scripts/idc_to_definitions.py
"$LOCUTUS" call binary_overview '{"path":"'"$BIN"'","definitions_path":"campaign/work/ida-definitions.json"}' > "$T/04-definitions-ida.json"
python campaign/scripts/idc_to_symbolmap.py
"$LOCUTUS" call decompile '{"path":"campaign/work/wrapped-m68k.elf","selectors":["0x440"],"skip_inventory":true,"symbol_map":"campaign/work/ida-symbol-map.json","max_wall_seconds":120}' > "$T/07-decompile-440-symbolmap.json"
"$LOCUTUS" call decompile '{"path":"campaign/work/wrapped-m68k.elf","selectors":["0x30566","0x39f12","0x3a754","0x83986","0xaa0"],"skip_inventory":true,"symbol_map":"campaign/work/ida-symbol-map-full.json","max_wall_seconds":180}' > "$T/07-decompile-spotcheck.json"

# --- ELF symtab bootstrap probe (stages 3/4) --------------------------------
python campaign/scripts/make_elf_symbol_wrapper.py "$BIN" campaign/work/wrapped-m68k-symtab.elf
"$LOCUTUS" call function_scan '{"path":"campaign/work/wrapped-m68k-symtab.elf"}' > "$T/wrap-symtab-function_scan.json"
"$LOCUTUS" call symbols '{"path":"campaign/work/wrapped-m68k-symtab.elf"}' > "$T/wrap-symtab-symbols.json" 2>/dev/null
