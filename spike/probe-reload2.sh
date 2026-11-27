#!/bin/sh
# Pistes D/E : recharger le projet PUIS rétablir la base, dans cet ordre.
BIN=${BIN:-/bins/ls-rz4}
P=/tmp/q.rzdb
[ -f "$P" ] || rizin -q0 -B 0x400000 -c 'aaa' -c "Ps $P" "$BIN" >/dev/null 2>&1

parse() {
python3 - "$1" "$2" <<'PY'
import json, sys
raw = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')
objs, depth, start = [], 0, None
for k, ch in enumerate(raw):
    if ch == '{':
        if depth == 0: start = k
        depth += 1
    elif ch == '}':
        depth -= 1
        if depth == 0 and start is not None:
            try: objs.append(json.loads(raw[start:k+1]))
            except Exception: pass
            start = None
ij = next((o for o in objs if "core" in o), {})
pdf = next((o for o in objs if "ops" in o), {})
ops = pdf.get("ops", [])
print(f"   {sys.argv[2]}: baddr={ij.get('bin',{}).get('baddr')} ops={len(ops)} "
      f"invalides={sum(1 for o in ops if o.get('type')=='invalid' or o.get('bytes')=='ff')} "
      f"premier={[(hex(o['offset']), o.get('bytes'), o.get('disasm')) for o in ops[:1]]}")
PY
}

echo "===== piste D : Po puis e bin.baddr puis oo ====="
rizin -q0 -c "Po $P" -c 'e bin.baddr=0x400000' -c 'oo' -c 'ij' -c 'pdfj @ 0x404d10' -c 'aflc' "$BIN" >/tmp/pD.out 2>&1
parse /tmp/pD.out "D"
echo "   aflc: $(tail -1 /tmp/pD.out)"

echo "===== piste E : e bin.baddr puis Po puis oo ====="
rizin -q0 -c 'e bin.baddr=0x400000' -c "Po $P" -c 'oo' -c 'ij' -c 'pdfj @ 0x404d10' "$BIN" >/tmp/pE.out 2>&1
parse /tmp/pE.out "E"

echo "===== piste F : Po puis oo seul (base du fichier) ====="
rizin -q0 -c "Po $P" -c 'oo' -c 'ij' -c 'pdfj @ 0x404d10' "$BIN" >/tmp/pF.out 2>&1
parse /tmp/pF.out "F"

echo "===== piste G : -B puis Po puis oo ====="
rizin -q0 -B 0x400000 -c "Po $P" -c 'oo' -c 'ij' -c 'pdfj @ 0x404d10' "$BIN" >/tmp/pG.out 2>&1
parse /tmp/pG.out "G"

echo "===== reference : -B + aaa ====="
rizin -q0 -B 0x400000 -c 'aaa' -c 'ij' -c 'pdfj @ 0x404d10' "$BIN" >/tmp/pH.out 2>&1
parse /tmp/pH.out "aaa"
