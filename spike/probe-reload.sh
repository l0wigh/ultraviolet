#!/bin/sh
# Pistes de rechargement sans aaa, avec mesures.
BIN=${BIN:-/bins/ls-rz4}
P=${P:-/tmp/q.rzdb}
rm -f "$P"

clock() { python3 -c 'import time;print(f"{time.time():.3f}")'; }
ms() { python3 -c "print(f'{($2-$1)*1000:.0f} ms')"; }

t0=$(clock)
rizin -q0 -B 0x400000 -c 'aaa' -c "Ps $P" "$BIN" >/tmp/a.out 2>&1
t1=$(clock)
echo "===== piste 0 : analyse complete + Ps ====="
echo "durée analyse+save : $(ms $t0 $t1) ; taille projet : $(stat -c%s "$P") octets"

check() {
  # $1 = fichier de sortie attendu (ij puis pdfj), $2 = libellé
  python3 - "$1" "$2" <<'PY'
import json, sys
raw = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')
print(f"--- {sys.argv[2]}")
# ij
i = raw.find('{'); j = raw.rfind('}')
try:
    d = json.loads(raw[i:j+1]) if i >= 0 else {}
except Exception:
    d = {}
print("   ij.baddr :", d.get("bin", {}).get("baddr"))
PY
}

echo "===== piste A : -B 0x400000 + Po ====="
t0=$(clock)
rizin -q0 -B 0x400000 -c "Po $P" -c 'ij' -c 'pdfj @ 0x404d10' -c 'aflc' "$BIN" >/tmp/pA.out 2>&1
t1=$(clock)
echo "durée ouverture (Po) : $(ms $t0 $t1)"
python3 - <<'PY'
import json
raw = open('/tmp/pA.out','rb').read().decode('utf-8','replace')
objs = []; depth = 0; start = None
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
print("   ij.baddr :", ij.get("bin",{}).get("baddr"), "| pdfj ops :", len(ops))
print("   3 premières :", [(hex(o["offset"]), o.get("bytes"), o.get("disasm")) for o in ops[:3]])
print("   invalides :", sum(1 for o in ops if o.get("type")=="invalid" or o.get("bytes")=="ff"))
PY

echo "===== piste B : sans -B, e bin.baddr + oo + Po ====="
t0=$(clock)
rizin -q0 -c 'e bin.baddr=0x400000' -c 'oo' -c "Po $P" -c 'ij' -c 'pdfj @ 0x404d10' "$BIN" >/tmp/pB.out 2>&1
t1=$(clock)
echo "durée ouverture (baddr+oo+Po) : $(ms $t0 $t1)"
python3 - <<'PY'
import json
raw = open('/tmp/pB.out','rb').read().decode('utf-8','replace')
objs = []; depth = 0; start = None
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
print("   ij.baddr :", ij.get("bin",{}).get("baddr"), "| pdfj ops :", len(ops))
print("   3 premières :", [(hex(o["offset"]), o.get("bytes"), o.get("disasm")) for o in ops[:3]])
print("   invalides :", sum(1 for o in ops if o.get("type")=="invalid" or o.get("bytes")=="ff"))
PY

echo "===== piste C : aaa a froid (reference) ====="
t0=$(clock)
rizin -q0 -B 0x400000 -c 'aaa' -c 'aflc' "$BIN" >/tmp/pC.out 2>&1
t1=$(clock)
echo "durée aaa seul : $(ms $t0 $t1) ; fonctions : $(tail -1 /tmp/pC.out)"
