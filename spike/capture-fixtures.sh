#!/bin/sh
# Fixtures compactes pour les tests : pdfj complet de main (1538 ops), arj (registres), izj.
BIN=/bins/ls-rz4
OUT=/out
mkdir -p "$OUT"

rizin -q0 -B 0x400000 -c 'aaa' -c 'pdfj @ 0x404d10' "$BIN" > "$OUT/pdfj-full.raw" 2>&1
rizin -q0 -B 0x400000 -c 'aaa' -c 'arj' "$BIN" > "$OUT/arj.raw" 2>&1
rizin -q0 -B 0x400000 -c 'aaa' -c 'pdgj @ 0x404d10' "$BIN" > "$OUT/pdgj-full.raw" 2>&1
ls -l "$OUT"

python3 - <<'PY'
import json, re
OUT = "/out"

def first_json(path, opener):
    raw = open(path, "rb").read().decode("utf-8", "replace")
    i = raw.find(opener)
    # le flux peut contenir plusieurs objets : on prend le plus long à partir de opener
    best = None
    depth = 0
    start = i
    for k in range(i, len(raw)):
        if raw[k] in "[{":
            depth += 1
        elif raw[k] in "]}":
            depth -= 1
            if depth == 0:
                best = raw[start:k+1]
                break
    return json.loads(best)

pdf = first_json(f"{OUT}/pdfj-full.raw", "[")
ops = pdf["ops"]
compact = [
    {k: op[k] for k in ("offset", "type", "bytes", "opcode", "disasm") if k in op}
    for op in ops
]
json.dump(compact, open(f"{OUT}/pdfj-main-full.json", "w"), ensure_ascii=False, separators=(",", ":"))
print("pdfj compacte:", len(compact), "ops")

arj = first_json(f"{OUT}/arj.raw", "[")
names = sorted({entry["name"] for entry in arj if isinstance(entry, dict) and "name" in entry})
by_type = {}
for entry in arj:
    if isinstance(entry, dict) and "name" in entry:
        by_type.setdefault(entry.get("type", "?"), []).append(entry["name"])
print("registres:", len(names), "| types:", sorted(by_type))
json.dump({"arch": "x86", "bits": 64, "names": names},
          open(f"{OUT}/arj-x86-64.json", "w"), ensure_ascii=False, separators=(",", ":"))
print("échantillon:", names[:12])
PY
