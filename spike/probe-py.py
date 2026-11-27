#!/usr/bin/env python3
"""Sondes compactes : clés et 1 exemple pour chaque sortie rizin utile."""
import json
import re
import subprocess

BIN = "/bins/ls-rz"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def run(command):
    out = subprocess.run(
        ["rizin", "-q0", "-B", "0x400000", "-c", "aaa", "-c", command, BIN],
        capture_output=True,
    ).stdout.decode("utf-8", "replace").replace("\r", "")
    out = ANSI.sub("", out).replace("\x00", "")
    start = min((i for i in (out.find("["), out.find("{")) if i >= 0), default=-1)
    if start < 0:
        return None
    return json.JSONDecoder().raw_decode(out[start:])[0]


def show(label, value, keys=None):
    print(f"===== {label} =====")
    if isinstance(value, list):
        print(f"  {len(value)} entrées")
        if value:
            sample = value[0]
            print("  clés:", list(sample.keys()) if isinstance(sample, dict) else type(sample))
            print("  exemple:", json.dumps(sample, ensure_ascii=False)[:300])
    elif isinstance(value, dict):
        print("  clés:", list(value.keys())[:12])
        print("  exemple:", json.dumps(value, ensure_ascii=False)[:300])
    else:
        print("  ", value)


show("iij imports", run("iij"))
show("iEj exports", run("iEj"))
show("iSSj segments", run("iSSj"))
show("iSj sections", run("iSj"))
show("isj symbols", [s for s in (run("isj") or []) if s.get("is_imported")][:2])
show("axtj @ 0x404d10 (main)", run("axtj @ 0x404d10"))
show("ij", run("ij"))
# pdfj : refs utiles pour les callees
pdf = run("pdfj @ 0x404d10")
ops = pdf.get("ops", []) if isinstance(pdf, dict) else []
calls = [op for op in ops if op.get("type") in ("call", "ucall", "icall")]
print("===== pdfj callees =====")
print(f"  {len(ops)} ops | {len(calls)} appels")
for op in calls[:3]:
    print("  ", json.dumps({k: op.get(k) for k in ("offset", "type", "opcode", "disasm", "jump", "refptr", "ptr")}, ensure_ascii=False))
refs = [op for op in ops if op.get("refptr") or (isinstance(op.get("ptr"), int) and op.get("ptr", 0) > 0)]
print(f"  ops avec refptr/ptr : {len(refs)}")
for op in refs[:3]:
    print("  ", json.dumps({k: op.get(k) for k in ("offset", "type", "disasm", "ptr", "refptr", "val")}, ensure_ascii=False))
