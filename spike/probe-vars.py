#!/usr/bin/env python3
"""Point dur rizin-p3 : variables Rizin vs noms du C Ghidra, et effet de afvn/afvt."""
import json
import re
import subprocess

BIN = "/bins/ls-rz"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
MAIN = "0x404d10"


def run(commands, label):
    argv = ["rizin", "-q0", "-B", "0x400000"]
    for command in commands:
        argv += ["-c", command]
    argv.append(BIN)
    out = subprocess.run(argv, capture_output=True).stdout.decode("utf-8", "replace").replace("\r", "")
    out = ANSI.sub("", out).replace("\x00", "")
    print(f"===== {label} =====")
    return out


def json_part(raw, opener):
    index = raw.find(opener)
    if index < 0:
        return None
    try:
        return json.JSONDecoder().raw_decode(raw[index:])[0]
    except json.JSONDecodeError:
        return None


# 1. variables Rizin après aaa
raw = run(["aaa", f"afvj @ {MAIN}"], "afvj @ main (après aaa)")
variables = json_part(raw, "[") or json_part(raw, "{")
print("  type:", type(variables).__name__)
if isinstance(variables, dict):
    print("  clés:", list(variables.keys()))
    for key in ("reg", "stack", "args", "bpvars", "spvars"):
        entries = variables.get(key) or []
        print(f"  {key}: {len(entries)} {entries[:4]}")
elif isinstance(variables, list):
    print("  entrées:", len(variables), variables[:4])

# 2. noms de variables vus dans le C Ghidra
raw = run(["aaa", f"pdgj @ {MAIN}"], "pdgj @ main (avant édition)")
decompile = json_part(raw, "{") or {}
code = decompile.get("code", "")
names = sorted(set(re.findall(r"\b(iVar\d+|uVar\d+|param_\d+|var_[0-9a-f]+h|pcVar\d+|piVar\d+|ppuVar\d+)\b", code)))
print("  variables du C (échantillon):", names[:12], f"({len(names)} distincts)")

# 3. afvl (liste lisible)
raw = run(["aaa", f"afvl @ {MAIN}"], "afvl @ main")
print("  " + " | ".join(raw.strip().splitlines()[:6]))
