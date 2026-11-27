#!/usr/bin/env python3
"""Point dur rizin-p3 : afvn / afvt changent-ils le C de rz-ghidra ?"""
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


def decompile(commands, label):
    raw = run(commands + [f"pdgj @ {MAIN}"], label)
    index = raw.find('{"name"')
    if index < 0:
        index = raw.find("{")
    try:
        payload = json.JSONDecoder().raw_decode(raw[index:])[0]
    except Exception:
        print("   pdgj illisible:", raw[:200])
        return ""
    code = payload.get("code", "")
    print("   lignes:", len(code.split("\n")), "| extrait:", [line.strip()[:60] for line in code.split("\n")[3:6]])
    return code


# 1. liste complète des variables Rizin
print(run(["aaa", f"afvl @ {MAIN}"], "afvl @ main (noms Rizin)").strip()[:1200])

# 2. C de référence
before = decompile(["aaa"], "pdgj avant édition")

# 3. rename d'une variable de pile
renamed = decompile(["aaa", f"afvn ma_variable var_b8h @ {MAIN}"], "après afvn ma_variable var_b8h")
print("   'ma_variable' présent dans le C :", "ma_variable" in renamed)
print("   C identique à avant :", renamed == before)

# 4. retype d'une variable
retyped = decompile(["aaa", f"afvt var_b8h int64_t @ {MAIN}"], "après afvt var_b8h int64_t")
print("   C identique à avant :", retyped == before)
diff_lines = [line for line in retyped.split("\n") if line not in before.split("\n")]
print("   lignes nouvelles:", [line.strip()[:70] for line in diff_lines[:4]])

# 5. rename des paramètres (côté rizin : arg1…)
raw = run(["aaa", f"afl @ {MAIN}"], "afl @ main")
print("   ", raw.strip()[:200].replace("\n", " | "))
params = decompile(["aaa", f"afvn mon_param arg1 @ {MAIN}"], "après afvn mon_param arg1")
print("   'mon_param' présent :", "mon_param" in params, "| C identique :", params == before)

# 6. rename de la fonction (contrôle)
renamed_fn = decompile(["aaa", f"afn sv_main @ {MAIN}"], "après afn sv_main")
print("   'sv_main' présent dans le C :", "sv_main" in renamed_fn)
raw = run(["aaa", f"afn sv_main @ {MAIN}", f"afij @ {MAIN}"], "afij après afn")
print("   ", raw.strip()[:200].replace("\n", " | "))

# 7. signature / retour (afs)
raw = run(["aaa", f"afs int64_t @ {MAIN}", f"afij @ {MAIN}"], "afij après afs int64_t")
print("   ", raw.strip()[:200].replace("\n", " | "))
after_sig = decompile(["aaa", f"afs int64_t @ {MAIN}"], "C après afs int64_t")
first = [line for line in after_sig.split("\n") if "main" in line][:2]
print("   ligne de déclaration:", [line[:70] for line in first])

# 8. commentaire sur une donnée (adresse hors code)
raw = run(["aaa", "CC mon_commentaire @ 0x421000", "CC. @ 0x421000"], "CC sur une donnée 0x421000")
print("   ", raw.strip()[:200])
