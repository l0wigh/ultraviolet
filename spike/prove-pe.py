"""Preuve PE : en-tête vs service, sur sample-pe.exe (bloc rizin-6)."""
import json
import re
import struct
import sys
import time
import urllib.parse
import urllib.request
import os
# Binaires d'exemple : hors dépôt (voir .gitignore). `UV_SAMPLE_STRIPPED` et
# `UV_SAMPLE_PE` pointent vers vos propres échantillons ; à défaut, on retombe
# sur le `ls` du système, et la partie PE est simplement sautée.
SAMPLE_STRIPPED = os.environ.get("UV_SAMPLE_STRIPPED", "/bin/ls")
SAMPLE_PE = os.environ.get("UV_SAMPLE_PE", "samples/sample-pe.exe")

BASE = "http://127.0.0.1:7789/api/uv"
PATH = sys.argv[1] if len(sys.argv) > 1 else SAMPLE_PE


def get(path, timeout=900):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return json.load(response)


def post(path, timeout=900):
    request = urllib.request.Request(BASE + path, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def upload(path, name="sample-pe.exe", engine="rizin"):
    boundary = "----uvrizin6"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"engine\"\r\n\r\n{engine}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + open(path, "rb").read() + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        BASE + "/projects",
        data=body,
        method="POST",
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(request, timeout=900) as response:
        return json.load(response)


# ---------------------------------------------------------------- en-tête PE
data = open(PATH, "rb").read()
pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
image_base = struct.unpack_from("<Q", data, pe_offset + 24 + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, pe_offset + 24 + 28)[0]
entry_rva = struct.unpack_from("<I", data, pe_offset + 24 + 16)[0]
section_count = struct.unpack_from("<H", data, pe_offset + 6)[0]
optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
table = pe_offset + 24 + optional_size
sections = []
for index in range(section_count):
    base = table + index * 40
    name = data[base : base + 8].rstrip(b"\0").decode("latin1")
    virtual_size, virtual_address = struct.unpack_from("<II", data, base + 8)
    sections.append((name, image_base + virtual_address, virtual_size))

print(f"en-tête : magic 0x{magic:x} | ImageBase 0x{image_base:x} | EntryPoint RVA 0x{entry_rva:x} → VA 0x{image_base + entry_rva:x}")
print(f"sections ({section_count}) : " + ", ".join(f"{name}@0x{va:x}" for name, va, _ in sections[:5]))

# ---------------------------------------------------------------- import
start = time.time()
project = upload(PATH)
print(f"import : {project['status']} | id {project['id']}")
identifier = project["id"]
while True:
    state = get(f"/projects/{identifier}")
    if state["status"] in ("ready", "failed"):
        break
    time.sleep(0.2)
elapsed = (time.time() - start) * 1000
print(f"analyse : {elapsed:.0f} ms | statut {state['status']} | {state.get('size', 0)} octets")
post(f"/projects/{identifier}/open")

functions = get("/index/functions")
entries = functions["functions"]
print(f"index/functions : {len(entries)} fonctions | engine {functions.get('engine')}")

# 1. point d'entrée
entry_va = image_base + entry_rva
entry = next((item for item in entries if item["address"] == hex(entry_va)), None)
print(f"\n1. point d'entrée 0x{entry_va:x} dans index/functions : {entry}")

# 2. début de 3 sections : une fonction dans chaque plage
print("\n2. début de 3 sections :")
for name, start_va, size in sections[:3]:
    inside = [item for item in entries if start_va <= int(item["address"], 16) < start_va + max(size, 1)]
    first = inside[0] if inside else None
    print(f"   {name:<8} 0x{start_va:x} → {len(inside):>4} fonctions | première : {first['address'] if first else '—'} {first['name'] if first else ''}")

# 3. deux fonctions dans rz/disasm
below = [int(item["address"], 16) for item in entries if int(item["address"], 16) < image_base]
print(f"\n3. fonctions sous ImageBase (doit être 0) : {len(below)}")
print(f"   plus basse fonction : 0x{min(int(item['address'],16) for item in entries):x}")
picks = [entries[0], next((item for item in entries if item["address"] == hex(entry_va)), entries[1])]
for item in picks:
    disasm = get("/rz/disasm?function=" + urllib.parse.quote(item["id"], safe=""))
    instructions = disasm["instructions"]
    calls = [ins for ins in instructions if ins.get("kind") == "call" and ins.get("target")]
    print(f"   {disasm['name']} {disasm['function']} : {len(instructions)} instructions, {len(calls)} appels ciblés")
    for ins in calls[:2]:
        print(f"      {ins['address']} {ins['mnemonic']} {ins['operands']} → target {ins['target']} ({ins.get('targetFunction', '—')})")

# 4. fuites : aucune localisation sous ImageBase
leaks = []
for item in picks:
    disasm = get("/rz/disasm?function=" + urllib.parse.quote(item["id"], safe=""))
    for ins in disasm["instructions"]:
        for field in ("address", "target"):
            value = ins.get(field)
            if isinstance(value, str) and int(value, 16) < image_base:
                leaks.append((field, value))
        for token in ins.get("tokens", []):
            if token["token"] in ("asm.label", "asm.memory-operand", "asm.register"):
                continue
            if token["token"] == "asm.immediate-value" and token["text"].startswith("0x") and int(token["text"], 16) >= 0x10000 and int(token["text"], 16) < image_base:
                leaks.append(("token", token["text"]))
print(f"\n4. fuites de localisation sous 0x{image_base:x} : {len(leaks)} {leaks[:5]}")
