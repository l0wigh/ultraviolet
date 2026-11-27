"""Mesures de préchargement (avenant 1) : import, 1re ouverture, 1er rz/disasm."""
import json
import sys
import time
import urllib.request
import urllib.parse

BASE = sys.argv[1]
LABEL = sys.argv[2]
BINARY = sys.argv[3]
NAME = sys.argv[4]


def call(path, method="GET", payload=None, timeout=600):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={"content-type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, json.load(response)


def upload(path, name):
    boundary = "----uvboundary"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"engine\"\r\n\r\nrizin\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + open(path, "rb").read() + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        BASE + "/projects",
        data=body,
        method="POST",
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(request, timeout=600) as response:
        return json.load(response)


print(f"########## {LABEL} — {NAME} ##########")
start = time.time()
project = upload(BINARY, NAME)
import_ms = (time.time() - start) * 1000
print(f"import (POST /projects)      : {import_ms:.0f} ms | statut au 201 : {project['status']} | engine {project.get('engine')}")
identifier = project["id"]

# Attente de `ready` : instantanée avant (statut déjà ready), préchargement après.
window_start = time.time()
while True:
    _, state = call(f"/projects/{identifier}")
    if state["status"] in ("ready", "failed"):
        break
    if time.time() - window_start > 600:
        raise SystemExit("analyse trop longue")
    time.sleep(0.1)
analysis_ms = (time.time() - start) * 1000
print(f"prêt ({state['status']})              : {analysis_ms:.0f} ms au total depuis le POST")

open_start = time.time()
call(f"/projects/{identifier}/open", method="POST")
open_ms = (time.time() - open_start) * 1000
print(f"1re ouverture (POST /open)   : {open_ms:.0f} ms")

_, functions = call("/index/functions")
main = next(
    (entry for entry in functions["functions"] if entry["name"] in ("main", "sv_main")),
    functions["functions"][0],
)
print(f"index/functions              : {len(functions['functions'])} fonctions | cible {main['name']} @ {main['address']}")

disasm_start = time.time()
_, disasm = call("/rz/disasm?function=" + urllib.parse.quote(main["id"], safe=""))
disasm_ms = (time.time() - disasm_start) * 1000
print(f"1er rz/disasm                : {disasm_ms:.0f} ms | {len(disasm['instructions'])} instructions | tokens sur la 1re : {len(disasm['instructions'][0].get('tokens', []))}")

decompile_start = time.time()
_, decompile = call("/rz/decompile?function=" + urllib.parse.quote(main["id"], safe=""))
decompile_ms = (time.time() - decompile_start) * 1000
print(f"1er rz/decompile             : {decompile_ms:.0f} ms | {len(decompile['lines'])} lignes | {len(decompile.get('spans', []))} spans")
json.dump(
    {
        "label": LABEL,
        "binary": NAME,
        "import_ms": round(import_ms),
        "ready_ms": round(analysis_ms),
        "open_ms": round(open_ms),
        "disasm_ms": round(disasm_ms),
        "decompile_ms": round(decompile_ms),
        "status_at_201": project["status"],
        "instructions": len(disasm["instructions"]),
    },
    open(f"/tmp/measure-{LABEL}-{NAME}.json", "w"),
)
