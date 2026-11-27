"""Grille rizin-p4 : 4 éditions, 4 undo, 4 redo, restart, avec listes rafraîchies."""
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:7797/api/uv"
MAIN = "/function/0x404d10:Code_x86_64"
VAR = "/rz-var/0x404d10/var_b8h"
DATA1 = "/address/0x421000"
DATA2 = "/address/0x4199a6"


def request(path, payload=None, method=None, timeout=1800):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method or ("POST" if data else "GET"),
        headers={"content-type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode() or "{}")


def upload(path, name):
    boundary = "----uvp4"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"engine\"\r\n\r\nrizin\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + open(path, "rb").read() + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        BASE + "/projects", data=body, method="POST",
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(req, timeout=1800) as response:
        return json.load(response)


def snapshot(label):
    """État observable : C, liste Functions, appelants (nom du caller), journal."""
    _, decompiled = request("/rz/decompile?function=" + urllib.parse.quote(MAIN, safe=""))
    code = decompiled.get("code", "")
    _, functions = request("/index/functions")
    main_name = next((f["name"] for f in functions["functions"] if f["address"] == "0x404d10"), None)
    _, xrefs = request("/xrefs/from?function=" + urllib.parse.quote(MAIN, safe=""))
    callee = next((c["target"] for c in xrefs["callees"] if c["target"].startswith("/function/")), None)
    _, callers = request("/xrefs?target=" + urllib.parse.quote(callee, safe=""))
    caller_names = [c.get("name") for c in callers.get("callers", [])][:2]
    _, state = request("/edits")
    decl = [line.strip() for line in code.split("\n") if "var_b8h" in line or "ma_variable_p4" in line][:2]
    print(f"  [{label}]")
    print(f"    C : fonction renommée = {'sv_main_ls4' in code} | var = {decl}")
    print(f"    index/functions[0x404d10] = {main_name} | appelants du callee = {caller_names}")
    print(f"    journal : {len(state['undo'])} undo / {len(state['redo'])} redo "
          f"(canUndo={state['canUndo']}, canRedo={state['canRedo']})")


project = upload("/bin/ls", "ls")
while True:
    _, status = request(f"/projects/{project['id']}")
    if status["status"] in ("ready", "failed"):
        break
    time.sleep(0.5)
request(f"/projects/{project['id']}/open", {})
print(f"projet {project['id']} prêt ({status['status']})\n")
snapshot("état initial")

print("\n=== 4 éditions réelles ===")
edits = [
    ("rename", MAIN, "sv_main_ls4", "rename de fonction"),
    ("rename", VAR, "ma_variable_p4", "rename de variable"),
    ("comment", DATA1, "note sur une donnee", "commentaire sur une donnée"),
    ("comment", DATA2, "seconde note", "second commentaire"),
]
for action, target, value, label in edits:
    code, payload = request("/edits", {"action": action, "target": target, "value": value})
    entry = payload.get("undo", [{}])[-1] if code == 200 else payload
    print(f"  {label:<28} {code} {json.dumps(entry)[:150]}")
snapshot("après 4 éditions")

print("\n=== 4 undo ===")
for index in range(4):
    code, payload = request("/edits/undo", {})
    print(f"  undo {index + 1} : {code} → {len(payload.get('undo', []))} undo / "
          f"{len(payload.get('redo', []))} redo (canUndo={payload.get('canUndo')}, canRedo={payload.get('canRedo')})")
code, payload = request("/edits/undo", {})
print(f"  undo 5 (au-delà) : {code} {json.dumps(payload.get('error', payload))[:80]}")
snapshot("après 4 undo")

print("\n=== 4 redo ===")
for index in range(4):
    code, payload = request("/edits/redo", {})
    print(f"  redo {index + 1} : {code} → {len(payload.get('undo', []))} undo / "
          f"{len(payload.get('redo', []))} redo (canUndo={payload.get('canUndo')}, canRedo={payload.get('canRedo')})")
code, payload = request("/edits/redo", {})
print(f"  redo 5 (au-delà) : {code} {json.dumps(payload.get('error', payload))[:80]}")
snapshot("après 4 redo")

print("\n=== retype de variable (afvt change bien le C) ===")
code, payload = request("/edits", {"action": "retype", "target": "/rz-var/0x404d10/ma_variable_p4", "value": "double"})
print(f"  retype var -> double : {code} {json.dumps(payload.get('undo', [{}])[-1], ensure_ascii=False)[:130]}")
_, d = request("/rz/decompile?function=" + urllib.parse.quote(MAIN, safe=""))
print("    déclaration dans le C :", [l.strip() for l in d.get("code", "").split("\n") if "ma_variable_p4" in l][:1])
code, payload = request("/edits/undo", {})
print(f"  undo retype : {code} -> {len(payload.get('undo', []))} undo / {len(payload.get('redo', []))} redo")
_, d = request("/rz/decompile?function=" + urllib.parse.quote(MAIN, safe=""))
print("    déclaration après undo :", [l.strip() for l in d.get("code", "").split("\n") if "ma_variable_p4" in l][:1])
request("/edits/redo", {})
request("/edits/undo", {})

print("\n=== docker restart ===")
subprocess.run(["sg", "docker", "-c", "docker restart uv-p4-gen"], capture_output=True)
time.sleep(16)
request(f"/projects/{project['id']}/open", {})
snapshot("après restart")

print("\n=== refus honnêtes ===")
for action, target, value, label in [
    ("retype", VAR, "int64_t", "retype variable"),
    ("retype", MAIN, "int64_t", "retype fonction"),
    ("rename", "/rz-var/0x404d10/iVar7", "mon_temporaire", "rename d'un nom Ghidra"),
    ("rename", "/instruction/0x404d10", "x", "cible non éditable"),
]:
    code, payload = request("/edits", {"action": action, "target": target, "value": value})
    print(f"  {label:<28} {code} {json.dumps(payload.get('error', payload))[:120]}")
