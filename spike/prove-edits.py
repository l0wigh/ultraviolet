"""Bout en bout rizin-p3 : éditions, undo/redo ×4, restart, C et variables."""
import json
import subprocess
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:7796/api/uv"
MAIN = "/function/0x404d10:Code_x86_64"


def get(path, timeout=1800):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return response.status, json.load(response)


def post(path, payload=None, timeout=1800):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        BASE + path,
        data=data,
        method="POST",
        headers={"content-type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, json.load(response)


def upload(path, name):
    boundary = "----uvp3"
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
    with urllib.request.urlopen(request, timeout=1800) as response:
        return json.load(response)


def wait_ready(pid, limit=1800):
    start = time.time()
    while time.time() - start < limit:
        _, state = get(f"/projects/{pid}")
        if state["status"] in ("ready", "failed"):
            return state
        time.sleep(0.5)
    raise SystemExit("analyse trop longue")


def decompile(function_id=MAIN):
    _, payload = get("/rz/decompile?function=" + urllib.parse.quote(function_id, safe=""))
    return payload


project = upload("/bin/ls", "ls")
state = wait_ready(project["id"])
post(f"/projects/{project['id']}/open")
print(f"projet {project['id']} ({state['status']})")

# variables éditables repérées dans les spans
decompiled = decompile()
var_spans = [span for span in decompiled.get("spans", []) if span.get("target", "").startswith("/rz-var/")]
print(f"C : {len(decompiled['lines'])} lignes, {len(decompiled.get('spans', []))} spans, "
      f"{len(var_spans)} spans avec cible /rz-var/ | ex : {var_spans[:2]}")

var_target = var_spans[0]["target"] if var_spans else None
var_text = None
if var_spans:
    line = decompiled["code"].split("\n")[var_spans[0]["line"]]
    var_text = line[var_spans[0]["start"]:var_spans[0]["end"]]
print(f"variable éditable : {var_target} (texte « {var_text} »)")

operations = [
    ("rename", MAIN, "sv_main_ls", "renommer la fonction"),
    ("comment", "/address/0x421000", "note de donnee", "commenter une donnée"),
]
if var_target:
    operations.append(("rename", var_target, "ma_variable_c", "renommer une variable"))
operations.append(("retype", var_target or MAIN, "int64_t", "retyper (attendu : refus clair)"))

print("\n=== actions ===")
for action, target, value, label in operations:
    try:
        status, payload = post("/edits", {"action": action, "target": target, "value": value})
        print(f"  {label:<32} {status} {json.dumps(payload)[:120]}")
    except urllib.error.HTTPError as error:
        print(f"  {label:<32} {error.code} {error.read().decode()[:120]}")

_, state_now = get("/edits")
print(f"\nhistorique : {len(state_now['undo'])} undo, {len(state_now['redo'])} redo, "
      f"canUndo={state_now['canUndo']} canRedo={state_now['canRedo']}")

after = decompile()
print("après éditions : nom du C =", "sv_main_ls" in after["code"], "| variable =", "ma_variable_c" in after["code"])
_, functions = get("/index/functions")
main_name = next((f["name"] for f in functions["functions"] if f["address"] == "0x404d10"), None)
print("liste Functions :", main_name)

print("\n=== 4 undo ===")
for index in range(4):
    status, payload = post("/edits/undo")
    print(f"  undo {index + 1} : {status} undo={len(payload.get('undo', []))} redo={len(payload.get('redo', []))}")
try:
    post("/edits/undo")
    print("  5e undo : 200 (inattendu)")
except urllib.error.HTTPError as error:
    print(f"  5e undo : {error.code} {error.read().decode()[:80]}")

print("\n=== 4 redo ===")
for index in range(4):
    status, payload = post("/edits/redo")
    print(f"  redo {index + 1} : {status} undo={len(payload.get('undo', []))} redo={len(payload.get('redo', []))}")

print("\n=== après redo ===")
print("  C : nom =", "sv_main_ls" in decompile()["code"])
_, current = get("/edits/current?target=" + urllib.parse.quote(MAIN, safe=""))
print("  edits/current fonction :", current)
_, types = get("/types")
print("  types :", len(types["types"]), types["types"][:3])

print("\n=== docker restart ===")
subprocess.run(["sg", "docker", "-c", "docker restart uv-p3-gen"], capture_output=True)
time.sleep(16)
post(f"/projects/{project['id']}/open")
_, restored = get("/edits")
_, functions2 = get("/index/functions")
name2 = next((f["name"] for f in functions2["functions"] if f["address"] == "0x404d10"), None)
code2 = decompile()["code"]
print(f"  historique : {len(restored['undo'])} undo, {len(restored['redo'])} redo")
print(f"  fonction : {name2} | C contient sv_main_ls : {'sv_main_ls' in code2} | "
      f"variable : {'ma_variable_c' in code2}")

json.dump({"decompile": decompile(), "edits": restored}, open("/tmp/p3-fixtures.json", "w"))
print("\nfixtures capturées")
