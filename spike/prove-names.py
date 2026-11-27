"""Noms Rizin dans les listes : cause et preuve (bloc rizin-8)."""
import json
import re
import subprocess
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

LEAK = re.compile(r"(?<![\w.])(?:_)?(?:sym|imp|fcn|data|obj|str|entry|loc|bb|unk|method|case|switch)\.")
RAW = re.compile(r"^(?:_)?(?:sym|imp|fcn|data|obj|str|entry)\.")


def api(base):
    def get(path, timeout=900):
        with urllib.request.urlopen(base + path, timeout=timeout) as response:
            return json.load(response)

    def post(path, timeout=900):
        request = urllib.request.Request(base + path, method="POST")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)

    def upload(path, name):
        boundary = "----uvrizin8"
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"engine\"\r\n\r\nrizin\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + open(path, "rb").read() + f"\r\n--{boundary}--\r\n".encode()
        request = urllib.request.Request(
            base + "/projects",
            data=body,
            method="POST",
            headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        )
        with urllib.request.urlopen(request, timeout=900) as response:
            return json.load(response)

    return get, post, upload


def wait_ready(get, pid, limit=600):
    start = time.time()
    while time.time() - start < limit:
        state = get(f"/projects/{pid}")
        if state["status"] in ("ready", "failed"):
            return state
        time.sleep(0.2)
    raise SystemExit("analyse trop longue")


def shell(container, command):
    return subprocess.run(["sg", "docker", "-c", f"docker exec {container} sh -lc {json.dumps(command)}"], capture_output=True, text=True).stdout


def report(get, container, label):
    functions = get("/index/functions")
    names = [entry["name"] for entry in functions["functions"]]
    raw = [name for name in names if RAW.match(name)]
    print(f"  {label} : {len(names)} fonctions | noms Rizin bruts : {len(raw)} {raw[:6]}")
    cache = shell(container, f"cat /data/projects/{get('/projects')[-1]['id']}/read-cache.json 2>/dev/null | head -c 200")
    return names, raw, cache


# ---------------------------------------------------------------- 1. ancien code
print("=== A. ANCIEN service (5c193e8) : cache vide, donc pas de cache ancien ===")
old_base = "http://127.0.0.1:7792/api/uv"
get, post, upload = api(old_base)
project = upload(SAMPLE_STRIPPED, "sample-stripped")
state = wait_ready(get, project["id"])
print(f"  import : {project['status']} → {state['status']} | projet {project['id']}")
shell("uv-rz8-old", f"rm -f /data/projects/{project['id']}/read-cache.json")
subprocess.run(["sg", "docker", "-c", "docker restart uv-rz8-old"], capture_output=True)
time.sleep(14)
post(f"/projects/{project['id']}/open")
# On supprime le cache APRÈS le préchargement et AVANT la lecture : si les noms
# sont encore bruts, ce n'est pas le cache qui les produit.
shell("uv-rz8-old", f"rm -f /data/projects/{project['id']}/read-cache.json")
old_names = [entry["name"] for entry in get("/index/functions")["functions"]]
old_raw = [name for name in old_names if RAW.match(name)]
print(f"  index/functions SANS cache : {len(old_names)} fonctions")
print(f"  noms Rizin bruts : {len(old_raw)} → {old_raw[:6]}")
print(f"  VERDICT : {'nettoyage absent (le moteur rend les noms bruts)' if old_raw else 'cache en cause'}")

# le cache rechargé contient bien ces mêmes noms bruts : il ne fait que recopier
cache_text = shell("uv-rz8-old", f"head -c 300 /data/projects/{project['id']}/read-cache.json 2>/dev/null")
print(f"  cache réécrit (extrait) : {cache_text.strip()[:160]}")

# ---------------------------------------------------------------- 2. nouveau code
print("\n=== B. NOUVEAU service : sample-stripped (17) et ls ===")
new_base = "http://127.0.0.1:7791/api/uv"
get, post, upload = api(new_base)
for label, path, name in [
    ("sample-stripped", "samples/sample-stripped", "sample-stripped"),
    ("ls", "/bin/ls", "ls"),
]:
    project = upload(path, name)
    state = wait_ready(get, project["id"])
    post(f"/projects/{project['id']}/open")
    functions = get("/index/functions")
    names = [entry["name"] for entry in functions["functions"]]
    strings = get("/index/strings")
    payloads = {
        "index/functions": functions,
        "index/strings": strings,
    }
    # xrefs sur la 2e fonction (les appelants portent des noms)
    if len(functions["functions"]) > 1:
        target = functions["functions"][1]["id"]
        payloads["xrefs"] = get("/xrefs?target=" + urllib.parse.quote(target, safe=""))
    print(f"\n  --- {label} ({state['status']}, {len(names)} fonctions) ---")
    for key, payload in payloads.items():
        text = json.dumps(payload)
        hits = sorted({match.group(0) for match in LEAK.finditer(text)})
        print(f"    {key:<16} noms Rizin : {len(hits)} {hits[:5]}")
    print(f"    17/190 premiers noms : {names[:6]}")
    if label == "sample-stripped":
        cache = json.loads(shell("uv-rz8-gen", f"cat /data/projects/{project['id']}/read-cache.json"))
        print(f"    cache : format={cache.get('format')} | {len(cache['functions'])} fonctions | noms bruts : "
              f"{[f['name'] for f in cache['functions'] if RAW.match(f['name'])]}")
    if label == "ls":
        disasm = get("/rz/disasm?function=" + urllib.parse.quote("/function/0x404d10:Code_x86_64", safe=""))
        leak_text = [ins["operands"] for ins in disasm["instructions"] if LEAK.search(ins["operands"])]
        print(f"    rz/disasm main : {len(disasm['instructions'])} instructions | opérandes qui fuient : {len(leak_text)} {leak_text[:3]}")
        # str.8.32 à 0x405b72
        hit = next((ins for ins in disasm["instructions"] if ins["address"] == "0x405b72"), None)
        print(f"    0x405b72 : {hit['mnemonic']} {hit['operands']} | tokens : "
              f"{[(t['text'], t['token']) for t in hit['tokens']]}")
