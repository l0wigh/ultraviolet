"""rizin-p5 : la grille du superviseur, état en direct vs état rejoué à froid.

Séquence : 5 éditions, 5 undo, 5 redo, 1 undo, restart. À chaque étape on capte
l'état « live », on redémarre le conteneur, on réouvre le projet (rejeu à froid
jusqu'au même curseur) et on compare : C de main, commentaires de rz/disasm,
liste index/functions.
"""
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import os
# Binaires d'exemple : hors dépôt (voir .gitignore). `UV_SAMPLE_STRIPPED` et
# `UV_SAMPLE_PE` pointent vers vos propres échantillons ; à défaut, on retombe
# sur le `ls` du système, et la partie PE est simplement sautée.
SAMPLE_STRIPPED = os.environ.get("UV_SAMPLE_STRIPPED", "/bin/ls")
SAMPLE_PE = os.environ.get("UV_SAMPLE_PE", "samples/sample-pe.exe")

BASE = "http://127.0.0.1:7799/api/uv"
MAIN = "/function/0x404d10:Code_x86_64"
LS = SAMPLE_STRIPPED
PE_PATH = SAMPLE_PE


def request(path, payload=None, timeout=1800):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method="POST" if data is not None else "GET",
        headers={"content-type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode() or "{}")


def upload(path, name):
    boundary = "----uvp5"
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


def wait_and_open(project_id):
    while True:
        _, state = request(f"/projects/{project_id}")
        if state["status"] in ("ready", "failed"):
            break
        time.sleep(0.4)
    status, _ = request(f"/projects/{project_id}/open", {})
    return status


def state():
    """État observable : C, commentaires d'instructions, noms de fonctions, curseur."""
    _, decompiled = request("/rz/decompile?function=" + urllib.parse.quote(MAIN, safe=""))
    _, disasm = request("/rz/disasm?function=" + urllib.parse.quote(MAIN, safe=""))
    _, functions = request("/index/functions")
    _, edits = request("/edits")
    comments = {}
    for instruction in disasm.get("instructions", []):
        comment = instruction.get("comment")
        if comment:
            comments[instruction.get("address")] = comment
    names = [f["name"] for f in functions.get("functions", [])][:5]
    declarations = [line.strip() for line in decompiled.get("code", "").split("\n")
                    if "var_b8h" in line or "sv_var" in line][:2]
    return {
        "code": decompiled.get("code", ""),
        "comments": comments,
        "names": names,
        "cursor": edits.get("cursor", len(edits.get("undo", []))),
        "undo": len(edits.get("undo", [])),
        "redo": len(edits.get("redo", [])),
        "declarations": declarations,
    }


def cold(project_id):
    """Rejeu à froid : redémarrage du conteneur, réouverture du projet."""
    started = time.time()
    subprocess.run(["sg", "docker", "-c", "docker restart uv-p5-gen"], capture_output=True)
    time.sleep(14)
    wait_and_open(project_id)
    return time.time() - started


def compare(label, live, cold_state):
    same_code = live["code"] == cold_state["code"]
    same_comments = live["comments"] == cold_state["comments"]
    same_names = live["names"] == cold_state["names"]
    verdict = "IDENTIQUE" if (same_code and same_comments and same_names) else "DIVERGENT"
    print(f"  {label:<22} live/rejoué : C={same_code} commentaires={same_comments} noms={same_names}"
          f" | curseur {live['undo']}/{live['redo']} | déclaration {live['declarations']} → {verdict}")
    if not same_code:
        only_live = [line for line in live["code"].split("\n") if line not in cold_state["code"].split("\n")][:3]
        print(f"      lignes présentes seulement en live : {only_live}")
    if not same_comments:
        print(f"      live {live['comments']} vs rejoué {cold_state['comments']}")
    return verdict == "IDENTIQUE"


project = upload(LS, "ls")
wait_and_open(project["id"])
print(f"projet {project['id']} (ls)\n")

ok = True
live = state()
cold(project["id"])
ok &= compare("initial", live, state())

print("\n=== 5 éditions ===")
edits = [
    ("rename", MAIN, "sv_main", "1. rename main"),
    ("rename", "/rz-var/0x404d10/var_b8h", "sv_var", "2. rename var_b8h"),
    ("comment", "/address/0x41a000", "note data superviseur", "3. commentaire donnée"),
    ("comment", "/address/0x404d1e", "instr superviseur", "4. commentaire instruction"),
    ("retype", "/rz-var/0x404d10/sv_var", "double", "5. retype sv_var"),
]
for action, target, value, label in edits:
    started = time.time()
    code, payload = request("/edits", {"action": action, "target": target, "value": value})
    elapsed = time.time() - started
    print(f"  {label:<24} {code} ({elapsed * 1000:.0f} ms) {json.dumps(payload.get('error', {}))[:60]}")
live = state()
cost = cold(project["id"])
ok &= compare("après 5 éditions", live, state())

print("\n=== 5 undo ===")
for index in range(5):
    started = time.time()
    code, payload = request("/edits/undo", {})
    elapsed = time.time() - started
    print(f"  undo {index + 1} : {code} ({elapsed:.2f} s de reconstruction) "
          f"curseur {len(payload.get('undo', []))}/{len(payload.get('redo', []))}")
    live = state()
    cold(project["id"])
    ok &= compare(f"après undo {index + 1}", live, state())

print("\n=== 5 redo ===")
for index in range(5):
    started = time.time()
    code, payload = request("/edits/redo", {})
    elapsed = time.time() - started
    print(f"  redo {index + 1} : {code} ({elapsed:.2f} s de reconstruction) "
          f"curseur {len(payload.get('undo', []))}/{len(payload.get('redo', []))}")
    live = state()
    cold(project["id"])
    ok &= compare(f"après redo {index + 1}", live, state())

print("\n=== 1 undo ===")
code, payload = request("/edits/undo", {})
print(f"  undo final : {code} curseur {len(payload.get('undo', []))}/{len(payload.get('redo', []))}")
live = state()
cost = cold(project["id"])
ok &= compare("après undo final", live, state())

print(f"\n=== coût de reconstruction (ls) : dernier redémarrage {cost:.1f} s ===")

if not os.path.exists(PE_PATH):
    raise SystemExit("échantillon PE absent : définir UV_SAMPLE_PE")
print("\n=== échantillon PE : coût de la reconstruction ===")
crack = upload(PE_PATH, "sample-pe.exe")
wait_and_open(crack["id"])
_, functions = request("/index/functions")
targets = [f for f in functions["functions"] if f["name"] not in ("entry0",)]
if targets:
    first = targets[0]
    started = time.time()
    code, payload = request("/edits", {"action": "comment", "target": f"/address/{first['address']}", "value": "essai sample-pe"})
    edit_cost = time.time() - started
    started = time.time()
    undo_code, _ = request("/edits/undo", {})
    undo_cost = time.time() - started
    print(f"  édition : {code} ({edit_cost * 1000:.0f} ms) | undo avec reconstruction : {undo_code} ({undo_cost:.1f} s)")

print(f"\n=== VERDICT GLOBAL : {'ÉTAT LIVE == ÉTAT REJOUÉ À CHAQUE ÉTAPE' if ok else 'ÉCART DÉTECTÉ'} ===")
