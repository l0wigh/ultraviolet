"""Comparaison callees par ADRESSE (les noms diffèrent entre moteurs) et hex."""
import json
import re
import subprocess
import time
import urllib.parse
import urllib.request
import os
# Binaires d'exemple : hors dépôt (voir .gitignore). `UV_SAMPLE_STRIPPED` et
# `UV_SAMPLE_PE` pointent vers vos propres échantillons ; à défaut, on retombe
# sur le `ls` du système, et la partie PE est simplement sautée.
SAMPLE_STRIPPED = os.environ.get("UV_SAMPLE_STRIPPED", "/bin/ls")
SAMPLE_PE = os.environ.get("UV_SAMPLE_PE", "samples/sample-pe.exe")

BASE = "http://127.0.0.1:7794/api/uv"
LS = SAMPLE_STRIPPED
DELTA = 0x400000


def get(path, timeout=1800):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return response.status, json.load(response)


def post(path, timeout=1800):
    request = urllib.request.Request(BASE + path, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def target_key(entry):
    """Clé de comparaison : l'adresse pour une fonction, le nom pour un import."""
    if entry["kind"] == "import":
        return "import:" + entry["name"]
    raw = entry["target"].split("/")[2] if entry["target"].startswith("/") else entry["target"]
    address = raw.split(":")[0]
    if re.match(r"^0x[0-9a-f]+$", address):
        return "fn:" + address
    # rev.ng nomme parfois la cible par son nom : on garde le texte.
    return "fn?:" + address


rizin_fixture = json.load(open("briefs/fixtures-rizin/route-xrefs-from.json"))
rizin = {target_key(entry): entry for entry in rizin_fixture["callees"]}

projects = get("/projects")[1]
revng_pid = [p["id"] for p in projects if p["name"] == "ls" and p.get("engine") == "revng"]
if not revng_pid:
    raise SystemExit("projet rev.ng absent : relancer spike/prove-callees-hex.py")
pid = revng_pid[-1]
post(f"/projects/{pid}/open")
for _ in range(600):
    status = get("/index/status")[1]
    if status.get("state") in ("ready", "failed"):
        break
    time.sleep(1)
_, functions = get("/index/functions")
main = next(entry for entry in functions["functions"] if entry["address"] == "0x404d10")
_, revng_payload = get("/xrefs/from?function=" + urllib.parse.quote(main["id"], safe=""))
revng = {target_key(entry): entry for entry in revng_payload["callees"]}

print("=== callees de la fonction 0x404d10 (ls) : rizin vs rev.ng, clés = adresse/import ===")
print(f"rizin : {len(rizin)} | rev.ng : {len(revng)}")
common = sorted(set(rizin) & set(revng))
only_rizin = sorted(set(rizin) - set(revng))
only_revng = sorted(set(revng) - set(rizin))
print(f"communes : {len(common)} | rizin seul : {len(only_rizin)} {only_rizin[:6]} | rev.ng seul : {len(only_revng)} {only_revng[:6]}")
sites_rizin = sum(entry["count"] for entry in rizin.values())
sites_revng = sum(entry["count"] for entry in revng.values())
print(f"sites : rizin {sites_rizin} | rev.ng {sites_revng} | écart {abs(sites_rizin-sites_revng)/sites_revng*100:.1f} %")
print(f"cibles : écart {abs(len(rizin)-len(revng))/len(revng)*100:.1f} %")
print("écarts de comptes sur les communes :",
      sorted(((key, rizin[key]["count"], revng[key]["count"]) for key in common),
             key=lambda item: -abs(item[1] - item[2]))[:6])

# ---------------------------------------------------------------- hex
print("\n=== adresses binary/locate contrôlées contre objdump (5 par binaire) ===")


def objdump_bytes(path):
    out = subprocess.run(["objdump", "-d", path], capture_output=True, text=True).stdout
    table = {}
    for line in out.splitlines():
        match = re.match(r"\s+([0-9a-f]+):\t([0-9a-f ]+)\t", line)
        if match:
            table[int(match.group(1), 16)] = match.group(2).replace(" ", "")
    return table


for label, path, name, delta in [(entry for entry in [("ls", LS, "ls", DELTA), ("sample-pe.exe", SAMPLE_PE, "sample-pe.exe", 0)] if os.path.exists(entry[1]))]:
    pid = max((p["id"] for p in get("/projects")[1] if p["name"] == name), key=lambda value: value)
    post(f"/projects/{pid}/open")
    _, functions = get("/index/functions")
    picks = [entry for entry in functions["functions"] if entry["name"] in ("main", "entry0")][:2]
    picks += functions["functions"][200:203]
    picks = picks[:5]
    table = objdump_bytes(path)
    print(f"--- {label} ---")
    ok = 0
    for entry in picks:
        address = int(entry["address"], 16)
        _, located = get(f"/binary/locate?address={entry['address']}")
        with urllib.request.urlopen(f"{BASE}/binary/bytes?offset={located['offset']}&length=8", timeout=600) as response:
            service_bytes = response.read().hex()
        expected = table.get(address - delta, "")
        verdict = "OK" if expected and service_bytes.startswith(expected[:16]) else "ÉCART"
        ok += 1 if verdict == "OK" else 0
        print(f"  {entry['address']} ({entry['name']}) → offset {located['offset']:>8} | service {service_bytes} | objdump {expected[:16]:<16} | {verdict}")
    print(f"  verdict : {ok}/{len(picks)}")
