"""Callees rizin vs rev.ng sur main de ls, et 5 adresses hex contrôle objdump."""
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
PE_PATH = SAMPLE_PE


def get(path, timeout=1800):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return response.status, json.load(response)


def post(path, timeout=1800):
    request = urllib.request.Request(BASE + path, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def upload(path, name, engine):
    boundary = "----uvcmp"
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


def raw_bytes(path, offset, length):
    with urllib.request.urlopen(f"{BASE}/binary/bytes?offset={offset}&length={length}", timeout=600) as response:
        return response.read()


def objdump_instructions(path, addresses):
    """Octets objdump aux adresses demandées (espace du binaire chargé)."""
    out = subprocess.run(["objdump", "-d", path], capture_output=True, text=True).stdout
    found = {}
    for line in out.splitlines():
        match = re.match(r"\s+([0-9a-f]+):\t([0-9a-f ]+)\t(.*)", line)
        if not match:
            continue
        address = int(match.group(1), 16)
        if address in addresses:
            found[address] = (match.group(2).replace(" ", ""), match.group(3).strip())
    return found


# ---------------------------------------------------------------- callees
rizin_fixture = json.load(open("briefs/fixtures-rizin/route-xrefs-from.json"))
rizin_callees = {entry["name"]: entry["count"] for entry in rizin_fixture["callees"]}

project = upload(LS, "ls", "revng")
state = wait_ready(project["id"])
post(f"/projects/{project['id']}/open")
_, functions = get("/index/functions")
# On compare **la même fonction** : celle qui commence à 0x404d10.
main = next(entry for entry in functions["functions"] if entry["address"] == "0x404d10")
print(f"fonction retenue (rev.ng) : {main['name']} {main['address']}")
# L'index de lecture rev.ng doit être prêt avant `xrefs/from`.
for _ in range(600):
    status = get("/index/status")[1]
    if status.get("state") in ("ready", "failed"):
        print("index rev.ng :", status.get("state"))
        break
    time.sleep(1)
_, revng_xrefs = get("/xrefs/from?function=" + urllib.parse.quote(main["id"], safe=""))
revng_callees = {entry["name"]: entry["count"] for entry in revng_xrefs["callees"]}

print("=== callees de main (ls) : rizin vs rev.ng ===")
print(f"rizin : {len(rizin_callees)} cibles | rev.ng : {len(revng_callees)} cibles")
common = sorted(set(rizin_callees) & set(revng_callees))
only_rizin = sorted(set(rizin_callees) - set(revng_callees))
only_revng = sorted(set(revng_callees) - set(rizin_callees))
print(f"communes : {len(common)} | rizin seul : {len(only_rizin)} | rev.org seul : {len(only_revng)}")
total_revng = sum(revng_callees.values())
total_rizin = sum(rizin_callees.values())
print(f"sites : rizin {total_rizin} | rev.ng {total_revng} | écart {abs(total_rizin - total_revng)/max(total_revng,1)*100:.1f} %")
print(f"écart sur le nombre de cibles : {abs(len(rizin_callees)-len(revng_callees))/max(len(revng_callees),1)*100:.1f} %")
print("rizin seul :", only_rizin[:12])
print("rev.ng seul :", only_revng[:12])
print("écarts de comptes (top 8) :",
      sorted(((name, rizin_callees.get(name, 0), revng_callees.get(name, 0)) for name in common),
             key=lambda item: -abs(item[1] - item[2]))[:8])

# ---------------------------------------------------------------- hex
print("\n=== 5 adresses binary/locate contrôlées contre objdump ===")
for label, path, name in [(entry for entry in [("ls", LS, "ls"), ("sample-pe.exe", PE_PATH, "sample-pe.exe")] if os.path.exists(entry[1]))]:
    projects = get("/projects")[1]
    pid = max((p["id"] for p in projects if p["name"] == name), key=lambda value: value)
    post(f"/projects/{pid}/open")
    _, functions = get("/index/functions")
    picks = [entry for entry in functions["functions"] if entry["name"] in ("main", "entry0")][:2]
    picks += functions["functions"][100:103]
    addresses = {int(entry["address"], 16) for entry in picks}
    reference = objdump_instructions(path, addresses)
    print(f"--- {label} ---")
    for entry in picks:
        address = int(entry["address"], 16)
        _, located = get(f"/binary/locate?address={entry['address']}")
        data = raw_bytes(path, located["offset"], 8)
        expected = reference.get(address, ("", ""))[0]
        actual = data.hex()
        verdict = "OK" if actual.startswith(expected[:16]) and expected else "ÉCART"
        print(f"  {entry['address']} → offset {located['offset']:>7} | service {actual} | objdump {expected[:16]:<16} | {verdict}")
