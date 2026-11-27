"""Indentation du C : pdgj brut vs réponse du service (bloc rizin-7)."""
import collections
import json
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:7790/api/uv"
MAIN = "/function/0x404d10:Code_x86_64"


def get(path, timeout=900):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return json.load(response)


def post(path, timeout=900):
    request = urllib.request.Request(BASE + path, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def upload(path, name, engine="rizin"):
    boundary = "----uvrizin7"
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


def histogram(code):
    return dict(sorted(collections.Counter(len(line) - len(line.lstrip(" ")) for line in code.split("\n")).items()))


project = upload("/bin/ls", "ls")
while True:
    state = get(f"/projects/{project['id']}")
    if state["status"] in ("ready", "failed"):
        break
    time.sleep(0.2)
post(f"/projects/{project['id']}/open")

decompile = get("/rz/decompile?function=" + urllib.parse.quote(MAIN, safe=""))
print("1. SERVICE /rz/decompile")
print("   lignes :", len(decompile["code"].split("\n")))
print("   histogramme espaces de tête :", histogram(decompile["code"]))
print("   3 lignes :", [line[:50] for line in decompile["code"].split("\n")[3:6]])

# pdgj brut, dans le même conteneur, pour comparaison terme à terme
raw = subprocess.run(
    ["sg", "docker", "-c",
     "docker exec uv-rz7-gen rizin -q0 -B 0x400000 -c 'aaa' -c 'pdgj @ 0x404d10' /data/projects/%s/ls" % project["id"]],
    capture_output=True,
).stdout.decode("utf-8", "replace")
start = raw.find("{")
parsed = json.JSONDecoder().raw_decode(raw[start:])[0]
print("\n2. pdgj BRUT (même conteneur)")
print("   lignes :", len(parsed["code"].split("\n")))
print("   histogramme espaces de tête :", histogram(parsed["code"]))
print("   3 lignes :", [line[:50] for line in parsed["code"].split("\n")[3:6]])

# comparaison ligne à ligne de l'indentation
service_lines = decompile["code"].split("\n")
raw_lines = parsed["code"].split("\n")
if len(service_lines) != len(raw_lines):
    print(f"\n!! nombre de lignes différent : service {len(service_lines)} vs brut {len(raw_lines)}")
mismatch = [
    (index, len(raw_lines[index]) - len(raw_lines[index].lstrip(" ")), len(service_lines[index]) - len(service_lines[index].lstrip(" ")))
    for index in range(min(len(service_lines), len(raw_lines)))
    if len(raw_lines[index]) - len(raw_lines[index].lstrip(" ")) != len(service_lines[index]) - len(service_lines[index].lstrip(" "))
]
print(f"\n3. lignes dont l'indentation diffère : {len(mismatch)} / {len(raw_lines)}")
for entry in mismatch[:8]:
    print("   ligne", entry[0], "brut", entry[1], "espaces, service", entry[2])
