"""Segments chargés et appels indirects : avant/après sur ls, sample-stripped, sample-pe."""
import json
import time
import urllib.parse
import urllib.request
import os
# Binaires d'exemple : hors dépôt (voir .gitignore). `UV_SAMPLE_STRIPPED` et
# `UV_SAMPLE_PE` pointent vers vos propres échantillons ; à défaut, on retombe
# sur le `ls` du système, et la partie PE est simplement sautée.
SAMPLE_STRIPPED = os.environ.get("UV_SAMPLE_STRIPPED", "/bin/ls")
SAMPLE_PE = os.environ.get("UV_SAMPLE_PE", "samples/sample-pe.exe")

BASE = "http://127.0.0.1:7795/api/uv"
BINS = [
    (label, path)
    for label, path in [("sample-stripped", SAMPLE_STRIPPED), ("sample-pe.exe", SAMPLE_PE)]
    if os.path.exists(path)
]


def get(path, timeout=1800):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return json.load(response)


def post(path, timeout=1800):
    with urllib.request.urlopen(urllib.request.Request(BASE + path, method="POST"), timeout=timeout) as response:
        return json.load(response)


def upload(path, name):
    boundary = "----uvp2"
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


for name, path in BINS:
    project = upload(path, name)
    start = time.time()
    while time.time() - start < 1800:
        state = get(f"/projects/{project['id']}")
        if state["status"] in ("ready", "failed"):
            break
        time.sleep(0.5)
    post(f"/projects/{project['id']}/open")
    segments = get("/index/segments")["segments"]
    print(f"\n=== {name} : index/segments ({len(segments)} entrées) ===")
    for entry in segments:
        print(
            f"  {entry['name']:<16} {entry['start']}–{entry['end']} perms {entry['perms']} "
            f"fichier {entry['fileSize']:>7} | {entry['functions']:>4} fonctions"
        )
    functions = get("/index/functions")["functions"]
    entry0 = next((f for f in functions if f["name"] == "entry0"), functions[0])
    xrefs = get("/xrefs/from?function=" + urllib.parse.quote(entry0["id"], safe=""))
    bad = [c for c in xrefs["callees"] if c["target"] == "indirect"]
    print(f"  xrefs/from {entry0['name']} : {len(xrefs['callees'])} callees | "
          f"indirectSites {len(xrefs.get('indirectSites', []))} {xrefs.get('indirectSites', [])[:3]} | "
          f"pseudo-cibles 'indirect' : {len(bad)}")
    graph = get("/callgraph?function=" + urllib.parse.quote(entry0["id"], safe="") + "&direction=callees&depth=1")
    children = graph["root"].get("children") or []
    pseudo = [child for child in children if child["target"] == "indirect"]
    print(f"  callgraph : {len(children)} enfants | pseudo-cibles 'indirect' : {len(pseudo)}")
