"""Parité Rizin : preuve route par route sur ls, sample-stripped et sample-pe.exe."""
import json
import re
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

BASE = "http://127.0.0.1:7794/api/uv"
OUT = "briefs/fixtures-rizin"
LEAK = re.compile(r"(?<![\w.])(?:_)?(?:sym|imp|fcn|data|obj|str|entry|loc|bb|unk|method|case|switch)\.")
BINS = {
    path: path
    for path in ["/bin/ls", SAMPLE_STRIPPED, SAMPLE_PE]
    if os.path.exists(path)
}


def get(path, timeout=900):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as response:
        return response.status, json.load(response)


def post(path, timeout=900):
    request = urllib.request.Request(BASE + path, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def upload(path, name, engine="rizin"):
    boundary = "----uvp1"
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


def wait_ready(pid, limit=900):
    start = time.time()
    while time.time() - start < limit:
        _, state = get(f"/projects/{pid}")
        if state["status"] in ("ready", "failed"):
            return state
        time.sleep(0.5)
    raise SystemExit("analyse trop longue")


def leaks(payload):
    return sorted({match.group(0) for match in LEAK.finditer(json.dumps(payload, ensure_ascii=False))})


results = {}
for name, path in BINS.items():
    project = upload(path, name, "rizin")
    state = wait_ready(project["id"])
    post(f"/projects/{project['id']}/open")
    _, functions = get("/index/functions")
    main = next(
        (entry for entry in functions["functions"] if entry["name"] == "main"),
        functions["functions"][0],
    )
    queries = {
        "index/imports": "/index/imports",
        "index/names": "/index/names",
        "index/exports": "/index/exports",
        "index/segments": "/index/segments",
        "xrefs/from": "/xrefs/from?function=" + urllib.parse.quote(main["id"], safe=""),
        "callgraph": "/callgraph?function=" + urllib.parse.quote(main["id"], safe="") + "&direction=callees&depth=2",
        "callgraph callers": "/callgraph?function=" + urllib.parse.quote(main["id"], safe="") + "&direction=callers&depth=1",
        "xrefs": "/xrefs?target=" + urllib.parse.quote(main["id"], safe=""),
        "xrefs/address": "/xrefs/address?address=" + main["address"],
        "binary/info": "/binary/info",
        "binary/locate": "/binary/locate?address=" + main["address"],
        "resolve": "/resolve?q=" + urllib.parse.quote(main["address"], safe=""),
        "search": "/search?q=" + urllib.parse.quote(main["name"][:6] or "ma", safe=""),
        "rz/decompile": "/rz/decompile?function=" + urllib.parse.quote(main["id"], safe=""),
        "rz/disasm": "/rz/disasm?function=" + urllib.parse.quote(main["id"], safe=""),
    }
    print(f"\n########## {name} ({state['status']}, {len(functions['functions'])} fonctions, main {main['address']}) ##########")
    per_route = {}
    for label, query in queries.items():
        status, payload = get(query)
        found = leaks(payload)
        size = len(json.dumps(payload, ensure_ascii=False))
        summary = ""
        if label == "index/imports":
            summary = f"{len(payload['imports'])} imports, 1er {payload['imports'][0]}"
        elif label == "index/names":
            summary = f"{len(payload['names'])} noms, 1er {payload['names'][0]}"
        elif label == "index/exports":
            summary = f"{len(payload['exports'])} exports {payload['exports'][:1]}"
        elif label == "index/segments":
            summary = f"{len(payload['segments'])} segments, perms {sorted({s['perms'] for s in payload['segments']})}"
        elif label == "xrefs/from":
            summary = f"{len(payload['callees'])} callees, {len(payload['data'])} data ; 2 premiers {payload['callees'][:2]}"
        elif label.startswith("callgraph"):
            summary = f"root {payload['root']['name']} enfants {len(payload['root'].get('children') or [])}"
        elif label == "xrefs":
            summary = f"{len(payload['callers'])} appelants {payload['callers'][:2]}"
        elif label == "xrefs/address":
            summary = f"{len(payload['refs'])} refs {payload['refs'][:2]}"
        elif label == "binary/info":
            summary = f"format {payload['format']}, {len(payload['sections'])} sections, {len(payload['segments'])} segments"
        elif label == "binary/locate":
            summary = f"offset {payload['offset']}, section {payload['section']}, fonction {payload['function']}"
        elif label == "resolve":
            summary = json.dumps(payload)[:120]
        elif label == "search":
            summary = f"{len(payload['results'])} résultats {payload['results'][:1]}"
        elif label == "rz/decompile":
            summary = (f"{len(payload['lines'])} lignes, {len(payload.get('spans', []))} spans, "
                       f"{len(payload.get('warnings', []))} warnings")
        elif label == "rz/disasm":
            bb = [ins for ins in payload["instructions"] if ins["operands"].startswith("bb_")]
            summary = f"{len(payload['instructions'])} instructions, {len(bb)} cibles bb_, ex {bb[0]['operands'] if bb else '—'}"
            invariant = all(
                "".join(token["text"] for token in ins.get("tokens", [])) ==
                (f"{ins['mnemonic']} {ins['operands']}" if ins["operands"] else ins["mnemonic"])
                for ins in payload["instructions"]
            )
            summary += f", invariant {'OK' if invariant else 'CASSE'}"
        print(f"  {label:<18} {status} {size:>7} o | {summary} | fuites {found[:3] if found else 0}")
        per_route[label] = {"status": status, "bytes": size, "leaks": found}
        if name == "ls" and label not in ("rz/disasm",):
            slug = label.replace(" ", "-").replace("/", "-")
            json.dump(payload, open(f"{OUT}/route-{slug}.json", "w"), ensure_ascii=False, indent=1)
    results[name] = per_route

json.dump(results, open("/tmp/p1-routes.json", "w"), ensure_ascii=False)
print("\nfixtures écrites dans", OUT)
