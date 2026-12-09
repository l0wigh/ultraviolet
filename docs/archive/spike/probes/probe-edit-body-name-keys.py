"""Clés de configuration de `edit-by-name` et `edit-c-body` (après `Function`)."""
import json
import urllib.error
import urllib.request

D = "http://127.0.0.1:8000"


def get(path):
    with urllib.request.urlopen(D + path, timeout=120) as response:
        return json.load(response)


def run(analysis, configuration):
    epoch = get("/api/epoch")["epoch"]
    payload = {"analysis": analysis, "epoch": epoch, "configuration": {analysis: configuration}}
    request = urllib.request.Request(
        D + "/api/analysis", data=json.dumps(payload).encode(), method="POST", headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            return response.status, response.read()[:300].decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, " ".join(error.read().decode("utf-8", "replace").split())[:300]
    except Exception as error:  # démon coupé
        return -1, str(error)[:120]


for analysis in ("edit-by-name", "edit-c-body"):
    for extra in ({}, {"Name": "probe"}, {"CCode": "void f(void) {}"}):
        status, message = run(analysis, {"Function": "0x404c00:Code_x86_64", **extra})
        print(analysis, sorted(extra), "->", status, message[:200])
        if status == 200:
            break
