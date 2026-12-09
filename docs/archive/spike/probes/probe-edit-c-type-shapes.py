"""Trouve la forme YAML attendue par la configuration de `edit-c-type`."""
import json
import urllib.error
import urllib.request

import yaml

D = "http://127.0.0.1:8000"
DEFINITION = "1886-CABIFunctionDefinition"
SOURCE = "typedef _ABI(SystemV_x86_64) void cabifunction_1886(generic64_t, uint8_t **);\n"


def get(path, timeout=180):
    with urllib.request.urlopen(D + path, timeout=timeout) as response:
        return json.load(response)


def run(configuration):
    epoch = get("/api/epoch")["epoch"]
    payload = {"analysis": "edit-c-type", "epoch": epoch, "configuration": {"edit-c-type": configuration}}
    request = urllib.request.Request(
        D + "/api/analysis", data=json.dumps(payload).encode(), method="POST", headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=900) as response:
            return response.status, response.read()[:200].decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        return error.code, " ".join(body.split())[:260]


SHAPES = [
    ("key /type-definition/<id>", {f"/type-definition/{DEFINITION}": SOURCE}),
    ("key <id>", {DEFINITION: SOURCE}),
    ("key /TypeDefinitions/<id>", {f"/TypeDefinitions/{DEFINITION}": SOURCE}),
    ("key cabifunction_1886", {"cabifunction_1886": SOURCE}),
    ("key type.h", {"type.h": SOURCE}),
    ("nested Source", {f"/type-definition/{DEFINITION}": {"Source": SOURCE}}),
]

for label, shape in SHAPES:
    text = yaml.safe_dump(shape, sort_keys=False)
    status, message = run(text)
    print(f"{label:28s} {status}  {message}")
    if status == 200:
        print("CONFIG QUI MARCHE :")
        print(text)
        break
