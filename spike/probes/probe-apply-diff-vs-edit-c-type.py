"""A/B sur la même cible : apply-diff (notre code) contre edit-c-type."""
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.request

import yaml

D = "http://127.0.0.1:8000"
FUNCTION = sys.argv[1] if len(sys.argv) > 1 else "/function/0x404d10:Code_x86_64"


def get(path, timeout=180):
    with urllib.request.urlopen(D + path, timeout=timeout) as response:
        return json.load(response)


def post(path, payload, timeout=900):
    request = urllib.request.Request(
        D + path, data=json.dumps(payload).encode(), method="POST", headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def artifact(name, epoch, objects):
    status, body = post("/api/artifact", {"artifact": name, "epoch": epoch, "format": "tar", "objects": objects})
    if status != 200:
        return None, body[:300].decode("utf-8", "replace")
    pages = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            handle = archive.extractfile(member)
            if handle is not None:
                pages[member.name.lstrip("/")] = handle.read().decode("utf-8", "replace")
    return pages, ""


def signature(epoch):
    pages, error = artifact("emit-c", epoch, [FUNCTION])
    if not pages:
        return f"<pas de page C: {error[:100]}>"
    text = re.sub(r"<[^>]+>", "", pages.get(FUNCTION.lstrip("/"), ""))
    for line in text.split("\n"):
        if "Code_x86_64" in line and line.rstrip().endswith("{"):
            return line.strip()[:160]
    return "<signature introuvable>"


def prototype_of(entry, model):
    document = yaml.safe_load(model) or {}
    for function in document.get("Functions") or []:
        location = function.get("Entry") or ""
        if entry not in location:
            continue
        definition = (function.get("Prototype") or {}).get("Definition") or ""
        match = re.match(r"/TypeDefinitions/(\d+-CABIFunctionDefinition)", definition)
        if match:
            return match.group(1)
    return None


def main():
    epoch = get("/api/epoch")["epoch"]
    definition = prototype_of(FUNCTION.split("/")[-1].split(":")[0], get("/api/model")["model"]) or ""
    print("fonction", FUNCTION, "| prototype", definition, "| epoch", epoch)
    print("C avant        :", signature(epoch))

    diff = (
        "---\n"
        "Changes:\n"
        f"  - Path: '/TypeDefinitions/{definition}/CABIFunctionDefinition::Arguments/1/Type"
        "/PointerType::PointeeType/PrimitiveType::PrimitiveKind'\n"
        "    Remove: Generic\n"
        "    Add: Unsigned\n"
    )
    status, body = post("/api/analysis", {"analysis": "apply-diff", "epoch": epoch, "configuration": {"apply-diff": diff}})
    print("apply-diff     :", status, " ".join(body[:200].decode('utf-8', 'replace').split()))
    after = get("/api/epoch")["epoch"]
    print("epoch", epoch, "->", after)
    print("C après apply-diff :", signature(after))

    pages, error = artifact("emit-single-type-definition", after, [f"/type-definition/{definition}"])
    if not pages:
        print("type.h indisponible :", error[:200])
        return 1
    header = next(iter(pages.values()))
    print("type.h :", header.strip()[:160])
    # le nom du typedef doit différe de celui déjà présent, sinon clang signale
    # une redéfinition (l'analyse compile le CCode en plus de l'entête existant).
    name = re.search(r"cabifunction_\d+", header)
    edited = header.replace(name.group(0), f"{name.group(0)}_edited") if name else header
    edited = re.sub(r"generic64_t \*", "uint8_t **", edited)
    configuration = yaml.safe_dump({"LocationToEdit": f"/type-definition/{definition}", "CCode": edited}, sort_keys=False)
    status, body = post(
        "/api/analysis", {"analysis": "edit-c-type", "epoch": get("/api/epoch")["epoch"], "configuration": {"edit-c-type": configuration}}
    )
    print("edit-c-type    :", status, " ".join(body[:260].decode("utf-8", "replace").split()))
    final = get("/api/epoch")["epoch"]
    print("epoch", after, "->", final)
    print("C après edit-c-type:", signature(final))
    return 0


if __name__ == "__main__":
    sys.exit(main())
