"""Sonde edit-c-type : émet la définition de type en C, la réécrit, la réimporte."""
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.request

D = "http://127.0.0.1:8000"
FUNCTION = "/function/0x404c00:Code_x86_64"


def get(path, timeout=180):
    with urllib.request.urlopen(D + path, timeout=timeout) as response:
        return json.load(response)


def post(path, payload, timeout=900):
    request = urllib.request.Request(
        D + path,
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def artifact(name, epoch, objects):
    status, body = post("/api/artifact", {"artifact": name, "epoch": epoch, "format": "tar", "objects": objects})
    if status != 200:
        return None, body[:400].decode("utf-8", "replace")
    pages = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                pages[member.name.lstrip("/")] = handle.read().decode("utf-8", "replace")
    return pages, ""


def signature(epoch):
    pages, error = artifact("emit-c", epoch, [FUNCTION])
    if not pages:
        return f"<pas de page C: {error[:120]}>"
    html = pages.get(FUNCTION.lstrip("/"), "")
    text = re.sub(r"<[^>]+>", "", html)
    for line in text.split("\n"):
        if "function_0x404c00" in line:
            return line.strip()[:160]
    return "<signature introuvable>"


def prototype_of(function_entry, model_text):
    """Définition de prototype qui porte cette fonction, lue dans le modèle YAML."""
    import yaml

    document = yaml.safe_load(model_text) or {}
    for function in document.get("Functions") or []:
        entry = function.get("Entry") or function.get("Location") or ""
        if function_entry not in entry:
            continue
        prototype = (function.get("Prototype") or {}).get("Definition") or ""
        match = re.match(r"/TypeDefinitions/(\d+-CABIFunctionDefinition)", prototype)
        if match:
            return match.group(1)
    return None


def main():
    epoch = get("/api/epoch")["epoch"]
    model = get("/api/model")["model"]
    definition = prototype_of("0x404c00", model)
    print("epoch", epoch, "| prototype", definition)
    print("sig avant :", signature(epoch))
    if not definition:
        print("prototype introuvable")
        return 1

    # conteneur `single-type` (CTypeContainer) : objets `/type-definition/<id>`
    pages, error = artifact("emit-single-type-definition", epoch, [f"/type-definition/{definition}"])
    if not pages:
        print("pas de type.h :", error[:300])
        return 1
    print("fichiers :", list(pages))
    header = next(iter(pages.values()))
    print("---- type.h avant ----")
    print(header[:1200])

    # argument 1 : dans la définition de type, c'est le 2e paramètre
    edited = header.replace("(generic64_t, generic64_t *)", "(generic64_t, uint8_t **)")
    if edited == header:
        print("AUCUN remplacement : la signature n'est pas celle attendue")
        return 1
    print("---- type.h édité ----")
    print(edited[:1200])

    status, body = post("/api/analysis", {"analysis": "edit-c-type", "epoch": epoch, "configuration": {"edit-c-type": edited}})
    print("edit-c-type:", status, body[:300].decode("utf-8", "replace"))
    after = get("/api/epoch")["epoch"]
    print("epoch après :", after)
    print("sig après :", signature(after))

    pages, error = artifact("emit-single-type-definition", after, [f"/TypeDefinitions/{definition}"])
    if pages:
        header_after = next(iter(pages.values()))
        print("---- type.h après ----")
        print(header_after[:600])
    return 0


if __name__ == "__main__":
    sys.exit(main())
