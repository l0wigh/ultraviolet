"""Cartographie des variables locales rev.ng : C, PTML et struct de frame."""
import io
import json
import re
import sys
import tarfile
import urllib.request

import yaml

D = "http://127.0.0.1:8000"


def get(path, timeout=300):
    with urllib.request.urlopen(D + path, timeout=timeout) as response:
        return json.load(response)


def post(path, payload, timeout=900):
    request = urllib.request.Request(
        D + path, data=json.dumps(payload).encode(), method="POST", headers={"content-type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def artifact(name, epoch, objects):
    body = post("/api/artifact", {"artifact": name, "epoch": epoch, "format": "tar", "objects": objects})
    pages = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                if handle:
                    pages[member.name.lstrip("/")] = handle.read().decode("utf-8", "replace")
    return pages


def main() -> int:
    entry = sys.argv[1] if len(sys.argv) > 1 else "0x404c00"
    model = yaml.safe_load(get("/api/model")["model"]) or {}
    function = next((item for item in model.get("Functions") or [] if entry in (item.get("Entry") or "")), None)
    if function is None:
        print("fonction absente")
        return 1
    frame = ((function.get("StackFrame") or {}).get("Type") or {}).get("Definition") or ""
    frame_id = frame.rsplit("/", 1)[-1]
    print("fonction", function.get("Entry"), "| StackFrame", frame_id)

    epoch = get("/api/epoch")["epoch"]
    page = artifact("emit-c", epoch, [f"/function/{entry}:Code_x86_64"]).get(f"function/{entry}:Code_x86_64", "")
    print("--- C (extrait) ---")
    text = page
    plain = re.sub(r"<[^>]+>", "", text)
    print("\n".join([line for line in plain.split("\n")][:24]))

    locals_found = sorted(set(re.findall(r"/local-variable/[^\"']+", text)))[:10]
    print("--- cibles /local-variable ---")
    for item in locals_found:
        print(" ", item)

    names = re.findall(r'data-action-context-location="(/local-variable/[^"]+)"[^>]*>([^<]{1,40})<', text)
    print("--- variables et leur texte ---")
    for location, label in names[:12]:
        print(f"  {location} -> {label.strip()[:30]!r}")

    if frame_id:
        header = artifact("emit-single-type-definition", epoch, [f"/type-definition/{frame_id}"]).get(
            f"type-definition/{frame_id}", ""
        )
        print(f"--- struct de frame {frame_id} ---")
        print(header[:900])
        fields = [
            field
            for field in (model.get("TypeDefinitions") or [])
            if isinstance(field, dict) and str(field.get("ID")) in frame_id
        ]
        if fields:
            print("--- champs du modèle ---")
            print(yaml.safe_dump(fields[0], sort_keys=False)[:1200])
    return 0


if __name__ == "__main__":
    sys.exit(main())
