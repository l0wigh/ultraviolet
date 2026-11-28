"""Expérience : retyper un champ du struct de frame change-t-il le C décompilé ?"""
import difflib
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.request

import yaml

D = "http://127.0.0.1:8000"
FUNCTION = "/function/0x404c00:Code_x86_64"
STRUCT = "908-StructDefinition"


def get(path, timeout=300):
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
        return {}
    pages = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                if handle:
                    pages[member.name.lstrip("/")] = handle.read().decode("utf-8", "replace")
    return pages


def c_of_function() -> str:
    epoch = get("/api/epoch")["epoch"]
    page = artifact("emit-c", epoch, [FUNCTION]).get(FUNCTION.lstrip("/"), "")
    return re.sub(r"<[^>]+>", "", page)


def struct_header() -> str:
    epoch = get("/api/epoch")["epoch"]
    return artifact("emit-single-type-definition", epoch, [f"/type-definition/{STRUCT}"]).get(
        f"type-definition/{STRUCT}", ""
    )


def edit_struct(old: str, new: str) -> tuple[int, str]:
    header = struct_header()
    if old not in header:
        return -1, f"motif absent de l'entête: {old!r}"
    edited = header.replace("struct_908", "struct_908_edited").replace(old, new)
    configuration = "LocationToEdit: /type-definition/" + STRUCT + "\nCCode: |\n" + "\n".join(
        f"  {line}" for line in edited.rstrip("\n").split("\n")
    ) + "\n"
    epoch = get("/api/epoch")["epoch"]
    status, body = post(
        "/api/analysis",
        {"analysis": "edit-c-type", "epoch": epoch, "configuration": {"edit-c-type": configuration}},
    )
    return status, " ".join(body[:300].decode("utf-8", "replace").split())


def main() -> int:
    print("=== C avant (extrait) ===")
    before_c = c_of_function()
    print("\n".join([line for line in before_c.split("\n") if "offset_63" in line or "offset_40" in line][:6]))
    print("=== champ dans l'entête avant ===")
    header = struct_header()
    print("\n".join([line for line in header.split("\n") if "offset_63" in line or "offset_40" in line]))

    variants = [
        ("generic8_t offset_63", "int8_t offset_63"),
        ("generic64_t offset_40", "union_977 *offset_40"),
    ]
    for old, new in variants:
        print(f"=== essai : {old} -> {new}")
        status, message = edit_struct(old, new)
        print("  edit-c-type:", status, message[:200])
        if status != 200:
            continue
        header_after = struct_header()
        print("  entête après :", [line.strip() for line in header_after.split("\n") if "offset_63" in line or "offset_40" in line])
        after_c = c_of_function()
        diff = [
            line
            for line in difflib.unified_diff(before_c.split("\n"), after_c.split("\n"), lineterm="", n=0)
            if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
        ]
        print(f"  lignes de C modifiées : {len(diff)}")
        for line in diff[:8]:
            print("   ", line[:120])
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
