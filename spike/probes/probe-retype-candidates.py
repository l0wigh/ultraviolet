"""Cherche les arguments où `edit-c-type` régénère vraiment le C, et prouve undo/redo."""
import io
import json
import os
import re
import sys
import tarfile
import urllib.error
import urllib.request

import yaml

SERVICE = os.environ.get("UV_SERVICE", "http://127.0.0.1:7811/api/uv")
DAEMON = os.environ.get("UV_DAEMON", "http://127.0.0.1:8000")


def api(path, payload=None, timeout=900):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        SERVICE + path, data=data, method="POST" if data is not None else "GET",
        headers={"content-type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode() or "{}")


def daemon(path, payload=None, timeout=900):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        DAEMON + path, data=data, method="POST" if data is not None else "GET",
        headers={"content-type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def signature(entry: str) -> str:
    epoch = daemon("/api/epoch")["epoch"]
    request = urllib.request.Request(
        DAEMON + "/api/artifact",
        data=json.dumps({"artifact": "emit-c", "epoch": epoch, "format": "tar", "objects": [f"/function/{entry}"]}).encode(),
        method="POST", headers={"content-type": "application/json"},
    )
    body = urllib.request.urlopen(request, timeout=900).read()
    pages = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                if handle:
                    pages[member.name.lstrip("/")] = handle.read().decode("utf-8", "replace")
    text = re.sub(r"<[^>]+>", "", pages.get(f"function/{entry}", ""))
    for line in text.split("\n"):
        if line.strip().endswith("{"):
            return line.strip()[:150]
    return "<introuvable>"


def candidates(model: str) -> list[tuple[str, str]]:
    document = yaml.safe_load(model) or {}
    found: list[tuple[str, str]] = []
    for function in document.get("Functions") or []:
        entry = function.get("Entry") or ""
        definition = (function.get("Prototype") or {}).get("Definition") or ""
        match = re.match(r"/TypeDefinitions/(\d+-CABIFunctionDefinition)", definition)
        if entry and match:
            found.append((entry, match.group(1)))
    return found


def main() -> int:
    wanted = sys.argv[1] if len(sys.argv) > 1 else "0x404c00"
    pairs = candidates(daemon("/api/model")["model"])
    print("prototypes:", len(pairs))
    chosen = [pair for pair in pairs if wanted in pair[0]] + [pair for pair in pairs if wanted not in pair[0]]
    for entry, definition in chosen[:12]:
        target = f"/cabi-argument/{definition}/1"
        before = signature(entry)
        status, payload = api("/edits", {"action": "retype", "target": target, "value": "uint8_t **"})
        after = signature(entry)
        changed = before != after
        print(f"{entry} {status} {payload.get('error', {}).get('code', '')}")
        print(f"   avant : {before}")
        print(f"   après : {after}")
        if status == 200 and changed:
            print("   => C régénéré, on annule pour rendre l'état propre")
            print("   undo :", api("/edits/undo", {})[0], "|", signature(entry))
            break
        if status == 200 and not changed:
            print("   !! 200 sans changement de C")
            api("/edits/undo", {})
    return 0


if __name__ == "__main__":
    sys.exit(main())
