"""Preuve : retype d'argument via edit-c-type, puis undo et redo, avec le C à chaque étape."""
import io
import json
import re
import subprocess
import sys
import os
import tarfile
import time
import urllib.error
import urllib.request

import yaml

SERVICE = os.environ.get("UV_SERVICE", "http://127.0.0.1:7811/api/uv")
DAEMON = os.environ.get("UV_DAEMON", "http://127.0.0.1:8000")
FUNCTION = os.environ.get("UV_FUNCTION", "/function/0x404c00:Code_x86_64")


def api(path, payload=None, timeout=900):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        SERVICE + path,
        data=data,
        method="POST" if data is not None else "GET",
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
        DAEMON + path,
        data=data,
        method="POST" if data is not None else "GET",
        headers={"content-type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response) if "json" in response.headers.get("content-type", "") else response.read()


def signature() -> str:
    epoch = daemon("/api/epoch")["epoch"]
    request = urllib.request.Request(
        DAEMON + "/api/artifact",
        data=json.dumps({"artifact": "emit-c", "epoch": epoch, "format": "tar", "objects": [FUNCTION]}).encode(),
        method="POST",
        headers={"content-type": "application/json"},
    )
    body = urllib.request.urlopen(request, timeout=900).read()
    pages = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                if handle:
                    pages[member.name.lstrip("/")] = handle.read().decode("utf-8", "replace")
    text = re.sub(r"<[^>]+>", "", pages.get(FUNCTION.lstrip("/"), ""))
    for line in text.split("\n"):
        if line.strip().endswith("{"):
            return line.strip()[:150]
    return "<introuvable>"


def prototype(daemon_model: str) -> str:
    document = yaml.safe_load(daemon_model) or {}
    for function in document.get("Functions") or []:
        if "0x404c00" in (function.get("Entry") or ""):
            definition = (function.get("Prototype") or {}).get("Definition") or ""
            match = re.match(r"/TypeDefinitions/(\d+-CABIFunctionDefinition)", definition)
            if match:
                return match.group(1)
    raise SystemExit("prototype introuvable")


def main() -> int:
    boundary = "----uvtypes1"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ls\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + open("/bin/ls", "rb").read() + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        SERVICE + "/projects", data=body, method="POST", headers={"content-type": f"multipart/form-data; boundary={boundary}"}
    )
    project = json.load(urllib.request.urlopen(request, timeout=1800))
    print("projet", project["id"], flush=True)
    started = time.time()
    state: dict = {}
    while time.time() - started < 1700:
        status, state = api(f"/projects/{project['id']}")
        if state.get("status") in ("ready", "failed"):
            break
        time.sleep(2)
    print("statut", state.get("status"), state.get("elapsedMs"), flush=True)
    print("open", api(f"/projects/{project['id']}/open", {})[0], flush=True)

    definition = prototype(daemon("/api/model")["model"])
    target = f"/cabi-argument/{definition}/1"
    print("prototype", definition, "| cible", target, flush=True)

    def snapshot(label: str) -> None:
        current = api(f"/edits/current?target={target.replace('/', '%2F')}")[1]
        state = api("/edits")[1]
        print(f"  [{label}] C: {signature()}")
        print(f"           current: {current.get('type')} | epoch {state.get('epoch')} | undo {len(state.get('undo', []))}")

    snapshot("initial")
    for label, call in (
        ("retype uint8_t **", lambda: api("/edits", {"action": "retype", "target": target, "value": "uint8_t **"})),
        ("undo", lambda: api("/edits/undo", {})),
        ("redo", lambda: api("/edits/redo", {})),
    ):
        status, payload = call()
        detail = payload.get("error", {}).get("code") if isinstance(payload, dict) else ""
        print(f"  -> {label}: {status} {detail}")
        snapshot(f"après {label}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
