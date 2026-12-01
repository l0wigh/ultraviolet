#!/usr/bin/env python3
"""Spike B0 — diff de modèle rev.ng appliqué par le **relais du service**.

  python3 step-up-diff.py <ancien.yml> <nouveau.yml> [--show-c FUNCTION]

Étapes : `revng model diff` (dans le conteneur), `POST /api/uv/engine/api/analysis`
avec `configuration["apply-diff"]`, puis lecture du C par
`POST /api/uv/engine/api/artifact` (`emit-c`). Le service (7779) est le seul
chemin vers le daemon : il relaie tout `/api/uv/engine/*`.
"""
import io
import json
import subprocess
import sys
import tarfile
import urllib.request

SERVICE = "http://127.0.0.1:7779/api/uv/engine"
CONTAINER = "uv-spike"


def sh(command: str) -> str:
    return subprocess.run(
        ["sg", "docker", "-c", f"docker exec {CONTAINER} sh -c {json.dumps(command)}"],
        capture_output=True, text=True, check=False,
    ).stdout


def get(path: str) -> dict:
    with urllib.request.urlopen(f"{SERVICE}{path}", timeout=120) as response:
        return json.loads(response.read())


def post(path: str, body: dict, timeout: int = 300) -> tuple[int, bytes]:
    request = urllib.request.Request(
        f"{SERVICE}{path}", data=json.dumps(body).encode(), method="POST",
        headers={"content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except __import__("urllib.error", fromlist=["HTTPError"]).HTTPError as error:
        return error.code, error.read()


def emit_c(epoch: int, function: str) -> str:
    status, raw = post("/api/artifact", {"artifact": "emit-c", "epoch": epoch, "format": "tar", "objects": [function]})
    if status != 200:
        return f"<emit-c HTTP {status}: {raw[:200]!r}>"
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        handle = archive.extractfile(archive.getmembers()[0])
        html = (handle.read() if handle else b"").decode("utf-8", "replace")
    out = []
    for line in html.split("\n"):
        depth, text = 0, ""
        for char in line:
            if char == "<":
                depth += 1
            elif char == ">":
                depth = max(0, depth - 1)
            elif depth == 0:
                text += char
        out.append(text)
    return "\n".join(out)


def main() -> int:
    old, new = sys.argv[1], sys.argv[2]
    show = sys.argv[sys.argv.index("--show-c") + 1] if "--show-c" in sys.argv else None
    sh("mkdir -p /tmp/in")
    for path in (old, new):
        subprocess.run(["sg", "docker", "-c", f"docker cp {path} {CONTAINER}:/tmp/in/"], check=True)
    sh(f"revng model diff /tmp/in/{old.split('/')[-1]} /tmp/in/{new.split('/')[-1]} -o /tmp/in/diff.txt")
    diff = sh("cat /tmp/in/diff.txt")
    open("/tmp/step-up-diff.txt", "w").write(diff)
    print(f"== diff ({len(diff)} octets)")
    print("\n".join("   " + line for line in diff.strip().split("\n")[:20]))

    epoch = get("/api/epoch")["epoch"]
    status, body = post("/api/analysis", {"analysis": "apply-diff", "epoch": epoch, "configuration": {"apply-diff": diff}})
    print(f"== apply-diff HTTP {status} — {body[:200].decode('utf-8', 'replace')}")
    if show:
        epoch = get("/api/epoch")["epoch"]
        print(f"== C de {show} (epoch {epoch})")
        print(emit_c(epoch, show))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
