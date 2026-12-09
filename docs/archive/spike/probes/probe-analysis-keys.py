"""Découvre les clés de configuration d'une analyse en lisant ses erreurs YAML."""
import json
import re
import sys
import urllib.error
import urllib.request

import yaml

D = "http://127.0.0.1:8000"


def get(path, timeout=180):
    with urllib.request.urlopen(D + path, timeout=timeout) as response:
        return json.load(response)


def run(analysis, configuration):
    epoch = get("/api/epoch")["epoch"]
    payload = {"analysis": analysis, "epoch": epoch, "configuration": {analysis: configuration}}
    request = urllib.request.Request(
        D + "/api/analysis", data=json.dumps(payload).encode(), method="POST", headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=900) as response:
            return response.status, response.read()[:400].decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, " ".join(error.read().decode("utf-8", "replace").split())[:400]


def discover(analysis, seed):
    """Ajoute les clés réclamées par llvm YAML, une par une."""
    configuration = dict(seed)
    seen = []
    for _ in range(6):
        text = yaml.safe_dump(configuration, sort_keys=False)
        status, message = run(analysis, text)
        print(f"  {analysis} {json.dumps(configuration)} -> {status} {message[:220]}")
        if status == 200:
            return configuration, text
        missing = re.search(r"missing required key '([^']+)'", message)
        if not missing:
            return None, message
        key = missing.group(1)
        if key in seen:
            return None, message
        seen.append(key)
        configuration[key] = ""
    return None, "profondeur dépassée"


def main():
    for analysis in ("edit-by-name", "edit-c-body", "set-model"):
        print(f"== {analysis}")
        found, detail = discover(analysis, {})
        print("  clés :", list(found) if found else detail)


if __name__ == "__main__":
    sys.exit(main())
