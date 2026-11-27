#!/bin/sh
# Étape 3 — renommage d'une fonction via `apply-diff`, puis preuve par relecture.
#
# Le daemon n'accepte pas d'"edit" direct : le client officiel calcule un diff de
# modèle (DiffSet.make(old, new).serialize()) et l'envoie dans la CONFIGURATION
# de l'analyse apply-diff (cf. revng/project/project.py::_commit). On reproduit
# cela avec le CLI `revng model diff`.
#
# Usage : ./03-rename-apply-diff.sh [base-url] [ancien-nom] [nouveau-nom]
#   ex. : ./03-rename-apply-diff.sh http://127.0.0.1:8000 strlen_2 spike_renamed_strlen
#
# Storage local : aucune en-tête x-project-id (500 sinon, cf. NOTES.md).
set -eu
BASE=${1:-http://127.0.0.1:8000}
OLD=${2:-strlen_2}
NEW=${3:-spike_renamed_strlen}
SPIKE_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$SPIKE_DIR/samples"
mkdir -p "$OUT"

EPOCH=$(curl -sS "$BASE/api/epoch" | sed -e 's/.*"epoch"[ ]*:[ ]*//' -e 's/[^0-9].*//')
echo "epoch avant = $EPOCH"

# 1. Modèle avant (champ "model" = YAML rev.ng sérialisé dans une chaîne JSON)
curl -sS "$BASE/api/model" -o "$OUT/model-before-rename.json"
python3 - "$OUT" <<'PY'
import json, sys
out = sys.argv[1]
j = json.load(open(f"{out}/model-before-rename.json"))
open(f"{out}/model-before-rename.yaml", "w").write(j["model"])
print("modèle extrait:", len(j["model"]), "octets, epoch", j["epoch"])
PY

# 2. Modèle après : un seul renommage, tout le reste identique
sed "s/^\( *\)Name: $OLD$/\1Name: $NEW/" "$OUT/model-before-rename.yaml" > "$OUT/model-after-rename.yaml"
if cmp -s "$OUT/model-before-rename.yaml" "$OUT/model-after-rename.yaml"; then
	echo "ERREUR: renommage sans effet (motif 'Name: $OLD' introuvable)" >&2
	exit 1
fi
echo "occurrences du nouveau nom dans le YAML: $(grep -c "Name: $NEW" "$OUT/model-after-rename.yaml")"

# 3. Diff de modèle calculé par le CLI rev.ng, dans le conteneur
sg docker -c "docker exec revng-spike bash -lc \
	'revng model diff /spike/samples/model-before-rename.yaml /spike/samples/model-after-rename.yaml -o /spike/samples/apply-diff.txt'" \
	2>&1 | tail -3 || true
echo "taille du diff: $(wc -c < "$OUT/apply-diff.txt") octets"
head -c 300 "$OUT/apply-diff.txt"; echo

# 4. Analyse apply-diff : le diff va dans configuration["apply-diff"]
python3 - "$OUT" "$EPOCH" <<'PY'
import json, sys
out, epoch = sys.argv[1], sys.argv[2]
diff = open(f"{out}/apply-diff.txt").read()
body = {"analysis": "apply-diff", "epoch": int(epoch), "configuration": {"apply-diff": diff}}
open(f"{out}/analysis-apply-diff.request.json", "w").write(json.dumps(body, ensure_ascii=False))
PY
curl -sS -o "$OUT/analysis-apply-diff.json" -D "$OUT/analysis-apply-diff.headers" \
	-w 'apply-diff -> HTTP %{http_code}\n' \
	-H 'Content-Type: application/json' \
	--data-binary "@$OUT/analysis-apply-diff.request.json" "$BASE/api/analysis"
head -c 300 "$OUT/analysis-apply-diff.json"; echo

# 5. Relecture : le modèle doit porter le nouveau nom, emit-c doit le refléter
curl -sS "$BASE/api/model" -o "$OUT/model-after-rename.json"
echo "occurrences du nouveau nom dans le modèle relu: $(grep -o "$NEW" "$OUT/model-after-rename.json" | wc -l)"

E2=$(curl -sS "$BASE/api/epoch" | sed -e 's/.*"epoch"[ ]*:[ ]*//' -e 's/[^0-9].*//')
echo "epoch après = $E2"
# L'ID d'objet est adressé par l'adresse, il ne change pas au renommage.
OBJECT_ID=${OBJECT_ID:-/function/0x404870:Code_x86_64}
curl -sS -o "$OUT/artifact-emit-c-after-rename.tar" -D "$OUT/artifact-emit-c-after-rename.headers" \
	-w 'emit-c après renommage -> HTTP %{http_code} (%{size_download} octets)\n' \
	-H 'Content-Type: application/json' \
	--data "{\"artifact\":\"emit-c\",\"epoch\":$E2,\"format\":\"tar\",\"objects\":[\"$OBJECT_ID\"]}" "$BASE/api/artifact"
mkdir -p "$OUT/extracted/artifact-emit-c-after-rename"
tar -xf "$OUT/artifact-emit-c-after-rename.tar" -C "$OUT/extracted/artifact-emit-c-after-rename" 2>/dev/null || true
find "$OUT/extracted/artifact-emit-c-after-rename" -type f | head -3
grep -l "$NEW" -r "$OUT/extracted/artifact-emit-c-after-rename" 2>/dev/null | head -3
