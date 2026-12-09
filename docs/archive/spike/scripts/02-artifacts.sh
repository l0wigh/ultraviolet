#!/bin/sh
# Étape 2 — POST /api/artifact sur 1-2 fonctions puis sur tout le binaire.
# Archive les tar BRUTS dans spike/samples/ et les extrait à côté.
#
# Usage : ./02-artifacts.sh [base-url] [objet1] [objet2]
#   ex. : ./02-artifacts.sh http://127.0.0.1:8000 \
#             '/function/0x404870:Code_x86_64' '/function/0x404670:Code_x86_64'
#   Identifiants d'objets : format chemin `/function/<adresse>:Code_x86_64`
#   (pas le nom !). Les lister avec : revng project artifact emit-c --list
#
# Storage local uniquement : aucune en-tête `x-project-id` n'est envoyée.
# En storage local, cette en-tête fait répondre 500
# (ValueError: By default LocalStorageProvider supports only one project) — cf. NOTES.md.
set -eu
BASE=${1:-http://127.0.0.1:8000}
ONE=${2:-/function/0x404870:Code_x86_64}
TWO=${3:-}
SPIKE_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$SPIKE_DIR/samples"
mkdir -p "$OUT"

EPOCH=$(curl -sS "$BASE/api/epoch" | sed -e 's/.*"epoch"[ ]*:[ ]*//' -e 's/[^0-9].*//')
echo "epoch=$EPOCH"

# fetch <nom-echantillon> <artifact> <objects-json|null>
fetch() {
	name=$1
	artifact=$2
	objects=$3
	if [ "$objects" = "null" ]; then
		printf '{"artifact":"%s","epoch":%s,"format":"tar"}' "$artifact" "$EPOCH" > "$OUT/$name.request.json"
	else
		printf '{"artifact":"%s","epoch":%s,"format":"tar","objects":[%s]}' "$artifact" "$EPOCH" "$objects" > "$OUT/$name.request.json"
	fi
	code=$(curl -sS -o "$OUT/$name.tar" -D "$OUT/$name.headers" -w '%{http_code}' \
		-H 'Content-Type: application/json' \
		--data-binary "@$OUT/$name.request.json" "$BASE/api/artifact")
	echo "$name -> HTTP $code, $(wc -c < "$OUT/$name.tar") octets, type=$(file -b "$OUT/$name.tar")"
	if [ "$code" = "200" ]; then
		tar -xf "$OUT/$name.tar" -C "$OUT/extracted/$name" 2>/dev/null || true
	fi
}

mkdir -p "$OUT/extracted"
for n in artifact-emit-c-one artifact-emit-c-two artifact-emit-c-all artifact-disassemble-one \
	artifact-render-svg-cfg-one artifact-render-svg-cfg-all; do
	mkdir -p "$OUT/extracted/$n"
done

echo "== emit-c sur $ONE"
fetch artifact-emit-c-one emit-c "\"$ONE\""
if [ -n "$TWO" ]; then
	echo "== emit-c sur $ONE + $TWO"
	fetch artifact-emit-c-two emit-c "\"$ONE\",\"$TWO\""
fi
echo "== emit-c sur tout le binaire"
fetch artifact-emit-c-all emit-c null
echo "== disassemble sur $ONE"
fetch artifact-disassemble-one disassemble "\"$ONE\""
echo "== render-svg-cfg sur $ONE"
fetch artifact-render-svg-cfg-one render-svg-cfg "\"$ONE\""
echo "== render-svg-cfg sur tout le binaire"
fetch artifact-render-svg-cfg-all render-svg-cfg null

echo "== erreurs (forme brute)"
printf '{"artifact":"nope","epoch":%s,"format":"tar"}' "$EPOCH" > "$OUT/error-unknown-artifact.request.json"
printf '{"artifact":"emit-c","epoch":999999,"format":"tar"}' > "$OUT/error-bad-epoch.request.json"
printf '{"artifact":"emit-c","epoch":%s,"format":"xml"}' "$EPOCH" > "$OUT/error-bad-format.request.json"
for e in unknown-artifact bad-epoch bad-format; do
	curl -sS -o "$OUT/error-$e.json" -D "$OUT/error-$e.headers" -w "error-$e -> HTTP %{http_code}\n" \
		-H 'Content-Type: application/json' \
		--data-binary "@$OUT/error-$e.request.json" "$BASE/api/artifact"
done
