#!/bin/sh
# Étape 1 — routes de lecture (GET) du daemon rev.ng.
# Archive les réponses BRUTES (corps + en-têtes) dans spike/samples/.
#
# Usage : [PROJECT_ID=<id>] ./01-get-routes.sh [base-url]
#   ex. : ./01-get-routes.sh                      # storage local : AUCUN en-tête
#         PROJECT_ID=monprojet ./01-get-routes.sh # storage distant uniquement
#
# ATTENTION (mesuré, cf. NOTES.md) : en storage local, envoyer `x-project-id`
# fait répondre 500 avec
#   ValueError: By default LocalStorageProvider supports only one project
set -eu
BASE=${1:-http://127.0.0.1:8000}
PROJECT_ID=${PROJECT_ID:-}
SPIKE_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$SPIKE_DIR/samples"
mkdir -p "$OUT"

get() { # get <url> <fichier-corps> <fichier-entetes>
	url=$1; body=$2; head=$3
	if [ -n "$PROJECT_ID" ]; then
		curl -sS -D "$head" -H "x-project-id: $PROJECT_ID" "$url" -o "$body"
	else
		curl -sS -D "$head" "$url" -o "$body"
	fi
}

echo "== GET /status"
get "$BASE/status" "$OUT/status.txt" "$OUT/status.headers"
cat "$OUT/status.txt"; echo

echo "== GET /api/pipeline"
get "$BASE/api/pipeline" "$OUT/pipeline.json" "$OUT/pipeline.headers"
wc -c < "$OUT/pipeline.json"

echo "== GET /api/epoch"
get "$BASE/api/epoch" "$OUT/epoch.json" "$OUT/epoch.headers"
cat "$OUT/epoch.json"; echo

echo "== GET /api/model"
get "$BASE/api/model" "$OUT/model.json" "$OUT/model.headers"
wc -c < "$OUT/model.json"

echo "== GET /api/websocket-url"
get "$BASE/api/websocket-url" "$OUT/websocket-url.json" "$OUT/websocket-url.headers"
cat "$OUT/websocket-url.json"; echo

echo "== GET /api/epoch AVEC un x-project-id quelconque (forme brute de l'erreur)"
curl -sS -D "$OUT/epoch-with-project.headers" -H 'x-project-id: pierre' \
	"$BASE/api/epoch" -o "$OUT/epoch-with-project.txt"
head -c 160 "$OUT/epoch-with-project.txt"; echo
