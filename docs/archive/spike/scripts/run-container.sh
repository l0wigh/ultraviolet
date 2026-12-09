#!/bin/sh
# Lance le conteneur de spike rev.ng.
# Contraintes du spike : nom fixe, 6 Go de RAM, 4 CPU, port publié sur
# 127.0.0.1 uniquement (le mode non-production du daemon accepte n'importe
# quel jeton : il ne doit jamais être joignable depuis l'extérieur).
#
# Usage : ./run-container.sh [port_hote]
#
# Le chemin monté est déduit de l'emplacement du script (SPIKE_DIR), jamais
# écrit en dur : renommer ou déplacer le dépôt ne casse pas le bind. Un
# conteneur existant est supprimé puis recréé, ce qui répare aussi un bind
# devenu obsolète après un renommage de dépôt (cf. spike/NOTES.md §8).
set -eu
HOST_PORT=${1:-8000}
DIGEST=$(grep -v '^#' "$(dirname "$0")/../../docker/revng.digest" | grep revng/revng)
SPIKE_DIR=$(cd "$(dirname "$0")/.." && pwd)

sg docker -c "docker rm -f revng-spike" >/dev/null 2>&1 || true
sg docker -c "docker run -d \
	--name revng-spike \
	--memory 6g --cpus 4 \
	-p 127.0.0.1:${HOST_PORT}:8000 \
	-v ${SPIKE_DIR}:/spike \
	-w /revng \
	${DIGEST} \
	bash -lc 'sleep infinity'"
