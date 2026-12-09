#!/bin/sh
# Lance `revng project daemon` dans le conteneur revng-spike.
#
# Sécurité : le daemon écoute sur 0.0.0.0 **dans** le conteneur, mais le port
# n'est publié que sur 127.0.0.1 de l'hôte (-p 127.0.0.1:8000:8000, cf.
# run-container.sh). En mode non-production le daemon accepte n'importe quel
# jeton : il ne doit jamais être joignable depuis l'extérieur de la machine.
#
# Usage : ./launch-daemon.sh <nom-projet> [port]
set -eu
NAME=${1:?usage: launch-daemon.sh <project> [port]}
PORT=${2:-8000}
SPIKE_DIR=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$SPIKE_DIR/measures"

sg docker -c "docker exec -d -w /spike/projects/$NAME revng-spike bash -lc \
	'revng project daemon -b 0.0.0.0:$PORT > /spike/measures/daemon-$NAME.log 2>&1'"
sleep 3
sg docker -c "docker exec revng-spike bash -lc 'curl -fsS http://127.0.0.1:$PORT/status && echo'" 2>&1 | tail -2
