#!/bin/sh
# Initialise un projet rev.ng sur un binaire, en mesurant la durée.
# Usage : ./init-project.sh <nom-projet> <chemin-binaire-dans-le-conteneur> [args init...]
#   ex. : ./init-project.sh hello /hello
# Sortie : spike/measures/init-<nom>.log
#
# Note : l'image revng/revng n'a pas /usr/bin/time ; on mesure avec date.
set -eu
NAME=${1:?usage: init-project.sh <name> <binary> [extra args]}
BIN=${2:?usage: init-project.sh <name> <binary> [extra args]}
shift 2
SPIKE_DIR=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$SPIKE_DIR/projects/$NAME" "$SPIKE_DIR/measures"

sg docker -c "docker exec -w /spike/projects/$NAME revng-spike bash -lc \
	'start=\$(date +%s%3N); revng project init $BIN $* ; rc=\$?; \
	 end=\$(date +%s%3N); \
	 echo \"INIT_RC=\$rc INIT_MS=\$((end-start))\"' " \
	2>&1 | tee "$SPIKE_DIR/measures/init-$NAME.log"
