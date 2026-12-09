#!/bin/sh
# Échantillonne la RAM/CPU du conteneur revng-spike toutes les secondes.
# Usage : ./monitor-stats.sh <fichier-de-sortie> [durée_max_s]
# Format : epoch_ms,cpu_percent,mem_usage,mem_percent,pids
set -eu
OUT=${1:?usage: monitor-stats.sh <output.csv> [max_seconds]}
MAX=${2:-0}
echo "epoch_ms,cpu_pct,mem_usage,mem_pct,pids" > "$OUT"
i=0
while :; do
	sg docker -c "docker stats --no-stream --format '{{.CPUPerc}},{{.MemUsage}},{{.MemPerc}},{{.PIDs}}' revng-spike" 2>/dev/null |
		awk -v ts="$(date +%s%3N)" -F, '{print ts","$1","$2","$3","$4}' >> "$OUT" || break
	i=$((i + 1))
	if [ "$MAX" -gt 0 ] && [ "$i" -ge "$MAX" ]; then break; fi
	sleep 1
done
