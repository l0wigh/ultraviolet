#!/usr/bin/env bash
# Régénère le corpus de binaires de test d'Ultraviolet dans corpus/.
# Compile les sources de corpus/src/ avec les cross-compilateurs Debian dans un
# conteneur Docker JETABLE (--rm), jamais dans uv-integ. Relançable : produit
# les mêmes binaires octet pour octet (SOURCE_DATE_EPOCH fixe, build-id désactivé,
# chemins normalisés, horodatage PE désactivé, apt figé sur snapshot.debian.org).
#
# Usage : service/test/fixtures/build-corpus.sh
# Si le groupe docker n'est pas hérité par la session : sg docker -c '<ce script>'
set -euo pipefail

# Image de base épinglée par tag :
IMAGE="debian:bookworm-20241202-slim"
# Les paquets sont tirés du snapshot Debian du même jour (reproductibilité).
SNAPSHOT="20241202T000000Z"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORPUS="$HERE/corpus"
SRC="$CORPUS/src"
OUTPUTS=(ls-x64 hello-x86 hello-x86-g hello-arm hello-a64 hello.exe cpp-x64 raw-arm.bin hello-v1 hello-v2)

USE_SG=0
if ! docker info >/dev/null 2>&1; then
  if command -v sg >/dev/null 2>&1 && sg docker -c 'docker info' >/dev/null 2>&1; then
    USE_SG=1
  else
    echo "docker inaccessible" >&2; exit 1
  fi
fi

run_docker() {  # run_docker <args de « docker »...>
  if [ "$USE_SG" = 1 ]; then
    local cmd="docker" a
    for a in "$@"; do cmd+=" $(printf '%q' "$a")"; done
    sg docker -c "$cmd"
  else
    docker "$@"
  fi
}

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/uv-corpus.XXXXXX")"
trap 'rm -r -- "$STAGE"' EXIT
mkdir "$STAGE/out"
chmod 777 "$STAGE/out"

# Script exécuté DANS le conteneur (sources montées en lecture seule sur /src).
cat > "$STAGE/inner.sh" <<'INNER'
#!/bin/bash
set -euo pipefail
export SOURCE_DATE_EPOCH=1733097600 LC_ALL=C TZ=UTC DEBIAN_FRONTEND=noninteractive

# apt figé sur le snapshot daté
sed -i -e "s|^URIs: http://deb.debian.org/debian-security|URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}|" \
       -e "s|^URIs: http://deb.debian.org/debian\$|URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}|" \
       /etc/apt/sources.list.d/debian.sources
echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99snapshot
apt-get update -qq
# Une transaction par groupe : une seule transaction géante échoue dans le
# snapshot (« gcc-12-aarch64-linux-gnu not installable »), séquentiel OK.
for grp in "gcc g++ gcc-multilib libc6-dev binutils" \
           "gcc-aarch64-linux-gnu libc6-dev-arm64-cross" "gcc-arm-linux-gnueabihf libc6-dev-armhf-cross" \
           "gcc-mingw-w64-x86-64 mingw-w64-x86-64-dev" "gcc-arm-none-eabi binutils-arm-none-eabi"; do
  # shellcheck disable=SC2086
  apt-get install -y -qq --no-install-recommends $grp >/dev/null
done

# Copie de travail à chemin fixe : -ffile-prefix-map ramène tout à « . »
mkdir /build && cp -r /src/. /build/ && cd /build
OUT=/build/out; mkdir -p "$OUT"
PM="-ffile-prefix-map=/build=."
COMMON="-O1 $PM -Wl,--build-id=none"

# ls-x64 : /bin/ls du paquet coreutils de l'image (ELF x86-64 PIE, dynamique,
# déjà strippé par Debian ; on re-strippe pour garantir « stripped »).
cp /bin/ls "$OUT/ls-x64"
strip --strip-all "$OUT/ls-x64"

# x86 32 bits
gcc -m32 $COMMON hello.c -o "$OUT/hello-x86"
gcc -m32 $COMMON -g hello.c -o "$OUT/hello-x86-g"
strip --strip-all "$OUT/hello-x86"

# ARM32 hard-float / AArch64
arm-linux-gnueabihf-gcc $COMMON hello.c -o "$OUT/hello-arm"
arm-linux-gnueabihf-strip --strip-all "$OUT/hello-arm"
aarch64-linux-gnu-gcc $COMMON hello.c -o "$OUT/hello-a64"
aarch64-linux-gnu-strip --strip-all "$OUT/hello-a64"

# PE x86-64
x86_64-w64-mingw32-gcc -O1 $PM -Wl,--no-insert-timestamp hello.c -o "$OUT/hello.exe"
x86_64-w64-mingw32-strip --strip-all "$OUT/hello.exe"

# C++ x86-64, non strippé (vtables + RTTI), appels virtuels préservés
g++ -O0 -fno-inline $PM -Wl,--build-id=none cpp.cpp -o "$OUT/cpp-x64"

# Firmware Cortex-M brut, base 0x08000000
arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os -ffreestanding -fno-builtin -nostdlib \
  -fno-asynchronous-unwind-tables -fno-unwind-tables $PM \
  -Wl,--build-id=none -Wl,-T,raw-arm.ld raw-arm.c -o /build/raw-arm.elf
arm-none-eabi-objcopy -O binary /build/raw-arm.elf "$OUT/raw-arm.bin"

# Paire de versions : mêmes options, une seule fonction (compute) diffère
gcc $COMMON v1.c -o "$OUT/hello-v1"; strip --strip-all "$OUT/hello-v1"
gcc $COMMON v2.c -o "$OUT/hello-v2"; strip --strip-all "$OUT/hello-v2"

# Versions des outils, pour la trace
{ gcc --version | head -1; arm-linux-gnueabihf-gcc --version | head -1
  aarch64-linux-gnu-gcc --version | head -1; x86_64-w64-mingw32-gcc --version | head -1
  arm-none-eabi-gcc --version | head -1; dpkg-query -W -f='coreutils ${Version}\n' coreutils; } >&2

chown -R "$HOST_UID:$HOST_GID" "$OUT"
cp -p "$OUT"/* /out/
INNER

run_docker run --rm -i \
  -e "SNAPSHOT=$SNAPSHOT" -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
  -v "$SRC:/src:ro" -v "$STAGE/inner.sh:/inner.sh:ro" -v "$STAGE/out:/out" \
  "$IMAGE" bash /inner.sh

for f in "${OUTPUTS[@]}"; do
  [ -s "$STAGE/out/$f" ] || { echo "binaire manquant : $f" >&2; exit 1; }
  cp "$STAGE/out/$f" "$CORPUS/$f"
done
echo "Corpus régénéré dans $CORPUS :"
(cd "$CORPUS" && sha256sum "${OUTPUTS[@]}")
