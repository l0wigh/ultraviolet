# Ultraviolet — image « tout-en-un » (bloc 1)
#
# Une seule image : Ghidra, l'émulateur, le service local Bun et l'interface
# construite. Le service écoute sur 7777 DANS le conteneur ; la
# publication côté hôte est restreinte à 127.0.0.1:7777 par le script
# `ultraviolet`.
#
#   docker build -t ultraviolet:local .
#   docker run -d --name ultraviolet -p 127.0.0.1:7777:7777 \
#     -v ultraviolet-data:/data --memory 6g --cpus 4 ultraviolet:local

# Ghidra (moteur unique) : image amont **épinglée par digest** (Phase 0 du plan
# Ghidra). `analyzeHeadless` + la JVM embarquée sont copiés dans l'image finale ;
# l'`entrypoint.sh` de l'image amont est ignoré (le service appelle directement
# `analyzeHeadless`, sans shell).
FROM blacktop/ghidra@sha256:206756a6efabd18a4acc9e3c424ede3efe87abc0839e8fc1cbdc070d81ed2696 AS ghidra-runtime

# Bac à sable de code utilisateur (UV-002, bloc U0) : `uv-sandbox`, lanceur en C
# (NO_NEW_PRIVS + Landlock + seccomp + rlimits + délai). Compilé en statique dans une
# étape à part : l'image finale n'a pas besoin de ses sources, et un binaire statique
# ne dépend ni de ld.so ni de la libc que le code utilisateur peut voir.
FROM blacktop/ghidra@sha256:206756a6efabd18a4acc9e3c424ede3efe87abc0839e8fc1cbdc070d81ed2696 AS sandbox-build
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
COPY service/sandbox/uv-sandbox.c /src/uv-sandbox.c
RUN gcc -O2 -Wall -Wextra -Werror -static -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
        -o /uv-sandbox /src/uv-sandbox.c \
 && strip /uv-sandbox \
 && /uv-sandbox --phase run --run-dir /tmp -- /bin/true || test $? -eq 78

# Base finale : l'image Ghidra. Son décompilateur natif est lié à une glibc
# récente (GLIBC_2.38, GLIBCXX_3.4.32) : une base plus ancienne ne peut pas
# l'exécuter (`decompile: version GLIBC_2.38 not found`, mesuré). La
# compatibilité va dans l'autre sens (binaire ancien sur glibc récente), donc
# Bun et le reste sont ajoutés à la base Ghidra.
FROM ghidra-runtime

ARG BUN_VERSION=1.4.3

ENV DEBIAN_FRONTEND=noninteractive \
    UV_DATA_DIR=/data \
    UV_SERVICE_PORT=7777 \
    HOME=/data/home \
    PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin:/ghidra/support

# Bun (installateur officiel : pas de paquet Debian). curl et unzip servent aussi
# au HEALTHCHECK et à l'installateur.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash -s "bun-v${BUN_VERSION}" \
 && ln -sf /usr/local/bin/bun /usr/local/bin/bunx \
 && rm -rf /var/lib/apt/lists/* \
 && bun --version

# Ghidra : binaires, scripts et JVM embarquée (Temurin 25). La variable
# `UV_GHIDRA_ANALYZE` est celle que lit `GhidraEngine` ; `/ghidra/support` est
# ajouté au PATH pour un lancement manuel.
# Version relevée dans l'image épinglée ci-dessus :
#   docker run --rm --entrypoint sh blacktop/ghidra@sha256:206756a6… \
#     -c 'grep -iE "^application\.(version|release\.name)" /ghidra/Ghidra/application.properties'
#   → application.version=12.2 / application.release.name=PUBLIC
ENV JAVA_HOME=/opt/java/openjdk \
    UV_GHIDRA_HOME=/ghidra \
    UV_GHIDRA_ANALYZE=/ghidra/support/analyzeHeadless \
    UV_GHIDRA_SCRIPTS=/app/ghidra-scripts \
    UV_GHIDRA_VERSION=12.2

WORKDIR /app

# 1. Interface : la construction est faite ici, l'image embarque web/dist.
#    bun.lock est produit par dev-frontend ; tant qu'il n'existe pas, `bun install`
#    le génère à partir de package.json (d'où le `|| bun install`).
COPY web/ /app/web/
RUN cd /app/web \
 && (bun install --frozen-lockfile || bun install) \
 && bun run build \
 && rm -rf /app/web/node_modules /app/web/src

# 2. Service local (Bun exécute TypeScript directement, aucun build).
COPY service/ /app/service/
RUN cd /app/service && (bun install --frozen-lockfile --production || bun install --production)

# 2 bis. Scripts Ghidra : exécutés par `analyzeHeadless` depuis /app/ghidra-scripts.
COPY service/ghidra-scripts/ /app/ghidra-scripts/

# 2 ter. Démon d'émulation (bloc E) : lancé par le service, un processus par
#        session. Seul `requirements.txt` est copié **avant** les `pip install` :
#        modifier `uv_emu.py` ne réinstalle alors plus l'environnement Python.
COPY emu/requirements.txt /app/emu/requirements.txt

# Émulation (Qiling/Unicorn) : venv Python isolé, dédié à l'émulateur.
# `--no-deps` d'abord : `python-fx` (dépendance transitive déclarée par qiling)
# tire `pillow`, qui n'a pas de wheel pour Python 3.14 et ne compile pas.
# Les versions sont épinglées dans emu/requirements.txt (pip freeze de E0.2).
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && python3 -m venv /opt/uv-emu \
 && /opt/uv-emu/bin/pip install --no-cache-dir --no-deps 'qiling==1.4.6' \
 && /opt/uv-emu/bin/pip install --no-cache-dir --no-deps -r /app/emu/requirements.txt \
 && /opt/uv-emu/bin/pip install --no-cache-dir 'pytest==9.2.0' \
 && rm -rf /var/lib/apt/lists/*

# Compilateur C (UV-002 U0) : gcc + libc-dev, utilisés **uniquement** dans le bac à
# sable (`uv-sandbox --phase compile`). Couche séparée pour mesurer son poids.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*

# Paquets Python du bac à sable (UV-002 U0) dans le même venv que l'émulateur.
# Budget : <= 120 Mo et <= 60 s ; au-delà, retirer z3-solver (voir service/sandbox/README.md).
# `bin/z3` (CLI de 30 Mo) est inutile : l'API Python charge libz3.so.
COPY service/sandbox/requirements.txt /app/sandbox-requirements.txt
RUN /opt/uv-emu/bin/pip install --no-cache-dir --no-deps -r /app/sandbox-requirements.txt \
 && rm -f /opt/uv-emu/bin/z3

# Lanceur du bac à sable.
COPY --from=sandbox-build /uv-sandbox /usr/local/bin/uv-sandbox

# Rootfs minimal x86-64 Linux : ld.so + libc + libm de l'image (LGPL), copié en
# lecture seule dans un dossier temporaire au début de chaque session.
RUN mkdir -p /opt/uv-emu/rootfs/x8664_linux/lib64 \
              /opt/uv-emu/rootfs/x8664_linux/lib/x86_64-linux-gnu \
              /opt/uv-emu/rootfs/x8664_linux/tmp \
 && cp -L /lib64/ld-linux-x86-64.so.2 /opt/uv-emu/rootfs/x8664_linux/lib64/ \
 && cp -L /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 \
          /opt/uv-emu/rootfs/x8664_linux/lib/x86_64-linux-gnu/

ENV UV_EMU_PYTHON=/opt/uv-emu/bin/python \
    UV_EMU_DAEMON=/app/emu/uv_emu.py \
    UV_EMU_ROOTFS=/opt/uv-emu/rootfs \
    UV_EMU_HISTORY=10000 \
    UV_EMU_STEP_LIMIT=50000000 \
    UV_EMU_COMMAND_TIMEOUT_MS=30000 \
    UV_EMU_MEMORY_LIMIT=3221225472

# Démon d'émulation : le reste du dossier arrive après les `pip install`, pour
# que la couche d'installation reste dans le cache quand seul le code change.
COPY emu/ /app/emu/

# 3. Contrat du service, embarqué dans l'image pour référence.
COPY docs/CONTRACT-bloc1.md /app/docs/CONTRACT-bloc1.md

# Utilisateur non root : le service et les moteurs n'écrivent que dans le dossier
# du projet et dans le cache passé en `--cache-dir`, tous deux sous /data, donc un
# simple chown suffit.
RUN useradd --system --uid 10001 --home-dir /data/home --create-home uv \
 && mkdir -p /data/projects /data/cache /data/home \
 && chown -R uv:uv /data /app \
 && chmod +x /app/service/src/index.ts || true

USER uv
EXPOSE 7777

HEALTHCHECK --interval=10s --timeout=3s --start-period=25s --retries=6 \
	CMD curl -fsS http://127.0.0.1:7777/api/uv/health || exit 1

CMD ["bun", "run", "/app/service/src/index.ts"]
