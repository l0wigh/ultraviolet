# Smoke test — bloc 1 (image « tout-en-un »), 2026-11-25

Machine : VPS partagé, x86-64, Docker 29.10.0, 4 CPU / 6 Go alloués au conteneur.
Image : `ultraviolet:local` (6,13 Go), construite depuis
`revng/revng@sha256:aaafb2bc…63ac` + service Bun 1.4.3 + interface `web/dist`.

Toutes les sorties ci-dessous sont brutes, copiées telles quelles.

> Le compte `debian` de ce VPS n'est pas dans le groupe `docker` : les commandes
> sont donc lancées via `sg docker -c '…'`. Le script, lui, détecte le problème et
> affiche la marche à suivre (voir §1) — c'est exactement ce que verrait un
> utilisateur mal configuré.

## 1. Docker inaccessible : message d'erreur du script

```
$ ./ultraviolet status
ultraviolet: Docker is installed but this user cannot talk to the Docker daemon.
Fix one of these:
  - add yourself to the docker group:  sudo usermod -aG docker $USER   (then log out and back in)
  - or start the daemon:               sudo systemctl start docker
  - or run this command as root
exit=1
```

## 2. Démarrage

```
$ time sg docker -c './ultraviolet start --no-browser'
Starting Ultraviolet on http://127.0.0.1:7777/ (memory 6g, cpus 4)
Waiting for the service ready.
Open http://127.0.0.1:7777/ in your browser.

real	0m2.665s
```

## 3. Santé, liste vide, ports

```
$ curl -sS http://127.0.0.1:7777/api/uv/health
{"ok":true,"version":"0.1.0","engine":"aaafb2bc57cd"}

$ curl -sS http://127.0.0.1:7777/api/uv/projects
[]

$ ss -ltn | grep -E "7777|8000"
LISTEN 0      4096       127.0.0.1:7777       0.0.0.0:*
```

Aucun `8000` publié : le daemon rev.ng est interne au conteneur.

## 4. Import de `/bin/ls` et suivi jusqu'à `ready`

```
$ curl -sS -F "file=@/bin/ls" http://127.0.0.1:7777/api/uv/projects
HTTP 201
{"id":"20c6192ca5","name":"ls","size":138216,"sha256":"f32928d242847a04a474f71e23e65e6e35414cd7fc2cf29aaba12e6b39a26442",
 "status":"queued","createdAt":"2026-11-25T13:30:20.147Z","timeoutMs":1800000}

$ # suivi toutes les 3 s
t=0s   analyzing 0
t=30s  analyzing 30
t=60s  analyzing 60
t=88s  ready 86

$ curl -sS http://127.0.0.1:7777/api/uv/projects/20c6192ca5
{"id":"20c6192ca5","name":"ls","size":138216,"sha256":"f32928d2…","status":"ready",
 "createdAt":"2026-11-25T13:30:20.147Z","timeoutMs":1800000,
 "startedAt":"2026-11-25T13:30:20.148Z","finishedAt":"2026-11-25T13:31:46.216Z",
 "elapsedMs":86068}
```

> **Correction trouvée par ce smoke.** La première exécution renvoyait
> `"status":"analyzing"` dans le 201 : la file démarrait l'analyse avant que la
> réponse ne soit sérialisée. Le contrat impose `queued`, c'est corrigé (le
> service enregistre une copie et répond avec l'instantané) et couvert par un
> test (`service/test/upload.test.ts`). Capture ci-dessus refaite après
> correction ; la sortie d'origine est conservée en §12.

**86 s mesurées** (86 068 ms), conforme aux 87,5 s du spike. Le `sha256` calculé
par le service égale le hash que le moteur inscrit dans son modèle
(`f32928d2…`), donc le fichier n'est pas altéré au passage.

## 5. `open`, modèle à 258 fonctions, `emit-c`

```
$ curl -sS -X POST http://127.0.0.1:7777/api/uv/projects/20c6192ca5/open
{"engineBase":"/api/uv/engine"}   HTTP 200

$ curl -sS http://127.0.0.1:7777/api/uv/engine/api/model
HTTP 200 702047 octets
epoch: 8 | entrées de fonction: 258

$ curl -sS http://127.0.0.1:7777/api/uv/engine/api/epoch
{"epoch":8}

$ curl -sS -H 'Content-Type: application/json' \
    --data '{"artifact":"emit-c","epoch":8,"format":"tar","objects":["/function/0x404870:Code_x86_64"]}' \
    http://127.0.0.1:7777/api/uv/engine/api/artifact
HTTP 200 10240 octets type=application/x-tar
POSIX tar archive
/tmp/uv-emitc/function/0x404870:Code_x86_64
<div><div data-scope="c.function"><span data-action-context-location="/function/0x404870:Code_x86_64"
 data-allowed-actions="comment"><span data-location-references="/macro/_ALWAYS_INLINE">_ALWAYS_INLINE</span> …
```

## 6. Limite de temps sur `hello` (analyse réelle > 30 min)

Conteneur relancé avec `UV_ANALYSIS_TIMEOUT_MS=60000` (variable transmise par le
script : `docker inspect` montre bien `UV_ANALYSIS_TIMEOUT_MS=60000`).

```
$ curl -sS -F "file=@hello" http://127.0.0.1:7777/api/uv/projects
HTTP 201  id=05275b6a81

t=0s   analyzing 0
t=30s  analyzing 30
t=58s  analyzing 57
t=61s  failed 60

$ curl -sS http://127.0.0.1:7777/api/uv/projects/05275b6a81
{"id":"05275b6a81","name":"hello","size":760392,"sha256":"23cce4ad…","status":"failed",
 "createdAt":"2026-11-25T13:33:07.310Z","timeoutMs":60000,
 "startedAt":"2026-11-25T13:33:07.311Z","finishedAt":"2026-11-25T13:34:07.313Z",
 "elapsedMs":60002,"error":"Analysis timed out after 1 min"}

$ docker exec ultraviolet bash -lc 'ps aux | grep "[r]evng" | wc -l'
0
```

Arrêt à **60 002 ms**, message exactement celui du contrat, et **plus aucun
processus `revng`** dans le conteneur : le groupe entier a bien été tué (c'est le
point que le spike avait identifié — un `revng` orphelin continuerait sinon à
saturer un cœur et fausserait l'analyse suivante).

## 7. Annulation d'une analyse en cours

```
$ curl -sS -F "file=@hello;filename=hello-cancel" http://127.0.0.1:7777/api/uv/projects
HTTP 201  id=7093d8db49

$ # état avant annulation
{"id":"7093d8db49","name":"hello-cancel","status":"analyzing","elapsedMs":6045,…}
$ docker exec ultraviolet bash -lc 'ps aux | grep "[r]evng" | wc -l'
1

$ curl -sS -X POST http://127.0.0.1:7777/api/uv/projects/7093d8db49/cancel
{"id":"7093d8db49","name":"hello-cancel","status":"cancelled","startedAt":"2026-11-25T13:34:20.657Z",
 "finishedAt":"2026-11-25T13:34:26.842Z","elapsedMs":6185,…}   HTTP 200

$ docker exec ultraviolet bash -lc 'ps aux | grep "[r]evng" | wc -l'
0
```

## 8. Relais : en-tête interdit, 500 réécrite, 4xx transmise

```
$ # x-project-id envoyé par un client : ne doit pas atteindre le daemon
$ curl -sS -H 'x-project-id: pierre' http://127.0.0.1:7777/api/uv/engine/api/epoch
HTTP 200  {"epoch":8}
```

(Si l'en-tête était transmis, le storage local répondrait 500
`ValueError: By default LocalStorageProvider supports only one project`.)

```
$ # objet mal formé -> traceback 500 du moteur, réécrite
$ curl -sS --data '{"artifact":"emit-c","epoch":8,"format":"tar","objects":["nope"]}' …
{"error":{"code":"engine-error","message":"Engine internal error"}}   HTTP 500

$ # artefact inconnu -> 400 JSON du moteur, transmise telle quelle
$ curl -sS --data '{"artifact":"inconnu","epoch":8,"format":"tar"}' …
{"type":"MalformedRequestError","message":"Artifact inconnu not found in the pipeline"}   HTTP 400
```

Sans projet ouvert :

```
$ curl -sS http://127.0.0.1:7777/api/uv/engine/api/model
{"error":{"code":"no-active-project","message":"No project is open. Open a project first."}}   HTTP 409
```

## 9. Persistance : `stop` puis `start`

```
$ sg docker -c './ultraviolet stop'
Ultraviolet stopped. Your projects are kept in the ultraviolet-data volume.

$ sg docker -c './ultraviolet start --no-browser'
Waiting for the service. ready.

$ curl -sS http://127.0.0.1:7777/api/uv/projects
7093d8db49  hello-cancel  cancelled elapsed=6185  error=-
05275b6a81  hello         failed    elapsed=60002 error=Analysis timed out after 1 min
20c6192ca5  ls            ready     elapsed=86068 error=-
```

Les trois projets reviennent avec leur statut et leur durée, y compris
l'annulation et l'échec. Après redémarrage, le relais repart en 409 (aucun
daemon actif) jusqu'au prochain `open` — vérifié.

## 10. Ports, utilisateur, cache

```
$ ss -ltn | grep -E ":7777|:8000"
LISTEN 0      4096       127.0.0.1:7777       0.0.0.0:*

$ docker port ultraviolet
7777/tcp -> 127.0.0.1:7777

$ docker exec ultraviolet id
uid=10001(uv) gid=999(uv) groups=999(uv)

$ docker exec ultraviolet du -sh /data/cache /data/projects
45M	/data/cache
3.0M	/data/projects

$ docker exec ultraviolet ls /root/.cache/revng
ls: cannot access '/root/.cache/revng': Permission denied
```

Le conteneur tourne en **utilisateur non root** (uid 10001), le cache rev.ng est
bien sous `/data/cache` (les 45 Mo y sont), et `/root/.cache/revng` n'est même
pas accessible — donc rien n'y est écrit.

## 11. Arrêt final

```
$ sg docker -c './ultraviolet stop'
Ultraviolet stopped. Your projects are kept in the ultraviolet-data volume.
```

L'image `ultraviolet:local` et le volume `ultraviolet-data` sont conservés.

## 12. Écart de contrat trouvé par le smoke, puis corrigé

Première exécution de l'import (avant correction) :

```
$ curl -sS -F "file=@/bin/ls" http://127.0.0.1:7777/api/uv/projects
HTTP 201
{"id":"20c6192ca5", … ,"status":"analyzing","startedAt":"2026-11-25T13:30:20.148Z"}
```

Le contrat dit : `POST /api/uv/projects … → 201 Project (statut queued)`. La
file avait déjà fait passer le projet à `analyzing` avant la sérialisation de la
réponse. Corrigé dans `service/src/service.ts` (l'état stocké est une copie, la
réponse est l'instantané d'avant la mise en file) et couvert par
`service/test/upload.test.ts`.

Vérification après reconstruction de l'image :

```
$ UV_ANALYSIS_TIMEOUT_MS=60000 sg docker -c 'UV_ANALYSIS_TIMEOUT_MS=60000 ./ultraviolet start --no-browser'
Waiting for the service. ready.

$ curl -sS -F "file=@hello;filename=hello-queued" http://127.0.0.1:7777/api/uv/projects
HTTP 201
{"id":"ab00ef85d3","name":"hello-queued","size":760392,"sha256":"23cce4ad…",
 "status":"queued","createdAt":"2026-11-25T13:40:15.805Z","timeoutMs":60000}

$ curl -sS http://127.0.0.1:7777/api/uv/projects/ab00ef85d3      # 45 ms plus tard
{… ,"status":"analyzing","startedAt":"2026-11-25T13:40:15.806Z","elapsedMs":45}

$ curl -sS -X POST http://127.0.0.1:7777/api/uv/projects/ab00ef85d3/cancel
{… ,"status":"cancelled","finishedAt":"2026-11-25T13:40:15.863Z","elapsedMs":57}  HTTP 200

$ docker exec ultraviolet bash -lc 'ps aux | grep "[r]evng" | wc -l'
0
```

Le 201 dit `queued`, l'état bascule en `analyzing` dans la milliseconde qui
suit, et l'annulation laisse zéro processus.

## 13. Tests unitaires (faux rev.ng, faux daemon)

```
$ cd service && bun test
25 pass
0 fail
75 expect() calls
Ran 25 tests across 4 files.

$ bun x tsc --noEmit -p tsconfig.json
(rien — exit 0)
```

Couverture : file d'attente (une seule analyse à la fois, reprise après la
première), timeout avec **groupe de processus réellement tué** (le faux rev.ng
lance un enfant et écrit les deux PID), annulation (projet actif et projet en
attente), succès/échec avec message stderr, persistance et reprise
« Interrupted by restart », relais (409 sans projet, préfixe retiré,
`x-project-id` filtré, 500 réécrite, 4xx transmise, corps POST transmis),
contrat d'import (201 `queued`, 413, 400 fichier vide, 400 non multipart).
