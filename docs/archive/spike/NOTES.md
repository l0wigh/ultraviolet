# Spike rev.ng — backend de décompilation (bloc `revng-spike-1`)

Date : 2026-11-25. Dépôt `ultraviolet`, branche `spike/backend`.
Statut : spike terminé, conteneur `revng-spike` **arrêté** (voir §8).
Périmètre : `spike/` et `docker/` uniquement. Aucun fichier de `web/` touché.

---

## 1. Image et épinglage

```sh
docker pull revng/revng
# -> revng/revng@sha256:aaafb2bc57cdc4d6f499b99453a48dfd622ef5611f5eb57927e43b80d03063ac
```

Digest épinglé dans `docker/revng.digest` (jamais `latest` : le tag bouge).

| Mesure | Valeur |
|---|---|
| Taille de l'image décompressée | **5,58 Go** (pré-plan estimait « ~1,1 Go ») |
| Base | Debian, Python 3.14, `Workdir /revng`, `Cmd /bin/bash`, pas d'`Entrypoint` |
| Version de l'API | schéma de modèle **rev.ng v15** (`Version: 15` en tête du YAML) |

## 2. Binaires de test

Aucun binaire n'est versionné : `spike/bin/*` est ignoré sauf `*.c`.

| Binaire | Origine | Pourquoi |
|---|---|---|
| `/bin/ls` | le `ls` du système (PIE dynamique, strippé) | binaire réaliste, symboles externes seulement, toujours disponible |
| `spike/bin/hello` | compilé depuis `spike/bin/hello.c` | petit binaire contrôlé : chaîne, boucle, aiguillage, appels libc |

Compilation de `hello` (le binaire reste hors dépôt) :

```sh
cc -o spike/bin/hello spike/bin/hello.c   # ou : gcc -static -O0 -g -o spike/bin/hello spike/bin/hello.c
```
## 3. Lancement (commandes exactes)

```sh
# conteneur (6 Go de RAM, 4 CPU, port publié sur la boucle locale uniquement)
spike/scripts/run-container.sh            # docker run -d --name revng-spike \
                                          #   --memory 6g --cpus 4 -p 127.0.0.1:8000:8000 \
                                          #   -v <repo>/spike:/spike <digest> bash -lc 'sleep infinity'

# projet + daemon (le daemon tourne DANS le conteneur, cwd = dossier du projet)
spike/scripts/init-project.sh ls //bin/ls
spike/scripts/launch-daemon.sh ls 8000    # revng project daemon -b 0.0.0.0:8000
```

- **URL pour le frontend** : `http://127.0.0.1:8000` (depuis la machine hôte).
- Le daemon écoute sur `0.0.0.0` **dans** le conteneur ; la seule exposition est
  le mapping `127.0.0.1:8000` de `docker run`. En mode non-production il accepte
  n'importe quel jeton → **ne jamais publier ce port ailleurs**.
- CORS : en non-production, `allow_origins` contient `*`
  (`revng/pypeline/utils/starlette.py::get_middlewares`), donc une page servie
  sur n'importe quel port local peut appeler le daemon.

## 4. Contrat réel des routes (REST, pas GraphQL)

**La doc officielle (GraphQL) est fausse pour ce build.** Le daemon expose une
API REST/JSON (Starlette), source : `revng/pypeline/daemon/app.py`. Toutes les
réponses sont archivées brutes dans `spike/samples/`.

| Route | Corps envoyé | Réponse réelle |
|---|---|---|
| `GET /status` | — | `200 text/plain` → `OK` |
| `GET /api/pipeline` | — | `200 application/json`, 40 772 o : description du pipeline (artefacts, analyses, configurations) |
| `GET /api/epoch` | — | `200 {"epoch": 8}` |
| `GET /api/model` | — | `200 {"epoch": 8, "model": "<YAML rev.ng v15, 670 300 caractères>"}` |
| `GET /api/websocket-url` | — | `200 {"url": "/api/notifications"}` (WebSocket même origine) |
| `POST /api/put-file` | multipart, champ **`file`** | `200 {"name": "hello-upload", "hash": "23cce4ad…"}` |
| `POST /api/artifact` | `{"artifact","epoch","format":"tar"\|"json","objects"?:[],"configuration"?:{}}` | `200 application/x-tar` + en-tête `x-pypeline-configuration-hash` |
| `POST /api/analysis` | `{"analysis","epoch","configuration"?:{},"containers"?:{}}` | `200 {"epoch": 9, "diff": "<diff appliqué>"}` |

Détails qui comptent pour le frontend :

- **En-têtes** : `x-project-id` **et** `Authorization: Bearer <token>` sont lus
  (`get_project_id` / `get_token`). En storage **local**, envoyer `x-project-id`
  fait répondre **500** : `ValueError: By default LocalStorageProvider supports
  only one project`. → **ne pas envoyer d'en-tête `x-project-id`** tant que le
  storage est `local://`.
- **Identifiants d'objets** : format chemin, **pas** le nom :
  `/function/0x404870:Code_x86_64`. Les lister avec
  `revng project artifact emit-c --list`. Envoyer `"strlen_2"` donne
  `500 RuntimeError: Failed deserializing ObjectID`.
- **`format`** accepte `tar` ou `json` seulement (`xml` → 400). `json` renvoie un
  objet `{clé: texte}`, pratique pour un petit nombre d'objets ; `tar` pour tout.
- **Contenu du tar** : une entrée par objet, chemin
  `function/0x404870:Code_x86_64` (aucune extension, **le nom contient un `:`**). Dans ce dépôt, les
  échantillons de `samples/extracted/*/function/` sont stockés avec `_` à la place
  du `:` (NTFS refuse `:`) : `0x404870_Code_x86_64`.
  - `emit-c` et `disassemble` → **PTML** (HTML) : `<div data-scope="c.function">`,
    `<span data-token="c.type">`, `data-action-context-location`,
    `data-allowed-actions="rename,editType"`, `data-location-references`.
  - `render-svg-cfg` → **SVG** inline (pas de PTML), avec un
    `@import url('https://fonts.googleapis.com/…')` : **pas hors-ligne tel quel**
    (à neutraliser en CSS si l'app doit marcher sans réseau).
- **Époques** : toute écriture (`apply-diff`) incrémente l'epoch (8 → 9). Un
  `epoch` périmé sur `/api/artifact` ou `/api/analysis` → **409**.

### Forme des erreurs (brut)

| Cas | HTTP | Corps |
|---|---|---|
| artefact inconnu | **400** | `{"type":"MalformedRequestError","message":"Artifact nope not found in the pipeline"}` |
| `format` invalide | **400** | `{"type":"MalformedRequestError","message":"Format xml is not valid, valid values: json, tar"}` |
| epoch périmé | **409** | `{"type":"EpochError","expected_epoch":8,"message":"Epoch mismatch: client has epoch 999999, server has epoch 8."}` |
| projet absent (pas de `revng.yml`) | **500** | **traceback Python en `text/plain`** (`FileNotFoundError: Model file revng.yml not found`) |
| `put-file` sur un nom existant | **500** | traceback (`ValueError: … already exists`) |
| `x-project-id` en storage local | **500** | traceback (`ValueError: By default LocalStorageProvider supports only one project`) |
| objet mal formé | **500** | traceback (`RuntimeError: Failed deserializing ObjectID`) |

→ **Les erreurs « métier » du daemon sont propres (400/409 JSON) ; les erreurs
non anticipées sortent en 500 + traceback texte.** Le frontend ne doit pas
parser le corps d'une 500, seulement le statut.

## 5. Créer un projet SANS `revng project init` ? — **NON**

Preuves (archivées) :

1. Le daemon **démarre** dans un dossier vide : `GET /status` → `OK`,
   `GET /api/pipeline` → `200` (40 Ko). Ces deux routes ne touchent pas au projet.
2. Mais **toutes** les routes projet échouent, y compris `put-file` et
   `initial-auto-analysis` :
   - `GET /api/epoch` → **500**, `FileNotFoundError: Model file revng.yml not found`
     (`local_provider.py::_create_provider`) ;
   - `POST /api/put-file` → **500** (même cause) ;
   - `POST /api/analysis {"analysis":"initial-auto-analysis","epoch":0}` → **500**
     (même cause).
3. Aucune route ne crée de modèle : `put_file` écrit un blob dans le storage et
   renvoie un hash, `initial-auto-analysis` travaille sur un modèle **existant**.

**Conclusion** : l'amorçage d'un projet est **obligatoirement** une commande
locale (`revng project init <binaire>`), une fois. Tout le reste (upload d'un
autre binaire, analyses, renommages) est pilotable en HTTP **après** cet
amorçage. Pour le bloc 1 (import depuis l'UI) : il faudra un petit wrapper local
qui lance `revng project init` — ce ne peut pas être fait par le navigateur.

## 6. Mesures (machine VPS partagée, 4 CPU / 6 Go alloués au conteneur)

| Binaire | `init` **avec** analyse initiale | `init --no-initial-auto-analysis` | RAM max (conteneur) | cache après init | cache après artefacts | projet sur disque |
|---|---|---|---|---|---|---|
| `ls` (138 Ko, dynamique, strippé) | **87,5 s** (`INIT_MS=87460`) | non mesuré | **327 MiB** | 45 Mo | **194 Mo** | 1,6 Mo (`revng.yml` 670 Ko) |
| `hello` (760 Ko, statique, non strippé) | **> 30 min 40 s, interrompu** (aucune fin) | **1,7 s** (`INIT_MS=1716`) | **1 796 MiB** | 294 Mo au point d'arrêt | – | 3,5 Mo (`revng.yml` 2,83 Mo) |

- CPU : **~100 % d'un cœur** pendant toute l'analyse (mono-thread, pics brefs à
  203 %). `--cpus 4` n'est donc pas le facteur limitant, **la RAM l'est** :
  1,8 Go pour un binaire de 760 Ko.
- Le **cache ne vit pas dans le dossier du projet** mais dans
  `/root/.cache/revng/` (un SQLite par hash de projet : 203 Mo pour `ls` après
  les artefacts). Le dossier projet ne pèse que 1,6 Mo. Toute UI doit afficher
  les deux, sinon l'utilisateur ne comprend pas où part le disque.
- Coût des artefacts (binaire `ls`, 258 fonctions) :

| Artefact | 1 fonction | tout le binaire |
|---|---|---|
| `emit-c` | 10 240 o de tar (2 741 o de PTML pour `strlen`) | **21,3 Mo** |
| `disassemble` | 10 240 o | **14,9 Mo** |
| `render-svg-cfg` | 10 240 o | **16,3 Mo** |

(« tout le binaire » = 258 fonctions pour `ls` ; les trois tars complets sont
régénérables par `spike/scripts/02-artifacts.sh`, non versionnés pour ne pas
gonfler le dépôt.)

- Le tar est aligné sur des blocs de 10 240 octets : même une seule fonction
  produit un tar de 10 Ko.

## 7. Écarts avec `docs/PREPLAN.md`

| Point du pré-plan | Réalité mesurée |
|---|---|
| « doc GraphQL, code REST » — à confirmer | **Confirmé : REST/JSON**, aucune route GraphQL dans ce build (`daemon/app.py`). 8 routes, pas plus. |
| « image ~1,1 Go » | **5,58 Go** décompressée |
| « le daemon exige un `revng.yml` avant son lancement » | **Faux** : il démarre, `/status` et `/api/pipeline` répondent. Il est juste inutilisable : toutes les routes projet → 500 tant qu'il n'y a pas de `revng.yml`. |
| « `POST /api/put-file` envoie un fichier » | Exact, mais **refusé si le nom existe déjà** (500, pas 409). |
| « format `tar` » | Exact, plus `json`. En-tête de réponse `x-pypeline-configuration-hash` non documenté. |
| « modifier le modèle = diff + `apply-diff` » | Exact, et le diff passe par **`configuration["apply-diff"]`**, pas par `containers`. Diff = YAML de 117 o pour un renommage. Vérifié : epoch 8→9, nom présent dans le modèle relu **et** dans le PTML `emit-c`. |
| « PTML affichable tel quel avec du CSS » | Exact, mais le SVG de CFG importe une fonte Google : **pas 100 % hors-ligne** en l'état. |
| CORS `*` en non-production | Exact (`get_middlewares`). |
| Rien mesuré sur la RAM/le temps | **Mesuré** : voir §6 — un binaire statique de 760 Ko dépasse 30 min. |
| `x-project-id` « en-tête à fournir » | **À NE PAS envoyer** en storage local sous peine de 500. |

## 8. État du conteneur — **ARRÊTÉ** (non supprimé)

```
docker ps -a : revng-spike | Exited (137) | (aucun port publié)
port 8000     : fermé (curl: connection refused)
```

- Arrêté le **2026-11-25**, à la fin des tests de Thomas. Le conteneur existe
  toujours (`Exited (137)`), l'image reste sur disque : rien n'est à re-télécharger.
- URL quand il tourne : **http://127.0.0.1:8000** (daemon sur le projet `ls`,
  cwd `/spike/projects/ls` dans le conteneur).
- **Relancer** — utiliser le script, pas `docker start` :

```sh
spike/scripts/run-container.sh && spike/scripts/launch-daemon.sh ls 8000
```

  `run-container.sh` recalcule le chemin du dépôt à partir de son propre
  emplacement, supprime le conteneur existant et le recrée (`--memory 6g
  --cpus 4`, `-p 127.0.0.1:8000:8000`) ; `launch-daemon.sh` relance le daemon
  dans le conteneur et vérifie `/status`.

  ⚠️ **Ne pas utiliser `docker start revng-spike`** : ce conteneur a été créé
  avec un bind `-v …/spike:/spike` calculé **avant** le renommage du dépôt.
  Son chemin source n'existe plus ; un `start` recréerait un dossier vide à
  l'ancien emplacement et le conteneur ne verrait plus ni les binaires ni les
  échantillons. La recréation par le script est la voie sûre.

- **Arrêter** sans supprimer : `sg docker -c 'docker stop revng-spike'` ;
  **supprimer** : `sg docker -c 'docker rm -f revng-spike'`.

## 9. Verdict go / no-go

**GO**, avec un périmètre lecture seule et un wrapper local :
le backend est un vrai serveur HTTP REST sur `127.0.0.1`, CORS ouvert, toutes les
routes demandées répondent, `emit-c`/`disassemble`/`render-svg-cfg` et le
renommage par `apply-diff` sont prouvés de bout en bout.
Mais **l'import d'un binaire reste une commande CLI locale** (aucun amorçage
possible en HTTP, cf. §5), et **le coût est très inégal** : 1 min 27 s / 327 Mo
pour `ls`, plus de 30 min / 1,8 Go pour un statique de 760 Ko — il faut un
plafond de temps et un message d'attente explicite dans l'UI.
Risque principal inchangé et confirmé : API non stabilisée (aucune promesse de
compatibilité), à isoler derrière une couche d'appels unique et une version
épinglée par digest.
