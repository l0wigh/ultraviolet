# Ultraviolet — bloc 1 : contrat entre le service local et l'interface

Rédigé par le superviseur le 2026-11-25. Ce document fait foi pour les deux agents.
Un changement de contrat passe par le superviseur, jamais en direct d'un côté seulement.

## Livrable visé (décision de Thomas)
Une seule image Docker `ultraviolet:local` qui contient le moteur rev.ng, le service local et
l'interface. Elle se lance avec une seule commande `docker run`, et un script `ultraviolet start|stop|update`
vérifie que Docker est là, démarre l'image et ouvre le navigateur.

## Image
- `FROM revng/revng@sha256:aaafb2bc57cdc4d6f499b99453a48dfd622ef5611f5eb57927e43b80d03063ac`
  (digest épinglé, voir `docker/revng.digest`).
- Bun installé dans l'image ; l'interface est construite (`bun install && bun run build` dans `web/`)
  et son `dist/` est servi par le service.
- Le service écoute sur `0.0.0.0:7777` DANS le conteneur ; publication **uniquement** sur
  `127.0.0.1:${UV_PORT:-7777}` côté hôte.
- Données persistantes : volume `ultraviolet-data` monté sur `/data`
  (`/data/projects/<id>/` = projet rev.ng, plus le cache rev.ng, qui doit aussi vivre sous `/data`).
- Le daemon rev.ng n'est **jamais** publié : il tourne sur `127.0.0.1:8000` dans le conteneur,
  et seul le service lui parle.

## Service HTTP (Bun + TypeScript), même origine que l'interface
Toutes les réponses d'erreur ont la forme `{"error": {"code": "<slug>", "message": "<texte anglais>"}}`.

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/` et fichiers statiques | interface (`web/dist`), retombée sur `index.html` |
| GET | `/api/uv/health` | `{"ok": true, "version": "<semver>", "engine": "<digest court>"}` |
| GET | `/api/uv/projects` | liste `Project[]`, la plus récente d'abord |
| POST | `/api/uv/projects` | multipart, champ `file` (le binaire) → `201 Project` (statut `queued`) |
| GET | `/api/uv/projects/:id` | `Project` |
| POST | `/api/uv/projects/:id/cancel` | annule une analyse `queued`/`analyzing` → `Project` (statut `cancelled`) |
| DELETE | `/api/uv/projects/:id` | supprime le projet et son cache → `204` |
| POST | `/api/uv/projects/:id/open` | rend ce projet actif (démarre ou redémarre le daemon dessus) → `{"engineBase": "/api/uv/engine"}` |
| * | `/api/uv/engine/*` | relais transparent vers le daemon du projet actif (`/api/uv/engine/api/model` → `http://127.0.0.1:8000/api/model`) ; `409 {"error":{"code":"no-active-project"}}` si aucun projet n'est ouvert |

```ts
type Project = {
  id: string;              // court, sûr pour une URL
  name: string;            // nom du fichier importé
  size: number;            // octets
  sha256: string;
  status: "queued" | "analyzing" | "ready" | "failed" | "cancelled";
  createdAt: string;       // ISO 8601
  startedAt?: string;
  finishedAt?: string;
  elapsedMs?: number;      // durée écoulée (en cours) ou totale
  timeoutMs: number;       // limite appliquée
  error?: string;          // message anglais si failed
};
```

Règles :
- Analyse = `revng project init <binaire>` dans `/data/projects/<id>/`, **une seule à la fois** (file d'attente).
- Limite de temps : `UV_ANALYSIS_TIMEOUT_MS`, 30 min par défaut ; au-delà → `failed`, avec
  `error: "Analysis timed out after N min"`. Le processus est tué (tout le groupe).
- Taille max d'un import : `UV_MAX_UPLOAD_MB`, 200 par défaut → `413`.
- Un seul daemon actif à la fois (le stockage local rev.ng ne gère qu'un projet) : `open` arrête l'ancien.
- Ne jamais transmettre `x-project-id` au daemon.
- Les erreurs 500 du daemon (traceback texte) sont relayées avec leur statut, et le corps est remplacé par
  `{"error":{"code":"engine-error","message":"Engine internal error"}}`.
- L'état des projets survit au redémarrage du conteneur (fichier JSON sous `/data`) ; une analyse
  interrompue par un redémarrage devient `failed` ("Interrupted by restart").

## Script `ultraviolet` (bash, racine du dépôt)
- `start` : vérifie `docker` + accès au démon (message clair sinon : installer Docker ou ajouter
  l'utilisateur au groupe `docker`) ; construit l'image si elle est absente ; lance le conteneur `ultraviolet`
  (`--restart unless-stopped`, `-p 127.0.0.1:${UV_PORT:-7777}:7777`, `-v ultraviolet-data:/data`) ;
  attend `/api/uv/health` (60 s max) ; ouvre le navigateur (`xdg-open`, `open`, `wslview`, sinon
  affiche l'URL) ; idempotent si le conteneur tourne déjà.
- `stop` : arrête et supprime le conteneur (le volume reste).
- `update` : reconstruit l'image depuis le dépôt courant, puis relance si le conteneur tournait.
- `status`, `logs` : en bonus.
- `--no-browser` : option pour les machines sans écran (le VPS).

## Interface
- Base API = même origine. Plus de bascule silencieuse vers les échantillons en production :
  les échantillons ne restent qu'en mode démo explicite (`?demo=1`) et dans les tests.
- Accueil : liste des projets (statut, durée), import d'un binaire (glisser-déposer + bouton),
  progression (temps écoulé / limite), bouton Cancel, Delete, Open (si `ready`).
- Open → `POST /open`, puis l'espace de travail actuel, branché sur `engineBase`.
- Texte de l'UI en anglais. Commentaires et commits en français.

## Robustesse du moteur (ajout `ultraviolet-engine-fix-1`, 2026-11-25)

Contexte : en usage réel, le daemon rev.ng a **planté** (core de 131 Mo dans le
dossier du projet) et le service ne s'en remettait pas — toutes les requêtes
relayées répondaient 502 et `POST /open` ne relançait rien.

### Trois codes 503 (nouveaux, même forme d'erreur que le reste)

| Code | Statut | Sens | Conduite côté interface |
|---|---|---|---|
| `engine-restarting` | **503** | le daemon a planté et un redémarrage est **déjà en cours** au moment de la requête | réessayer dans 1 à 2 s (une seule fois suffit en général) ; ne pas effacer l'espace de travail |
| `engine-down` | **503** | le redémarrage automatique a **échoué** (le daemon ne répond pas après relance) | afficher l'erreur, proposer « Open » à nouveau ; le journal est dans `/data/logs/engine-<id projet>.log` |
| `engine-busy` | **503** | la requête a attendu plus de `UV_ENGINE_QUEUE_TIMEOUT_MS` (180 s par défaut) derrière d'autres requêtes moteur | réessayer ; c'est un dépassement de file, pas une panne |

`502 engine-error` reste ce qu'il était : le daemon **répond** mais renvoie une
erreur interne (traceback) ; le corps est remplacé, le statut conservé.

### Règles ajoutées

- **Une seule requête moteur en vol.** Les requêtes `/api/uv/engine/*` sont
  sérialisées côté service (file d'attente) : l'interface peut demander C, asm et
  CFG en parallèle, elles sont servies l'une après l'autre. Au-delà de
  `UV_ENGINE_QUEUE_TIMEOUT_MS`, réponse `503 engine-busy`.
- **Redémarrage automatique, une fois.** Si le processus du daemon est mort, la
  prochaine requête relayée (ou le prochain `POST /open`) le relance. `POST /open`
  sur le projet déjà ouvert **vérifie que le daemon tourne réellement** et le
  relance sinon (au lieu de répondre « déjà ouvert »).
- **Journal du moteur** : stdout/stderr du daemon sont écrits dans
  `/data/logs/engine-<id projet>.log`, plafonné à `UV_ENGINE_LOG_MAX_BYTES`
  (5 Mo par défaut) avec une rotation `.1`. `./ultraviolet logs` les affiche.
- **Core dumps désactivés** : le daemon et les analyses tournent sous
  `ulimit -c 0`, donc plus de fichiers `core` de 131 Mo dans `/data/projects/`.
