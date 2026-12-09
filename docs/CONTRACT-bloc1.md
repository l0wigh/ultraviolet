# Ultraviolet — bloc 1 : contrat entre le service local et l'interface

Rédigé par le superviseur le 2026-11-25. Ce document fait foi pour les deux agents.
Un changement de contrat passe par le superviseur, jamais en direct d'un côté seulement.

Mise à jour 2026-12 : l'ancien moteur a été retiré. Les moteurs disponibles sont
**Rizin** (défaut) et **Ghidra** ; les détails par domaine sont dans
`docs/CONTRACT-read.md`, `CONTRACT-disasm.md`, `CONTRACT-hex.md`, etc.

## Livrable visé (décision de Thomas)
Une seule image Docker `ultraviolet:local` qui contient les moteurs (Rizin, Ghidra), le service local et
l'interface. Elle se lance avec une seule commande `docker run`, et un script `ultraviolet start|stop|update`
vérifie que Docker est là, démarre l'image et ouvre le navigateur.

## Image
- Base : l'image Ghidra amont `blacktop/ghidra` **12.2**, épinglée par digest
  (`FROM ghidra-runtime`). C'est la base finale : le décompilateur de Ghidra est lié à
  une glibc récente, une base plus ancienne ne peut pas l'exécuter.
- Rizin **0.9.1** et rz-ghidra, copiés depuis l'image `rizin/rizin` épinglée par digest :
  binaire `/usr/bin/rizin` (`UV_RIZIN_BINARY`), `librz*`, `/usr/lib/rizin`,
  `/usr/share/rizin` (sans ces données, `afc`/`avgt` et les structs typés n'ont aucun effet).
- Ghidra : `UV_GHIDRA_HOME=/ghidra`, `UV_GHIDRA_ANALYZE=/ghidra/support/analyzeHeadless`,
  `UV_GHIDRA_SCRIPTS=/app/ghidra-scripts` (le service appelle `analyzeHeadless`
  directement, sans shell).
- Émulateur : venv Python isolé `/opt/uv-emu` (`UV_EMU_PYTHON=/opt/uv-emu/bin/python`),
  jamais le Python d'un moteur.
- Bun installé dans l'image ; l'interface est construite (`bun install && bun run build` dans `web/`)
  et son `dist/` est servi par le service.
- Versions exposées par `GET /api/uv/health` : `UV_RIZIN_VERSION=0.9.1`, `UV_GHIDRA_VERSION=12.2`.
- Le service écoute sur `0.0.0.0:7777` DANS le conteneur ; publication **uniquement** sur
  `127.0.0.1:${UV_PORT:-7777}` côté hôte.
- Données persistantes : volume `ultraviolet-data` monté sur `/data`
  (`/data/projects/<id>/` = projet + caches du projet, tout vit sous `/data`), service
  lancé sous un utilisateur non root.
- Aucun moteur n'écoute sur le réseau : le service pilote des processus locaux
  (un `rizin -q0` par projet rizin, `analyzeHeadless` pour l'analyse Ghidra).
- Pas de dossier `docker/` : l'image n'embarque plus de digest de moteur, seulement le
  présent contrat (`/app/docs/CONTRACT-bloc1.md`).

## Service HTTP (Bun + TypeScript), même origine que l'interface
Toutes les réponses d'erreur ont la forme `{"error": {"code": "<slug>", "message": "<texte anglais>"}}`.

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/` et fichiers statiques | interface (`web/dist`), retombée sur `index.html` |
| GET | `/api/uv/health` | `{"ok": true, "version": "<semver>", "engines": {"rizin": "<version\|unknown>", "ghidra": "<version\|unknown>"}}` |
| GET | `/api/uv/projects` | liste `Project[]`, la plus récente d'abord |
| POST | `/api/uv/projects` | multipart, champ `file` (le binaire) et champ facultatif `engine` (`rizin` \| `ghidra`, défaut `rizin`) → `201 Project` (statut `queued`) ; autre valeur → `400 invalid-engine` |
| GET | `/api/uv/projects/:id` | `Project` |
| POST | `/api/uv/projects/:id/cancel` | annule une analyse `queued`/`analyzing` → `Project` (statut `cancelled`) |
| DELETE | `/api/uv/projects/:id` | supprime le projet et son cache → `204` |
| POST | `/api/uv/projects/:id/open` | rend ce projet actif (démarre le moteur de ce projet) ; `409 project-not-ready` si le projet n'est pas `ready`, `409 engine-removed` s'il vient d'un moteur retiré |

Les routes du relais moteur (`/api/uv/engine` et `/api/uv/engine/*`) ont été
supprimées : elles répondent `404 not-found` comme toute route inconnue, et le champ
`engineBase` de `POST /open` disparaît avec elles. `POST /api/uv/patches/fork` est
supprimée de la même façon.

```ts
type Project = {
  id: string;              // court, sûr pour une URL
  name: string;            // nom du fichier importé
  size: number;            // octets
  sha256: string;
  engine: "rizin" | "ghidra";
  status: "queued" | "analyzing" | "ready" | "failed" | "cancelled";
  createdAt: string;       // ISO 8601
  startedAt?: string;
  finishedAt?: string;
  elapsedMs?: number;      // durée écoulée (en cours) ou totale
  timeoutMs: number;       // limite appliquée
  error?: string;          // message anglais si failed
};
```

Un projet d'avant le retrait de l'ancien moteur (stockage sans `engine`, ou avec
un moteur qui n'existe plus) est servi en `status: "failed"`,
`error: "Engine removed. Delete this project and import the binary again."`,
`engine: "rizin"` ; `POST /open` dessus répond `409 engine-removed` avec le même
message ; `DELETE` répond `204` comme les autres.

Règles :
- Analyse = ouverture du binaire par le moteur du projet dans `/data/projects/<id>/`, **une seule à la fois** (file d'attente).
- Limite de temps : `UV_ANALYSIS_TIMEOUT_MS`, 30 min par défaut ; au-delà → `failed`, avec
  `error: "Analysis timed out after N min"`. Le processus est tué (tout le groupe).
- Taille max d'un import : `UV_MAX_UPLOAD_MB`, 200 par défaut → `413`.
- Un seul projet actif à la fois : `open` arrête le moteur du projet précédent.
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
- Base API = même origine. Plus d'échantillons de démonstration : l'accueil ne liste
  que les projets réellement importés.
- Accueil : liste des projets (moteur, statut, durée), import d'un binaire (glisser-déposer + bouton)
  avec choix du moteur, progression (temps écoulé / limite), bouton Cancel, Delete, Open (si `ready`).
- Open → `POST /open`, puis l'espace de travail actuel, branché sur les routes du service.
- Texte de l'UI en anglais. Commentaires et commits en français.

## Robustesse du moteur

Codes d'erreur moteur (même forme d'erreur que le reste) :

| Code | Statut | Sens | Conduite côté interface |
|---|---|---|---|
| `no-active-project` | **409** | aucune requête moteur possible : aucun projet n'est ouvert | ouvrir un projet |
| `engine-restarting` | **503** | le moteur du projet redémarre au moment de la requête | réessayer dans 1 à 2 s (une seule fois suffit en général) ; ne pas effacer l'espace de travail |
| `engine-down` | **503** | le moteur ne répond pas (processus rizin absent, analyse Ghidra non terminée) | afficher l'erreur, proposer « Open » à nouveau |

### Règles

- **Redémarrage automatique, une fois.** Si le processus rizin du projet est mort,
  la prochaine requête le relance ; au-delà, `503 engine-down`.
- **`POST /open` vérifie le moteur.** Ouvrir le projet déjà ouvert vérifie que le
  moteur tourne réellement et le relance sinon (au lieu de répondre « déjà ouvert »).
- **Un seul projet actif.** Changer de projet arrête le moteur du projet quitté.
