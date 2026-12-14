# Contrat — profondeur d'analyse Ghidra (`analysis`)

Statut : livré (branche `feat/ghidra-full-analysis`). Moteur : **ghidra** uniquement.

## Création de projet

`POST /api/uv/projects` (multipart) accepte un champ facultatif :

| Champ | Valeurs | Défaut |
|---|---|---|
| `analysis` | `"default"` \| `"full"` | `"default"` |

```bash
curl -F "file=@./ls" -F "engine=ghidra" -F "analysis=full" \
  http://127.0.0.1:7777/api/uv/projects
```

- `"default"` : analyse Ghidra telle quelle, **exactement comme avant** ce champ.
- `"full"` : analyseurs supplémentaires activés **avant** l'analyse (voir § Analyseurs).
- Valeur inconnue → `400 invalid-analysis` (`analysis must be "default" or "full"`).
- Le champ est **ignoré** sur `rizin` (§ Choix) : le projet reste `default`.
- Aucune migration : les projets existants n'ont pas le champ et restent `default`,
  sans ré-analyse.

## Lecture

`GET /api/uv/projects` et `GET /api/uv/projects/:id` renvoient **toujours** `analysis`
(`"default"` pour tous les moteurs autres que ghidra, et pour les projets antérieurs
au champ). La réponse `201` de la création utilise la même vue.

```json
{
  "id": "1f2e…", "name": "ls", "engine": "ghidra", "analysis": "full",
  "status": "queued", "timeoutMs": 1800000, "size": 151336, "sha256": "833d6f…"
}
```

## Analyseurs activés par `full`

Le script de pré-analyse `service/ghidra-scripts/SetFullAnalysisOptions.java`
s'exécute en `-preScript` (après l'import, avant l'analyse) et appelle
`setAnalysisOption(program, "<nom exact>", "true")`.

Noms relevés dans **notre** version (Ghidra 12.2, 33 options d'analyse sur `/bin/ls`) :

| Option | Défaut 12.2 | `full` |
|---|---|---|
| `Decompiler Parameter ID` | `false` | **activée** |
| `Aggressive Instruction Finder` | `false` | **activée** |
| `Condense Filler Bytes` | `false` | **activée** |
| `Decompiler Switch Analysis` | `true` | déjà active |
| `Stack` | `true` | déjà active |
| `Variadic Function Signature Override` | `true` | déjà active |
| `GCC Exception Handlers` | `true` | déjà active |
| `Shared Return Calls` | `true` | déjà active |

Toute autre option de la liste demandée est **déjà active par défaut** dans 12.2 :
`full` ne les touche pas. Le log de l'analyse
(`<projet>/ghidra/analyze.log`) porte une ligne
`SetFullAnalysisOptions: ACTIVÉ: <nom>` par option réellement basculée, et
`ABSENT de cette version, ignoré: <nom>` si une version future retire l'une d'elles.

## Délai

`timeoutMs` du projet suit `UV_ANALYSIS_TIMEOUT_MS` (30 min par défaut). `full`
allonge l'analyse (mesures dans la PR) : le service applique un plancher de
**60 min** (`FULL_ANALYSIS_TIMEOUT_MS`) quand `analysis = "full"`, sans toucher
au délai des projets `default`.

## Choix : option ignorée hors ghidra

Sur `rizin`, le champ est **accepté mais ignoré** (aucune erreur, aucune
persistance). Justification : `analysis` décrit un réglage d'analyse ghidra ; un
client qui envoie le même formulaire quel que soit le moteur ne doit pas être
cassé, et la réponse `analysis: "default"` dit explicitement que rien n'a été
appliqué. Une valeur **invalide** reste refusée (`400`) quel que soit le moteur,
pour ne pas laisser passer une faute de frappe.

---

# G11 — Contrôle de l'analyse (Ghidra uniquement)

**Fait foi** pour les sous-agents A1/A2/A3 (Java), B (service), C (web). Moteur : **ghidra** ; Rizin : `422 unsupported-for-engine`
sur toutes les routes ci-dessous. Textes d'erreur en anglais. Le service parle en adresses du service (`0x401234`), la session Java
en adresses Ghidra (`0x101234`) : conversion à la frontière du service (même décalage d'image que G10).
Famille `CAPABILITIES` : **`analysis`** = `["options", "set-options", "run", "cancel", "fid", "fid-populate", "debug-info", "log"]` (Ghidra), `[]` (Rizin).

## 1. Analyseurs

```ts
interface AnalyzerOption { name: string; enabled: boolean; defaultEnabled: boolean; description: string }
interface AnalyzerList { engine: "ghidra"; source: "program" | "catalog"; analyzers: AnalyzerOption[] }   // triés par `name`
```

- **`GET /api/uv/analysis/options`** : liste réelle lue sur le **programme** du projet ouvert (`source:"program"`). Sans projet ouvert : `409 no-active-project`.
  Un analyseur = une option de premier niveau de `Program.ANALYSIS_PROPERTIES` qui correspond à un `Analyzer` applicable au programme
  (`canAnalyze`) ; `description` = description Ghidra ; `defaultEnabled` = valeur par défaut de l'analyseur.
- **`GET /api/uv/analysis/options?scope=catalog`** : catalogue **sans projet** (écran d'import) lu dans `service/src/engines/ghidra-analyzers-catalog.json`
  (`source:"catalog"`, `enabled` = `defaultEnabled`). Forme du fichier : `{ghidraVersion, source, analyzers:[{name, defaultEnabled, description}]}`. Il est généré une fois par A1 depuis Ghidra 12.2 (ELF x86-64) ; B le lit et ne le modifie pas (la version commitée au contrat est un squelette de 4 entrées).
- **`PUT /api/uv/analysis/options`**, corps `{ analyzers: { "<nom>": true|false, … } }` : écrit les options **du programme** (persistées, sauvegardées),
  sans relancer l'analyse. Réponse `200` = `AnalyzerList` à jour. Erreurs : `400 invalid-options` (corps ≠ objet de booléens, objet vide accepté = no-op),
  `422 unknown-analyzer` (`{names:[…]}`), `409 analysis-running`. Pas d'entrée de journal d'annulation, pas d'epoch.
- **Import** : `POST /api/uv/projects` (multipart) gagne `analyzers` = JSON `{ "<nom>": bool }` (surcharges). `analysis` (`default`|`full`) **reste** : c'est un
  préréglage appliqué d'abord (`SetFullAnalysisOptions`), puis les surcharges (`SetAnalyzerOptions.java`, `-preScript` suivant, argument = chemin d'un JSON
  `<dossier projet>/analyzers.json`). Champ invalide → `400 invalid-analyzers` (quel que soit le moteur) ; ignoré sur Rizin. Un nom inconnu du programme est
  journalisé (`SetAnalyzerOptions: ABSENT …`) et ignoré. `GET /projects[/:id]` renvoie `analyzers` (surcharges, `{}` par défaut). `full` impose toujours le délai de 60 min.
  Dans l'interface, la case « Full analysis » coche les 3 analyseurs du préréglage dans la liste ; la liste décide du reste.

## 2. Relancer l'analyse

**`POST /api/uv/analysis/run`**, corps `{ analyzers?: string[], range?: { start: string, end: string } }` (adresses du service, `end` inclus).
- `analyzers` absent = tous les analyseurs **activés** ; présent = **seulement** ceux-là (les autres sont désactivés le temps de la passe, puis les options sont restaurées).
- `range` absent = tout le programme.
- `202` `{ state: "running", startedAt }` immédiatement : tâche longue. Un seul run à la fois par projet.
- Erreurs : `409 analysis-running`, `400 invalid-range` (non parsable, `start > end`), `422 address-not-mapped` (plage hors mémoire), `422 unknown-analyzer` (`{names}`), `409 no-active-project`.
- **Garde** : tant qu'un run tourne, toute opération **qui écrit** (édition, types, symboles, patch, options, FID, debug-info) répond `409 analysis-running` ; les lectures
  (listing, hex, décompilation, recherche, index) restent servies.
- Fin : le service sauvegarde, ré-exporte le modèle (`reexport`), **incrémente l'epoch**, passe en `done`. L'analyse n'est pas annulable par `Undo` (le journal d'éditions est conservé).

**`POST /api/uv/analysis/cancel`** → `200 {cancelled: boolean}` (`false` s'il n'y a rien à annuler). L'état final est `cancelled` (les changements déjà faits sont gardés et exportés).

**Progression** : `GET /api/uv/index/status` (Ghidra) gagne `analysis` et son `epoch` devient l'epoch réel du projet (le même que `GET /edits`) :

```ts
interface AnalysisStatus {
  state: "idle" | "running" | "exporting" | "done" | "failed" | "cancelled";
  message: string;            // phrase courte pour l'interface : "Running Decompiler Parameter ID", "Updating the model"…
  elapsedMs: number;
  startedAt?: string;         // ISO
  task?: string;              // nom de l'analyseur en cours (nom Ghidra)
  error?: string;             // state "failed"
  result?: { functionsBefore: number; functionsAfter: number };   // state "done" | "cancelled"
}
```
Le service interroge `analysis.status` (≈1 s) tant que l'état est `running`, bascule en `exporting` pendant le ré-export, puis `done`. L'état `done`/`failed`/`cancelled`
reste lisible jusqu'au prochain run (ou redémarrage du service : `idle`).

## 3. FunctionID

**`POST /api/uv/analysis/fid`**, corps `{ databases?: string[] }` (noms de bases ; absent = toutes celles qui s'appliquent au langage du programme).
`200` (synchrone, long timeout) :

```ts
interface FidResult {
  renamed: number;                 // fonctions dont le nom a changé
  scanned: number;                 // fonctions examinées
  databases: { name: string; source: "shipped" | "user"; matches: number }[];   // [] si aucune base ne s'applique
  functions: { address: string; before: string; after: string }[];              // 200 max
  message?: string;                // ex. "No function ID database applies to this program"
}
```
- Bases **livrées** : celles de Ghidra 12.2 (`Features/FunctionID/data/*.fidbf` : **MSVC uniquement**, x86 et x64 — Ghidra ne livre **pas** de base libc ; vérifié) ;
  bases **utilisateur** : `<volume>/fid/*.fidb|*.fidbf` (variable `UV_FID_DIR`, défaut `/data/fid`).
- `renamed > 0` : sauvegarde, ré-export, **epoch +1** ; pas annulable par `Undo`. Aucune base applicable → `200`, `renamed: 0`, `message`.
- **`POST /api/uv/analysis/fid/populate`**, corps `{ name: string, library?: string, version?: string }` : construit `<volume>/fid/<name>.fidb` depuis les fonctions **nommées**
  du programme ouvert (extension : fournir sa propre base libc, puisque Ghidra n'en livre pas). `200 {name, path, functions}` ; `400 invalid-name` (`[A-Za-z0-9._-]{1,64}`), `409 analysis-running`.
- Erreurs communes : `409 analysis-running`, `409 no-active-project`.

## 4. Informations de debug

- **DWARF d'un ELF** : l'analyseur `DWARF` de Ghidra est actif par défaut ; à vérifier et garder actif dans le préréglage `full`. Il est dans la liste d'analyseurs (§1). Preuve IT : `hello-x86-g`
  (`-g`) donne des noms de paramètres et types réels (`int add(int a, int b)`, pas `undefined4 param_1`).
- **`POST /api/uv/projects/<id>/debug-info`** (multipart : `file`, `kind?` = `auto`|`dwarf`|`pdb`, défaut `auto`) : point d'extension générique. Le service reconnaît le type par les octets
  (`\x7fELF` avec sections `.debug_*` → `dwarf` ; `BSJB` ou `Microsoft C/C++ MSF` → `pdb`).
  - `dwarf` (fichier de symboles séparé, `.debug`) : implémenté. Réponse `200 { kind: "dwarf", applied: { functions: number, types: number } }` ; sauvegarde, ré-export, epoch +1, pas d'`Undo`.
  - `pdb` : **non implémenté**, point d'extension prévu (brancher l'analyseur `PDB Universal` sur cette même route) → `422 debug-format-not-implemented` (`PDB debug information is not supported yet`).
  - Autre → `415 unsupported-debug-format`. Pas de fichier → `400 missing-file`. > 256 Mo → `413 file-too-large`. DWARF sans rapport avec le binaire (aucune section/fonction appariée) → `422 debug-info-mismatch`.
  - `404 project-not-found`, `409 project-not-ready` (projet pas `ready` ou pas ouvert), `409 analysis-running`, `422 unsupported-for-engine`.

## 5. Journal d'analyse

**`GET /api/uv/analysis/log?source=&level=&limit=`** (`limit` 1..2000, défaut 500) :

```ts
interface AnalysisLogEntry {
  source: "analysis" | "fid" | "debug-info" | "bookmark";
  level: "info" | "warning" | "error";
  message: string;
  time?: string;        // ISO ; absent pour un bookmark
  address?: string;     // adresse du service (bookmarks, messages d'analyse localisés)
  functionId?: string;
}
interface AnalysisLog { entries: AnalysisLogEntry[]; counts: { total: number; warnings: number; errors: number }; truncated: boolean }
```
Sources fusionnées : (1) `analyze.log` de l'import (lignes `WARN`/`ERROR` et les lignes de résumé de l'analyse) ; (2) les messages de la session (`analysis.log`, runs relancés) ;
(3) les événements du service (début/fin de run, FID, debug-info) persistés dans `<dossier projet>/analysis-events.jsonl` ; (4) les bookmarks de type `Error` et `Warning` (G9 : `symbols.bookmarks`).
Ordre : événements par heure croissante, puis bookmarks par adresse. `source`/`level` filtrent ; `counts` porte sur la liste **non filtrée**. Jamais vide pour un projet analysé :
l'import produit au moins une ligne `info` (résumé). `409 no-active-project`.

## 6. Opérations de session (Java ↔ service)

Requête `{id, op, …}` ; adresses Ghidra. Erreurs `{code, message, …}` (conservent leur code jusqu'au service : préfixes `analysis.`, `fid.`, `debuginfo.` ajoutés à la liste blanche de `ghidra-engine.ts`).

| op | payload | réponse |
|---|---|---|
| `analysis.options` | `{}` | `{analyzers:[{name, enabled, defaultEnabled, description}]}` |
| `analysis.setOptions` | `{analyzers:{nom:bool}}` | `{analyzers:[…], changed:n}` ; `unknown-analyzer {names}` ; `analysis-running` ; sauvegarde le programme |
| `analysis.run` | `{analyzers?:[nom], start?:"0x…", end?:"0x…"}` | `{started:true}` aussitôt ; l'analyse tourne dans un **thread** ; `analysis-running`, `unknown-analyzer`, `invalid-range`, `address-not-mapped` |
| `analysis.status` | `{}` | `{state:"idle"\|"running"\|"done"\|"failed"\|"cancelled", message, task?, elapsedMs, error?, functions:n}` (`functions` = nombre de fonctions du programme, à l'instant) |
| `analysis.cancel` | `{}` | `{cancelled:boolean}` |
| `analysis.log` | `{}` | `{entries:[{level:"info"\|"warning"\|"error", message, time?, address?}]}` (messages `MessageLog` des analyseurs depuis le démarrage de la session) |
| `fid.apply` | `{databases?:[nom]}` | `FidResult` (adresses Ghidra) ; sauvegarde ; `analysis-running` |
| `fid.populate` | `{name, library?, version?}` | `{name, path, functions:n}` ; écrit dans `UV_FID_DIR` (env, défaut `/data/fid`) |
| `debuginfo.dwarf` | `{path}` (fichier `.debug` du système de fichiers du conteneur) | `{functions:n, types:n}` ; `debug-info-mismatch` ; sauvegarde |

Garde Java (`UvServer`, déjà câblée) : pendant un run, toute op qui n'est pas dans la liste de lecture ou `analysis.*` répond `{code:"analysis-running"}` → HTTP 409.
Table codes → HTTP côté service : `analysis-running` 409, `unknown-analyzer` 422, `invalid-range` 400, `address-not-mapped` 422, `debug-info-mismatch` 422, `invalid-name` 400, autres codes de session → 500 avec leur code.
Délais de session : `analysis.options|setOptions|status|cancel|log` = délai habituel ; `fid.*` et `debuginfo.dwarf` = 10 min ; `analysis.run` = délai habituel (il rend la main aussitôt).

## 7. Interface (pas de maquette Iris : composants et classes existants)

- **Home → Advanced** : liste des analyseurs (catalogue, `scope=catalog`) : case `h-3 w-3 accent-[var(--color-uv-solid)]` + nom + description en `text-muted`, filtre `bg-well`. La case « Full analysis » existante coche les 3 analyseurs du préréglage.
  La section **défile en interne** (PR #108) : garder ce comportement (`home.test.tsx`).
- **Workspace** : un bouton **Analysis** à côté des actions existantes ouvre un tiroir à droite, deux onglets `Segmented` : **Analyzers** (liste du programme, `Save options`, `Run analysis`, plage optionnelle,
  barre de progression + `Cancel`, bloc **Function ID** (`Apply function ID`, résultat « N functions renamed »), bloc **Debug info** (choix d'un fichier `.debug`, PDB signalé comme non pris en charge)) et **Log** (le journal, filtres All/Warnings/Errors, clic sur une entrée avec adresse = aller à l'adresse).
- Textes en anglais, pas de nom interne (`epoch`, `session`, ids techniques), pas de titre en majuscules espacées, aucune nouvelle couleur. Les noms d'analyseurs Ghidra sont affichés tels quels.
