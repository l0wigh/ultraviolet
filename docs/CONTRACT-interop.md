# Contrat — Interop Ghidra (`interop`, G13)

**Fait foi** pour les sous-agents A (Java), B (service), C (web). Moteur : **ghidra**. Rizin : `422 unsupported-for-engine` partout (y compris l'import `.gzf`).
Textes d'erreur et d'interface en anglais simple, sans nom interne (pas de « session », « epoch », « SARIF » sauf le libellé de menu imposé ci-dessous).
Famille `CAPABILITIES.interop` : ghidra `["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"]`, rizin `[]`.

## 1. Import d'une archive `.gzf` — `POST /api/uv/projects`

Même route multipart que G5/G11. Le fichier est une archive Ghidra si son **nom** finit par `.gzf` (insensible à la casse).
- `engine` absent ou `rizin` avec un `.gzf` → `422 unsupported-for-engine`, message « Ghidra archives need the Ghidra engine. ».
- `engine=ghidra` : les champs `analysis`, `analyzers`, `language`, `compiler`, `loader`, `baseAddress` sont **ignorés** (pas d'erreur) ; la validation de `analysis` reste faite.
- Réponse `201` habituelle (`status: "queued"`), `name` = nom du fichier envoyé (`prog.gzf`). Le projet porte `source: "gzf"` (champ ajouté à `Project` et à la vue `GET /projects[/:id]` ; absent pour les autres).
- Le fichier est écrit tel quel dans le dossier du projet. L'import headless est : `analyzeHeadless <gprDir> uv -scriptPath <scripts> -import <fichier.gzf> -noanalysis -postScript ExportModel.java <model.json> <EXPORT_SKIP_DECOMPILE>`
  (**pas** de `SetFullAnalysisOptions`, **pas** d'analyseurs, **pas** de `CreateMainFromEntry` : le programme est restauré tel quel, avec ses noms, commentaires, types et signatures).
- Échec de Ghidra (fichier qui n'est pas une archive) : projet `failed`, `code: "invalid-gzf"`, message « This file is not a valid Ghidra archive. ». Détection : pas de `model.json` et le log contient `No load spec found` ou `GZF` ; sinon le message générique d'échec existant.
- Ensuite le projet se comporte comme un projet Ghidra ordinaire (ouverture, session, éditions, export).

## 2. Export — `GET /api/uv/projects/:id/export?format=gzf|sarif|c`

Projet Ghidra `ready` (sinon `409 project-not-ready`). `format` absent ou inconnu → `400 invalid-format`. Projet inconnu → `404 project-not-found`. Rizin → `422 unsupported-for-engine`.
L'export lit l'état courant (modifications non perdues : la session sauvegarde d'abord si elle est ouverte ; sinon le service ouvre la session pour la requête).
Une analyse ou un script en cours (`analysis-running`, `script-running`) → `409` du même code (l'export lit un état incohérent).

| `format` | corps | `Content-Type` | `Content-Disposition: attachment; filename=` |
|---|---|---|---|
| `gzf` | archive Ghidra | `application/octet-stream` | `<nom sans extension>.gzf` |
| `sarif` | annotations, sans les octets du binaire | `application/json` | `<nom sans extension>.sarif` |
| `c` | zip contenant `<nom>.c` (programme entier) et `<nom>.h` (types) | `application/zip` | `<nom sans extension>-c.zip` |

`<nom sans extension>` : nom du projet sans son extension, caractères hors `[A-Za-z0-9._-]` remplacés par `_` ; vide → `program`.
Erreur Ghidra → `500 export-failed` (message de la session). Délai de la session : 15 min pour `c`, 5 min pour `gzf` et `sarif`.
`c` décompile toutes les fonctions : peut durer plusieurs minutes. Pas de cache.

## 3. Import d'annotations — `POST /api/uv/projects/:id/import-sarif`

`multipart/form-data`, champ `file` (≤ 256 Mo). Applique au **projet ouvert** les annotations d'un fichier SARIF exporté par Ghidra/Ultraviolet : symboles, commentaires, fonctions, types de données définis, équates, marque-pages, propriétés, références. Pas d'octets ni de blocs mémoire (ils ne sont pas appliqués même s'ils sont dans le fichier).
- `200 {imported: true, epoch, functions}` : `functions` = nombre de fonctions du programme après import ; `epoch` incrémenté d'1 ; le modèle exporté est refait.
- `400 missing-file` · `400 empty-file` · `413 file-too-large` · `422 invalid-sarif` (message « This file is not a valid annotations file. ») · `404 project-not-found` · `409 project-not-ready` · `409 analysis-running` / `script-running` (garde d'écriture existante) · `422 unsupported-for-engine`.
- Pas d'annulation (Undo) : l'interface le dit avant d'importer.
- Le fichier est écrit dans `<dossier projet>/ghidra/interop/` le temps de l'opération, supprimé ensuite.

## 4. Protocole session (UvServer, ops ajoutées — A)

Adresses/chemins : absolus, dans le conteneur. Erreurs : `{ok:false, error:{code, message}}` comme les autres ops.
- `interop.exportGzf {path}` → `{path, bytes}` ; `saveToPackedFile` du programme courant (modifications non sauvegardées incluses).
- `interop.exportSarif {path}` → `{path, bytes, functions, symbols, comments}` ; options : tout sauf **Memory Contents** (les octets) ; compte(s) lus dans le programme.
- `interop.importSarif {path}` → `{functions}` ; options : Memory Blocks, Memory Contents, Relocation Table, Entry Points et External Libraries **désactivés**, le reste activé, « Overwrite … Conflicts » activé ; une transaction, puis `hostSave`. Fichier illisible ou non SARIF → `invalid-sarif`.
- `interop.exportC {path}` → `{path, bytes, functions, errors}` ; `path` = fichier `.zip` à créer ; contient `<base>.c` et `<base>.h` (`<base>` = nom du zip sans `.zip`, sans `-c`) ; `errors` = nombre de fonctions non décompilées (listées en commentaires dans le `.c`, pas d'échec).
- Le service envoie ces ops avec un délai explicite (§ 2) et, pour `exportGzf` / `exportSarif` / `exportC`, une requête **lecture** (la garde d'écriture n'a pas à les refuser… mais §2 refuse l'export pendant un run).

## 5. Interface — web (C)

Référence : pas de maquette ; **règles du plan** : anglais simple, pas de majuscules espacées, aucune couleur nouvelle (tokens existants), pas de champ fichier natif visible (bouton de l'app + `<input type="file" hidden>`), cases à cocher `h-3 w-3 accent-[var(--color-uv-solid)]`.
- **Accueil** (carte « New analysis », qui défile) : le sélecteur de fichier accepte `.gzf` (en plus de ce qu'il accepte). Quand le fichier choisi finit par `.gzf` : moteur forcé à Ghidra, options avancées masquées, texte d'aide « Ghidra archive: names, comments and types are restored without a new analysis. ». Rizin sélectionné + `.gzf` : l'envoi est bloqué avec « Ghidra archives need the Ghidra engine. ».
- **Workspace** : bouton **Export** dans le haut de l'écran (près d'`Analysis` / `Scripts`), visible si `interop` est déclarée. Menu :
  1. `Ghidra archive (.gzf)` — télécharge `<nom>.gzf`
  2. `Annotations (SARIF)` — télécharge `<nom>.sarif`
  3. `C source` — télécharge `<nom>-c.zip` ; pendant l'export le bouton montre « Exporting… » (désactivé) et le message « Exporting C source can take a few minutes. »
  4. séparateur, puis `Import annotations…` → bouton de l'app qui ouvre le sélecteur de fichier (input caché, `accept=".sarif,.json"`), puis confirmation « Import annotations from <fichier>? This cannot be undone. » (Import / Cancel), puis appel `POST …/import-sarif`.
  Téléchargement : `fetch` + `Blob` + lien temporaire (permet l'état occupé et l'erreur), nom pris dans `Content-Disposition`.
  Succès de l'import : message « Annotations imported. », le workspace se recharge (`notifyFunctionChanged`). Erreur : le message du service, dans le menu.
- `api/service.ts` : `ghidraInterop.export(projectId, format)` → `{blob, filename}`, `ghidraInterop.importSarif(projectId, file)` → `{imported, epoch, functions}`.
- Aucun nom interne dans l'UI (pas de « Ghidra »… sauf « Ghidra archive » imposé).

## 6. Tests exigés

- Service (B) : `service/test/ghidra-interop-routes.test.ts` (session simulée comme `ghidra-analysis-routes.test.ts`) : les 3 formats (en-têtes, nom de fichier, 409/404/400/422), import SARIF (200 + epoch +1, erreurs, garde), import `.gzf` (args `analyzeHeadless` : pas d'analyse, pas de `SetFull…`, `source: "gzf"`, `invalid-gzf`), Rizin 422 partout, capacités.
- Web (C) : composants du menu Export, import SARIF (confirmation), Home `.gzf` (moteur forcé, hint, blocage Rizin).
- IT : `service/test/ghidra-interop.it.test.ts` (Orion, après intégration).
