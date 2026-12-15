# Contrat — Scripts Ghidra (`scripts`, G12)

**Fait foi** pour les sous-agents A (Java), B (service), C (web). Référence visuelle : `design/ultraviolet/scripts/SPEC.md` (validée ; en cas d'écart,
ce contrat **applique** les corrections listées en § 8 et la PR les signale). Moteur : **ghidra**, Java seulement (Python hors périmètre). Rizin :
`422 unsupported-for-engine` sur toutes les routes sauf mention. Textes d'erreur et d'interface en anglais simple. Famille `CAPABILITIES` :
**`scripts`** = `["list", "read", "write", "run", "stop"]` (Ghidra), `[]` (Rizin).

## 1. Bibliothèque

Deux racines, parcourues par le **service** (aucune session requise) :

| Origine | Racine | `readOnly` | `path` renvoyé |
|---|---|---|---|
| `user` | `<volume>/scripts/*.java` (variable `UV_SCRIPTS_DIR`, défaut `/data/scripts`) | `false` | `scripts/<Nom>.java` |
| `builtin` | `<UV_GHIDRA_HOME ou /ghidra>/Ghidra/Features/*/ghidra_scripts/**/*.java` (récursif) | `true` | `ghidra_scripts/<Feature>/<chemin relatif>.java` |

```ts
interface ScriptInfo { id: string; name: string; path: string; category: string; origin: "user" | "builtin"; description: string; readOnly: boolean }
```
- `id` = `path` (stable, unique). `name` = nom de fichier sans le dossier (`RenameMain.java`).
- `category` / `description` : en-tête Ghidra du fichier — lignes de commentaire `//@category A.B` (ou `// @category …`) et `//@description …` (ou les premières lignes
  `//` de texte libre si `@description` manque). Pas de `@category` : `User` (origine user) ou `Uncategorized` (builtin). `description` ≤ 400 caractères, une ligne.
- Tri : par `category`, puis `name` insensible à la casse. Les fichiers non lisibles sont ignorés. Un dossier user absent = bibliothèque user vide (il est créé à la première écriture).

**`GET /api/uv/scripts`** → `200 {scripts: ScriptInfo[]}`. Moteur actif Rizin : `422`. Sans projet ouvert : servi.
**`GET /api/uv/scripts/source?path=<path>`** → `200 {path, source, readOnly}` (UTF-8, ≤ 512 Ko). `400 invalid-path`, `404 script-not-found`.
**`PUT /api/uv/scripts`**, corps `{path, source}` : écrit un script **utilisateur** (création si absent). `200 ScriptInfo` (+ `source` non renvoyé).
- `path` = `scripts/<Nom>.java`, `Nom` ∈ `[A-Za-z][A-Za-z0-9_]{0,63}` ; sinon `400 invalid-path`. `403 read-only-script` pour une racine `builtin` (`ghidra_scripts/…`).
- `source` : chaîne ≤ 512 Ko, sinon `400 invalid-source` / `413 source-too-large`. Le service **ne compile pas** : une erreur de compilation se voit au `run`.
- Écriture atomique (fichier temporaire + rename). `409 script-running` si ce script est celui en cours d'exécution.

## 2. Exécution

**`POST /api/uv/scripts/run`**, corps `{path: string, args?: string | string[]}` → `202 {runId, startedAt}` immédiat.
- `args` en chaîne : découpée en mots (guillemets `"` et `'` gérés) ; en tableau : tel quel. ≤ 32 arguments, ≤ 4096 caractères au total, sinon `400 invalid-args`.
- Erreurs : `400 invalid-request` / `invalid-path`, `404 script-not-found`, `409 no-active-project`, `409 script-running` (un seul run à la fois par projet), `409 analysis-running`,
  `422 unsupported-for-engine`.
- Le service écrit en tête du flux la ligne `Started <Nom>.java` (fd 1) ; Java ne l'écrit pas.
- **Garde d'écriture** : tant qu'un run tourne (de l'acceptation du `POST` jusqu'à la fin du ré-export), toute opération qui écrit (édition, types, symboles, patch, options d'analyse,
  FID, debug-info, undo/redo, autre run, `PUT /scripts` du script en cours) répond `409 script-running` ; les lectures (listing, hex, décompilation, recherche, `GET /scripts*`,
  `GET …/output`) restent servies. Même mécanisme que `analysis-running` (G11) ; `analysis.run` pendant un script → `409 script-running`.

**`GET /api/uv/scripts/run/<runId>/output?after=<seq>`** (`after` absent = depuis le début) → `200`, même modèle que `/emu/output` :
```ts
interface ScriptOutput {
  chunks: { seq: number; fd: 1 | 2; b64: string }[];   // seq croissant, 0-based, ≥ after + 1 ; `after` = dernier seq déjà reçu
  state: "running" | "done" | "failed" | "stopped";
  done: boolean;                 // state !== "running"
  exitCode?: number;             // done : 0 = succès, 1 = échec (exception, compilation) ; stopped : 130
  durationMs?: number;           // total, quand done
  programModified?: boolean;     // done : le script a modifié le programme
  epoch?: number;                // done : époque du projet après la fin (bump déjà fait si programModified)
  undoable?: boolean;            // done && programModified : l'entrée de journal est la dernière annulable
  error?: string;                // state "failed" : une phrase (ex. « The script did not compile. », « The script threw an exception. »)
}
```
- `404 run-not-found` pour un `runId` inconnu. Les 10 derniers runs sont gardés en mémoire (sortie ≤ 1 Mo par run ; au-delà, le flux est tronqué par une ligne fd 2
  `Output truncated.`). Un run reste lisible jusqu'au redémarrage du service.
- `fd 1` = `println`/`print`/`printf`/`System.out` du script ; `fd 2` = `printerr`, `System.err`, et la trace de l'exception ou les diagnostics de compilation.
- **Fin du flux** : `done:true` n'est renvoyé qu'**après** sauvegarde, ré-export et bump d'époque : le client peut recharger les vues dès qu'il le lit.

**`POST /api/uv/scripts/run/<runId>/stop`** → `200 {stopped: boolean}` (`false` si déjà fini). L'arrêt = annulation du `TaskMonitor` du script ; s'il n'obéit pas en 5 s,
interruption du thread. État final `stopped`, `exitCode: 130`, les changements déjà faits sont **gardés** (et annulables comme un run normal si `programModified`).

## 3. Journal et annulation en bloc

Un run qui modifie le programme crée **une** entrée de journal (`edits.json`), `epoch +1`, jamais plus :
```ts
{ action: "script-run", target: "/script/<runId>", label: "Ran <Nom>.java", before: "script:<runId>", after: "script:<runId>" }
```
(`before`/`after` opaques, égaux ; `EditAction` gagne `"script-run"`.) Le script s'exécute dans **une transaction Ghidra nommée `uv-script:<runId>`** (une seule étape d'annulation Ghidra).
- `Undo` (`POST /edits/undo`, entrée en tête du journal) : le service appelle `scripts.undo {tag:"uv-script:<runId>"}` ; la session refuse (`history-conflict`) si l'étape d'annulation
  de tête de Ghidra n'est pas cette transaction (une autre transaction non journalisée est passée depuis : analyse, FID…). Succès : sauvegarde, ré-export, epoch +1, l'entrée passe en `redo`.
- `Redo` : `scripts.redo {tag}` symétrique. `409 history-conflict` avec le message `The program changed since this script ran.` en cas de refus.
- Pas de modification (`programModified:false`) : aucune entrée, aucune époque. Un run `failed` ou `stopped` qui a modifié le programme crée l'entrée comme un run `done`
  (la transaction est **validée**, pas annulée : le script a déjà agi).

## 4. Barre de commandes

- `script <nom> [args]` (alias `run`? non — seulement `script`) : `<nom>` = nom de fichier avec ou sans `.java` (`script RenameMain main entry_main`), résolu parmi les scripts connus
  (user d'abord, puis builtin ; ambiguïté entre deux builtins → `invalid-command` listant les chemins). Usage dans l'aide `uv>` : `script <name> [args]` — `Run a Ghidra or user script in the active session`.
- `POST /api/uv/command {line:"script RenameMain main"}` lance le run comme `POST /scripts/run` et répond
  `{ok:true, command:"script", output:"Started RenameMain.java", runId, effects:{reload:false, functionsChanged:false, navigate:null, navigateAddress:null}}` ;
  les erreurs de `POST /scripts/run` gardent leur code (409, 404…) ; moteur Rizin : `422 unsupported-for-engine`.
- `GET /api/uv/command/complete?line=script%20Re` : propose les noms de scripts (`RenameMain.java`, sans doublons, 20 max) pour le premier argument.
- Le client suit la fin du run avec `GET …/output` ; le même flux alimente le tiroir et la barre.

## 5. Opérations de session (Java ↔ service)

Requête `{id, op, …}` ; erreurs `{code, message}`. Ajouter le préfixe `scripts.` à la liste blanche de `ghidra-engine.ts` (comme `analysis.`).

| op | payload | réponse |
|---|---|---|
| `scripts.run` | `{runId, file: "<chemin absolu .java>", args: string[]}` | `{started:true}` aussitôt ; le script tourne dans un **thread** (`uv-script`). `script-running` si un run est actif ; `script-not-found` ; `invalid-request` |
| `scripts.output` | `{runId, after?: number}` | `{chunks:[{seq, fd, b64}], state:"running"\|"done"\|"failed"\|"stopped", exitCode?, durationMs?, programModified?, error?}` ; `run-not-found` |
| `scripts.stop` | `{runId}` | `{stopped:boolean}` |
| `scripts.undo` / `scripts.redo` | `{tag}` | `{done:true}` ; `history-conflict` ; sauvegarde le programme |

- Comme `analysis.*` : `running()` reste vrai jusqu'à `reconcile()` au début de la requête suivante (qui **sauvegarde** et rouvre la transaction du script hôte) ; le service continue donc
  d'interroger `scripts.output` jusqu'à `done`. Le dispatcher répond `script-running` à toute op non lecture pendant un run (`scripts.output|stop` et la liste blanche de lecture passent).
- La session exécute le script via les API Ghidra (`GhidraScriptUtil` / `ScriptInfo` / `GhidraScript.execute(GhidraState, ScriptControls)`), avec **un `PrintWriter` propre**
  (jamais le `stdout` du protocole) : `println`/`print` → fd 1, `printerr` → fd 2 ; `System.out` / `System.err` redirigés vers les mêmes flux pendant le run (restaurés ensuite).
- Le script voit `currentProgram` (le programme de la session), `monitor` annulable, `getScriptArgs()` = `args`. Sans sélection ni adresse courante (`currentAddress` = point d'entrée).
- Une erreur de compilation ou une exception → `state:"failed"`, `exitCode:1`, `error`, diagnostics/trace sur fd 2 (texte brut, sans nom de classe interne du service).
- `programModified` = la transaction `uv-script:<runId>` a produit une étape d'annulation Ghidra (`getUndoName()` égal au tag après validation).

## 6. Interface (résumé ; la SPEC détaille)

Tiroir `Scripts` ancré en bas (modèle `DebugDrawer`), ouvert par `Ctrl+J` ou `script` ; en-tête `All | User | Built-in` + compteur `<N> scripts`, `New`, `Close` ; grille 3 colonnes
(bibliothèque par catégorie / éditeur + `Args` + `Run`/`Stop` / sortie). Éditeur : `ScriptEditor.tsx` (textarea + calque coloré), `readOnly` pour `builtin` avec `Duplicate`
(→ `PUT /scripts` d'une copie `scripts/<Nom>Copy.java`, classe renommée). Bandeau `Program modified` + `Undo` ; bandeau d'erreur `text-danger` ; sortie fd 2 en `text-danger`.
Barre de commandes : `script <nom> [args]`, statut `Running...` / `✓ script finished · <N> ms` / `✗ script failed`.

## 7. Fixtures et test d'intégration

`service/test/fixtures/scripts/` : `RenameMain.java` (renomme la fonction `main` en `entry_main`, ou en `args[0]` s'il y en a un — rend le nombre de renommages en `println`),
`LongRunning.java` (boucle ≤ 120 s avec `monitor.checkCancelled()` et `println("tick N")` chaque seconde), `Failing.java` (lève `RuntimeException("boom")`), `Quiet.java` (ne modifie rien).
Le test d'intégration `service/test/ghidra-scripts.it.test.ts` (`UV_GHIDRA_IT=1`, conteneur) : liste (≥ 1 Built-in + le script user copié dans `/data/scripts`), run `RenameMain`
→ le nom de `main` change dans `GET /index/functions`, sortie en flux, `Program modified` + undo restaure, Stop sur `LongRunning`, `409 script-running` pendant le run.

## 8. Écarts avec la SPEC (appliqués, à signaler dans la PR)

1. Origine `Built-in` (pas `RO`) dans la liste, la barre d'état de l'éditeur et le filtre.
2. Bandeau `Program modified` sans `(epoch #N)` ; sortie sans ligne `[session] …` ; `epoch` reste dans le JSON, jamais à l'écran.
3. Cases à cocher / contrôles de l'app (`h-3 w-3 accent-[var(--color-uv-solid)]` si une case est nécessaire) ; pas de titre en capitales espacées ; pas de champ fichier natif.
4. Ajouts nécessaires : `GET /scripts/source`, `PUT /scripts`, `POST /scripts/run/<id>/stop` (la SPEC § 6 les demande) ; `stopped` / `exitCode 130` ; `undoable`.
5. `Ctrl+J` est vérifié libre dans `command-keys.ts` ; `Ctrl+Enter` (Run) et `Ctrl+S` (Save) valent seulement quand le focus est dans le tiroir.

## Addendum (intégration) — annulation par copie du projet

`Program.save()` vide la pile d'annulation de Ghidra et le ré-export ferme la session : une étape `uv-script:<runId>` ne survit pas à la fin du run.
Le service prend donc, avant `scripts.run`, une copie du dossier `.gpr` (`<projet>/ghidra/script-snapshots/<runId>`, 5 copies conservées au plus) ; la copie est jetée si le run ne modifie rien.
`POST /edits/undo|redo` sur une entrée `script-run` **échange** le projet et la copie, puis ré-exporte (epoch +1). Copie absente → `409 history-conflict`.
Les ops Java `scripts.undo` / `scripts.redo` restent disponibles (preuves du sous-agent A) mais ne sont plus appelées par le service.
