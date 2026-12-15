# Contrat G14 — diff de versions

Fait foi pour le service (`service/src`), les scripts Java (`service/ghidra-scripts`) et le web. Maquette : `design/ultraviolet/version-diff/SPEC.md`.
Les écarts à la SPEC sont en §8.

## 0. Principes

- Moteur ghidra. `CAPABILITIES.diff` : `["compare","apply"]`. Le web masque le bouton `Compare` sans capacité `diff.compare`.
- Adresses de l'API HTTP : celles du reste de l'API pour le projet concerné (`0x…`, minuscules). Le service convertit vers/depuis les adresses Ghidra
  (`ghidraToService` / inverse, comme `#symbolsContext`). Les ops de session et le script headless parlent **Ghidra** (`0x` + hex Ghidra).
- Garde d'écriture : `409 analysis-running` / `409 script-running` si l'un des deux projets a une analyse ou un script en cours (compare : lecture, mais la
  copie `.gzf` doit être cohérente ; apply : écriture sur la destination seule).

## 1. `POST /api/uv/diff` — lance une comparaison (tâche longue)

Requête JSON : `{source: <projectId>, destination: <projectId>}`.

- `202 {diffId, status:"running", startedAt}`.
- `400 invalid-request` (champ absent, pas une chaîne), `400 same-project` (« Pick two different projects. »), `404 project-not-found`,
  `409 project-not-ready` (statut ≠ `ready`), `409 analysis-running`, `409 script-running`, `409 diff-running` (une seule comparaison à la fois,
  « A comparison is already running. »), `422 unsupported-for-engine`, `503 session-unavailable`.

Déroulé (service) : (1) pour chaque projet, `save` puis `interop.exportGzf {path}` dans `<volume>/diff/<diffId>/{source,destination}.gzf` (sessions existantes) ;
(2) un processus `analyzeHeadless <volume>/diff/<diffId>/proj diff -import source.gzf destination.gzf -noanalysis -scriptPath <scripts> -postScript UvVersionDiff.java <volume>/diff/<diffId>/result.json`
(le script ne travaille que quand le programme courant est `destination`) ; (3) lecture de `result.json`, conversion des adresses ; (4) le dossier du run est supprimé
(résultat gardé en mémoire : 10 derniers runs). Le processus est tué à l'annulation.

## 2. `GET /api/uv/diff/<diffId>` — suivi et résultat

`200 {diffId, source, destination, status, step, stepIndex, steps, startedAt, finishedAt?, error?, result?}`

- `status` : `running | done | failed | cancelled`.
- `step` : texte lisible du pas en cours, sans nom interne : `Preparing source`, `Preparing destination`, `Exact Function Bytes`, `Exact Function Instructions`,
  `Symbol Name`, `Function Reference`, `BSim` (si lancé), `Collecting results`. `stepIndex` (1-based) et `steps` (total prévu) donnent la progression.
- `error` (si `failed`) : `{code, message}`. Codes : `export-failed`, `diff-failed` (processus ≠ 0 ou pas de `result.json`), `incompatible-programs`
  (langages de processeur différents, message « Comparison failed: incompatible architectures between <source> and <destination>. » avec les noms de projet).
- `result` (si `done`) :

```json
{
  "matches": [
    {"sourceFunction": "compute", "sourceAddress": "0x401136", "destinationFunction": "compute", "destinationAddress": "0x401136",
     "score": 0.83, "status": "changed"}
  ],
  "unmatched": [{"side": "source", "function": "old_helper", "address": "0x401200"}],
  "correlators": [
    {"name": "Exact Function Bytes", "status": "ran", "matches": 12},
    {"name": "BSim", "status": "skipped", "reason": "No BSim database is available."}
  ],
  "counts": {"identical": 27, "changed": 1, "unmatched": 0}
}
```

`404 diff-not-found`.

## 3. `POST /api/uv/diff/<diffId>/cancel`

`200 {cancelled: boolean}` (`false` si déjà fini). Le run passe `cancelled`, le processus est tué, les `.gzf` et le dossier du run sont supprimés.

## 4. `GET /api/uv/diff/function?project=<id>&address=<0x…>`

`200 {project, name, address, c}` : `c` est le C décompilé en texte brut (sans jetons), décompilation à la demande par la session du projet (`decompile`, lecture).
`404 project-not-found`, `404 function-not-found`, `409 project-not-ready`, `422 unsupported-for-engine`, `503 session-unavailable`.

## 5. `POST /api/uv/diff/apply` — transfert d'annotations

Requête : `{source, destination, matches: [{sourceAddress, destinationAddress}], what: ["names"|"signatures"|"comments"|"types", …]}` (`what` non vide, sans doublon ;
`matches` non vide, 5000 au plus).

- `200 {applied: <int>, counts: {names, signatures, comments, types}, skipped: [{address, reason}], runId}` — `applied` = nombre de **correspondances** dont au moins un élément a été écrit
  dans la destination (c'est le `<N>` de « Applied <what> for <N> match(es) to <destination>. », SPEC §6) ; `counts.*` = nombre d'éléments écrits par catégorie ;
  `skipped` : adresse destination et raison courte (`No function at this address.`, `Source function not found.`, `Signature could not be applied.`…).
- Erreurs : `400 invalid-request`, `400 invalid-what`, `404 project-not-found`, `409 project-not-ready`, `409 analysis-running`, `409 script-running` (destination),
  `409 diff-running` (comparaison en cours), `422 unsupported-for-engine`, `500 apply-failed`, `503 session-unavailable`.
- Déroulé : (1) `diff.read` sur la **source** (lecture) ; (2) comme un run de script G12 sur la **destination** : `snapshotScriptState(dest, runId)`, `lockWrites("script-running")`,
  `diff.apply {runId, items}`, `save`, `reexport`, `unlockWrites`, `bump` d'époque ; (3) si au moins un élément est écrit : entrée de journal `script-run`
  (`target: /script/<runId>`, `before`/`after`: `script:<runId>`) avec le libellé `Applied <names|names and comments|…> from <nom de la source>`, annulable par
  l'undo existant (`POST /api/uv/edits/undo` quand la destination est le projet actif) ; sinon la copie est jetée (`discardScriptSnapshot`).
- Les libellés de `what` dans le journal : `names`, `signatures`, `comments`, `types`, joints par `, ` et ` and ` avant le dernier.

## 6. Ops de session Java (`UvDiff.java`, ajoutées à `UvServer.java`)

`diff.read` — **lecture**, dans la liste des ops en lecture seule du moteur.

Requête `{addresses: ["0x401136", …], what: [...]}` (adresses Ghidra de **fonctions source**). Réponse `{items: [{address, found, name?, signature?, comments?, types?}]}` :

- `name` : nom de la fonction (`names`), **absent** si le nom est celui par défaut de Ghidra (`FUN_…`) ;
- `signature` (`signatures`) : signature C canonique (`int compute(int x)`) et `convention` ; absente si la fonction n'a pas de signature définie par l'utilisateur ;
- `comments` (`comments`) : `[{kind: "plate"|"pre"|"eol"|"post"|"repeatable", offset: <octets depuis l'entrée>, text}]`, plus le commentaire de fonction (`kind: "function"`, `offset: 0`)
  — tous les commentaires du corps de la fonction ;
- `types` (`types`) : définitions C (`{name, category, c}`) des types composites (struct, union, enum, typedef) cités par la signature de la fonction, pour les recréer dans la destination.

`diff.apply` — **écriture**, une seule transaction Ghidra (`uv-diff:<runId>`), programme sauvegardé à la fin.

Requête `{runId, items: [{address, name?, signature?, comments?, types?}]}` (adresses Ghidra de fonctions **destination**, mêmes formes que `diff.read`). Réponse
`{applied: {names, signatures, comments, types}, skipped: [{address, reason}]}`.

- Ordre : types d'abord (sans écraser un type de même nom et de même catégorie), puis signature, nom, commentaires.
- `names` : `Function.setName(name, SourceType.USER_DEFINED)` ; un nom déjà porté par une autre fonction de la destination : suffixe numérique non, **ignoré** (`skipped`, « Name already used. »).
- `comments` : posés au même `offset` depuis l'entrée de la destination ; un offset hors du corps de la destination est ignoré (compté dans `skipped` une seule fois par fonction : « Some comments are outside the function. »).
- Si un élément échoue, on continue avec les suivants ; si toute la transaction échoue, rollback total et erreur `apply-failed`.

## 7. Script headless `UvVersionDiff.java`

Arguments : `<result.json>`. Programmes : `source` et `destination` (noms issus de `source.gzf` / `destination.gzf`). Ne fait rien si le programme courant n'est pas `destination`.

- Crée une session Version Tracking en mémoire (`VTSessionDB`), lance dans cet ordre `Exact Function Bytes Match`, `Exact Function Instructions Match`, `Symbol Name Match`,
  `Function Reference Match`, puis `BSim Function Matching` si la classe est présente **et** qu'elle peut tourner sans serveur (sinon `status:"skipped"` avec `reason`) ; chaque
  corrélateur travaille sur les adresses de fonctions pas encore appariées. Un corrélateur qui échoue : `status:"failed"` avec `reason`, la suite continue.
- Chaque ligne de progression est écrite sur la sortie standard : `UV-DIFF-STEP <i>/<n> <libellé>` (libellés du §2, un par corrélateur lancé ou sauté).
- Appariement un-pour-un : on garde, par fonction source, la meilleure correspondance (priorité des corrélateurs ci-dessus, puis score), une destination n'est prise qu'une fois.
- `status` : `identical` si apparié par `Exact Function Bytes` ou `Exact Function Instructions`, sinon `changed`.
- `score` : `1.0` pour `identical` ; pour `changed`, la similarité des listes d'instructions (plus longue sous-suite commune des mnémoniques / max des longueurs), arrondie à 2 décimales, au plus `0.99`.
- Fonctions prises en compte : internes (non externes), thunks compris. `unmatched` : celles qui n'ont pas de correspondance, côté `source` et côté `destination`.
- Si les langages (`getLanguageID()`) diffèrent : écrit `{"error": {"code": "incompatible-programs"}}` et sort sans correspondances.
- Sortie : même JSON que `result` du §2, avec adresses **Ghidra** et champ `correlators`.

## 8. Écarts à la SPEC

1. `POST /api/uv/diff` répond `202 {diffId}` puis `GET /api/uv/diff/<diffId>` (SPEC §6, point 3 : statut asynchrone).
2. `apply` : `source` et `destination` dans la requête (SPEC §6, point 1) ; pas de `diffId`. Réponse : `applied` est un entier comme dans la SPEC ; `counts` et `skipped` s'y ajoutent.
3. Le C côte à côte est du texte brut (`GET /diff/function`) avec numéros de ligne et lignes modifiées surlignées ; **pas de coloration PTML** (la SPEC §1 la prévoit ; l'API de lecture d'une paire de projets n'a pas de jetons). Écart signalé dans la PR.
5. `Compare` s'ouvre depuis le bouton de l'accueil (barre du haut de `Home.tsx`) et depuis la barre du haut du workspace s'il y en a une ; texte du bouton `Compare`, visible seulement avec la capacité `diff.compare` ; sans capacité le bouton n'est pas rendu.
6. Les entrées du tableau sont triées par adresse source ; les `unmatched` suivent (source puis destination).
4. `Space`, `↑`/`↓`, `Enter`, `Esc` : comme la SPEC §4.
7. Après un transfert, le tableau reflète les **noms** appliqués sans relancer la comparaison : la réponse d'`apply` ne liste pas les noms écrits (seulement `counts.names`, `skipped`),
   le web les déduit des paires envoyées (nom source → nom destination, hors noms par défaut `FUN_…` et hors adresses `skipped` pour une raison de nom) et ne les applique que si leur nombre
   égale `counts.names` ; sinon le tableau reste tel quel et l'écran le dit. Aucune route ni champ de service ajouté. « Undo transfer » / « Redo transfer » (écran Compare) appellent
   `POST /api/uv/edits/undo|redo` et restaurent / réappliquent ces noms ; ils ne sont proposés que si la tête du journal du projet actif (`GET /api/uv/edits`) est
   `Applied … from <source>` (le journal est celui du projet actif : destination ≠ projet actif → pas de bouton ; annuler depuis le workspace ne met pas le tableau à jour).
