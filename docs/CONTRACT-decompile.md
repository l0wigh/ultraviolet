# Contrat : décompilation à la demande et export allégé (Ghidra)

G2 du plan Ghidra. Prérequis : `docs/CONTRACT-ghidra-session.md` (la session). Mesures : `docs/GHIDRA-SESSION.md`.

Le modèle d'un projet Ghidra ne porte plus le C de toutes les fonctions. Il est **demandé à la session** au moment où l'utilisateur ouvre une fonction, gardé sur disque, et complété en tâche de fond. **Aucune nouvelle route HTTP** ; une réponse existante gagne des champs.

## 1. Export allégé (`ExportModel.java`)

`ExportModel.java <modèle.json> [skipDecompile]`. Avec `skipDecompile`, le script ne décompile rien :

- pour chaque fonction : `"c":""`, `"tokens":[]`, `"highvars":[]`, `"warnings":[]`, `"decompiled":false` ; le reste (nom, taille, signature, `params`, `locals`, `returnType`, `comment`) est exporté comme avant ;
- le modèle porte `"decompileOnDemand":true` au premier niveau. C'est ce champ qui distingue « pas encore décompilée » d'« échec du décompilateur » (un export complet met aussi `decompiled:false` sur un échec) ;
- `modelVersion` ne change pas : un modèle complet d'avant le G2 reste valide et reste « tout décompilé ».

`GhidraEngine` le passe toujours (`start` : import et ré-ouverture ; `reexport`). Seul le repli sans session (`UV_GHIDRA_SESSION=0`, ancien chemin d'édition par processus) garde un export complet, comme avant.

## 2. Opération de session `decompile`

Requête : `{"id":"…","op":"decompile","address":"00104020"}` (`address` : entrée de la fonction en adresse **Ghidra**, avec ou sans `0x`).

Réponse `ok:true`, `body` = l'instantané d'`ApplyEdit` (celui que rend une édition) plus `decompiled` :

```json
{
  "name": "FUN_00104020",
  "params": [{ "name": "param_1", "type": "int" }],
  "locals": [{ "name": "local_8", "type": "int", "size": 4 }],
  "highvars": [{ "name": "iVar1", "type": "int", "size": 4, "param": false }],
  "tokens": [{ "text": "iVar1", "line": 3, "col": 6, "syntax": "variable" }],
  "warnings": [],
  "signature": "void FUN_00104020(int param_1)",
  "returnType": "void",
  "comment": "",
  "c": "void FUN_00104020(int param_1)\n{\n  int iVar1;\n…}",
  "decompiled": true
}
```

- `decompiled:false` : le décompilateur a échoué (60 s de délai par fonction) ; `c` est vide, `tokens`/`highvars` vides. Le résultat est quand même mis en cache et la fonction n'est pas redemandée.
- Même décompilateur que l'export complet et que les éditions : `DecompileOptions.grabFromProgram`, C activé, arbre syntaxique, style `decompile`. Le C est **identique au texte près** à celui d'un export complet du projet rouvert (voir `GHIDRA-SESSION.md`).
- Lecture seule : ni transaction ni sauvegarde. Le décompilateur reste ouvert entre deux `decompile` et est refermé à chaque `apply` ou `save` (le programme change).
- Erreurs : `unknown-function` (aucune fonction à cette adresse), `bad-request` (`address` absent). Ni l'une ni l'autre ne tue la session.

Repli sans session : `ApplyEdit.java <intent.json> <outDir>` avec `{"action":"decompile","target":"/function/0x<entrée>","value":""}` écrit `<outDir>/<entrée>.json` (même contenu). Un processus par fonction, sérialisé (≈ 10 s).

## 3. Service

Pour les routes qui lisent le C ou les variables d'une fonction, le moteur appelle `ensureDecompiled(projet, binaire, entrée)` avant de lire :

| Route | Quand |
|---|---|
| `GET /api/uv/rz/decompile?function=` | toujours (Ghidra) ; `503 engine-down` si ni session ni repli ne répondent |
| `POST /api/uv/edits` | cible `/local/…` ou `/param/…` : les variables du décompilateur n'existent qu'après la décompilation |

Une fonction « demande » sa décompilation si `decompileOnDemand && decompiled === false` et qu'aucune tentative n'a eu lieu. Deux demandes simultanées pour la même fonction n'envoient qu'une requête.

### Cache disque

`<projet>/ghidra/decomp/<entrée>.json` (entrée en 8 chiffres hexadécimaux minuscules, ex. `00104020.json`) : le `body` de `decompile`, écrit de façon atomique (fichier temporaire puis renommage). Il est fusionné dans le modèle à chaque lecture de `model.json` : un redémarrage du service ne décompile rien de ce qui est déjà là. Un fichier illisible est ignoré et réécrit.

### Invalidation

| Événement | Effet |
|---|---|
| Édition (`apply`) dont la cible est une adresse dans une fonction | le fichier de cette fonction est supprimé, **avant et après** l'édition ; un résultat de décompilation encore en vol est jeté et redemandé (génération par fonction) |
| `reexport`, nouvelle analyse (`start`) : modèle réécrit | tout le dossier `decomp/` est supprimé ; le préchauffage repart |
| Édition d'une fonction : les **appelants** | non invalidés (comportement d'avant le G2 : le C d'un appelant déjà décompilé garde l'ancien nom de l'appelé jusqu'au prochain ré-export) |

Le service fusionne l'instantané de l'édition dans `model.json` comme avant, et marque la fonction `decompiled:true`.

### Préchauffage

À chaque **ouverture de session** (ouverture du projet, réouverture après inactivité ou après `reexport`), une tâche de fond décompile les fonctions qui restent, **par taille croissante**, **une requête à la fois**.

- Toute requête utilisateur (`ensureDecompiled` sans préchauffage, `apply`) passe devant : le préchauffage attend qu'elle soit servie avant d'émettre la suivante. Une fonction déjà en cours pour le préchauffage n'est pas relancée, la requête de l'utilisateur la rejoint.
- Il s'arrête à la fermeture de la session, au changement de projet et au premier échec.
- `UV_GHIDRA_PREWARM=0` le désactive. Sans session (`UV_GHIDRA_SESSION=0`), il n'a pas lieu.
- Un export complet (ancien projet) n'a rien à préchauffer.

## 4. API

### `GET /api/uv/index/status` (Ghidra)

```json
{ "epoch": 0, "state": "ready", "done": 389, "total": 389, "decompiled": { "done": 312, "total": 389 } }
```

`decompiled.total` = nombre de fonctions ; `decompiled.done` = fonctions dont le C est là (ou dont la décompilation a été tentée). Un export complet répond `done === total`. Les noms `decompiled`, `done`, `total` sont figés (la SPEC G10 et la ligne « Decompiling N/M » de l'interface en dépendent). Absent pour Rizin.

### `GET /api/uv/search?q=` (Ghidra)

La recherche n'opère que sur le C déjà décompilé. La réponse gagne `partial: boolean` : `true` tant que `decompiled.done < decompiled.total`, `false` ensuite (et pour un export complet).

## 5. Interface

Une seule ligne dans la barre du haut, « Decompiling 312/389 », tant que `decompiled.done < decompiled.total` ; elle disparaît à `done === total` et n'existe pas si `decompiled` est absent. Texte en anglais, rien d'animé sauf la valeur.

## 6. Limites connues

- Une requête utilisateur peut attendre la fonction que le préchauffage décompile à cet instant (la session traite une requête à la fois). Mesuré sur `ls-x64` : au plus la durée de la plus lente (`main`, 878 lignes, ≈ 2 s).
- `main` de `ls-x64` met ≈ 2,2 s à s'ouvrir quand il n'est pas encore décompilé ; les 388 autres fonctions : < 700 ms.
- Un projet de plusieurs milliers de fonctions garde autant de petits fichiers dans `decomp/` ; ils sont relus à chaque réécriture du modèle par une édition.
