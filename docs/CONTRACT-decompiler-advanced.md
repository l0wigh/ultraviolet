# Contrat — décompileur avancé, Ghidra (bloc G8)

**Fait foi** pour les 4 sous-agents (A Java, B service, C options + constantes, D variables/appels/slice + reliquats G7).
Moteur : **ghidra uniquement**. Textes d'erreur en anglais. Adresses : le service parle en adresses du service
(`0x401234`), la session Java en adresses **Ghidra** (`0x101234`), conversion par `serviceToGhidra` / `ghidraToService`
(cf. `CONTRACT-types.md`). Design : `design/ultraviolet/decompiler-advanced/SPEC.md`.

## 0. Identifiants de jetons

Le C d'une fonction est une liste de jetons (`tokens` de l'instantané, ordre de `ApplyEdit.collect`, jetons vides exclus).
**Identifiant de jeton = `t<index>` dans cette liste** (`t0`, `t12`…). Le service ajoute `id` à chaque `span` de
`GhidraDecompile` (`spans[].id`, même numérotation, même si un jeton a été écarté des spans) ; l'interface pose
`data-token-id` sur chaque jeton du C. La session Java reçoit l'index entier (`token: 12`).

## 1. Session Java (`UvServer`, nouveau fichier `UvDecompiler.java`, ops `decompiler.*`)

Même discipline que `function.*` : lecture = pas de transaction ; écriture = une requête = une transaction = une sauvegarde,
tout annulé en cas d'échec ; `closeDecompiler()` avant une écriture. Erreur : `{ok:false, body:{code, message}}`.
Le décompilateur de la session (`openDecompiler`) lit les options de `UvDecompiler` (en mémoire) en plus de
`grabFromProgram`.

| Op | Requête | Réponse `body` |
|---|---|---|
| `decompiler.options` | `{options?: Partial<Options>, reset?: boolean}` | `{options: Options, defaults: Options}` |
| `decompiler.convert` | `{function, address, operandIndex, constant?, format}` | `EquateEdit` |
| `decompiler.equate` | `{function, address, operandIndex, constant?, name}` | `EquateEdit` |
| `decompiler.splitVar` | `{function, token}` | `{before, after, variable}` |
| `decompiler.mergeVars` | `{function, token, other}` | `{before, after, variable}` |
| `decompiler.callOverride` | `{function, callAddress, signature}` | `{before, after, signature}` |
| `decompiler.restore` | `{function, action, state, address?, operandIndex?, callAddress?}` | `{before, after}` |
| `decompiler.slice` | `{function, token, direction}` | `{tokens: number[]}` |

```ts
interface Options {
  simplification: "decompile" | "normalize" | "register" | "param-id" | "firstpass"; // défaut "decompile"
  showCasts: boolean;            // DecompileOptions : casts affichés (défaut true)
  eliminateUnreachable: boolean; // défaut true
  respectReadonly: boolean;      // défaut false
  maxInstructions: number;       // 1 … 10_000_000, défaut Ghidra (100000)
  commentStyle: "cpp" | "c";     // `//` ou `/* */`
}
interface EquateEdit {
  before: string;   // état d'avant, **opaque** pour le service (JSON texte) ; "" = rien
  after: string;    // état d'après, idem
  name: string;     // nom d'equate écrit ("" si effacé)
  value: number;    // valeur de la constante (64 bits signés)
  operandIndex: number; // opérande réellement touché (≥ 0)
}
```

- `format` : `hex | dec | oct | bin | char | enum:<type>` (`<type>` = nom d'une énumération du gestionnaire de types) ou
  `default` (efface la conversion). La conversion est un **equate** Ghidra posé sur (adresse, opérande) **et** pris en compte
  par le décompilateur : le C **et** le listing montrent la même valeur. `equate` pose un nom libre (`name: ""` l'efface).
- `operandIndex: -1` = « l'opérande de l'instruction qui porte `constant` » (littéral tel qu'affiché : `16`, `0x10`, `-1`, `'a'`).
  Sans `constant` ni opérande scalaire correspondant : `operand-not-found`.
- `splitVar` : « Split Out As New Variable » (`HighFunction.splitOutMergeGroup` / `HighFunctionDBUtil`) sur la **variable** désignée
  par `token`. `mergeVars` : `token` = variable conservée, `other` = **nom** de la variable absorbée. `variable` = nom résultant.
- `callOverride` : `callAddress` = adresse de l'instruction d'appel ; `signature` = déclaration C (`int f(char *s, int n)`),
  `""` efface l'override (`HighFunctionDBUtil.writeOverride`). Signature invalide → `invalid-signature` avec le message de
  parse, ex. `unexpected token ';' at column 34`.
- `before` / `after` : texte **opaque** que le service stocke dans le journal et renvoie tel quel à `restore`. Pour
  `callOverride` c'est la signature (`""` = aucun). Pour les autres, JSON défini par A, **suffisant pour rétablir exactement
  l'état**. `restore` rétablit `state` (le côté voulu) pour l'`action` donnée (`convert`, `equate`, `split-var`, `merge-vars`,
  `call-override`) et rend `{before, after}` de son propre passage.
- `slice` : `direction` `forward | backward` ; `tokens` = indices (§0) de **tous** les jetons du C touchés par le slice
  (`DecompilerUtils` : slice avant / arrière de la variable du jeton), jeton de départ inclus ; triés, sans doublon.
- Codes d'erreur Java : `invalid-request`, `function-not-found`, `token-not-found`, `not-a-variable`, `invalid-format`,
  `invalid-name`, `invalid-option`, `invalid-signature`, `enum-not-found`, `enum-value-not-found`, `operand-not-found`,
  `not-a-call`, `cannot-split`, `cannot-merge`, `variable-not-found`, `name-conflict`.

## 2. Service HTTP

Statut des codes : `invalid-request` `invalid-format` `invalid-name` `invalid-option` `invalid-signature` → **400** ;
`function-not-found` `token-not-found` `variable-not-found` `enum-not-found` → **404** ; `name-conflict` → **409** ;
`not-a-variable` `enum-value-not-found` `operand-not-found` `not-a-call` `cannot-split` `cannot-merge` `unsupported-target` →
**422** ; moteur autre que ghidra → `422 unsupported-for-engine`.

### 2.1 Options — `GET` / `PUT /api/uv/decompiler/options`

`GET` → `200 { options: Options, defaults: Options, limits: { maxInstructions: { min: 1, max: 10000000 } } }`.
`PUT` corps `{ options: Partial<Options> }` ou `{ reset: true }` : valide, applique (`decompiler.options`), **persiste par projet**
(`decompiler-options.json` du dossier projet, rejoué à l'ouverture de la session), **invalide le cache du C** de tout le projet
(`decomp/` + `decompiled:false` dans le modèle en mémoire, comme `reexport` sans refaire le modèle), préchauffage relancé,
`bumpEpoch`. Réponse = même forme que `GET`. Les options **ne sont pas dans le journal** (réglage, pas édition). La route
`rizin/options` reste propre à Rizin. Fonction courante re-décompilée au `GET /api/uv/rz/decompile` suivant.

### 2.2 Éditions — `POST /api/uv/edits`

Corps `{ action, target, value, token?, constant? }`. Entrées de journal (undo/redo par `decompiler.restore`) ; réponse comme
G7 : `{ action, target, before, after, engine: "ghidra", code: null, ...editState }`. Après l'écriture le service invalide le C
de la fonction (convert/equate : **ré-export du modèle**, comme `noreturn`, pour que le listing montre l'equate) et `bumpEpoch`.
Valeur identique → `200` sans journal.

| `action` | `target` | `value` | extra |
|---|---|---|---|
| `convert` | `/address/0x401234/operand/<i>` (`i` = -1 si inconnu) | `hex\|dec\|oct\|bin\|char\|default\|enum:<type>` | `constant?` |
| `equate` | idem | nom ("" = effacer) | `constant?` |
| `split-var` | `/function/0x401000/local/<nom>` | `""` | `token` (`t12`) **requis** |
| `merge-vars` | `/function/0x401000/local/<nom>` | nom de l'autre variable | `token` requis |
| `call-override` | `/address/0x401234` (instruction d'appel) | signature C, `""` = effacer | — |

La fonction englobante est celle qui contient l'adresse (modèle). Libellés de journal : `Convert 0x10 to hex`, `Set equate
FLAG_X`, `Split FUN…:local_8`, `Merge a into b`, `Override call at 0x401234`.
Capacités (`CAPABILITIES.ghidra`) : `address: + convert, equate, call-override` ; `local-variable: + split-var, merge-vars` ;
`decompiler: ["options", "slice"]`. Rizin inchangé.

### 2.3 Slice — `GET /api/uv/decompile/slice?function=<id>&token=t12&direction=forward|backward`

`200 { function, token: "t12", direction, tokens: ["t12","t15",…], count }` (ordre croissant). `400 invalid-request` (paramètre
absent / `direction` inconnue), `404` fonction ou jeton inconnu, `422 not-a-variable`. La fonction est décompilée au besoin
(`ensureDecompiled`). Lecture seule, pas de journal.

### 2.4 Décompilation

`spans[].id: string` (`"t12"`) ajouté à `GET /api/uv/rz/decompile` pour Ghidra.

## 3. Web

Client partagé : `web/src/api/ghidra-decompiler.ts` (types + `getDecompilerOptions`, `putDecompilerOptions`, `postDecompilerEdit`,
`getSlice`). Textes de l'UI en anglais, cases à cocher `h-3 w-3 accent-[var(--color-uv-solid)]`, aucun titre en majuscules, aucun
nom interne (`EquateTable`, `session`, `epoch`), aucune nouvelle couleur, classes réelles de l'app (`SAVE_CLASS`,
`CANCEL_CLASS`, `SECONDARY_CLASS`, `Segmented`). Surlignage du slice : `CSS.highlights` nom `ultraviolet-slice`
(`web/src/lib/highlight.ts` + règle `::highlight` dans `index.css`), sans toucher au DOM du C.
