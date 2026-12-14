# Contrat — recherche multi-modes, Ghidra (bloc G10)

**Fait foi** pour les 3 sous-agents (A Java `UvSearch.java`, B service, C panneau Search). Moteur : **ghidra uniquement**
(Rizin : `422 unsupported-for-engine` sur tout `POST` avec `mode`). Textes d'erreur en anglais. Adresses : le service parle
en adresses du service (`0x401234`), la session Java en adresses **Ghidra** (`0x101234`). Design :
`design/ultraviolet/search-panel/SPEC.md`. La recherche est **en lecture seule** : pas de transaction, pas de journal,
pas d'epoch.

`GET /api/uv/search?q=&limit=` (palette `Ctrl+P`) **ne change pas**. `POST /api/uv/search` sans `mode` = même recherche
que le `GET` (`{query, limit}` → forme historique). Avec `mode`, le contrat ci-dessous s'applique.

## 1. Route `POST /api/uv/search`

Requête (JSON) :

```ts
interface SearchRequest {
  mode: "bytes" | "instruction" | "scalar" | "text" | "strings";
  query: string;            // motif ; "" refusé sauf mode "strings" (liste toutes les chaînes filtrées)
  regex?: boolean;          // text, strings : `query` est une regex (défaut false = sous-chaîne, insensible à la casse)
  base?: "hex" | "dec";     // scalar : base des nombres sans préfixe `0x` (défaut "hex")
  minLength?: number;       // strings : défaut 4, 1..4096
  encoding?: "ascii" | "utf8" | "utf16"; // strings : défaut "ascii"
  referencedOnly?: boolean; // strings : défaut false
  limit?: number;           // taille de page, défaut 100, 1..500
  cursor?: string;          // opaque, renvoyé par `nextCursor`
}
```

Réponse `200` :

```ts
interface SearchResponse {
  mode: SearchRequest["mode"];
  engine: "ghidra";
  query: string;
  results: SearchResult[];
  truncated: boolean;        // true : il y a d'autres résultats après cette page, ou le plafond global a été atteint
  partial: boolean;          // text : le C n'a été cherché que dans les fonctions déjà décompilées ; false sinon
  decompiledDone?: number;   // présents si partial (ou mode text) : fonctions déjà décompilées / total
  decompiledTotal?: number;
  nextCursor?: string;       // présent si truncated et page suivante disponible
  total?: number;            // nombre de résultats trouvés (jusqu'au plafond), présent quand connu
}
interface SearchResult {
  address: string;           // adresse du service, `0x…`
  function: string;          // nom de la fonction contenante ; "" si hors fonction
  functionId?: string;       // `/function/0x…:ram` si la fonction existe (clic → navigation)
  preview: string;           // extrait d'une ligne, ≤ 200 caractères
  kind: ResultKind;
  match?: { start: number; length: number }; // surlignage dans `preview` (indices UTF-16)
  line?: number;             // kind "c" : numéro de ligne (1-based) dans le C de la fonction
}
type ResultKind = "bytes" | "instruction" | "scalar" | "c" | "comment" | "label" | "listing" | "string";
```

Règles :

- Pagination : le service garde la liste complète du dernier calcul (clé = projet + epoch + requête, ≤ 8 entrées) et sert
  des tranches ; `cursor` = décalage opaque. **Plafond global 5 000 résultats** par requête (`truncated:true`, pas de
  `nextCursor` au-delà). Changer de page ne relance pas le Java.
- Ordre : par adresse croissante ; `text` : C, puis commentaires, labels, listing, chacun par adresse.
- `partial` / `decompiledDone` / `decompiledTotal` : `decompileProgress(model)` (G2). Le bandeau UI : `Partial results —
  <done> / <total> functions decompiled`.
- Erreurs (`{error:{code,message}}`) : `400 invalid-mode`, `400 invalid-query` (query vide, hors `strings`),
  `400 invalid-pattern` (bytes / instruction / scalar ; le message cite le jeton), `400 invalid-regex`, `400 invalid-cursor`,
  `400 invalid-parameter` (minLength, encoding, limit…), `409 no-active-project`, `422 unsupported-for-engine`,
  `422 assembler-unavailable` (instruction : langage sans assembleur), `422 no-match-possible` **jamais** (« aucun
  résultat » = 200 avec `results:[]`).

### Motifs

- `bytes` : jetons séparés par des espaces ; `HH` (2 nibbles hex) ou `??` (octet joker) ; un `?` seul et les jetons de
  longueur impaire sont refusés. Message : `Invalid byte pattern "<query>": odd number of hex nibbles at token <N>` (N
  1-based) ou `…: unexpected token "<tok>" at token <N>`. Un motif vide ou ne contenant que des jokers est refusé
  (`all wildcards`). Longueur max 256 octets.
- `instruction` : syntaxe assembleur du langage ; `?` = n'importe quel opérande (`mov ?, [rsp+?]`). Le service ne
  valide pas le motif (la session le fait) ; la session renvoie `invalid-pattern` avec le message de l'assembleur.
- `scalar` : `V` ou `A..B` (`..` entre bornes, espaces tolérés) ; `V` : `0x1f`, `-5`, ou nombre nu interprété selon
  `base`. `A ≤ B` sinon `invalid-pattern`. Valeurs sur 64 bits (signées ou non signées). Cherche dans les opérandes
  scalaires d'instructions (immédiats). Le résultat est l'instruction.
- `text` : sous-chaîne (insensible à la casse) ou regex (`regex:true`, syntaxe JavaScript côté service, Java côté session —
  limiter aux constructions communes). Sources : C décompilé (service), commentaires (les 5 types), labels, listing
  (texte des instructions).
- `strings` : chaînes définies du programme ; `query` filtre (sous-chaîne insensible à la casse ou regex), "" = toutes ;
  `encoding` : `ascii` = tous les caractères < 0x80 ; `utf8` = au moins un caractère ≥ 0x80 lisible en UTF-8 ; `utf16` =
  chaînes stockées en UTF-16 ; `minLength` en caractères ; `referencedOnly` : au moins une référence entrante.

## 2. Session Java (`UvServer`, nouveau fichier `UvSearch.java`, ops `search.*`)

Lecture seule, **aucune transaction**. Adresses Ghidra. Erreur : `{ok:false, body:{code, message}}` avec les codes de
§ 1 (`invalid-pattern`, `invalid-regex`, `assembler-unavailable`). Toutes les ops respectent `monitor` et s'arrêtent à
`limit` (le service demande 5 001 pour détecter la troncature) ; `truncated:true` si la boucle s'est arrêtée sur la limite.

| Op | Requête | Réponse `body` |
|---|---|---|
| `search.bytes` | `{pattern: "48 8b ?? 24", limit}` | `{hits: Hit[], truncated}` |
| `search.instruction` | `{pattern: "mov ?, [rsp+?]", limit}` | `{hits: Hit[], truncated}` |
| `search.scalar` | `{lo: "<décimal>", hi: "<décimal>", limit}` (BigInteger décimaux ; un opérande correspond si sa valeur signée **ou** non signée ∈ [lo, hi]) | `{hits: Hit[], truncated}` |
| `search.strings` | `{query, regex, minLength, encoding, referencedOnly, limit}` | `{hits: Hit[], truncated}` |
| `search.text` | `{query, regex, scopes: ["comments","labels","listing"], limit}` | `{hits: Hit[], truncated}` |

```ts
interface Hit {
  address: string;        // Ghidra
  function: string;       // nom ("" si hors fonction)
  functionEntry?: string; // Ghidra, entrée de la fonction contenante
  preview: string;        // ≤ 200 caractères
  kind: ResultKind;       // "bytes" | "instruction" | "scalar" | "comment" | "label" | "listing" | "string"
  matchStart?: number;    // surlignage dans `preview`
  matchLength?: number;
}
```

- `bytes` : `Memory.findBytes(start, end, bytes, masks, true, monitor)` sur l'ensemble des blocs initialisés chargés
  (`getLoadedAndInitializedAddressSet`). `preview` = octets correspondants en hexadécimal (`48 8b 05 24`), suivis, si
  l'adresse porte une instruction, de `  ; <texte de l'instruction>`. `match` couvre la partie hexadécimale.
- `instruction` : `WildSleighAssemblerBuilder` (`ghidra.asm.wild`) du langage du programme ; le motif est assemblé avec
  jokers, chaque résolution produit (valeur, masque) ; recherche d'octets masqués ; ne retient que les adresses qui sont
  le **début d'une instruction** désassemblée. `preview` = texte de l'instruction.
- `scalar` : parcourt les instructions ; pour chaque opérande avec `Scalar` (`getScalar`/`getOpObjects`) ; `preview` =
  texte de l'instruction, `match` sur le littéral si trouvé.
- `strings` : données définies de type chaîne (`DefinedDataIterator.definedStrings`) ; `preview` = valeur (tronquée,
  `\n` échappé). `referencedOnly` : `getReferenceCountTo > 0`.
- `text` : commentaires (5 types ; `preview` = `[eol] texte` — préfixe = le type), labels non par défaut (`preview` = nom,
  `kind:"label"`), listing (`kind:"listing"`, texte de l'instruction ou de la donnée). Les scopes absents sont ignorés.

## 3. `CAPABILITIES`

Famille `search`, ghidra : `["bytes", "instruction", "scalar", "text", "strings"]` ; Rizin : `[]`. La famille entre dans
`CapabilityFamily`, dans `docs/CONTRACT-capabilities.md` et dans le miroir web (`web/src/lib/capabilities.ts`).

## 4. Web (panneau Search, `Ctrl+Shift+F`)

Client : `web/src/api/ghidra-search.ts` (écrit avec ce contrat). Le panneau garde le comportement de recherche
historique pour un projet Rizin (appel `GET`) ; pour Ghidra il propose les 5 modes (`Segmented`). Historique par projet
(`localStorage`, 5 entrées affichées, clé `uv-search-history:<projectId>`). Validation `bytes` côté client avant envoi.
