# Contrat — Patching (octets du binaire)

Toutes les routes portent sur le projet actif ; sans projet → `409 no-active-project`.
Les erreurs ont la forme `{"error":{"code","message"}}`, message en anglais.
Les adresses sont dans **l'espace du service**.

## Type
type Patch = {
  id: string;            // "p_<12 hex>"
  address: string;       // "0x10017e5" — début du patch
  offset: number;        // offset de fichier correspondant
  original: string;      // hex des octets d'origine du FICHIER (jamais d'un patch antérieur)
  patched: string;       // hex des octets écrits, même longueur que original
  kind: "bytes" | "asm" | "nop" | "invert" | "merged" | "manual";
  source: string;        // texte saisi : hex, assembleur, "nop", "invert"
  at: string;            // ISO 8601
};
type PatchList = { patches: Patch[]; engineSync: "live" | "stale" };   // stale = rev.ng

## Routes
| Méthode | Route | Corps / réponse |
|---|---|---|
| GET | /api/uv/patches | PatchList, triée par adresse |
| POST | /api/uv/patches | voir ci-dessous → `200 { patch, patches, engineSync, effects:{reload:true, functionsChanged:boolean} }` |
| DELETE | /api/uv/patches/<id> | revert d'un patch → même réponse que POST, `patch` = celui retiré |
| DELETE | /api/uv/patches | revert de tous → `{ patches: [], engineSync, effects }` |
| GET | /api/uv/patches/export | `application/octet-stream`, `content-disposition: attachment; filename="<nom>.patched"` |
| GET | /api/uv/patches/export?format=dif | `text/plain`, format `.dif` d'IDA (ci-dessous) |
| POST | /api/uv/patches/fork | `{ name? }` → `201 { id, name, engine }` : nouveau projet, même moteur, octets patchés |

`kind: "manual"` (bloc E) est réservé aux patchs créés depuis la **mémoire
émulée** (`POST /api/uv/emu/to-patch`) : ils portent `source: "emu"` et passent
par `mergePatch` comme tous les autres.

POST, corps (un seul `kind`) :
{ "kind": "bytes",  "address": "0x…", "bytes": "90 90" }        // espaces tolérés
{ "kind": "asm",    "address": "0x…", "asm": "xor eax, eax; ret" } // `;` sépare les instructions
{ "kind": "nop",    "address": "0x…", "count": 1 }                // count instructions (défaut 1, max 16)
{ "kind": "invert", "address": "0x…" }                             // Jcc → condition inverse
+ "dryRun": true facultatif → `200 { preview: { address, original, patched, size, overwritten: string[] } }`,
  rien n'est écrit (sert à l'éditeur d'assembleur de l'UI).

`overwritten` = désassemblage des instructions d'origine recouvertes, au moins partiellement
(ex. ["jne 0x1001830", "mov eax, 1"]). Si l'assembleur produit moins d'octets que l'instruction
recouverte, le reste de la **dernière** instruction recouverte est complété en NOP (0x90),
pour ne jamais laisser une instruction coupée.

## Règles
- Taille max d'un patch : 4096 octets.
- Patchs qui se chevauchent : le nouveau patch absorbe les anciens. On obtient **un** patch sur
  l'union des plages, `original` relu dans le fichier, `kind: "merged"`.
- Un patch dont `patched == original` est supprimé : c'est un no-op, rien n'est stocké.
- Les patchs ne touchent jamais l'historique d'analyse (`/edits/undo` n'annule pas un patch).
- Architecture : x86/x86-64 seulement pour `nop` et `invert` ; sinon `422 unsupported-arch`.

## Erreurs
| code | HTTP | quand |
|---|---|---|
| invalid-request | 400 | corps invalide, kind inconnu |
| invalid-bytes | 400 | hex invalide, longueur impaire, vide, > 4096 |
| unmapped-address | 404 | adresse sans octets dans le fichier (.bss…) |
| assemble-failed | 400 | `pa` n'a rien produit ; message = instruction fautive |
| not-a-jump | 400 | invert sur une instruction qui n'est pas un Jcc |
| patch-not-found | 404 | DELETE d'un id inconnu |
| unsupported-arch | 422 | nop/invert hors x86 |
| edit-not-applied | 409 | Ghidra a refusé ; le store n'est PAS modifié |

## Format .dif (compatible IDA « Produce file → Create DIF file »)
    This difference file has been created by Ultraviolet
    <nom du binaire>
    00000BE5: 75 74
(un octet par ligne : offset de fichier en hex sur 8 chiffres, ancien, nouveau ; majuscules)

## Par moteur
| | Listing / Hex / export | C et ASM du moteur | Coût mesuré (P0) |
|---|---|---|---|
| rizin | ✔ | ✔ à chaud (`wx` seul suffit au C ; rebuild pour l'index) | rebuild 50 ms (revchall), 790–870 ms (`/bin/ls`) |
| Ghidra | ✔ | ✔ (patch-bytes + ré-export) — mais **le C ne suit pas un patch de flux** (cible d'échec partagée, P0.3) | ~10,2 s par aller-retour (mesuré) |
| rev.ng | ✔ | ✘ → `engineSync:"stale"`, bandeau + fork | import complet : 9,4 s (revchall) |

## Mesures de P0 (source : `docs/PATCH-SPIKES.md`)

| point | mesure | conséquence sur ce contrat |
|---|---|---|
| `pa` | `jmp` proche = **2 octets** (`eb`), lointain = 5 (`e9`) | un patch assembleur est presque toujours plus court que l'instruction recouverte : le complément en `0x90` est la **règle**, pas l'exception |
| `pa` en échec | sortie **standard vide**, `exit 0`, message sur stderr (`Cannot assemble '<texte>' at line N`) | `assemble-failed` se détecte sur la sortie, et `message` reprend le texte de stderr |
| `wx` + `pdg` | après `wx` dans la session, le C de rizin reflète le patch **sans** `af-`/`af` | le rebuild ne sert qu'à l'index ; il reste fait après chaque patch pour la réapplication au démarrage |
| rebuild | 50 ms (revchall), 790–870 ms (`/bin/ls`) | utilisable à chaque patch |
| Ghidra | `setBytes` OK sur un bloc adossé au fichier ; le C suit une **donnée** (`0xc` → `0xd`) mais **pas** un saut | l'aperçu C n'est pas promis pour `invert`/`nop` ; la preuve Ghidra (P2) portera sur le Listing, le Hex et l'export |
| fork rev.ng | **9,4 s** pour revchall | opération lente à annoncer dans l'interface |

**Recette de référence** (revchall, adresses de l'espace du service, offsets de fichier `0x846` et
`0x922`) :

| # | adresse | octets d'origine | `kind` | patched |
|---|---|---|---|---|
| 1 | `0x1001846` | `0f 85 23 01 00 00` | `invert` | `0f 84 23 01 00 00` |
| 2 | `0x1001922` | `75 4b` | `invert` | `74 4b` |

Avec ces deux patchs, `echo AAAA | ./revchall.patched` affiche
`password: Correct! flag{jump_table_in_the_ghost}` et sort en `0`.
