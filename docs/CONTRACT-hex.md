# Ultraviolet — bloc Hex viewer : contrat entre le service et l'interface

Rédigé par le superviseur le 2026-11-26 (plan validé par Thomas : le hex viewer vient après la lecture
avancée). Ce document fait foi pour les deux agents, et tout changement passe par le superviseur.
Les contrats `CONTRACT-bloc1.md`, `CONTRACT-edit.md` et `CONTRACT-read.md` restent valables.

## Objectif
Voir les octets du binaire analysé en hexadécimal et en ASCII. On navigue par adresse ou par offset,
avec les sections, et on passe dans les deux sens entre le hex et le reste de l'outil (fonctions,
chaînes). **Lecture seule** : aucune édition d'octets dans ce bloc.

## Principe
- Le service a déjà le binaire importé (`/data/projects/<id>/<nom>`) et le modèle du binaire
  (`Segments` : adresse virtuelle, offset de fichier, tailles). Les offsets des chaînes sont déjà
  justes : je les ai vérifiés, 20 sur 20.
- Les octets sont lus **directement dans le fichier**, sans passer par le moteur. Ces requêtes
  n'entrent donc pas dans la file sérialisée du moteur, et elles sont rapides.
- Pas de tout-en-mémoire côté interface : lecture par pages, avec un cache borné.

## Routes (projet actif uniquement ; sinon `409 no-active-project`)
Les erreurs gardent la même forme : `{"error":{"code","message"}}`, avec un message en anglais.

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/api/uv/binary/info` | `BinaryInfo` |
| GET | `/api/uv/binary/bytes?offset=<n>&length=<n>` | `application/octet-stream` ; `length` ≤ 65 536 ; lecture tronquée à la fin du fichier ; `400 invalid-range` si l'offset est négatif ou hors du fichier |
| GET | `/api/uv/binary/locate?address=0x…` | `Location` (adresse virtuelle → offset) ; `404 unmapped-address` si elle n'est adossée à aucun octet du fichier (`.bss`…) |
| GET | `/api/uv/binary/locate?offset=<n>` | `Location` (offset → adresse) ; l'adresse vaut `null` si l'offset n'est pas chargé en mémoire (en-têtes…) |

```ts
type BinaryInfo = {
  name: string;
  size: number;              // octets
  sha256: string;
  format: string;            // "ELF64", "PE32+"… tel que le service le détermine
  sections: Section[];       // triées par offset ; vide si inconnues
  segments: Segment[];       // depuis le modèle du binaire
};

type Section = {
  name: string;              // ".text", ".rodata"…
  fileOffset: number;
  fileSize: number;
  address: string | null;    // "0x401000" ; null si non chargée
  flags: string;             // "r-x", "rw-"…
};

type Segment = {
  address: string;           // début virtuel
  memorySize: number;
  fileOffset: number;
  fileSize: number;
  flags: string;
};

type Location = {
  offset: number | null;     // null si l'adresse n'a pas d'octets dans le fichier
  address: string | null;
  section: string | null;
  function: { id: string; name: string } | null;  // fonction qui contient l'adresse, si connue
  string: { address: string; value: string } | null; // chaîne (index Strings) qui couvre l'octet
};
```

## Règles
- `function` : le service détermine l'étendue des fonctions **sur preuve**, à partir du modèle ou des
  adresses d'instructions du désassemblage, et documente la méthode dans `docs/HEX-NOTES.md`. Si
  l'étendue d'une fonction n'est pas connue de façon fiable, il renvoie `null` plutôt que de deviner.
- `string` : depuis l'index Strings existant (adresse et longueur).
- Les sections viennent des en-têtes du binaire (ELF et PE au minimum ; Mach-O si c'est simple, sinon
  `sections: []` en le disant). Les segments viennent du modèle.

## Interface
- **Onglet Hex** dans le panneau principal (C / Disassembly / **Hex**). À l'ouverture, il se place sur
  l'adresse de la fonction courante, s'il y en a une.
- Lignes de 16 octets : `offset` | adresse virtuelle (si chargée) | 16 octets hex | ASCII (les octets non
  imprimables sont affichés `.`). Les lignes sont virtualisées et lues par pages de 64 Kio, avec un cache
  borné (par exemple 32 pages), et **une seule requête `bytes` en vol à la fois**.
- **Aller à** `Ctrl+G` (et `G` hors champ de saisie) : accepte `0x…` (adresse virtuelle) ou un
  nombre décimal, ou `+n` (offset de fichier). Un message clair s'affiche si l'adresse ne correspond
  à aucun octet.
- **Sections** : une liste dans la vue Hex (nom, plage, droits), et un clic y saute. La section courante
  est indiquée en haut de la vue.
- **Sélection** : clic et glisser, ou `Shift+clic`, synchronisés entre les colonnes hex et ASCII. La barre
  d'état indique l'offset, l'adresse, la longueur et la valeur sous le curseur (u8 / u16 / u32 / u64 en
  little-endian). Copie au format hex (`48 8b 05 …`) ou texte.
- **Liens** : survol ou clic droit sur un octet, avec `Location` → « Open function <name> »
  (ouvre le C) et « Show string uses » (comme dans l'onglet Strings). Les plages des chaînes connues
  sont légèrement teintées.
- **Depuis le reste de l'outil** : dans l'onglet Strings, une action « Show in hex » ; depuis une
  fonction, l'onglet Hex se place sur son adresse.
- Le même style que le reste (densité de l'espace de travail, JetBrains Mono, charte). L'interface
  est en anglais ; les commentaires de code et les commits sont en français.
