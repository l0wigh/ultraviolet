# Échantillons — sorties RÉELLES de rev.ng (binaire `ls`)

Ce dossier ne contient plus de contenu inventé : ce sont les artefacts que le
daemon rev.ng a produits pour le projet `ls` (ELF x86-64 PIE strippé, 258
fonctions), repris de `spike/samples` de la branche `spike/backend`
(commit `f880e5f`).

## Contenu

```
manifest.json                258 fonctions : id rev.ng, nom, adresse, fileId éventuel
c/<adresse>.html             PTML du C                (20 fonctions)
disassembly/<adresse>.html   PTML de l'assembleur     (mêmes 20 fonctions)
c/_fallback.html             repli quand la fonction n'a pas de fichier embarqué
disassembly/_fallback.html
```

Les 20 fonctions embarquées couvrent l'entrée (`0x404000`), la fonction renommée
`0x404870` (`spike_renamed_strlen`) et des appels nommés répartis dans le binaire.
Les 238 autres fonctions sont présentes dans le manifest et retombent sur les
fichiers de repli : la liste latérale reste complète sans embarquer 15 à 21 Mo.

## Identifiants et noms de fichiers

Les identifiants rev.ng sont des **chemins** qui contiennent `:` et `/` :

```
/function/0x404870:Code_x86_64
```

Un tel nom n'est pas portable sur un système de fichiers, donc :

- `id` (manifest) = le chemin réel, transmis tel quel à la navigation et au daemon ;
- `fileId` = l'adresse seule (`0x404870`), qui nomme les fichiers de ce dossier.

`safeFile(id)` (`src/api/samples.ts`) applique la même règle à l'exécution.

## Régénérer

```bash
cd web
bun scripts/import-samples.mjs                     # source : ../ultraviolet-backend/spike/samples
UV_SAMPLES=/chemin/vers/samples bun scripts/import-samples.mjs
UV_KEEP=40 bun scripts/import-samples.mjs       # embarquer plus de fonctions
```

Le script lit `model-after-rename.json` (à défaut `model.json`), parse le YAML du
modèle et sa section `Functions`, puis extrait C et asm des tars
`artifact-emit-c-all.tar` et `artifact-disassemble-all.tar`. Il n'écrit que dans `web/public/samples/` :
la source est en lecture seule.

Pour la fonction renommée, la sortie `extracted/artifact-emit-c-after-rename/` est
préférée quand elle existe : c'est la seule qui contient `spike_renamed_strlen`
(les tars « all » datent d'avant le renommage, epoch 8 ; le daemon est en epoch 9).

## Ce qui n'est pas ici

- La **fixture hostile** (script injecté, `img onerror`, cible `javascript:`) vit
  uniquement dans les tests (`src/lib/sanitize.test.ts`) : elle ne doit jamais
  être servie à l'application.
- Le livre des types, macros et `return-value` du modèle n'est pas embarqué : les
  références PTML vers ces objets restent des info-bulles (lecture seule au bloc 0).
