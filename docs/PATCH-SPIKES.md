# Spikes — patching multi-moteurs (P0)

Aucun code produit. Chaque point donne la commande exacte, la sortie brute et la conclusion.

Matériel : conteneur `uv-p0` (image construite depuis `4797772`) sur `127.0.0.1:7779`, fixture
`/home/debian/workspace/briefs/fixtures/revchall`
(sha256 `163cfbad3f23385359bf69f6f657edd55a881c5eacc59d98097745d47f32cad9`, **inchangée** — voir la
fin). Les copies de travail sont dans `/tmp`, jamais sur la fixture.

---

## P0.1 — Assemblage relatif (`pa`)

```sh
docker run --rm -v /tmp/revchall.p0:/in/revchall:ro --entrypoint sh ultraviolet:integ -c '
  cp /in/revchall /tmp/revchall &&
  rizin -q0 -e io.cache=true -B 0x1000000 -qc "pa jmp 0x10017e0 @ 0x10017c0; pa jne 0x10017e0 @ 0x10017c0; pa xor eax, eax; pa bogus" /tmp/revchall'
```

```console
eb1e
751e
31c0
ERROR: Cannot assemble 'bogus' at line 3
ERROR: Fail to assemble by rz_asm_massemble()
exit=0
```

Encodages plus larges, pour savoir ce que `pa` choisit :

```sh
rizin -q0 -B 0x1000000 -qc "pa jmp 0x1002000 @ 0x10017c0; pa jmp 0x10017e0 @ 0x10017c0; pa call 0x10017e0 @ 0x10017c0; pa nop; pa ret" /tmp/r
```
```console
e93b080000     ← cible lointaine : near, 5 octets
eb1e           ← cible proche : rizin prend le **saut court**, 2 octets
e81b000000
90
c3
```

**Conclusions**

- `@ 0x10017c0` fixe bien la base du saut relatif : `0x10017e0 - (0x10017c0 + 2) = 0x1e`, d'où `eb1e`.
  La formule est donc `rel = cible - (adresse + taille_de_l'instruction)`, avec la taille **choisie par
  l'assembleur** — pas celle qu'on aurait devinée.
- `pa` choisit l'encodage **le plus court** : un `jmp` proche fait 2 octets (`eb`), pas 5 (`e9`). Le
  contrat doit donc écrire `original`/`patched` de **longueurs différentes** quand le patch est plus
  court que l'instruction recouverte, et compléter en NOP (déjà prévu : « le reste de la dernière
  instruction recouverte est complété en NOP »).
- **`assemble-failed` se détecte sur stdout vide, pas sur le code de sortie** : `pa bogus` sort en
  `exit=0` et ne met l'erreur que sur **stderr**. Forme exacte à reprendre dans le message :
  `Cannot assemble 'bogus' at line 3`.

---

## P0.2 — Coût de `#rzRebuild`, et `wx` sans rebuild

### Coût mesuré (undo = respawn + rejeu du journal)

```console
=== revchall (13 fonctions)
  af#1 200 en 0.021604s
  undo#1 (=respawn+rejeu) 200 en 0.050038s
  af#2 200 en 0.021420s
  undo#2 (=respawn+rejeu) 200 en 0.053087s
=== /bin/ls (414 fonctions)
  af#1 200 en 0.229700s
  undo#1 (=respawn+rejeu) 200 en 0.873164s
  af#2 200 en 0.277032s
  undo#2 (=respawn+rejeu) 200 en 0.786910s
```

| binaire | rebuild (respawn + rejeu) |
|---|---|
| revchall (13 fonctions) | **50–53 ms** |
| `/bin/ls` (414 fonctions) | **787–873 ms** |

### `wx` dans la session suffit-il à rafraîchir `pdg` ?

```sh
rizin -q0 -e io.cache=true -B 0x1000000 -qc "aaa; af @ 0x10017c0; afn main @ 0x10017c0; pdg @ main" /tmp/r            > before.c
rizin -q0 -e io.cache=true -B 0x1000000 -qc "aaa; af @ 0x10017c0; afn main @ 0x10017c0; wx 9090 @ 0x1001922; pdg @ main" /tmp/r > after.c
```

```console
avant: 107 lignes | apres: 102 lignes
=== diff
15,17c15,17
<     char cVar3;
<     int64_t iVar4;
<     uint8_t uVar5;
---
>     int64_t iVar3;
>     uint8_t uVar4;
>     uint32_t uVar5;
```

**Conclusions**

- **Rebuild inutile pour le C.** Après `wx` (session lancée avec `io.cache=true`), `pdg @ main` reflète
  le patch **sans** `af-`/`af` : le C change (107 → 102 lignes). Le décompilateur relit les octets à
  chaque appel.
- Le rebuild reste le seul moyen de rafraîchir l'**index** et les listes ; à 50 ms (revchall) et
  ~800 ms (`/bin/ls`), il est abordable, mais le plan n'a pas besoin de son repli « > 3 s ».
- Le seuil du plan (> 3 s → `wx` sans rebuild) n'est pas atteint : **on peut faire les deux** — `wx`
  pour le C immédiatement, rebuild pour l'index, ou seulement `wx` si l'index n'a pas bougé.

---

## P0.3 — Ghidra : `setBytes` + redésassemblage + décompilation

Projet ghidra de revchall importé sur 7779 (`analysis=full`, prêt), puis script **jetable**
`PatchSpike.java` hors de `service/ghidra-scripts`, passé en `-postScript` avec
`-process -noanalysis` :

```sh
docker run --rm --volumes-from uv-p0 --entrypoint /ghidra/support/analyzeHeadless \
  -v <scratch>/patch-spike:/spike:ro ultraviolet:p0 \
  /data/projects/<id>/ghidra/ghidra-gpr uv -process -noanalysis \
  -scriptPath /spike -postScript PatchSpike.java 0x1001922 9090
```

Enchaînement du script : `clearCodeUnits(a, a+len-1, false)` → `getMemory().setBytes(a, bytes)` →
`new DisassembleCommand(a, null, true).applyTo(currentProgram)` →
`CreateFunctionCmd.fixupFunctionBody(program, fonction, monitor)` → décompilation de `main`.

### Saut conditionnel (`jnz` → NOP)

```console
=== main=010017c0
--- C avant ---
=== references_retirees_depuis=01001922
=== fixupFunctionBody(main)=false
=== duree_patch_ms=35
=== relu=9090
=== instruction_at=01001922 => NOP
=== fonction_contenante=main
=== instructions_dans_main=116
--- C apres ---
=== identique=true
durée analyzeHeadless: 10241 ms
```

### Immédiat (`cmp rax, 0x0c` → `cmp rax, 0x0d`)

```console
=== instruction_at=01001842 => CMP RAX,0xd
=== relu=4883f80d
=== fixupFunctionBody(main)=false
=== identique=false
```

```diff
-  if (sVar2 == 0xc) {
+  if (sVar2 == 0xd) {
```

**Conclusions**

- **`setBytes` fonctionne sans `MemoryAccessException`** sur un bloc adossé au fichier : `relu=9090`
  puis `relu=4883f80d` — la relecture mémoire confirme l'écriture.
- **`fixupFunctionBody` renvoie `false`** dans les deux cas ("rien à corriger") : inutile de le
  traiter comme un échec, mais il ne faut pas en attendre un effet.
- **Le C suit la mémoire pour une donnée** (immédiat) : `0xc` → `0xd`, `identique=false`.
- **Le C ne suit pas pour un saut** dans ce binaire : `jnz` → NOP puis `jnz` → `jz` donnent tous deux
  `identique=true`, alors que le listing montre bien `NOP` puis `JZ 0x0100196f`. Cause probable : la
  cible du saut (`LAB_0100196f`) est le **point d'échec partagé** de `main`, et le décompilateur
  reconstitue le même C quelle que soit la condition. Conséquence pour P1 : ne pas promettre un
  aperçu C fidèle pour un patch de **flux** ; `invert` reste intéressant pour l'**exécution** du
  binaire, pas pour le C affiché.
- Coût : **10,2 s** pour l'aller-retour `analyzeHeadless` complet sur revchall, dont **32–38 ms** pour
  le patch lui-même. C'est le prix d'un patch côté Ghidra (contre 50 ms pour un rebuild rizin).

---

## P0.4 — Recette revchall : rendre `main` acceptant

Binaire non patché, pour la référence :

```console
$ echo AAAA | ./c
password: Wrong.
  exit=1
```

Le `main` de revchall exige **12 octets** (`cmp rax, 0x0c` puis `jnz 0x100196f`), donc le premier
saut à neutraliser est le **contrôle de longueur**, pas la comparaison. Deux sauts, dans l'espace du
service :

| # | adresse | octets d'origine | rôle | patch |
|---|---|---|---|---|
| 1 | `0x1001846` | `0f 85 23 01 00 00` | `jnz 0x100196f` si `strlen != 12` | `90 90 90 90 90 90` (nop) — ou `invert` |
| 2 | `0x1001922` | `75 4b` | `jnz 0x100196f` si l'octet calculé ≠ saisi | `90 90` (nop) — ou `74 4b` (`jz`, `invert`) |

Désassemblage d'origine (rizin, `pd` autour de la boucle) :

```console
0x01001842      cmp   rax, 0x0c                            ; 12
0x01001846      jnz   0x100196f
...
0x0100191e      cmp   byte [r14+r12*1], al
0x01001922      jnz   0x100196f
0x01001924      inc   r14
0x01001927      cmp   r14, 0x0c                             ; 12
0x0100192b      jnz   0x1001870
```

### A) `nop` sur les deux sauts, entrée `AAAA` (4 octets)

```sh
rizin -q0 -w -B 0x1000000 -qc "wx 909090909090 @ 0x1001846; wx 9090 @ 0x1001922; q" /tmp/a
echo AAAA | /tmp/a
```
```console
password: Correct! flag{jump_table_in_the_ghost}
  exit=0
```

### B) `nop` sur la longueur + **inversion** de la comparaison, entrée de 12 octets

```sh
rizin -q0 -w -B 0x1000000 -qc "wx 909090909090 @ 0x1001846; wx 744b @ 0x1001922; q" /tmp/b
echo AAAAAAAAAAAA | /tmp/b
```
```console
password: Correct! flag{jump_table_in_the_ghost}
  exit=0
```

**Conclusions**

- Il faut **deux** patches : le saut de longueur (`0x1001846`) puis celui de la comparaison
  (`0x1001922`). Un seul ne suffit pas — l'entrée `AAAA` échoue d'abord sur `strlen != 12`.
- `invert` = bascule du **bit 0 du dernier octet d'opcode**, et cela marche sur les deux formes :
  `75` → `74` (court) et `85` → `84` (near, `0f 85`). La recette de P5 peut donc exposer `invert`
  pour les deux.
- `nop` est équivalent ici, et **plus court** à écrire : c'est la recette de démonstration.

---

## P0.5 — Coût du fork rev.ng (import complet)

```console
POST /api/uv/projects (engine=revng) → 201
statut final=ready
durée rev.ng (POST → ready) : 9390 ms
```

**Conclusion** : **9,4 s** pour revchall. C'est le coût réel d'un fork rev.ng (aucun patch à chaud
possible : `engineSync: "stale"`), à comparer aux 50–800 ms d'un rebuild rizin et aux 10,2 s d'un
aller-retour Ghidra. Sur un binaire comme `/bin/ls`, ce coût serait bien supérieur — le contrat doit
l'annoncer dans l'interface (bandeau « stale » + fork explicite), ce que le plan prévoit déjà.

---

## Récapitulatif

| point | mesure | conséquence pour le contrat |
|---|---|---|
| P0.1 | `eb1e` / `751e` / `31c0` ; `pa bogus` → stdout vide, **exit 0**, erreur sur stderr | `assemble-failed` = stdout vide ; message `Cannot assemble '<texte>' at line N` ; tailles d'encodage variables (court/near) |
| P0.2 | rebuild 50 ms (revchall), 790–870 ms (`/bin/ls`) ; `wx` + `pdg` reflète le patch **sans** `af-`/`af` | rebuild non nécessaire pour le C ; utile pour l'index seulement |
| P0.3 | `setBytes` OK (pas de `MemoryAccessException`), `fixupFunctionBody=false`, C suit un **immédiat** (`0xc`→`0xd`) mais pas un **saut** ; 10,2 s par aller-retour | ne pas promettre d'aperçu C pour un patch de flux ; coût ~10 s par patch |
| P0.4 | deux sauts : `0x1001846` (`0f 85 23 01 00 00`) et `0x1001922` (`75 4b`) ; `Correct!` avec nop+nop ou nop+invert | la recette de démonstration doit patcher **les deux** |
| P0.5 | import rev.ng revchall **9,39 s** | fork = opération lente, à annoncer |

Fixture intacte :

```console
$ sha256sum /home/debian/workspace/briefs/fixtures/revchall
163cfbad3f23385359bf69f6f657edd55a881c5eacc59d98097745d47f32cad9  …/revchall
```
