# Spikes B0 — step-up analyse (Ghidra, rev.ng, rizin)

Preuves du plan « step-up analyse et barre de commandes »
(`.hermes/plans/2026-12-01_134516-step-up-analyse-et-barre-de-commandes.md`, § B0).
Aucun code produit : chaque section donne la **commande** et la **sortie réelle**.

Binaire de référence : `/home/debian/workspace/briefs/fixtures/revchall`,
sha256 `163cfbad3f23385359bf69f6f657edd55a881c5eacc59d98097745d47f32cad9`.
Instance dédiée `uv-spike` (`ultraviolet:spike`, `127.0.0.1:7779`), supprimée à la fin.

Scripts jetables : `spike/ghidra/*.java`, `spike/rizin/r05-commands.rz`,
`spike/revng/step-up-diff.py` (+ modèles `model-*.yml`).

---

## R0.1 — Ghidra : créer `main` (0x10017c0) en headless

```sh
docker run --rm -v .../revchall:/in/revchall:ro -v $PWD/spike/ghidra:/src:ro \
  -v uv-spike-ghidra:/data --entrypoint /ghidra/support/analyzeHeadless ultraviolet:integ \
  /data/proj p2 -import /in/revchall -scriptPath /src -postScript CreateFn.java 0x10017c0
```

`CreateFn.java` : `DisassembleCommand` si l'adresse n'est pas désassemblée, puis
`CreateFunctionCmd`, puis décompilation (`DecompileOptions.grabFromProgram`).

```console
CreateFn: imageBase=01000000
CreateFn: adresse demandée=010017c0
CreateFn: instruction=null
CreateFn: disassemble=true
CreateFn: create=true null
CreateFn: fonction=FUN_010017c0 @010017c0
CreateFn: refTo INDIRECTION depuis 0100066c
CreateFn: refTo DATA depuis 010006f4
CreateFn: refTo DATA depuis 01001794
```

Extraits du C obtenu :

```c
undefined8 FUN_010017c0(int param_1,long param_2)
{
  ...
    printf("password: ");
    pcVar4 = fgets(__s,0x100,_stdin);
  ...
  sVar5 = strlen(__s);
  if (sVar5 == 0xc) {
      switch(uVar7) {
      case 0: uVar6 = uVar6 + 3; break;
      ...
      uVar8 = (long)&switchD_010018dd::switchdataD_01000600 + ...;
```

**Conclusion** : créer la fonction est possible en headless (`create=true`) et le C
contient bien `strlen` **et** `switch` (Ghidra résout même la table de sauts :
`switchD_010018dd::switchdataD_01000600`).
**Adresses** : `imageBase = 0x01000000`, `entry = 0x1001780`, fonction créée à
`0x10017c0` — **identiques** aux adresses du service/rev.ng (aucun rebase pour ce
binaire, contrairement à `/bin/ls` où le service ajoute `+0x300000`).

---

## R0.2 — Pourquoi Ghidra ne crée pas `main`

```sh
... -postScript WhyMain.java 0x10017c0
```

```console
WhyMain: imageBase=01000000
WhyMain: format=Executable and Linking Format (ELF) lang=x86:LE:64:default
WhyMain: cible=010017c0 fonction=null
WhyMain: --- références VERS 010017c0
WhyMain: nombre=3
WhyMain:   INDIRECTION depuis 0100066c (instruction=null)
WhyMain:   DATA depuis 010006f4 (instruction=null)
WhyMain:   DATA depuis 01001794 (instruction=LEA RDI,[0x10017c0])
WhyMain: --- fonction entry
WhyMain:   01001794  LEA RDI,[0x10017c0]
WhyMain:      -> DATA 010017c0 symbole=LAB_010017c0
WhyMain:   0100179b  CALL qword ptr [0x01002c08]
WhyMain:      -> READ 01002c08 symbole=PTR___libc_start_main_01002c08
WhyMain:      -> COMPUTED_CALL 01003000 symbole=__libc_start_main
```

Il n'existe **aucune référence de type appel** vers 0x10017c0 : la seule
référence de code est un **DATA** (`lea rdi,[0x10017c0]`, étiquette
`LAB_010017c0`), plus deux références de relocalisation (`INDIRECTION` dans
`.rela.dyn`, `DATA` dans la GOT). `__libc_start_main` est appelée **par la GOT**
(`CALL qword ptr [0x01002c08]`, binaire sans PLT) : le premier argument est une
valeur, pas une cible d'appel — Ghidra n'en déduit donc pas une fonction.

**Un script qui suit le 1er argument suffit-il ?** Presque — il faut désassembler
d'abord. Preuve (`FollowMain.java`, qui lit le `lea rdi,[…]` puis appelle
`CreateFunctionCmd`) :

```console
FollowMain: 01001794  LEA RDI,[0x10017c0]  -> 010017c0
FollowMain: fonction déjà là = false
FollowMain: create=false Function entryPoint may not be created on defined data
FollowMain: fonction=null
```

**Conclusion** pour B7 : oui, un `-postScript` qui suit le premier argument de
`__libc_start_main` marche — **à condition** de désassembler (ou de retirer la
donnée définie) avant : `CreateFunctionCmd` refuse une adresse qui porte une
donnée (`Function entryPoint may not be created on defined data`), et c'est
exactement ce que fait `CreateFn.java` (`disassemble=true` puis `create=true`).

---

## R0.3 — rev.ng : `revng_abort("A longjmp was taken")`

C réel servi par le moteur (projet `revchall`, `engine=revng`,
`POST /api/uv/engine/api/artifact` `{"artifact":"emit-c", …}`) :

```c
  label_0:
    if (strlen(var_1) == 12UL)
      revng_abort((void *) "A longjmp was taken");
    var_0 = &segment_0;
  }
  (generic32_t) puts((const int8_t *) &var_0->rodata + 63UL);
  return 1UL;
```

Toute la vérification (`switch`, mélange par table, comparaison) est remplacée par
cet `revng_abort`. Désassemblage du moteur autour de la zone incriminée :

```console
 10018d5:    movsxd rdx, dword ptr [r13 + 4*rdx]
 10018da:    add rdx, r13
 10018dd:    jmp rdx                      ← saut indirect (table de sauts)
 ...
bb_0x100196f:
 100196f:    lea rdi, [rip - offset_to(0x1002cbd)]
 1001976:    call puts_2
 100197b:    mov eax, 0x1
 1001991:    ret
```

Essais faits, un par un :

| Essai | Résultat |
|---|---|
| les cibles 0x10019a0 / 0x10019b0 / 0x10019c0 sont-elles des fonctions ? | **déjà oui** : `/api/uv/index/functions` les liste toutes les trois (`/function/0x10019a0:Code_x86_64`, …) |
| retirer 0x10019a0 du modèle (`apply-diff`, HTTP 200, epoch 8 → 9) puis reprendre le C | **inchangé** : `revng_abort((void *) "A longjmp was taken")` toujours là |
| options d'analyse documentées sur les appels indirects / `longjmp` | `revng pypeline-run-analysis --help` ne propose **aucune** option correspondante ; le message vient de `librevngFunctionIsolation.so` (`grep -rl "A longjmp was taken" /revng/root` → `/revng/root/lib64/revng/analyses/librevngFunctionIsolation.so`) |

**Conclusion : limite du moteur, pas un réglage manquant.** L'appel indirect
`call *(%r15,%rax,1)` (0x100191a, `%r15` = GOT) n'a pas de cible résoluble ; la
**function isolation** de rev.ng modélise la sortie de fonction correspondante
comme un `longjmp` et le décompilateur écrit `revng_abort("A longjmp was taken")`.
Déclarer les cibles du tableau ne change rien (elles le sont déjà), retirer une
déclaration ne change rien non plus, et aucune option du produit ne couvre ce cas.
B8 doit donc s'appuyer sur autre chose que le décompileur rev.ng (rizin `pdg`,
qui rend le C complet — cf. contexte du bloc) ou assumer la limite.

---

## R0.4 — rev.ng : ajouter / supprimer une fonction par diff de modèle

Mécanique : `revng model diff` (dans le conteneur) puis
`POST /api/uv/engine/api/analysis` `{analysis: apply-diff, epoch, configuration}`
(relais du service, aucun en-tête projet). Script : `spike/revng/step-up-diff.py`.

Adresse choisie : **0x10018e0** (début du bloc `switch`, code réel non détecté
comme fonction).

Diff d'**ajout** exact :

```yaml
---
Changes:
  - Path: '/Functions'
    Add:
      Entry: "0x10018e0:Code_x86_64"
      Prototype:
        Kind: DefinedType
        Definition: "/TypeDefinitions/140-CABIFunctionDefinition"
...
```

```console
== apply-diff HTTP 200 — {"epoch":10,"diff":"---\nChanges:\n  - Path: '/Functions'\n    Add: …
== C de /function/0x10018e0:Code_x86_64 (epoch 10)
_ABI(SystemV_x86_64)
generic64_t function_0x10018e0_Code_x86_64(generic64_t argument_0, generic64_t argument_1) {
}
```

```console
GET /api/uv/index/functions → fonctions: 13 · 0x10018e0 présent: True
```

Diff de **suppression** exact (retour à l'état d'origine) :

```yaml
---
Changes:
  - Path: '/Functions'
    Remove:
      Entry: "0x10018e0:Code_x86_64"
      Prototype:
        Kind: DefinedType
        Definition: "/TypeDefinitions/140-CABIFunctionDefinition"
...
```

```console
== apply-diff HTTP 200 — {"epoch":11, …
après suppression — 0x10018e0 présent: False | total 12
```

**Conclusion** : l'ajout d'une fonction par diff est **opérationnel** de bout en
bout (200, visible dans `index/functions`, C servi). Réserve honnête : le C de la
fonction ajoutée est **vide** (`{ }`) — l'adresse tombe dans une plage déjà
isolée, donc le corps appartient encore à la fonction qui la contient. Le diff
suffit à *déclarer* une fonction ; pour un corps non vide il faut une adresse
réellement isolable (ce que B2 devra choisir).

---

## R0.5 — rizin : commandes réelles et sandbox

```sh
rizin -q -e scr.color=0 -i /src/r05-commands.rz /in/revchall
```

```console
=== af?
Usage: af[?]   # Analyze Functions commands
│ af [<name>]             # Analyze functions recursively (honors `analysis.calls`)
│ af+ <name> [<type>]     # Hand craft a function (requires `afb+`)
│ af-                     # Delete function
│ af-*                    # Delete all function analysis data
│ afu <addr>              # Resize and analyze function from current address until addr
│ afn[as]                 # Analyze function names
=== af-?
Usage: af-   # Delete function
=== C?
Usage: C[?]   # Code metadata (comments, format, hints, ..)
│ C-        # Remove meta information at current address
│ C-*       # Remove all meta information
│ Cd[l.-?]  # Manage the raw data metainformation
│ Cs[?]     # Manipulate string metainformation
=== Cd?
Usage: Cd[l.-?]   # Manage the raw data metainformation
│ Cd <size> [<repeat>]    # Set the "data" mark to the current address
│ Cd- [<size> [<repeat>]] # Remove the data mark from the current address
=== Cs?
Usage: Cs[?]   # Manipulate string metainformation
│ Cs [<size>]  # Add string (autodetects the encoding)
│ Cs-          # Remove string
=== C-?
Usage: C-   # Remove meta information at current address
=== e cfg.sandbox
ERROR: config: variable 'cfg.sandbox' does not exists.
ERROR: core: Invalid config key 'cfg.sandbox'
=== sandbox on + commande shell
ERROR: config: variable 'cfg.sandbox' does not exists.
ERROR: core: Invalid config key 'cfg.sandbox'
pwned
```

**Conclusion** : noms confirmés — créer `af` (+ `afn` pour nommer), supprimer
`af-`, donnée `Cd <size>`, chaîne `Cs [<size>]`, retirer une méta `C-`.
**`e cfg.sandbox` n'existe pas dans rizin 0.9.1** et `!echo pwned` **s'exécute**
(`pwned`). La garde de B4 doit donc **refuser elle-même** toute commande `!`/shell
et toute commande d'écriture hors liste blanche : le moteur n'offre aucun filet.

---

## R0.6 — Coût d'un create-function par le chemin d'édition actuel

`create-function` n'existe pas encore (c'est B1) : on mesure le **chemin**
(processus Ghidra neuf + réouverture `-process -noanalysis` + script + `ExportModel`),
avec `CreateFn.java` puis `ExportModel.java` (le même enchaînement qu'aujourd'hui
pour une édition).

```sh
# revchall (projet analysé p2)
time analyzeHeadless /data/proj p2 -process -noanalysis -scriptPath /src \
  -postScript CreateFn.java 0x10017c0 -postScript ExportModel.java /data/proj/p2-model.json
```

| Binaire | Durée murale | Détail |
|---|---|---|
| `revchall` (5 216 o, 20 fonctions) | **10 777 ms** | `CreateFn: create=true`, puis `ExportModel: … 20 fonctions` |
| `/bin/ls` (151 336 o, 414 fonctions) | **17 351 ms** | `CreateFn: create=false Unable to create function at 010017c0` (adresse absente de `/bin/ls` — la mesure porte sur le chemin, pas sur la création), puis `ExportModel: … 414 fonctions` |

**Conclusion** : une opération structurelle coûte **10 à 17 s** aujourd'hui, dont
l'essentiel en démarrage du processus Ghidra et ré-export complet. Le bloc perf
(processus Ghidra persistant) devient prioritaire dès B1 : à ~11 s par clic,
P/U/C/D/A n'est pas utilisable en rafale.

---

## Récapitulatif des noms confirmés (pour B1–B8)

| Besoin | Ghidra | rizin | rev.ng |
|---|---|---|---|
| créer une fonction | `DisassembleCommand` puis `CreateFunctionCmd` (échec sinon : `may not be created on defined data`) | `af` (+ `afn <nom>`) | diff `/Functions` `Add: Entry: "0x…:Code_x86_64"` |
| supprimer une fonction | `FunctionManager.removeFunction` | `af-` | diff `/Functions` `Remove` |
| donnée typée | `CreateDataCmd` | `Cd <size>` | — (422) |
| chaîne | `CreateDataCmd` (string) | `Cs [<size>]` | — (422) |
| retirer code/données/méta | `clearListing` | `C-` | — (422) |
| lecture du C | `DecompInterface` + `grabFromProgram` | `pdg` | `POST /api/artifact` `emit-c` |
| garde shell | — | **aucune** (`cfg.sandbox` inexistant, `!` s'exécute) | — |
