# Session Ghidra persistante : spike G0

Résultat du G0 (plan `2026-12-10_134009-ultraviolet-ghidra-only.md`). Ghidra 12.2, Temurin 25.0.5, image `ultraviolet:integ`. Toutes les sorties ci-dessous sont réelles ; les logs bruts sont dans `spike/ghidra/evidence/`.

## Conclusion

**Une session Java (`analyzeHeadless -process -postScript`, stdin/stdout en pipe) est viable. Le plan B PyGhidra n'est pas déclenché.**

| Critère du G0 | Résultat |
|---|---|
| stdin atteint le script | oui, 3 requêtes → 3 réponses |
| latence requête → réponse < 50 ms | 0,2 ms (p50 sur 50 `ping`), max 2,7 ms sur 126 pings répartis sur 10 min |
| processus vivant 10 min | oui : 630 s, toujours vivant à la fin, `quit` propre (code 0) |
| édition durable après `kill -9` | oui, **à condition** de `end(true)` → `save` → `start()` (un `save` simple échoue) |
| mémoire d'une session | 425 Mo RSS (JVM) + 9 Mo (décompileur natif) = 434 Mo, stable sur 10 min |

Le G1 peut démarrer, avec les **six corrections** à `UvServer.java` et au plan listées dans « À corriger dans le G1 ».

## 1. API vérifiée (`javap`, Ghidra 12.2)

`evidence/javap.txt` :

```
$ javap -cp /tmp ghidra.app.script.GhidraScript | grep -E " set\(| start\(| end\("
  public final void set(ghidra.app.script.GhidraState, ghidra.util.task.TaskMonitor, java.io.PrintWriter);
  public final void set(ghidra.app.script.GhidraState);
  public final void set(ghidra.app.script.GhidraState, ghidra.app.script.ScriptControls);

$ javap -p … GhidraScript | grep -iE "transaction|start|end\(|run\(|analyzeAll|isRunningHeadless"
  protected abstract void run() throws java.lang.Exception;
  public void analyzeAll(ghidra.program.model.listing.Program);
  public final boolean isRunningHeadless();

$ javap … ghidra.program.flatapi.FlatProgramAPI | grep -E " start\(| end\(|currentProgram|monitor"
  protected ghidra.program.model.listing.Program currentProgram;
  protected ghidra.util.task.TaskMonitor monitor;
  public final void start();
  public final void end(boolean);
```

- `set(GhidraState, TaskMonitor, PrintWriter)` existe : `edit.set(getState(), monitor, writer)` du plan G1 compile.
- **`start()` et `end(boolean)` ne sont pas dans `GhidraScript`** : ils viennent de la superclasse `FlatProgramAPI` (`public final`). Elles sont donc appelables depuis `UvServer`, mais le `grep` du plan sur `GhidraScript` ne les montre pas.
- `GsonBuilder.serializeNulls()` est disponible dans le classpath des scripts (Gson 2.13.2).

## 2. Protocole testé

Celui du G1 : une requête JSON par ligne sur stdin, une réponse `UVRPC {json}` par ligne sur stdout. Le script de test est `spike/ghidra/EchoServer.java`, le pilote `spike/ghidra/spike-driver.ts` (Bun, lance `analyzeHeadless` avec stdin/stdout en pipe).

Commande (dans le conteneur, projet neuf `/tmp/g0/proj`, **jamais** un `.gpr` du volume) :

```
cd /tmp   # voir « Pièges » : le répertoire courant compte
analyzeHeadless /tmp/g0/proj uv -process ls -noanalysis \
  -scriptPath "/app/ghidra-scripts;/tmp/g0/scripts" -postScript EchoServer.java
```

Opérations du spike : `echo`, `ping`, `functions`, `rename`, `name`, `tx`, `save {mode}`, `decompile`, `rss`, `quit`.

Sortie réelle (`evidence/latency-hold-10min.log`) :

```
ready_ms 9095
req echo {"ok":true,"body":{"echo":"un"},"ms":1.79}
req echo {"ok":true,"body":{"echo":{"deux":[2]}},"ms":0.88}
req ping {"ok":true,"body":{"pong":true},"ms":0.28}
ping_x50 {"min":0.15,"p50":0.22,"max":1.07}
decompile_x20_ms {"p50":27,"max":133}
hold {"seconds":630,"pings":126,"ping_max_ms":2.73,"alive":true}
exit_code 0
```

- Démarrage de la session (`ready`) : **9,1 s**, payé une fois par projet ouvert.
- Décompiler une fonction dans la session : p50 27 ms (le décompileur reste ouvert).
- Programme de test : le `ls` du conteneur (coreutils Rust, 18 934 fonctions), importé avec analyse. C'est un cas plus lourd que le `ls-x64` du corpus.

## 3. Durabilité

Le headless **ouvre lui-même une transaction autour du script**. `tx` le montre :

```
tx_before {"open":true,"description":"EchoServer","changed":false}
```

### A. `currentProgram.save("uv", monitor)` sans précaution : **échoue**

`evidence/durable-plain.log` :

```
rename {"ok":true,"body":{"renamed":"uv_durable_plain"}}
tx_after_rename {"open":true,"description":"EchoServer","changed":true}
save {"ok":false,"body":{"code":"exception","message":"java.io.IOException: Unable to lock due to active transaction"}}
name_in_session "uv_durable_plain"
kill9_pid 22855 ; exit_code 137
name_fresh_process "__snprintf_chk"        ← le renommage est PERDU
```

### B. `end(true)` ; `save` ; `start()` : **durable**

`evidence/durable-endstart.log` :

```
rename {"ok":true,"body":{"renamed":"uv_durable_endstart"}}
save {"ok":true,"body":{"mode":"endstart","saved":true,"save_ms":195}}
tx_after_save {"open":true,"description":"EchoServer","changed":false}
name_before "__register_atfork"
kill9_pid 23371 ; exit_code 137
--- processus frais (uv.lock et uv.lock~ périmés présents) :
name_fresh_process "uv_durable_endstart"   ← relu par un -process frais
```

- La règle du plan (« si la transaction bloque la sauvegarde, appliquer `end(true)` puis `start()` ») est **confirmée et nécessaire**.
- Après `kill -9`, `uv.lock` et `uv.lock~` restent dans le projet, mais un `-process` frais s'ouvre sans erreur : **pas de nettoyage de verrou à prévoir** côté service.
- `save` ≈ 160 à 195 ms sur ce projet.
- Une transaction ouverte par le script (`startTransaction` / `endTransaction`, comme le fait `ApplyEdit`) s'imbrique sans problème dans celle du headless : le `rename` du spike le fait. `ApplyEdit` lui-même n'a pas été exécuté en session (c'est le G1).

## 4. Mémoire

Mesure `/proc/self/status` (`VmRSS`) plus `ps` sur l'arbre de processus (`evidence/latency-hold-10min.log`) :

| Moment | RSS JVM | Décompileur natif | Total | Tas JVM utilisé |
|---|---|---|---|---|
| Session prête, avant requête | 419 636 Ko | n/a | 410 Mo | 185 Mo |
| Après 20 décompilations | 425 156 Ko | 9 048 Ko | 434 204 Ko (424 Mo) | 125 Mo |
| Après 10 min de maintien | 424 880 Ko | 9 048 Ko | 433 928 Ko | 127 Mo |

- Tas JVM maximal par défaut : **2 048 Mo** (`heap_max_mb`).
- **Une session ≈ 0,43 Go au repos et ne dérive pas** sur 10 min, très en dessous de l'estimation « 1 à 2 Go » du plan. La limite du conteneur est 6 Go.
- Non mesuré : le pic d'une décompilation de très grosse fonction ou d'une analyse complète en session. À mesurer au G1.

## 5. Bench de référence (avant G1)

`bun service/scripts/bench-ghidra.ts --url http://127.0.0.1:7778` sur `ls-x64` (ELF x86-64 strippé, 151 344 octets), contre `uv-integ` (image `ultraviolet:integ`), projet neuf supprimé à la fin (`evidence/bench-before-g1.json`) :

```
{"import_ms":31783,"edit_p50_ms":18432,"decompile_ms":124}
```

Détail des 10 renommages (ms) : 17349, 17397, 18742, 18546, 18958, 17249, 18448, 18315, 18416, 18740.

- **Référence G1** : `edit_p50_ms` = **18 432 ms**. C'est le chiffre que la session doit ramener sous 1 500 ms.
- Il confirme l'ordre de grandeur « 10 à 17 s » de `CONTRACT-structure.md`, avec un peu plus (18,4 s) sur la machine de test.
- `decompile_ms` = 124 ms : lecture du C déjà exporté dans le modèle, pas de décompilation.
- `import_ms` a une précision de 250 ms (pas de polling) et inclut l'upload.

## 6. Plan B PyGhidra : évalué, non nécessaire

Relevé dans l'image, sans exécution :
- `/ghidra/Ghidra/Features/PyGhidra` présent (`pypkg`, `ghidra_scripts`, `support`) ;
- `python3` 3.14.4 présent ;
- `import jpype` : `ModuleNotFoundError`. PyGhidra demande `jpype1` et un `pip install` des wheels de `pypkg/dist`, donc du réseau au build de l'image et la compatibilité JPype × Python 3.14, **non vérifiée**.

Le plan B coûterait environ une vague (selon `Risques`) et ajouterait une dépendance Python. Comme les trois conditions bloquantes du G0 sont levées en Java (stdin atteint le script, la sauvegarde en session est possible, la session tient), on ne l'engage pas.

## À corriger dans le G1 (écarts entre le plan et ce qui a été mesuré)

1. **`-scriptPath` sépare les dossiers par `;`, pas par `:`.** Le plan écrit `-scriptPath /app/ghidra-scripts:/tmp`. Avec `:` le script est introuvable (`Script not found`). Le `;` doit être entre guillemets dans un shell.
2. **Le nom du script est résolu d'abord par rapport au répertoire courant.** Lancé depuis un dossier qui contient déjà `EchoServer.java`, Ghidra le cherche là et échoue (`Failed to find source bundle containing script`). Lancer depuis un répertoire neutre, ou donner des scripts dont le nom n'existe pas dans le `cwd` du service.
3. **`new Gson()` omet `"id": null`.** Dans le `UvServer.java` du plan, la ligne `ready` sort sans champ `id` (constaté : `UVRPC {"ok":true,"body":{"ready":true,"pid":10469}}`). `GhidraSession` attend `reply.id === null` : il ne verrait jamais `ready`. Utiliser `new GsonBuilder().serializeNulls().create()`, ou tester `reply.id == null` en TypeScript.
4. **`save()` doit faire `end(true)` ; `currentProgram.save(...)` ; `start()`** (dans un `try/finally` pour rouvrir la transaction même si `save` échoue). Un `save` simple lève `Unable to lock due to active transaction`.
5. **Granularité d'annulation** (recommandation, non mesurée). Tant qu'on ne ferme pas la transaction entre deux éditions, toutes les éditions entre deux `save` sont dans la même transaction externe. Le G1 devrait faire `end(true)`/`start()` autour de **chaque** `apply`, pour que chaque édition soit sa propre étape d'annulation et soit sauvegardée.
6. **Fin de session.** Mesuré : `quit` → réponse `{"bye":true}`, le script rend la main et le processus sort avec le code 0 ; un EOF sur stdin (sonde en pipe) termine aussi la boucle. Non testé : le comportement si le service meurt sans fermer le pipe (EOF reçu, donc la session devrait sortir seule). À couvrir par le test IT du G1.

## Reproduire

```
# corpus (conteneur jetable, hors uv-integ)
bash service/test/fixtures/build-corpus.sh

# spike (dans uv-integ, projet neuf sous /tmp/g0, jamais sur le volume)
docker exec uv-integ analyzeHeadless /tmp/g0/proj uv -import /usr/bin/ls -overwrite
docker cp spike/ghidra/EchoServer.java uv-integ:/tmp/g0/scripts/
docker cp spike/ghidra/spike-driver.ts uv-integ:/tmp/g0/
docker exec uv-integ bun /tmp/g0/spike-driver.ts latency /tmp/g0/proj ls --hold-s 630
docker exec uv-integ bun /tmp/g0/spike-driver.ts durable /tmp/g0/proj ls --mode endstart --addr 001f4040
docker exec uv-integ bun /tmp/g0/spike-driver.ts read /tmp/g0/proj ls --addr 001f4040

# bench (un seul Ghidra à la fois dans uv-integ)
bun service/scripts/bench-ghidra.ts --url http://127.0.0.1:7778
```

---

# G1 : la session en service (résultats)

Contrat : `docs/CONTRACT-ghidra-session.md`. Code : `service/ghidra-scripts/UvServer.java`, `service/src/engines/ghidra-session.ts`, `GhidraEngine` (`openSession` / `closeSession`). Preuves brutes : `docs/evidence-g1/`.

## Bench avant / après (`ls-x64`, `uv-integ`, image construite depuis la branche)

| | `import_ms` | `edit_p50_ms` | `decompile_ms` |
|---|---|---|---|
| Avant G1 (référence G0) | 31 783 | **18 432** | 124 |
| Après G1, session | 30 035 | **508** | 72 |
| Après G1, `UV_GHIDRA_SESSION=0` (repli) | 30 494 | 17 730 | 77 |

```
après  : {"import_ms":30035,"edit_p50_ms":508,"decompile_ms":72}
repli  : {"import_ms":30494,"edit_p50_ms":17730,"decompile_ms":77}
```

- Les 10 éditions de la session : 7 633 (la première absorbe le démarrage de la session, car le bench édite aussitôt après `open`), puis 457, 516, 482, 511, 535, 525, 504, 466, 489 ms.
- **Gain : 18 432 ms → 508 ms (÷ 36)**, cible `< 1 500 ms` tenue. Le repli rejoue l'ancien chemin à l'identique (17,7 s).
- Le bench ne mesure pas `ready` de la session : le démarrage (~9 s) est payé à l'ouverture du projet, en tâche de fond.

## Test d'intégration (Ghidra réel, `uv-integ`)

`UV_GHIDRA_IT=1 bun test test/ghidra-session.it.test.ts` (`evidence-g1/ghidra-session.it.log`) :

```
[it] import ready en 30084 ms
[it] renommages (ms) : 501, 482, 424, 535, 453, 425, 424, 414, 453, 457 ; p50 = 453
(pass) … 10 renommages : p50 < 1 500 ms, présents dans l'index, durables après un crash de la session
 1 pass / 0 fail / 52 expect() calls
```

Le test importe `ls-x64`, renomme 10 fonctions différentes via `POST /api/uv/edits` (chacune est dans `GET /api/uv/index/functions` aussitôt), vérifie qu'il n'y a **qu'une** JVM de session, la tue par `kill -9`, remonte un service neuf sur les mêmes données (noms présents), puis fait un ré-export complet avec un `analyzeHeadless` frais : les 11 noms sont lus **dans le projet `.gpr`**, pas dans le `model.json` patché par le service.

Le test sait échouer : avec la sauvegarde retirée de `UvServer.java`, il échoue sur la dernière assertion (`evidence-g1/ghidra-session.it.mutation-no-save.log`, `Expected: true / Received: false`).

## Décisions et constats

- **Une édition = une transaction = une sauvegarde** (règle 4 du G0) : 160 à 200 ms de sauvegarde incluses dans les ~450 ms mesurés ; l'annulation Ghidra a la granularité d'une édition.
- **`apply` reçoit `intentPath`** (le fichier que le service écrivait déjà) plutôt que l'intention en ligne : le JSON reste exactement celui de l'ancien chemin. `intent` (objet) est aussi accepté ; Gson est alors configuré avec `disableHtmlEscaping()`, car `ApplyEdit` ne décode pas les échappements unicode (`<`, `&`, `=` deviendraient `\u003c`…).
- **`writer` est `null` en headless** : `UvServer` ne l'utilise pas ; le journal d'`ApplyEdit` sort sur stdout (lignes ignorées par le client) et la réponse `UVRPC` suit toujours une ligne complète.
- **Les commentaires Java sont lus pour `\u`** : un commentaire contenant `\u003c` ne compile pas (`illegal unicode escape`).
- **Repli automatique** : si la session est absente, morte ou dépasse son délai, `applyEdit` retombe sur un processus par édition (journal `session ghidra défaillante … repli`), après avoir tué la session et attendu la fin du processus (5 s max) pour libérer le `.gpr`.
- **Fermeture** : inactivité (`UV_GHIDRA_IDLE_MS`, 10 min), changement de projet actif, suppression du projet, arrêt du service, avant `start` et `reexport`. Après un `reexport`, la session est rouverte en tâche de fond si elle existait, pour que l'édition suivante ne paie pas le démarrage.
- **Crash du service** : si le service meurt, l'EOF de stdin termine la boucle de `UvServer` et la JVM sort seule ; si elle est tuée (`kill -9`), les éditions sont déjà sur disque.
- **Tests existants** : un préchargement (`service/bunfig.toml`, `service/test/preload.ts`) met `UV_GHIDRA_SESSION=0` pour toute la suite : les anciens tests à faux `analyzeHeadless` attendent un processus par édition. Les nouveaux tests de session l'activent explicitement.

## Reste (hors G1)

- Mémoire en charge : 434 Mo au repos (G0). Le pic d'une décompilation de très grosse fonction en session n'est pas mesuré.
- L'import (analyse) et `reexport` (`ExportModel`) passent toujours par un processus à part ; ils ferment la session avant (le `.gpr` est verrouillé), et `reexport` la rouvre ensuite.

---

# G2 : décompilation à la demande, export allégé

Contrat : `docs/CONTRACT-decompile.md`. Preuves : `docs/evidence-g2/`. Mesures sur `ls-x64` (389 fonctions), dans `uv-integ` (image construite depuis la branche `feat/g2-decompile-on-demand`), `bun scripts/bench-ghidra.ts --url http://127.0.0.1:7778`.

## Bench avant / après

| | `import_ms` | `edit_p50_ms` | `decompile_ms` | `open_undecompiled_ms` |
|---|---|---|---|---|
| G0 (référence) | 31 783 | 18 432 | 124 | — |
| G1 | 30 035 | 508 | 72 | — |
| **G2, run 1** | 23 954 | 569 | 275 | 1 002 |
| **G2, run 2** | 22 710 | 559 | 285 | 1 103 |
| **G2, run 3** | 22 188 | 576 | 278 | 1 155 |

- `decompile_ms` monte de 72 à ≈ 280 ms : la fonction lue n'est plus dans le modèle, la requête passe par la session (la plus grosse des 20 premières, après les 10 éditions : elle est souvent déjà préchauffée). `open_undecompiled_ms` est le chiffre qui compte : la **plus grosse** fonction du binaire (`FUN_00112ab0`, 7 328 octets, 1 191 lignes de C), demandée dès que la session est prête (3/389 déjà préchauffées, décompilateur encore froid).
- Rapport au G1 : import −27 % (30,0 → 22,2–24,0 s), pas le facteur 2 visé.

## Où va le temps de l'import (mesuré, horodaté)

Import de `ls-x64` avec `skipDecompile`, un seul processus : 23,5 s.

| Phase | Durée | Fin |
|---|---|---|
| Démarrage de la JVM Ghidra | 4,5 s | 4,5 s |
| Chargement du binaire, langage x86:LE:64 | 3,2 s | 7,7 s |
| Analyse (`Total Time 13 secs`) | 14,3 s | 22,0 s |
| `ExportModel` allégé | 1,1 s | 23,1 s |
| Sauvegarde du projet | < 0,5 s | 23,5 s |

L'export complet du G1 coûtait ≈ 9 s de plus (décompilation des 389 fonctions : 9,0 s mesurées en session). **Ce que le G2 retire, c'est cette décompilation ; le reste (JVM + chargement + analyse, 22 s) est incompressible sans toucher l'analyse.** Essais sans effet : `-XX:+UseParallelGC` (20,8 s contre 21,9 s), `-XX:TieredStopAtLevel=1` (21,7 s contre 21,8 s).

Pistes pour aller sous 15 s, **non faites** (changent le résultat ou l'architecture, à décider) :

1. Désactiver « Decompiler Switch Analysis - One Time » (≈ 3,0 s) : plus de tables de saut résolues dans le décompilateur.
2. Faire l'import dans une JVM déjà chaude (une session qui importe) : −7,7 s de démarrage et de chargement, mais une session avant le premier projet, donc une refonte du cycle de vie du G1.
3. Réduire l'analyse (Stack, Variadic Function Signature Override, x86 Constant Reference : 1 à 2 s chacun) : perd des locales et des références.

## Ouverture d'une fonction pas encore décompilée

Mesurée en session (décompilation de chacune des 389 fonctions, par taille croissante, un même décompilateur) : somme 9 041 ms ; 4 fonctions > 500 ms ; une seule > 1 s.

| Fonction | Octets | Lignes de C | Ouverture |
|---|---|---|---|
| `main` | 4 920 | 878 | 2 163 ms (2 403 ms dans l'IT) |
| `FUN_00112ab0` | 7 328 | 1 191 | 658 ms échauffé ; 1 002 à 1 155 ms décompilateur froid (bench) |
| `FUN_00108fd0` | 3 653 | 638 | 670 ms |
| `FUN_00114cb0` | 5 443 | 1 092 | 556 ms |
| les 384 autres | ≤ 2 410 | | < 340 ms |

**Cible < 1 s : tenue pour 388 fonctions sur 389 à décompilateur chaud ; pas tenue pour `main`** (2,2 s, la plus longue du binaire), ni pour la plus grosse fonction quand le décompilateur est encore froid (≈ 1,0–1,15 s). C'est le coût du décompilateur sur ces fonctions, pas de la session. Avec le préchauffage (tout le binaire en ≈ 9 s après le démarrage de la session), l'utilisateur ne l'attend normalement qu'une fois, au tout début.

L'ancien chemin d'ouverture (modèle complet) était instantané après 30 s d'import ; le nouveau coûte < 1 s à l'ouverture pour 22 s d'import.

## Même C que l'ancien export

`ghidra-decompile.it.test.ts` compare le C de **chacune des 389 fonctions** (via la route HTTP) à `service/test/fixtures/ghidra-decompile/ls-x64-full-export.json`, produit par l'`ExportModel.java` du G1 (export complet) :

- **388 fonctions identiques au texte près.**
- `main` : l'export complet **à l'import** et l'export complet **d'un projet rouvert** donnent deux textes différents (noms des variables de pile `uStack_98`/`local_98`, mise en forme d'un appel). Le C à la demande est celui d'un projet rouvert, le même que rend aujourd'hui tout ré-export ou toute édition par l'ancien chemin. La fixture garde les deux textes (`reopenExport`) ; le test compare `main` au second. Ce n'est pas une régression du G2 : l'ancien code a la même double sortie.

## Tests

- Service : `ghidra-decompile-on-demand.test.ts` (33 : déclenchement, cache disque et relecture par un moteur neuf, invalidation, résultat périmé jeté et redemandé, repli sans session, préchauffage : ordre, une requête à la fois, priorité utilisateur, arrêt) ; `ghidra-session-service.test.ts` (+6 : `index/status.decompiled`, `code/decompile`, `search.partial`, préchauffage, édition d'une variable) ; faux `analyzeHeadless` adaptés à l'argument supplémentaire. Total : 866 pass / 5 skip / 0 fail (824 / 2 / 0 au G1 ; les 5 skip sont les deux IT).
- Mutations qui font échouer les tests (puis restaurées) : `code/decompile` sans demande de C ; `search` sans `partial` ; pas d'invalidation à l'édition ; préchauffage sans priorité utilisateur ; préchauffage sans tri par taille ; cache disque non relu.
- IT réel : `/home/debian/olympe/_artifacts/g2/logs/ghidra-decompile.it.log` (les `*.log` sont ignorés par git) : 2 pass / 0 fail / 1 197 `expect`. Cinq plus grosses fonctions (hors `main`), après échauffement du décompilateur : 953, 728, 926, 207, 335 ms ; `main` 2 403 ms. Marge faible sur la plus grosse (953 ms pour 1 000) : le seuil du test reste celui du contrat.
- IT de la session du G1 relancé sur le modèle allégé : `p50 = 351` ms, 1 pass.
- Web : 78 fichiers / 773 tests (77 / 768 au G1), `check:tokens OK`.

## Interface

Une seule ligne « Decompiling 349/389 » dans la pastille d'état existante de la barre du haut (celle de « Starting engine… ») ; interrogation toutes les 2 s tant que `done < total`, arrêt à `done === total`. Rien d'animé. Captures réelles (clair et sombre) : `/home/debian/olympe/_artifacts/g2/decompiling-{light,dark}.png`.
