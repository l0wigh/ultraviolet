# Contrat : session Ghidra persistante (`UvServer.java`)

G1 du plan Ghidra. Mesures et preuves du spike : `docs/GHIDRA-SESSION.md`.

Une **session** est un `analyzeHeadless -process` gardé vivant, qui exécute `service/ghidra-scripts/UvServer.java` et répond à des requêtes JSON, une par ligne. Le service la pilote avec `service/src/engines/ghidra-session.ts` (`GhidraSession`) ; `GhidraEngine.applyEdit` passe par elle.

## Lancement

```
cwd = <projet>/ghidra/          # aucun .java dedans (Ghidra cherche d'abord le script dans le cwd)
analyzeHeadless <projet>/ghidra/ghidra-gpr uv -process <binaire> -noanalysis \
  -scriptPath "<UV_GHIDRA_SCRIPTS>" -postScript UvServer.java
stdin  = pipe (requêtes)        stdout = pipe (réponses + log Ghidra)        stderr = ignoré
```

- `-scriptPath` sépare les dossiers par **`;`** (pas `:`).
- Le démarrage prend ~9 s (JVM + ouverture du `.gpr`) ; il se fait à l'**ouverture du projet**, pas à la première édition.
- La session **verrouille le `.gpr`** : aucun autre `analyzeHeadless` ne doit toucher ce projet tant qu'elle vit (voir Cycle de vie).

## Protocole

- **Requête** : une ligne JSON sur stdin, `{"id":"<str>","op":"<op>", …}`. `id` est choisi par le client, unique.
- **Réponse** : une ligne sur stdout, préfixée par `UVRPC ` : `UVRPC {"id":"<str>","ok":true|false,"body":{…}}`.
- **Log** : toute autre ligne de stdout est du log Ghidra ou du journal d'`ApplyEdit`. Elle est ignorée.
- **Prêt** : au démarrage la session émet une fois `UVRPC {"id":null,"ok":true,"body":{"ready":true,"pid":<n>}}`. Le champ `"id":null` est obligatoire (Gson : `serializeNulls()`). Aucune requête n'est lue avant.
- Les requêtes sont traitées **dans l'ordre**, une à la fois ; les réponses suivent le même ordre.
- **Erreur** : `ok:false`, `body:{"code":"<code>","message":"<texte>"}`.

### Opérations

| `op` | Requête | Réponse `body` |
|---|---|---|
| `ping` | — | `{"pong":true}` |
| `apply` | `{"intentPath":"<fichier>"}` **ou** `{"intent":{…}}`, et `"outDir":"<dossier>"` | `{"log":"ApplyEdit: …\n…"}` |
| `save` | — | `{"saved":true}` |
| `quit` | — | `{"bye":true}`, puis le processus se termine (code 0) |

- `apply` : applique l'intention d'édition (`docs/CONTRACT-edit.md`) comme le fait `ApplyEdit.java` en ligne de commande. `intentPath` est le chemin que le service écrit déjà (`edit-intent.json`) ; c'est la forme utilisée par le moteur, parce qu'elle garde exactement le JSON de l'ancien chemin. `intent` (objet) est accepté pour les tests et les outils. `log` contient les mêmes lignes `ApplyEdit: …` que l'ancien log de processus : le service en déduit le succès (`RETYPE OK`, `RENAME`, `SIGNATURE OK`, …) et l'erreur (`ApplyEdit: ERROR …`). Un échec **métier** (nom invalide, action inconnue…) est une réponse `ok:true` dont le `log` contient `ApplyEdit: ERROR` : le contrat d'erreur HTTP ne change pas. Les fichiers de sortie (`<adresse>.c`, `<adresse>.json`) sont écrits dans `outDir`.
- `save` : sauvegarde le programme (`currentProgram.save`). Sans effet si rien n'a changé.

### Codes d'erreur (`ok:false`)

| `code` | Cas |
|---|---|
| `unknown-op` | `op` inconnu (`message` = l'op reçue) |
| `bad-request` | JSON invalide, champ manquant (`apply` sans `intentPath` ni `intent`) |
| `exception` | exception Java pendant l'opération (l'édition à moitié faite est annulée) |

Côté client (`GhidraSession`), un `ok:false` rejette avec `Error("<code>: <message>")`. S'y ajoutent deux erreurs **locales** : `timeout: <op>` (le client tue alors le processus) et `session exited` (le processus est mort pendant ou avant la requête).

## Transactions et durabilité

Le headless ouvre une transaction autour du script ; `currentProgram.save` échoue tant qu'elle est ouverte (`Unable to lock due to active transaction`). Chaque `apply` suit donc cette séquence (`start()` / `end(boolean)` viennent de `FlatProgramAPI`) :

```
end(true)                       # ferme la transaction du headless
start()                         # transaction de l'édition : 1 édition = 1 étape d'annulation
  ApplyEdit.applyIntent(…)
end(committed)                  # exception : end(false), l'édition partielle est annulée
save("uv")                      # seulement si le programme a changé
start()                         # (finally) rouvre la transaction du script : jamais de session sans transaction
```

Une édition acquittée est donc **déjà sur disque** : un `kill -9` ne la perd pas (prouvé au G0). Les verrous `uv.lock` laissés par un `kill -9` n'empêchent pas la réouverture.

## Cycle de vie (`GhidraEngine`)

- **Une seule session vivante** : celle du projet actif (~434 Mo).
- **Ouverture du projet** (`POST /projects/:id/open`) : la session démarre en tâche de fond, sans bloquer la route. Une édition qui arrive avant `ready` attend `ready`.
- **Fermeture** (`quit`, puis `kill` si le processus ne sort pas) :
  - après `UV_GHIDRA_IDLE_MS` d'inactivité (10 min par défaut) ;
  - au changement de projet actif et à la suppression du projet ;
  - avant tout `reexport` ou `start` (analyse) du même projet : le `.gpr` est verrouillé par la session ;
  - à l'arrêt du service.
- Session morte (processus tué, crash, timeout) : elle est retirée ; la requête suivante en relance une.
- **Repli** : `UV_GHIDRA_SESSION=0` désactive la session ; `applyEdit` lance alors un `analyzeHeadless -process … -postScript ApplyEdit.java` par édition, comme avant le G1.
- `UV_GHIDRA_SESSION_TIMEOUT_MS` (défaut 120 000) : délai par requête.
