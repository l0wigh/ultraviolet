# Contrat — bloc Rizin 1 (socle du moteur séparé)

Rédigé par dev-backend pour le bloc `ultraviolet-rizin-1`, sur décision de Thomas :
**chaque projet choisit son moteur à l'import** (`revng` ou `rizin`), sans
superposition, les deux moteurs vivant dans la même image.

Ce bloc est le **socle**. Il ne livre qu'une route de lecture par moteur Rizin ;
les autres répondent `501 not-implemented-for-engine`.

## 1. Champ `engine`

| Endroit | Détail |
|---|---|
| `POST /api/uv/projects` | formulaire multipart, champ **`engine`** facultatif : `revng` (défaut) ou `rizin`. Toute autre valeur → `400 invalid-engine`. |
| stockage | `engine` est écrit **avec le projet** (`projects.json`) et ne change plus ensuite. |
| `GET /api/uv/projects` | chaque projet renvoie `engine`. Les projets antérieurs, sans le champ, sont lus comme `revng`. |

## 2. Abstraction `Engine`

`service/src/engines/engine.ts` définit ce que le service attend d'un moteur :

```ts
export interface Engine {
  readonly name: "revng" | "rizin";
  /** Démarre (ou rejoint) le moteur de ce projet. */
  start(projectId: string, binaryPath: string): Promise<void>;
  /** Arrêt propre : fin du processus, libération du projet. */
  stop(projectId: string): Promise<void>;
  /** Santé du processus pour ce projet. */
  health(projectId: string): Promise<boolean>;
  /** Fonctions du binaire, **adresses déjà dans l'espace rev.ng**. */
  functions(projectId: string): Promise<EngineFunction[]>;
}
export type EngineFunction = { id: string; address: string; name: string; size: number };
```

`RevngEngine` enveloppe l'implémentation existante **sans changer son
comportement** : c'est un adaptateur, pas une réécriture.

## 3. Adaptateur d'adresses — un seul endroit

`service/src/engines/address-map.ts`. Rizin travaille avec les adresses du
**fichier** (`0x4d10`), rev.ng avec des adresses **rebasées** (`0x404d10`).
Règle unique :

```
revng = rizin + delta        rizin = revng - delta
```

`delta` est mesuré sur le binaire (section adossée à un segment, comme au bloc
Hex), **pas** supposé valoir `0x400000` :

- PIE à `.text` en `0x4ce0` chargée en `0x400000` → `delta = 0x400000 - 0x4ce0 + (offset fichier de .text)` ;
- binaire non-PIE (`.text` déjà à son adresse de chargement) → `delta = 0` ;
- PE : `delta` mesuré sur la première section adossée.

Toute conversion passe par `AddressMap` ; aucun `+ 0x400000` en dur.

## 4. Routes

| Route | Comportement |
|---|---|
| `GET /api/uv/index/functions` | disponible pour les **deux** moteurs, **même format** : `{ epoch, functions: [{ id, address, name, size }] }`, `id` = `/function/<adresse rev.ng>:Code_x86_64`, adresses **rebasées**. |
| toute autre route existante | pour un projet `rizin` : **`501 not-implemented-for-engine`**, message « Not implemented for the rizin engine in this block. » |

Les projets `revng` gardent exactement le comportement actuel, y compris les
codes d'erreur.

## 5. `RizinEngine`

- un processus **`rizin -q0` persistant par projet**, piloté depuis Bun par
  `stdin`/`stdout` (pas de dépendance externe, pas de rzpipe Python) ;
- commandes sérialisées dans une file (une seule en vol), comme la file moteur
  existante ;
- redémarrage automatique si le processus meurt (une tentative, puis erreur
  `engine-down`) ;
- `health` = interrogation `?V` sur le processus ;
- `stop` à la fermeture du projet, puis `SIGKILL` si le processus ne sort pas.

## 6. Image

Image unique `ultraviolet:backend-rizin`. Rizin et rz-ghidra proviennent de
l'image officielle `rizin/rizin`, épinglée par **digest**, copiés dans l'image
finale (binaire, `/usr/lib/rizin`, bibliothèques `librz*`). La compatibilité
rz-ghidra ↔ Rizin est celle de l'image amont (tag `rz-<version>`).

## 7. Codes d'erreur ajoutés

| Code | HTTP | Sens |
|---|---|---|
| `invalid-engine` | 400 | `engine` n'est ni `revng` ni `rizin`. |
| `not-implemented-for-engine` | 501 | route non couverte pour ce moteur dans ce bloc. |
| `engine-down` | 503 | (existant) processus Rizin absent et non relancé. |

## 8. Hors périmètre de ce bloc

Décompilation Ghidra (`pdgj`), désassemblage Rizin, xrefs, chaînes, édition,
index complet, sélection de moteur dans l'interface. Le C Ghidra et le reste
viennent aux blocs suivants (`docs/RIZIN-STUDY.md` §7).
