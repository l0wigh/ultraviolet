# Ultraviolet — bloc Édition : contrat entre le service et l'interface

Rédigé par le superviseur le 2026-11-25, sur décision de Thomas :
1. on suit l'ordre proposé : **renommer** et **commenter** d'abord ; l'édition de types viendra plus tard (hors bloc) ;
2. **annuler / rétablir (undo / redo) dès maintenant**, avec un bouton dédié dans l'interface.

Ce document fait foi pour les deux agents. Tout changement passe par le superviseur.
Le contrat du bloc 1 (`docs/CONTRACT-bloc1.md`) reste valable ; ceci s'y ajoute.

## Principe
- L'interface ne construit **jamais** de diff de modèle. Elle envoie une intention
  (« renommer cette cible en X », « commenter cette cible »). Le **service** traduit l'intention
  en édition du modèle du moteur, l'applique et tient l'historique.
- La cible est la valeur brute de l'attribut PTML `data-action-context-location`
  (ex. `/function/0x404870:ram` ghidra, `/function/0x404870:Code_x86_64` rizin). L'action demandée doit figurer dans
  `data-allowed-actions` de cette même cible (`rename`, `comment` ; `editType` et `codeSwitch`
  restent inactifs dans ce bloc).
- L'historique est **côté service**, par projet, persistant (`/data/projects/<id>/edits.json`) :
  il survit au rechargement de la page et au redémarrage du conteneur.

## Routes (projet actif uniquement ; sinon `409 no-active-project`)
Erreurs : même forme que le bloc 1, `{"error":{"code","message"}}`, message en anglais.

| Méthode | Route | Corps | Réponse |
|---|---|---|---|
| GET | `/api/uv/edits` | — | `EditState` |
| POST | `/api/uv/edits` | `{"action":"rename","target":"<location>","value":"<nouveau nom>"}` ou `{"action":"comment","target":"<location>","value":"<texte, vide = supprimer>"}` | `200 EditState` |
| POST | `/api/uv/edits/undo` | — | `200 EditState` ; `409 nothing-to-undo` |
| POST | `/api/uv/edits/redo` | — | `200 EditState` ; `409 nothing-to-redo` |

```ts
type Edit = {
  id: string;
  action: "rename" | "comment";
  target: string;        // location PTML
  label: string;         // libellé humain anglais, ex. "Rename strlen_2 → my_strlen"
  before: string | null; // ancienne valeur (null = absente)
  after: string | null;  // nouvelle valeur
  at: string;            // ISO 8601
};

type EditState = {
  epoch: number;         // epoch du moteur APRÈS l'opération
  undo: Edit[];          // appliquées, la plus récente en dernier
  redo: Edit[];          // annulées et rétablissables, la prochaine en dernier
  canUndo: boolean;
  canRedo: boolean;
};
```

## Règles
- Une nouvelle modification **vide la pile redo**.
- Undo = appliquer le diff inverse ; redo = ré-appliquer le diff d'origine.
  Avant d'appliquer, le service vérifie que la valeur courante du modèle est bien celle attendue
  (`after` pour un undo, `before` pour un redo) ; sinon `409 history-conflict` et l'historique
  n'est pas modifié.
- Une modification qui ne change rien (même valeur) → `200` sans nouvelle entrée.
- Toutes les opérations passent par la file sérialisée du moteur (une seule requête en vol).
- Validation :
  - `rename` : identifiant C `^[A-Za-z_][A-Za-z0-9_]*$`, 1 à 128 caractères, pas un mot-clé C
    → sinon `400 invalid-name` ;
  - `comment` : 0 à 2 000 caractères, multi-ligne autorisé → sinon `400 invalid-comment` ;
  - action absente des `data-allowed-actions` réelles de la cible, ou cible que le service ne
    sait pas traduire → `422 unsupported-target` (le message dit ce qui n'est pas géré) ;
  - nom déjà pris : appliquer **le comportement réel du moteur** (le service l'établit par essai)
    et, s'il refuse, `409 name-conflict`.
- Après toute opération réussie, l'epoch change : l'interface vide son cache d'artefacts et de
  liste de fonctions (les noms ont pu changer) et recharge ce qui est affiché.

## Interface
- **Renommer** : sur une cible qui autorise `rename` — menu contextuel (clic droit) et raccourci
  **N** sur la cible survolée/sélectionnée → petit champ en ligne prérempli, Entrée valide,
  Échap annule ; erreur affichée sous le champ.
- **Commenter** : action **Comment** du même menu et raccourci **;** → zone de texte multi-ligne
  (Ctrl+Entrée valide) ; texte vide = suppression.
- **Undo / Redo** : deux boutons dédiés dans la barre de l'espace de travail, désactivés selon
  `canUndo` / `canRedo`, info-bulle avec le `label` de l'entrée concernée
  (« Undo: Rename strlen_2 → my_strlen ») ; raccourcis **Ctrl+Z** / **Ctrl+Shift+Z** (et Cmd sur Mac),
  **inactifs quand le focus est dans un champ de saisie**.
- La liste des fonctions reflète les renommages immédiatement après l'opération.
- Les actions `editType` et `codeSwitch` restent visibles mais inactives.
- Texte de l'UI en anglais ; commentaires de code et commits en français.
