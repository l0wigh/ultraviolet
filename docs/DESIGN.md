> **Note d'implémentation (design v2, lots A à C).** Ce document est la source de design fournie, reprise telle quelle sauf trois points tranchés à l'implémentation :
> - le mode de commande bi-mode `uv>` / `rz>` (§ 4.D, § 5.3 et § 5.4) est **écarté** : la barre de commande reste mono-mode (`uv>`), avec puces `g`, `x`, `help` et résultat inline en `aria-live="polite"` ;
> - la **barre de patch** est conservée **en plus** du menu contextuel (clic droit), qui garde les mêmes actions et les mêmes règles ;
> - le « bandeau moteur » est implémenté comme `PatchBanner` (rev.ng ambre avec *Fork & regen*, Ghidra en rappel neutre, Rizin sans bandeau) et remplace l'ancienne alerte générique.

# Ultraviolet - Design System & Modernisation UI

Ce document formalise les choix visuels, ergonomiques et techniques mis en place sur le site vitrine ([index.html](./index.html)), en particulier sur le **Deck interactif** qui sert de maquette cible pour moderniser l'interface réelle d'Ultraviolet (`web/`).

Il remplace l'ancien fichier `docs/DESIGN.md` du dépôt (issu d'une référence générique *Wope* orientée SaaS) par une direction adaptée à un outil de rétro-ingénierie local.

---

## 1. Principes directeurs (Anti-Slop)

1. **Chaque effet doit signaler un état ou une hiérarchie.** Pas de pastilles `LIVE`, pas de points pulsants sur du contenu statique, pas de sur-titres mono décoratifs (`01 // MODULE`) au-dessus des titres.
2. **Atmosphère "Observatory Table" maîtrisée.** Le fond *Night Violet* (`#0a0118`) et le halo violet restent cantonnés à l'accueil et au cadre du workspace. Les sections documentaires utilisent des filets fins (`1px`) et des espacements plutôt qu'une grille de cartes encadrées.
3. **Zéro fuite de contexte interne.** L'interface parle d'adresses, de fonctions, de sauts et de patchs, jamais des noms de composants React (`WarezLogo`, `EmuGutter`) ou du fonctionnement interne du DOM.
4. **Identité "Scene soul" sans nuire à la lisibilité.** Le logo warez en SVG (`10x18` par cellule) et le bloc `.nfo` portent l'ADN démo/cracktro avec un alignement exact, pendant que le cœur de l'outil reste dense, tabulaire et lisible.

---

## 2. Tokens & Contraste

### Surfaces et texte (Dark par défaut / Light teinté lilas)

| Token | Dark | Light (`data-theme="light"`) | Rôle |
| :--- | :--- | :--- | :--- |
| `--color-night-violet` | `#0a0118` | `#f8f4ff` | Fond principal (jamais de gris neutre en thème clair) |
| `--color-void-plum` | `#0c0616` | `#efe7fc` | Fond des panneaux de code, terminal, palette `Ctrl+P` |
| `--color-overlay-veil` | `#16092a` | `#e6ddf7` | Surcouches et menus flottants |
| `--color-soft-quartz` | `#ffffff` | `#1a1030` | Titres, mnémoniques ASM, texte actif |
| `--color-muted-steel` | `#d2d0dd` | `#241738` | Corps principal et code courant |
| `--color-ash-lilac` | `#a5a0ba` | `#4a3a63` | Descriptions, liens de navigation, sauts inconditionnels |
| `--color-dim-fog` | `#948ea3` | `#5a4a75` | Numéros de ligne, adresses, commentaires `; ...` |

### Couleurs sémantiques (strictement cloisonnées)

| Token | Dark | Light | Règle d'usage |
| :--- | :--- | :--- | :--- |
| `--color-ultraviolet-core` | `#713dff` | `#713dff` | Fond des boutons primaires et onglets actifs uniquement. **Interdit en couleur de texte** (contraste insuffisant). |
| `--color-horizon-glow` | `#8562ff` | `#5a34d8` | Bordures actives, focus, dégradé bas du logo warez. |
| `--color-lilac-beam` | `#b7a4fb` | `#4b2a9e` | Texte accent lisible (AA+), mots-clés C, registres, flèches conditionnelles (`cjump`). |
| `--color-flare` | `#ff4fd8` | `#a6147a` | **Réservé** à la flèche de saut sélectionnée et à la bordure de ligne synchronisée C/ASM. Assombri à `#a6147a` en thème clair pour garder > 4.5:1 sur `#efe7fc`. |
| `--color-patch-amber` | `#ffb25c` | `#8a4b00` | Mnémoniques et octets patchés (`Shift+J`, `Shift+N`), registres modifiés. |
| `--color-warning` | `#ffbe6b` | `#9e5600` | Flèches de boucle arrière (`loop`), distinctes de l'ambre des patchs. |
| `--color-graph-taken` | `#5ce6b8` | `#0d7a58` | Arête CFG prise, badge `taken`, pointeur d'exécution `▶`. |
| `--color-graph-fallthrough` | `#ff7a8a` | `#b5243c` | Arête CFG non prise (`fall`), point d'arrêt `●`, commandes refusées. |

---

## 3. Typographie & Densité

- **Titres (`--font-sora`)** : `Sora` (600/700), serré (`-0.02em` à `-0.03em`). Remplace `Rebond Grotesque` du vieux `DESIGN.md`.
- **Interface & corps (`--font-inter`)** : `Inter`, `14px` à `16px` sur l'accueil, `11px` à `12px` dans les barres du Deck.
- **Code & adresses (`--font-mono`)** : `JetBrains Mono`, hauteur de ligne verrouillée à `--row-h: 22px` sur les vues C, ASM, Hex et Debug afin que les coordonnées SVG de la gouttière de sauts tombent juste au pixel près.

---

## 4. Anatomie de l'interface exemple (le Deck `#workspace`)

Le Deck a été pensé comme une maquette fonctionnelle de `Workspace.tsx`, organisée en quatre zones fixes pour éviter les empilements de barres et les sauts de mise en page.

### A. Barre d'outils unique (`.deck-toolbar`)
- **À gauche** : sélecteur segmenté d'architecture/moteur (`rev.ng`, `Rizin + rz-ghidra`, `Ghidra`).
- **À droite** : accès directs par raccourci affiché (`Palette Ctrl+P`, `Shift+E · Explain`) + sélecteur de vue (`Split C / ASM`, `Hex & Patch`, `Debug / Emu`).
- **Pourquoi** : regroupe le contexte moteur, les aides de lecture et le changement de mode sur une seule ligne de `48px` environ, sans menu secondaire inutile.

### B. Barre latérale des symboles (`.deck-sidebar`, `260px`)
- Liste plate (`nom` à gauche, `0xAdresse` en `--color-dim-fog` à droite), état courant marqué par `aria-current="true"` et un liseré violet discret.
- Sous `900px`, la liste bascule en bandeau horizontal enveloppant et les panneaux C/ASM passent en onglets (`Decompiled C` / `ASM / CFG`) pour éviter tout défilement horizontal forcé.

### C. Panneau Split C / ASM & Gouttières stables
1. **Synchronisation bidirectionnelle** : cliquer une ligne C ou ASM éclaire la correspondance avec un fond `rgb(113 61 255 / 0.22)` et une barre gauche `2px` en `--color-flare` (`#ff4fd8`).
2. **Gouttière de sauts SVG (`.jump-gutter`)** : couloirs orthogonaux (`LANE = 10`, `PAD = 6`, `ROW_H = 22`) à gauche des adresses.
   - `cjump` : `--color-lilac-beam` (`1.5px`)
   - `jmp` : `--color-ash-lilac` (`1.5px`)
   - `loop` : `--color-warning` (`1.5px`)
   - Saut lié à la ligne sélectionnée : `--color-flare` (`2.5px`) + infobulle de cible au survol (`TargetPreview`) + suivi au clic et retour sur `Esc`.
3. **Bascule `Linear / CFG` dans l'en-tête ASM** : reste locale au panneau ASM sans quitter le split avec le C. Le graphe regroupe les blocs `loc_<addr>` avec pastilles d'arêtes colorées (`taken`, `fall`, `loop`).
4. **Explications `Shift+E` inline** : désactivées par défaut pour garder la colonne ASM compacte ; lorsqu'elles sont actives, elles s'ajoutent après le commentaire (`; ref · explication`) en `--color-token-type` sans créer de colonne supplémentaire.
5. **Gouttière Debug fixe (`3.5ch`)** : réserve l'espace pour le point d'arrêt (`●` / `○`) et le pointeur `▶` pour que le texte ASM ne décale jamais d'un pixel pendant le pas-à-pas (`F8` / `Shift+F7`).
6. **Bandeau moteur contextuel (`.engine-notice`)** : affiché en haut du panneau C uniquement après un patch, avec le comportement exact du moteur :
   - **Rizin** : rafraîchissement direct du C sans bannière bloquante.
   - **rev.ng** : bandeau ambre discret proposant l'action `Fork & regen`.
   - **Ghidra** : rappel que le C suit les patchs de données tandis que le patch d'instruction reste visible en ASM et Hex.

### D. Pied du Deck : barre de patch + barre de commande bi-mode
- **`.patch-bar`** : affiche la branche ciblée (`0x40119a jnz`) et les trois actions clavier (`Shift+J`, `Shift+N`, `Shift+R`) à portée immédiate.
- **`.command-strip`** : ~~bascule explicite `uv>` / `rz>`~~ *(écarté, voir la note en tête)* ; puces de commandes fréquentes à droite, et retour d'état inline (vert/sarcelle si exécuté, rouge `--color-danger` si rejeté par la liste blanche Rizin comme `!ls` ou `|`).

---

## 5. Pistes concrètes pour moderniser l'outil réel (`web/`)

En comparant ce Deck au code actuel dans `web/src/`, voici les chantiers à prioriser :

1. **Unifier l'en-tête de `Workspace.tsx`** : condenser les contrôles dispersés dans une barre unique segmentée (onglets de vue + `Shift+E` + `Ctrl+P`) sur le modèle de `.deck-toolbar`, et réserver le badge moteur aux seuls états non nominaux (arrêté, démarrage, mode démo).
2. **Ancrer le bandeau contextuel `.engine-notice` dans le panneau C** : remplacer les alertes génériques par ce bandeau ambre inline qui reflète la mécanique réelle de chaque moteur (fork `rev.ng`, live `Rizin`, data-only `Ghidra`).
3. **Docker la barre de patch et la `CommandBar` en pied de workspace** : réunir les raccourcis de patch sur l'instruction sélectionnée dans deux rails bas compacts (le menu contextuel est conservé).
4. **Alimenter la `CommandBar` avec le statut inline** : afficher le résultat court (ou le blocage liste blanche) directement sur la droite de la barre de commande, annoncé via `aria-live="polite"`.
5. **Mettre à jour les contrastes thème clair et la navigation clavier dans `web/src/index.css`** :
   - Passer `--color-flare` en thème clair de `#c2188f` à `#a6147a` pour obtenir une vraie marge WCAG AA sur `#efe7fc`.
   - Gérer tous les groupes d'onglets (`C / Disassembly / Hex`, `Linear / CFG`) avec `roving tabindex` (`ArrowLeft`, `ArrowRight`, `Home`, `End`) et des styles pilotés par attributs ARIA (`[aria-selected="true"]`, `[hidden]`).
   - Ajouter le fallback `@media (forced-colors: active)` sur le `WarezLogo` SVG.
6. **Appliquer la grille ouverte sur `Home.tsx`** : remplacer d'éventuelles cartes empilées avec badges décoratifs par des colonnes simples à filet supérieur (`border-top`) et typographie nette.