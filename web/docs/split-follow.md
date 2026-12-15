# Split view : la ligne C suivie (bloc `ultraviolet-split-follow-4`)

## Mécanisme retenu : `Range` + API CSS Custom Highlight

1. **Localisation** (`web/src/lib/c-line.ts`) : `rangeForLine(container, ligne)`
   parcourt les nœuds de texte du `.ptml` en comptant les retours à la ligne,
   puis construit un `Range` (`setStart`/`setEnd`) couvrant exactement le texte
   de la ligne. Rien n'est inséré : la plage désigne des nœuds existants, donc
   les jetons `display: contents` et les `\n` dans les nœuds de texte ne gênent
   plus, et le clic sur une expression reste intact — ce que la version
   `4380545`, qui entourait les segments de `span`, cassait.
2. **Suivi** (`followRectIntoView` dans `web/src/lib/follow.ts`) : rectangle du
   `Range` comparé à celui du conteneur, puis ajustement de `scrollTop` **du
   conteneur seulement**, en centrant la ligne quand elle n'est pas entièrement
   visible.
3. **Surlignage** (`web/src/lib/highlight.ts` + règle `::highlight()` dans
   `web/src/index.css`) : `CSS.highlights.set("ultraviolet-sync-line",
   new Highlight(range))`, teinte `color-mix(in oklab, var(--color-ultraviolet-core)
   30%, transparent)`, la même que le surlignage de l'espace de travail. **Choix justifié** :
   l'API ne modifie ni le DOM ni les styles du PTML, et le surlignage reste ancré
   sur le texte — il suit donc le défilement et le redimensionnement sans
   recalcul. Un calque `div` absolu aurait exigé de repositionner une boîte à
   chaque `scroll`/`resize` et aurait changé `innerHTML` du conteneur. Si l'API
   manque, `setSyncHighlight` rend `false` : le suivi continue, seul le
   surlignage est absent.
4. **Marqueurs retirés** : plus aucun `data-sync-line` / `data-sync-line-line`.
   L'effet de `Workspace.tsx` qui cherchait ce marqueur est supprimé : c'est
   `PtmlView` qui suit, sur son propre conteneur.
5. **Espace de travail inchangé** (`CodeWorkspace`, `followIntoView`) ; le sens inverse
   (ligne C → instruction) passe toujours par `followIntoView` sur `[data-row]`.

## Tests (`bun run test` : 232 pass, 6 skip, 32 fichiers)

`web/src/lib/c-line.test.ts`, sur la **fixture réelle** `ls` `0x404d10`
(1 327 lignes, PTML de l'ancien moteur), avec rectangles simulés :

- le texte du `Range` est exactement celui de la ligne attendue — ligne 40 :
  `*((generic64_t *) &segment_3.bss + 154UL) = 0x8000000000000000UL;` — et pour
  les lignes 1, 2, 3, 60, 100, 500 et la dernière ;
- la plage traverse **plusieurs** nœuds de texte (jetons) sans ajouter de nœud ;
- `null` hors document et pour une ligne invalide ;
- `scrollTop` **non** modifié si la ligne est visible ; **centré** si elle est
  sous la vue (0 → 310 pour un volet 100–500 et une ligne 600–620) ou au-dessus
  (800 → 570 pour une ligne 60–80) ; rien sans mise en page ;
- `innerHTML` du PTML identique avant/après surlignage + suivi, aucun marqueur.

`web/src/components/ptml-sync-line.test.tsx` : la plage enregistrée sous
`ultraviolet-sync-line` est exactement la ligne demandée, le contenu du PTML
reste inchangé quand la ligne change, le surlignage se retire au démontage.

`web/src/screens/sync.test.tsx` : en split, sélectionner une instruction
surligne la ligne C correspondante dans le volet C, sans marqueur DOM et sans
modifier son `innerHTML` ; le clic sur une expression continue de marquer les
instructions en face.

## Commandes

```
$ bun run check   → tsc --noEmit (aucune sortie)
$ bun run test    → 232 passed | 6 skipped (238), 32 fichiers
$ bun run build   → tsc --noEmit && vite build → ✓ built in 2.34s
                    (dist/assets/index-*.css contient ::highlight(ultraviolet-sync-line))
```

Aucun serveur n'a été lancé : la mesure dans Chromium sur l'instance
d'intégration reste à faire côté superviseur.
