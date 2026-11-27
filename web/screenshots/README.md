# Captures d'écran — non produites (aucun navigateur utilisable)

Aucune capture PNG ne figure ici, et rien n'a été simulé. Voilà l'état exact.

## Ce qui a été tenté

1. **Chromium déjà présent** : `.hermes/tools/chromium-1248/chrome-linux64/chrome`
   refuse de démarrer (code 127) :

   ```
   chrome: error while loading shared libraries: libatk-1.0.so.0: cannot open shared object file
   ```

2. **`ldd` sur ce binaire** : 16 bibliothèques manquent, aucune n'est présente sur la machine :

   ```
   libatk-1.0.so.0, libatk-bridge-2.0.so.0, libcups.so.2, libxcb.so.1, libxkbcommon.so.0,
   libasound.so.2, libgbm.so.1, libX11.so.6, libXext.so.6, libcairo.so.2, libpango-1.0.so.0,
   libXcomposite.so.1, libXdamage.so.1, libXfixes.so.3, libXrandr.so.2, libatspi.so.0
   ```

3. **Installation impossible sans root** : `apt-get download libatk1.0-0` répond
   `E: Can't select candidate version from package libatk1.0-0 as it has no candidate`
   (pas de listes de paquets). La mission interdit sudo.

4. **Aucun autre moteur** : ni `firefox`, ni `chromium`, ni `wkhtmltoimage`, ni navigateur
   Playwright en cache (`.cache/ms-playwright` absent).

## Vérification de remplacement (ce qui existe à la place)

- `bun run test` : 6 tests jsdom — nettoyage PTML (script/img/`javascript:`/actions inconnues),
  nettoyage SVG (`on*`, `javascript:`, `foreignObject`), virtualisation de la liste
  (5 000 entrées → moins de 80 lignes montées), sélection, rendu coloré et clic de navigation.
- `curl` sur le serveur de dev (`http://localhost:5273`) : `/`, `/samples/manifest.json` et
  `/samples/cfg/main.svg` répondent 200.

Ces vérifications prouvent le DOM, pas le rendu visuel. Dès qu'une machine avec les
bibliothèques graphiques est disponible :

```bash
cd web && bun run dev
# puis, avec playwright installé : npx playwright screenshot --viewport-size=1440,900 \
#   http://localhost:5273/#/ screenshots/home.png
#   http://localhost:5273/#/f/main screenshots/workspace.png
```
