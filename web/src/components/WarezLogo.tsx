/**
 * Logo ASCII de la page d'accueil, repris **mot pour mot** du bloc `text` du
 * README (bandeau « ULTRAViOLET presents », lettrage en blocs, `uv!`, frise
 * `▀▄`). Ambiance scène warez / NFO : monospace, interligne 1, dégradé de
 * couleur vertical pris dans les tokens du thème (aucune couleur en dur).
 *
 * Mise à l'échelle : la taille de police est en `clamp()` sur la largeur du
 * viewport, ce qui garde la frise (la ligne la plus large) dans la colonne de
 * contenu de 1280 à 1920 px, sans retour à la ligne (`whitespace-pre`) ni
 * défilement horizontal.
 */
const WAREZ_LOGO = `       ·∙·░▒▓█▓▒░·∙·  ▄▄▄▓▒░ ULTRAViOLET presents ░▒▓▄▄▄  ·∙·░▒▓█▓▒░·∙·

                  █    ██  ██▓  ▄▄▄█████▓ ██▀███   ▄▄▄
                  ██  ▓██▒▓██▒  ▓  ██▒ ▓▒▓██ ▒ ██▒▒████▄
                 ▓██  ▒██░▒██░  ▒ ▓██░ ▒░▓██ ░▄█ ▒▒██  ▀█▄
                 ▓▓█  ░██░▒██░  ░ ▓██▓ ░ ▒██▀▀█▄  ░██▄▄▄▄██
                 ▒▒█████▓ ░██████▒▒██▒ ░ ░██▓ ▒██▒ ▓█   ▓██▒
                 ░▒▓▒ ▒ ▒ ░ ▒░▓  ░▒ ░░   ░ ▒▓ ░▒▓░ ▒▒   ▓▒█░
                 ░░▒░ ░ ░ ░ ░ ▒  ░  ░      ░▒ ░ ▒░  ▒   ▒▒ ░
                  ░░░ ░ ░   ░ ░   ░        ░░   ░   ░   ▒
                    ░         ░  ░          ░           ░  ░
                 ██▒   █▓ ██▓ ▒█████   ██▓    ▓█████▄▄▄█████▓
                ▓██░   █▒▓██▒▒██▒  ██▒▓██▒    ▓█   ▀▓  ██▒ ▓▒
                 ▓██  █▒░▒██▒▒██░  ██▒▒██░    ▒███  ▒ ▓██░ ▒░
                  ▒██ █░░░██░▒██   ██░▒██░    ▒▓█  ▄░ ▓██▓ ░
                   ▒▀█░  ░██░░ ████▓▒░░██████▒░▒████▒ ▒██▒ ░
                   ░ ▐░  ░▓  ░ ▒░▒░▒░ ░ ▒░▓  ░░░ ▒░ ░ ▒ ░░
                   ░ ░░   ▒ ░  ░ ▒ ▒░ ░ ░ ▒  ░ ░ ░  ░   ░
                     ░░   ▒ ░░ ░ ░ ▒    ░ ░      ░    ░
                      ░   ░      ░ ░      ░  ░   ░  ░
                     ░                                                  uv!
▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄`;

export function WarezLogo() {
  return (
    <div className="warez-logo relative w-full">
      {/* Texte alternatif : le lettrage n'est pas lisible par un lecteur d'écran. */}
      <p className="sr-only">
        Ultraviolet — ULTRAViOLET presents, local decompiler, disassembler and hex viewer
      </p>
      <pre
        aria-label="Ultraviolet"
        role="img"
        className="m-0 max-w-full overflow-x-clip whitespace-pre font-mono text-[clamp(4px,1.55vw,24px)] leading-none"
        style={{
          // dégradé vertical pris dans les tokens du thème (aucune couleur en dur)
          backgroundImage:
            "linear-gradient(to bottom, var(--color-horizon-glow), var(--color-lilac-beam), var(--color-flare))",
          WebkitBackgroundClip: "text",
          backgroundClip: "text",
          color: "transparent",
        }}
      >
        {WAREZ_LOGO}
      </pre>
    </div>
  );
}
