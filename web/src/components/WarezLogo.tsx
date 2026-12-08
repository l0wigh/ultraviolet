/**
 * Logo ASCII de la page d'accueil, repris **mot pour mot** du bloc `text` du
 * README (bandeau « ULTRAViOLET presents », lettrage en blocs, `uv!`, frise
 * `▀▄`).
 *
 * Rendu en **SVG généré** : les glyphes de blocs (`█ ▓ ▒ ░ ▄ ▀ ▐ ▌`) ne sont pas
 * dans les polices de code, et la police de secours casse la grille (chasse et
 * hauteur différentes → escalier, trous entre les lignes, `uv!` qui flotte).
 * Chaque caractère de bloc devient donc une **cellule de taille fixe** :
 *
 * - `█` plein, `▓ ▒ ░` en densités (opacité décroissante) ;
 * - `▄` / `▀` en demi-cellules verticales, `▐` / `▌` en demi-cellules horizontales ;
 * - les autres caractères (`ULTRAViOLET presents`, `uv!`, `·`, `∙`…) restent du
 *   texte, positionné **cellule par cellule** (aucune dérive possible).
 *
 * La mise à l'échelle passe par `viewBox` + `width: 100%` : le logo ne peut pas
 * être coupé (`preserveAspectRatio`), et le dégradé utilise les tokens du thème.
 */
export const WAREZ_LOGO = `       ·∙·░▒▓█▓▒░·∙·  ▄▄▄▓▒░ ULTRAViOLET presents ░▒▓▄▄▄  ·∙·░▒▓█▓▒░·∙·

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

/**
 * Version compacte : exactement les lignes ULTRA / VIOLET du logo complet (même
 * lettrage, ombrage compris), sans bandeau « presents » ni frise, retirées de
 * leur marge. Plus grande à largeur égale, donc plus lisible dans l'îlot
 * d'identité de l'accueil.
 */
export const WAREZ_LOGO_COMPACT = [
  "  █    ██  ██▓  ▄▄▄█████▓ ██▀███   ▄▄▄",
  "  ██  ▓██▒▓██▒  ▓  ██▒ ▓▒▓██ ▒ ██▒▒████▄",
  " ▓██  ▒██░▒██░  ▒ ▓██░ ▒░▓██ ░▄█ ▒▒██  ▀█▄",
  " ▓▓█  ░██░▒██░  ░ ▓██▓ ░ ▒██▀▀█▄  ░██▄▄▄▄██",
  " ▒▒█████▓ ░██████▒▒██▒ ░ ░██▓ ▒██▒ ▓█   ▓██▒",
  " ░▒▓▒ ▒ ▒ ░ ▒░▓  ░▒ ░░   ░ ▒▓ ░▒▓░ ▒▒   ▓▒█░",
  " ░░▒░ ░ ░ ░ ░ ▒  ░  ░      ░▒ ░ ▒░  ▒   ▒▒ ░",
  "  ░░░ ░ ░   ░ ░   ░        ░░   ░   ░   ▒",
  "    ░         ░  ░          ░           ░  ░",
  " ██▒   █▓ ██▓ ▒█████   ██▓    ▓█████▄▄▄█████▓",
  "▓██░   █▒▓██▒▒██▒  ██▒▓██▒    ▓█   ▀▓  ██▒ ▓▒",
  " ▓██  █▒░▒██▒▒██░  ██▒▒██░    ▒███  ▒ ▓██░ ▒░",
  "  ▒██ █░░░██░▒██   ██░▒██░    ▒▓█  ▄░ ▓██▓ ░",
  "   ▒▀█░  ░██░░ ████▓▒░░██████▒░▒████▒ ▒██▒ ░",
  "   ░ ▐░  ░▓  ░ ▒░▒░▒░ ░ ▒░▓  ░░░ ▒░ ░ ▒ ░░",
  "   ░ ░░   ▒ ░  ░ ▒ ▒░ ░ ░ ▒  ░ ░ ░  ░   ░",
  "     ░░   ▒ ░░ ░ ░ ▒    ░ ░      ░    ░   uv!",
].join("\n");

/** Largeur d'une cellule, en unités du `viewBox`. */
export const CELL_W = 10;
/** Hauteur d'une cellule : un caractère de terminal est deux fois plus haut que large. */
export const CELL_H = 18;

/**
 * Opacité de remplissage. Ce qui fait lire « ULTRA VIOLET », c'est l'écart entre
 * les traits (`█` et demi-blocs à 1, `▓` à 0,8) et l'ombrage (`▒` 0,35, `░` 0,2) :
 * on garde l'ombrage nettement en retrait. Mesuré par contrast.test.ts
 * (traits ≥ 7:1 sur l'îlot, traits ≥ 3:1 contre l'ombrage composé).
 */
export const DENSITY: Record<string, number> = { "█": 1, "▓": 0.8, "▒": 0.35, "░": 0.2 };

/** Demi-cellules : moitié basse/haute, ou gauche/droite. */
type Side = "bottom" | "top" | "left" | "right";
const HALF: Record<string, Side> = { "▄": "bottom", "▀": "top", "▌": "left", "▐": "right" };

export type WarezCell =
  | { kind: "density"; row: number; column: number; glyph: string; opacity: number }
  | { kind: "half"; row: number; column: number; glyph: string; side: Side }
  | { kind: "text"; row: number; column: number; glyph: string };

/** Découpe le bloc README en cellules : blocs, demi-blocs, texte. */
export function warezCells(source: string): WarezCell[] {
  const cells: WarezCell[] = [];
  source.split("\n").forEach((line, row) => {
    for (const [column, glyph] of [...line].entries()) {
      if (glyph === " ") continue;
      const opacity = DENSITY[glyph];
      if (opacity !== undefined) {
        cells.push({ kind: "density", row, column, glyph, opacity });
        continue;
      }
      const side = HALF[glyph];
      if (side !== undefined) {
        cells.push({ kind: "half", row, column, glyph, side });
        continue;
      }
      cells.push({ kind: "text", row, column, glyph });
    }
  });
  return cells;
}

/** Dimensions du `viewBox`, déduites du texte exact (aucune coupure possible). */
export function warezViewBox(source: string): { width: number; height: number } {
  const lines = source.split("\n");
  const columns = lines.reduce((widest, line) => Math.max(widest, [...line].length), 0);
  return { width: columns * CELL_W, height: lines.length * CELL_H };
}

export type WarezVariant = "full" | "compact";

const PREPARED = {
  full: { cells: warezCells(WAREZ_LOGO), box: warezViewBox(WAREZ_LOGO) },
  compact: { cells: warezCells(WAREZ_LOGO_COMPACT), box: warezViewBox(WAREZ_LOGO_COMPACT) },
};

/** Géométrie d'une demi-cellule. */
function halfRect(cell: Extract<WarezCell, { kind: "half" }>) {
  const x = cell.column * CELL_W;
  const y = cell.row * CELL_H;
  if (cell.side === "bottom") return { x, y: y + CELL_H / 2, width: CELL_W, height: CELL_H / 2 };
  if (cell.side === "top") return { x, y, width: CELL_W, height: CELL_H / 2 };
  if (cell.side === "left") return { x, y, width: CELL_W / 2, height: CELL_H };
  return { x: x + CELL_W / 2, y, width: CELL_W / 2, height: CELL_H };
}

export function WarezLogo({ variant = "full" }: { variant?: WarezVariant }) {
  const { cells: CELLS, box: VIEW_BOX } = PREPARED[variant];
  const gradientId = `uv-warez-gradient-${variant}`;
  return (
    <div className="w-full">
      {/* Texte alternatif : le lettrage n'est pas lisible par un lecteur d'écran. */}
      <p className="sr-only">
        Ultraviolet — ULTRAViOLET presents, local decompiler, disassembler and hex viewer
      </p>
      <svg
        role="img"
        aria-label="Ultraviolet"
        viewBox={`0 0 ${VIEW_BOX.width} ${VIEW_BOX.height}`}
        preserveAspectRatio="xMidYMid meet"
        className="block h-auto w-full max-w-full"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          {/* dégradé vertical pris dans les tokens du thème (aucune couleur en dur) */}
          {/*
            `userSpaceOnUse` : sans lui, chaque cellule refait le dégradé entier
            (objectBoundingBox) et le lettrage paraît rayé, une bande par ligne.
          */}
          <linearGradient
            id={gradientId}
            gradientUnits="userSpaceOnUse"
            x1="0"
            y1="0"
            x2="0"
            y2={VIEW_BOX.height}
          >
            {/* iris-soft → iris-bright : traits ≥ 7:1 sur --island, en sombre et en clair */}
            <stop offset="0%" stopColor="var(--color-iris-soft)" />
            <stop offset="100%" stopColor="var(--color-iris-bright)" />
          </linearGradient>
        </defs>
        {CELLS.map((cell) => {
          const key = `${cell.row}-${cell.column}`;
          if (cell.kind === "text") {
            return (
              <text
                key={key}
                className="uv-warez-cell"
                data-cell="text"
                x={cell.column * CELL_W}
                y={cell.row * CELL_H + CELL_H * 0.78}
                fill={`url(#${gradientId})`}
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                fontSize={CELL_H * 0.9}
              >
                {cell.glyph}
              </text>
            );
          }
          return (
            <rect
              key={key}
              className="uv-warez-cell"
              data-cell={cell.kind}
              shapeRendering="crispEdges"
              data-glyph={cell.glyph}
              fill={`url(#${gradientId})`}
              opacity={cell.kind === "density" ? cell.opacity : 1}
              {...(cell.kind === "density"
                ? { x: cell.column * CELL_W, y: cell.row * CELL_H, width: CELL_W, height: CELL_H }
                : halfRect(cell))}
            />
          );
        })}
      </svg>
    </div>
  );
}
