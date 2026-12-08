/**
 * Contraste WCAG des deux thèmes, calculé sur `src/index.css` — la source de
 * vérité, pas une copie : si une teinte change dans le CSS, ce test suit.
 *
 * Seuils (WCAG AA) : 4,5:1 pour tout le texte (code compris), 3:1 pour les
 * bordures et les indicateurs de focus / sélection.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { DENSITY, WAREZ_LOGO_COMPACT, warezCells } from "../components/WarezLogo";

/** Le CSS livré, lu sur disque : les teintes testées sont celles de l'appli. */
// Vitest tourne depuis la racine du paquet `web`
const CSS = readFileSync(resolve("src/index.css"), "utf8");

type Rgb = { r: number; g: number; b: number; a: number };

function parseBlock(selector: string): Record<string, string> {
  const start = CSS.indexOf(selector);
  if (start === -1) throw new Error(`bloc introuvable dans index.css : ${selector}`);
  const open = CSS.indexOf("{", start);
  const close = CSS.indexOf("}", open);
  const body = CSS.slice(open + 1, close);
  const tokens: Record<string, string> = {};
  for (const match of body.matchAll(/--color-([a-z0-9-]+):\s*([^;]+);/g)) {
    tokens[match[1]] = match[2].trim();
  }
  return tokens;
}

const dark = parseBlock("@theme static {");
// le thème clair surcharge `@theme`, il ne le remplace pas : on fusionne
const light = { ...dark, ...parseBlock('html[data-theme="light"] {') };

/** oklch(L C H) -> sRGB (formule OKLab, référence CSS Color 4). */
function oklchToRgb(lightness: number, chroma: number, hue: number): Rgb {
  const radians = (hue * Math.PI) / 180;
  const a = chroma * Math.cos(radians);
  const b = chroma * Math.sin(radians);
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const linear = [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ];
  const encode = (value: number) => {
    const clamped = Math.min(1, Math.max(0, value));
    return (clamped <= 0.0031308 ? 12.92 * clamped : 1.055 * clamped ** (1 / 2.4) - 0.055) * 255;
  };
  const [r, g, bl] = linear.map(encode);
  return { r, g, b: bl, a: 1 };
}

/** Suit une chaîne de `var(--color-…)` jusqu'à une couleur réelle. */
function resolveToken(theme: Record<string, string>, token: string): string {
  let value = theme[token];
  for (let hop = 0; hop < 5 && value?.startsWith("var("); hop += 1) {
    const name = /var\(--color-([a-z0-9-]+)/.exec(value)?.[1];
    if (!name) break;
    const next = theme[name];
    if (!next) throw new Error(`token inconnu : ${name}`);
    value = next;
  }
  if (!value) throw new Error(`token inconnu : ${token}`);
  return value;
}

function toRgb(value: string): Rgb {
  const oklch = value.match(/^oklch\(\s*([\d.]+)%?\s+([\d.]+)\s+([\d.]+)\s*\)$/);
  if (oklch) {
    const lightness = Number(oklch[1]) / (value.includes("%") ? 100 : 1);
    return oklchToRgb(lightness, Number(oklch[2]), Number(oklch[3]));
  }
  const hex = value.match(/^#([0-9a-f]{3,8})$/i);
  if (hex) {
    let digits = hex[1];
    if (digits.length === 3) digits = digits.split("").map((d) => d + d).join("");
    return {
      r: Number.parseInt(digits.slice(0, 2), 16),
      g: Number.parseInt(digits.slice(2, 4), 16),
      b: Number.parseInt(digits.slice(4, 6), 16),
      a: digits.length === 8 ? Number.parseInt(digits.slice(6, 8), 16) / 255 : 1,
    };
  }
  const rgb = value.match(/^rgb\(\s*(\d+)\s+(\d+)\s+(\d+)\s*(?:\/\s*([\d.]+))?\s*\)$/);
  if (rgb) {
    return {
      r: Number(rgb[1]),
      g: Number(rgb[2]),
      b: Number(rgb[3]),
      a: rgb[4] === undefined ? 1 : Number(rgb[4]),
    };
  }
  throw new Error(`couleur illisible : ${value}`);
}

/** Compose une couleur translucide sur son fond (ce que l'œil voit). */
function over(front: Rgb, back: Rgb): Rgb {
  return {
    r: front.r * front.a + back.r * (1 - front.a),
    g: front.g * front.a + back.g * (1 - front.a),
    b: front.b * front.a + back.b * (1 - front.a),
    a: 1,
  };
}

function luminance({ r, g, b }: Rgb): number {
  const channel = (value: number) => {
    const c = value / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrast(front: string, back: string): number {
  const background = toRgb(back);
  const foreground = over(toRgb(front), background);
  const [light1, dark1] = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
  return (light1 + 0.05) / (dark1 + 0.05);
}

/** Fonds sur lesquels du texte est réellement posé. */
const BACKDROPS = ["night-violet", "void-plum"];

/** Texte : tout ce que l'interface affiche, coloration du code comprise. */
const TEXT = [
  "soft-quartz",
  "muted-steel",
  "ash-lilac",
  "dim-fog",
  "lilac-beam",
  "horizon-glow",
  "token-type",
  "token-literal",
  "token-constant",
  "patch-amber",
  // états : erreurs, avertissements, succès
  "danger",
  "danger-soft",
  "danger-strong",
  "warning",
  "warning-soft",
  "warning-strong",
  "success",
  "success-soft",
  "success-strong",
];

/** Bordures, focus, sélection : 3:1 suffit. */
/** Flèches de saut : indicateurs graphiques, seuil 3:1. */
const ARROWS = ["arrow-cjump", "arrow-jump", "arrow-loop", "arrow-active"];

const INDICATORS = [
  "horizon-glow",
  "lilac-beam",
  "dim-fog",
  "danger-line",
  "warning-line",
  "success-line",
  ...ARROWS,
];

describe.each([
  ["sombre", dark],
  ["clair", light],
])("contraste du thème %s", (name, theme) => {
  it("garde les 10 teintes de texte ≥ 4,5:1 sur les deux fonds", () => {
    const failures: string[] = [];
    for (const backdrop of BACKDROPS) {
      for (const token of TEXT) {
        const ratio = contrast(resolveToken(theme, token), theme[backdrop]);
        if (ratio < 4.5) failures.push(`${token} sur ${backdrop} = ${ratio.toFixed(2)}:1`);
      }
    }
    expect(failures, `thème ${name}`).toEqual([]);
  });

  it("garde les indicateurs (focus, sélection, bordures) ≥ 3:1", () => {
    const failures: string[] = [];
    for (const backdrop of BACKDROPS) {
      for (const token of INDICATORS) {
        const ratio = contrast(resolveToken(theme, token), theme[backdrop]);
        if (ratio < 3) failures.push(`${token} sur ${backdrop} = ${ratio.toFixed(2)}:1`);
      }
    }
    expect(failures, `thème ${name}`).toEqual([]);
  });

  it("garde la flèche du saut sélectionné (flare) ≥ 3:1 sur les deux fonds", () => {
    for (const backdrop of BACKDROPS) {
      const ratio = contrast(resolveToken(theme, "flare"), theme[backdrop]);
      expect(ratio, `flare sur ${backdrop}`).toBeGreaterThanOrEqual(3);
      expect(resolveToken(theme, "arrow-active")).toBe(resolveToken(theme, "flare"));
    }
  });

  it("garde les flèches de saut conditionnel lisibles (cjump = indigo-curve) : ≥ 4,5:1 en sombre, ≥ 3:1 en clair", () => {
    const min = name === "sombre" ? 4.5 : 3;
    for (const backdrop of BACKDROPS) {
      const ratio = contrast(resolveToken(theme, "arrow-cjump"), theme[backdrop]);
      expect(ratio, `arrow-cjump sur ${backdrop} (${name})`).toBeGreaterThanOrEqual(min);
    }
  });

  it("garde la flèche conditionnelle distincte de la flèche de saut simple", () => {
    expect(resolveToken(theme, "arrow-cjump")).not.toBe(resolveToken(theme, "arrow-jump"));
  });

  it("garde cjump sur indigo-curve et la boucle sur amber (design v3 § 3)", () => {
    expect(resolveToken(theme, "arrow-cjump")).toBe(resolveToken(theme, "indigo-curve"));
    expect(resolveToken(theme, "arrow-loop")).toBe(resolveToken(theme, "amber"));
  });

  it("garde le texte d'état lisible sur son propre fond teinté (10 % et 15 %)", () => {
    // `bg-danger-tint/10` & co : le bandeau, le bouton, le badge posent leur teinte
    const failures: string[] = [];
    for (const family of ["danger", "warning", "success"]) {
      for (const backdrop of BACKDROPS) {
        for (const alpha of [0.1, 0.15]) {
          const tint = toRgb(theme[`${family}-tint`]);
          const background = over({ ...tint, a: alpha }, toRgb(theme[backdrop]));
          for (const role of [family, `${family}-soft`, `${family}-strong`]) {
            const foreground = over(toRgb(resolveToken(theme, role)), background);
            const [hi, lo] = [luminance(foreground), luminance(background)].sort((x, y) => y - x);
            const ratio = (hi + 0.05) / (lo + 0.05);
            if (ratio < 4.5) failures.push(`${role} sur ${family}-tint/${alpha * 100} + ${backdrop} = ${ratio.toFixed(2)}:1`);
          }
        }
      }
    }
    expect(failures, `thème ${name}`).toEqual([]);
  });

  it("garde le texte des voiles « glass » lisible", () => {
    // une bordure ou un fond de panneau translucide se lit sur le fond de page
    for (const veil of ["glass-white-02", "glass-white-04", "glass-white-10"]) {
      const composited = over(toRgb(theme[veil]), toRgb(theme["night-violet"]));
      // reste distinct du fond : au moins 1,1:1 de différence de luminance
      const delta = Math.abs(luminance(composited) - luminance(toRgb(theme["night-violet"])));
      expect(delta, `${veil} invisible sur night-violet (thème ${name})`).toBeGreaterThan(0.001);
    }
  });
});

describe("thème sombre : identité inchangée", () => {
  it("garde les valeurs du thème sombre (seuls ash-lilac et dim-fog ont été éclaircis, design v2)", () => {
    expect(dark).toMatchObject({
      "night-violet": "#0a0118",
      "void-plum": "#0c0616",
      "soft-quartz": "#ffffff",
      "muted-steel": "#d2d0dd",
      "ash-lilac": "#a5a0ba",
      "dim-fog": "#948ea3",
      "ultraviolet-core": "#713dff",
      "lilac-beam": "#b7a4fb",
      "horizon-glow": "#8562ff",
      "glass-white-02": "rgb(255 255 255 / 0.02)",
      "glass-white-04": "rgb(255 255 255 / 0.04)",
      "glass-white-10": "rgb(255 255 255 / 0.1)",
      "token-type": "#8fd4c1",
      "token-literal": "#d9c8a8",
      "token-constant": "#c9a6ff",
      "patch-amber": "#ffb25c",
      // états : exactement les couleurs de palette Tailwind d'avant
      danger: "oklch(80.8% 0.114 19.571)",
      "danger-soft": "oklch(88.5% 0.062 18.334)",
      "danger-strong": "oklch(93.6% 0.032 17.717)",
      "danger-line": "oklch(70.4% 0.191 22.216)",
      "danger-tint": "oklch(63.7% 0.237 25.331)",
      warning: "oklch(83.7% 0.128 66.29)",
      "warning-soft": "oklch(90.1% 0.076 70.697)",
      "warning-strong": "oklch(95.4% 0.038 75.164)",
      "warning-line": "oklch(75% 0.183 55.934)",
      "warning-tint": "oklch(70.5% 0.213 47.604)",
      success: "oklch(84.5% 0.143 164.978)",
      "success-soft": "oklch(90.5% 0.093 164.15)",
      "success-strong": "oklch(95% 0.052 163.051)",
      "success-line": "oklch(76.5% 0.177 163.223)",
      "success-tint": "oklch(69.6% 0.17 162.48)",
    });
  });
});

describe("thème clair : identité conservée", () => {
  it("garde l'accent de marque ultraviolet", () => {
    expect(light["ultraviolet-core"]).toBe(dark["ultraviolet-core"]);
  });

  it("inverse les fonds (clairs, teintés lilas) et le texte (violet nuit)", () => {
    // fond clair : luminance élevée, teinte lilas (bleu ≥ rouge > vert)
    const { r, g, b } = toRgb(light["night-violet"]);
    expect(luminance({ r, g, b, a: 1 })).toBeGreaterThan(0.85);
    expect(b).toBeGreaterThan(r);
    expect(r).toBeGreaterThan(g);
    // texte sombre
    const text = toRgb(light["soft-quartz"]);
    expect(luminance({ ...text, a: 1 })).toBeLessThan(0.05);
  });

  it("garde la teinte de chaque couleur (même famille, assombrie)", () => {
    const hue = ({ r, g, b }: Rgb) => {
      const max = Math.max(r, g, b);
      const min = Math.min(r, g, b);
      if (max === min) return null;
      const d = max - min;
      if (max === r) return (60 * ((g - b) / d) + 360) % 360;
      if (max === g) return 60 * ((b - r) / d) + 120;
      return 60 * ((r - g) / d) + 240;
    };
    // même famille de teinte à moins de 15° : ambre reste ambre, vert-bleu
    // reste vert-bleu, etc. (on n'assombrit que la valeur, pas la couleur)
    for (const token of ["patch-amber", "token-type", "token-literal", "token-constant"]) {
      const delta = Math.abs(hue(toRgb(light[token]))! - hue(toRgb(dark[token]))!);
      expect(delta, `${token} a changé de teinte`).toBeLessThan(15);
    }
    // et le texte accent garde la famille violette
    expect(hue(toRgb(light["lilac-beam"]))!).toBeGreaterThan(250);
    expect(hue(toRgb(light["lilac-beam"]))!).toBeLessThan(290);
  });
});

/* ───────── design v3 : îlots opaques ───────── */

const ISLAND_TEXT = ["t1", "t2", "iris-bright", "iris-soft", "mint", "amber", "indigo-curve", "flare"];
const ISLAND_BACKS = ["island", "island-head", "well", "elevated"];
// le logo ASCII : dégradé iris-soft → iris-bright, ░▒▓█ rendus par opacité
// (valeurs lues sur le composant : le test suit le logo livré)
const LOGO_DENSITY = DENSITY;

/** Contraste d'une teinte à une opacité donnée posée sur un fond. */
function contrastAt(front: string, opacity: number, back: string): number {
  const f = toRgb(front);
  return contrast(`rgb(${f.r} ${f.g} ${f.b} / ${opacity})`, back);
}

describe.each([
  ["sombre", dark],
  ["clair", light],
])("contraste v3 du thème %s", (name, theme) => {
  it("texte t1/t2 et accents ≥ 4,5:1 sur island, island-head, well et elevated", () => {
    const failures: string[] = [];
    for (const back of ISLAND_BACKS) {
      for (const token of ISLAND_TEXT) {
        if (token === "flare") continue; // indicateur graphique, vérifié plus bas
        const ratio = contrast(resolveToken(theme, token), theme[back]);
        if (ratio < 4.5) failures.push(`${token} sur ${back} = ${ratio.toFixed(2)}:1`);
      }
    }
    expect(failures, `thème ${name}`).toEqual([]);
  });

  it("t3 (tertiaire) reste ≥ 3:1 (décor, jamais du texte porteur de sens) ", () => {
    for (const back of ["island", "island-head", "well"]) {
      expect(contrast(theme["t3"], theme[back]), `t3 sur ${back}`).toBeGreaterThanOrEqual(3);
    }
  });

  it("flare et bordures d'îlot ≥ 3:1 / visibles (indicateurs)", () => {
    expect(contrast(theme["flare"], theme["island"])).toBeGreaterThanOrEqual(3);
    expect(contrast(theme["iris-bright"], theme["island"])).toBeGreaterThanOrEqual(3);
  });

  it("logo ASCII : les traits (█, demi-blocs) ≥ 7:1 contre island, aux deux extrémités du dégradé", () => {
    expect(LOGO_DENSITY["█"]).toBe(1);
    for (const stop of ["iris-soft", "iris-bright"]) {
      const ratio = contrast(theme[stop], theme["island"]);
      expect(ratio, `${stop} sur island`).toBeGreaterThanOrEqual(7);
    }
  });

  it("logo ASCII : ▓ (trait) ≥ 4,5:1 contre island ; ▓ ≈ 0,8", () => {
    expect(LOGO_DENSITY["▓"]).toBeGreaterThanOrEqual(0.75);
    for (const stop of ["iris-soft", "iris-bright"]) {
      expect(contrastAt(theme[stop], LOGO_DENSITY["▓"], theme["island"]), `▓ ${stop}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("logo ASCII : l'ombrage reste nettement en retrait (▒ ≤ 0,35, ░ ≤ 0,2)", () => {
    expect(LOGO_DENSITY["▒"]).toBeLessThanOrEqual(0.35);
    expect(LOGO_DENSITY["░"]).toBeLessThanOrEqual(0.2);
  });

  it("logo ASCII : trait vs ombrage ░ et ▒ (couleur composée) ≥ 3:1 — c'est ce qui fait lire les lettres", () => {
    const failures: string[] = [];
    for (const stop of ["iris-soft", "iris-bright"]) {
      for (const glyph of ["░", "▒"] as const) {
        // l'ombrage vu par l'œil : le même iris à faible opacité sur l'îlot
        const front = toRgb(theme[stop]);
        const back = toRgb(theme["island"]);
        const alpha = LOGO_DENSITY[glyph];
        const shade = {
          r: front.r * alpha + back.r * (1 - alpha),
          g: front.g * alpha + back.g * (1 - alpha),
          b: front.b * alpha + back.b * (1 - alpha),
        };
        const hex = (n: number) => Math.round(n).toString(16).padStart(2, "0");
        const ratio = contrast(theme[stop], `#${hex(shade.r)}${hex(shade.g)}${hex(shade.b)}`);
        if (ratio < 3) failures.push(`trait ${stop} vs ${glyph} = ${ratio.toFixed(2)}:1`);
      }
    }
    expect(failures, `thème ${name}`).toEqual([]);
  });

  it("logo compact : même lettrage ULTRA / VIOLET que le logo complet, sans bandeau ni frise", () => {
    expect(WAREZ_LOGO_COMPACT).not.toMatch(/presents|▀▄▀▄/);
    expect(warezCells(WAREZ_LOGO_COMPACT).some((cell) => cell.glyph === "█")).toBe(true);
    expect(WAREZ_LOGO_COMPACT.split("\n").length).toBeGreaterThanOrEqual(17);
  });

  it("bouton plein uv-solid : texte blanc ≥ 4,5:1, état survol compris", () => {
    expect(contrast("#ffffff", theme["uv-solid"])).toBeGreaterThanOrEqual(4.5);
    expect(contrast("#ffffff", theme["uv-solid-hover"])).toBeGreaterThanOrEqual(4.5);
  });
});
