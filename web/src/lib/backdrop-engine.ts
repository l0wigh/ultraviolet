/**
 * Fond génératif : ondes d'interférence, 5 filaments, grille de points de
 * 28 px qui s'éclaire au passage d'une vague, particules suivant un champ
 * vectoriel. Dessiné sur un `<canvas>` plein écran, **derrière** des îlots
 * opaques : il n'apparaît que dans les interstices (11 à 14 px).
 *
 * Ce module ne connaît ni React ni le DOM de l'appli : il dessine sur le
 * canvas qu'on lui donne. La boucle (`requestAnimationFrame`) est annulée par
 * `stop()` et `destroy()`, il ne reste donc aucune boucle après démontage.
 * Cadence plafonnée à ~60 images/s même sur un écran 120 Hz.
 */
export type BackdropTheme = "dark" | "light";

/** Plafond de cadence : une image toutes les ~16 ms au plus. */
export const MIN_FRAME_MS = 1000 / 60 - 1;
/** Pas de la grille de points. */
export const GRID_STEP = 28;
/** Nombre de filaments sinusoïdaux. */
export const FILAMENTS = 5;
const PARTICLES = 70;
/** Instant de départ : l'image figée (pause, mouvement réduit) est déjà « belle ». */
const START_TIME = 18.4;

interface Palette {
  base: string;
  composite: GlobalCompositeOperation;
  blobs: { color: string; alpha: number }[];
  filament: [string, string, string];
  dotSoft: string;
  dotHot: string;
  particles: [string, string, string];
  particleAlpha: number;
}

const PALETTES: Record<BackdropTheme, Palette> = {
  dark: {
    base: "#05020c",
    composite: "screen",
    blobs: [
      { color: "113, 61, 255", alpha: 0.55 },
      { color: "139, 92, 246", alpha: 0.46 },
      { color: "255, 79, 216", alpha: 0.28 },
      { color: "94, 234, 212", alpha: 0.14 },
    ],
    filament: ["rgba(183, 164, 251, 0.22)", "rgba(133, 98, 255, 0.24)", "rgba(255, 79, 216, 0.26)"],
    dotSoft: "196, 181, 253",
    dotHot: "255, 79, 216",
    particles: ["139, 92, 246", "196, 181, 253", "255, 79, 216"],
    particleAlpha: 0.85,
  },
  // Version douce : fond lilas clair, nuages violets peu saturés, filets fins.
  light: {
    base: "#e3d9f5",
    composite: "source-over",
    blobs: [
      { color: "113, 61, 255", alpha: 0.2 },
      { color: "139, 92, 246", alpha: 0.18 },
      { color: "255, 79, 216", alpha: 0.1 },
      { color: "45, 170, 150", alpha: 0.08 },
    ],
    filament: ["rgba(90, 52, 216, 0.2)", "rgba(113, 61, 255, 0.22)", "rgba(166, 20, 122, 0.22)"],
    dotSoft: "90, 52, 216",
    dotHot: "166, 20, 122",
    particles: ["90, 52, 216", "75, 42, 158", "166, 20, 122"],
    particleAlpha: 0.55,
  },
};

interface Particle {
  x: number;
  y: number;
  speed: number;
  size: number;
  kind: 0 | 1 | 2;
  phase: number;
}

function makeParticles(): Particle[] {
  const list: Particle[] = [];
  for (let i = 0; i < PARTICLES; i += 1) {
    list.push({
      x: ((i * 197.3) % 1000) / 1000,
      y: ((i * 353.7) % 1000) / 1000,
      speed: 0.00022 + (i % 7) * 0.00005,
      size: 1 + (i % 3) * 0.55,
      kind: i % 5 === 0 ? 2 : i % 3 === 0 ? 1 : 0,
      phase: i * 0.85,
    });
  }
  return list;
}

function fieldAngle(nx: number, ny: number, t: number): number {
  return (
    Math.sin(nx * 4.2 + t * 0.45) * 1.35 +
    Math.cos(ny * 3.6 - t * 0.38) * 1.15 +
    Math.sin((nx + ny) * 2.8 + t * 0.24) * 0.7
  );
}

export interface BackdropEngine {
  /** Lance la boucle d'animation (sans effet si déjà lancée). */
  start(): void;
  /** Arrête la boucle (l'image courante reste affichée). */
  stop(): void;
  /** Dessine une image fixe (pause, mouvement réduit, changement de thème). */
  drawStill(): void;
  resize(): void;
  setTheme(theme: BackdropTheme): void;
  isRunning(): boolean;
  destroy(): void;
}

export function createBackdropEngine(canvas: HTMLCanvasElement, initialTheme: BackdropTheme = "dark"): BackdropEngine | null {
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  let theme = initialTheme;
  let width = 0;
  let height = 0;
  let time = START_TIME;
  let raf: number | null = null;
  let lastTs = 0;
  let lastDrawTs = 0;
  const particles = makeParticles();

  function resize(): void {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function draw(dt: number): void {
    const c = ctx!;
    const palette = PALETTES[theme];
    time += dt;
    c.globalCompositeOperation = "source-over";
    c.fillStyle = palette.base;
    c.fillRect(0, 0, width, height);

    const blobs = [
      { cx: 0.24 + Math.sin(time * 0.23) * 0.14, cy: 0.28 + Math.cos(time * 0.19) * 0.18, r: 0.46 },
      { cx: 0.74 + Math.cos(time * 0.17) * 0.16, cy: 0.46 + Math.sin(time * 0.27) * 0.2, r: 0.44 },
      { cx: 0.52 + Math.sin(time * 0.31 + 1.2) * 0.22, cy: 0.78 + Math.cos(time * 0.22) * 0.14, r: 0.38 },
      { cx: 0.18 + Math.cos(time * 0.21 + 2.4) * 0.15, cy: 0.82 + Math.sin(time * 0.25) * 0.12, r: 0.34 },
    ];
    c.globalCompositeOperation = palette.composite;
    blobs.forEach((blob, index) => {
      const { color, alpha } = palette.blobs[index];
      const gx = blob.cx * width;
      const gy = blob.cy * height;
      const radius = blob.r * Math.max(width, height);
      const gradient = c.createRadialGradient(gx, gy, 0, gx, gy, radius);
      gradient.addColorStop(0, `rgba(${color}, ${alpha})`);
      gradient.addColorStop(0.45, `rgba(${color}, ${(alpha * 0.38).toFixed(3)})`);
      gradient.addColorStop(1, `rgba(${color}, 0)`);
      c.fillStyle = gradient;
      c.fillRect(0, 0, width, height);
    });

    c.lineWidth = 1.25;
    for (let wave = 0; wave < FILAMENTS; wave += 1) {
      const baseY = ((wave + 0.5) / FILAMENTS) * height;
      c.beginPath();
      for (let x = 0; x <= width; x += 24) {
        const nx = x / width;
        const ny = baseY / height;
        const y =
          baseY +
          Math.sin(nx * 5.2 + time * (0.4 + wave * 0.06) + wave * 1.4) * 28 +
          Math.cos(nx * 9 - time * 0.35 + ny * 3) * 14;
        if (x === 0) c.moveTo(x, y);
        else c.lineTo(x, y);
      }
      c.strokeStyle = wave === 2 ? palette.filament[2] : wave % 2 === 0 ? palette.filament[0] : palette.filament[1];
      c.stroke();
    }

    for (let gx = 10; gx < width; gx += GRID_STEP) {
      for (let gy = 10; gy < height; gy += GRID_STEP) {
        const pulse =
          Math.sin((gx / width) * 6 + (gy / height) * 4 - time * 0.9) *
          Math.cos((gx / width) * 3.2 - (gy / height) * 5.1 + time * 0.6);
        if (pulse > 0.35) {
          const alpha = ((pulse - 0.35) * 0.65).toFixed(3);
          c.fillStyle = `rgba(${pulse > 0.72 ? palette.dotHot : palette.dotSoft}, ${alpha})`;
          c.fillRect(gx - 0.75, gy - 0.75, 1.5, 1.5);
        }
      }
    }

    for (const p of particles) {
      if (dt > 0) {
        const angle = fieldAngle(p.x, p.y, time);
        p.x += Math.cos(angle) * p.speed * (dt * 60);
        p.y += Math.sin(angle) * p.speed * (dt * 60);
        if (p.x < -0.02) p.x = 1.02;
        if (p.x > 1.02) p.x = -0.02;
        if (p.y < -0.02) p.y = 1.02;
        if (p.y > 1.02) p.y = -0.02;
      }
      const twinkle = 0.45 + 0.55 * Math.sin(time * 1.6 + p.phase);
      c.beginPath();
      c.arc(p.x * width, p.y * height, p.size, 0, Math.PI * 2);
      c.fillStyle = `rgba(${palette.particles[p.kind]}, ${(twinkle * palette.particleAlpha).toFixed(3)})`;
      c.fill();
    }
    c.globalCompositeOperation = "source-over";
  }

  function tick(ts: number): void {
    raf = window.requestAnimationFrame(tick);
    if (lastDrawTs && ts - lastDrawTs < MIN_FRAME_MS) return;
    const dt = lastTs ? Math.min(0.05, (ts - lastTs) / 1000) : 0;
    lastTs = ts;
    lastDrawTs = ts;
    draw(dt);
  }

  resize();
  draw(0);

  return {
    start() {
      if (raf !== null) return;
      lastTs = 0;
      lastDrawTs = 0;
      raf = window.requestAnimationFrame(tick);
    },
    stop() {
      if (raf !== null) window.cancelAnimationFrame(raf);
      raf = null;
    },
    drawStill() {
      draw(0);
    },
    resize() {
      resize();
      draw(0);
    },
    setTheme(next) {
      theme = next;
      draw(0);
    },
    isRunning() {
      return raf !== null;
    },
    destroy() {
      if (raf !== null) window.cancelAnimationFrame(raf);
      raf = null;
    },
  };
}
