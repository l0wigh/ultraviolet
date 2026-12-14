import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { service, ServiceError, type ImportLoader, type Project, type UvLanguage } from "../api";
import { ENGINE_LABEL, UNKNOWN_FORMAT_CODE, type Engine } from "../api/types";
import { CANCEL_CLASS, fieldBorder } from "../components/InlineEditor";
import { LanguagePicker, type Arch } from "../components/LanguagePicker";
import { Segmented } from "../components/Segmented";
import { ThemeSelect } from "../components/ThemeSelect";
import { WarezLogo } from "../components/WarezLogo";
import { useBackdropPaused } from "../lib/backdrop-pref";
import { formatBytes, formatDate, formatDuration } from "../lib/format";

interface Props {
  /** Ouvre l'espace de travail du projet (le `POST /open` est fait ici). */
  onOpen: (projectId: string) => void;
}

/** Intervalle de suivi d'une analyse en cours. */
export const POLL_INTERVAL_MS = 2000;

const STATUS_LABEL: Record<Project["status"], string> = {
  queued: "Queued",
  analyzing: "Analyzing",
  ready: "Ready",
  failed: "Failed",
  cancelled: "Cancelled",
};

/** Couleur du libellé d'état (tokens v3 : menthe = prêt, ambre = en cours). */
const STATUS_CLASS: Record<Project["status"], string> = {
  queued: "text-t2",
  analyzing: "text-amber",
  ready: "text-mint",
  failed: "text-danger",
  cancelled: "text-t2",
};

type ProjectFilter = "all" | "ready" | "active";

function matchesFilter(project: Project, filter: ProjectFilter): boolean {
  if (filter === "ready") return project.status === "ready";
  if (filter === "active") return isActive(project);
  return true;
}

/** Ce que chaque moteur apporte, vérifié dans le code et le README. */
export const ENGINE_HELP: Record<Engine, string> = {
  rizin:
    "Disassembly with Rizin, C from the Ghidra decompiler. Rename, retype and comment from the right-click menu; the C follows patches.",
  ghidra:
    "Ghidra analysis at import: slower, better function prototypes. The C follows data patches, not changes to the code flow.",
};

/** « · analysed in 1s », « · running for 45s » ; rien si la durée est inconnue. */
function durationLabel(project: Project): string {
  if (project.elapsedMs === undefined) return "";
  if (project.status === "ready") return ` · analysed in ${formatDuration(project.elapsedMs)}`;
  if (isActive(project)) return ` · running for ${formatDuration(project.elapsedMs)}`;
  return "";
}

function isActive(project: Project): boolean {
  return project.status === "queued" || project.status === "analyzing";
}

/** Adresse de base : hexadécimal, préfixe `0x` obligatoire dans le formulaire (SPEC G5 § 2). */
export const BASE_ADDRESS_PATTERN = /^0x[0-9a-fA-F]+$/;

export const UNKNOWN_FORMAT_BANNER =
  "Auto-detection failed: unknown binary format. Select an architecture and Raw binary loader, then retry.";

const ENGINES: { id: Engine; label: string }[] = [
  { id: "rizin", label: "Rizin + rz-ghidra" },
  { id: "ghidra", label: "Ghidra" },
];

/**
 * Accueil (design v3) : îlots opaques sur le fond génératif.
 *
 * Barre du haut en 3 blocs (marque + hôte réel, recherche rapide, actions),
 * puis deux colonnes d'îlots (0.95fr / 1.05fr) : identité et nouvelle analyse
 * à gauche, projets et release NFO à droite. Sous 900 px : une colonne.
 *
 * Le suivi d'une analyse se fait toutes les 2 s et s'arrête dès qu'il n'y a plus
 * rien en cours ; la durée affichée vient du service (`elapsedMs`), jamais d'un
 * chronomètre local qui finirait par diverger.
 */
export function Home({ onOpen }: Props) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  /** Moteur d'analyse choisi à l'import (`rizin` par défaut). */
  const [engine, setEngine] = useState<Engine>("rizin");
  /**
   * Profondeur d'analyse Ghidra : `full` active trois analyseurs de plus
   * (~7 % de temps, 3,5× plus de paramètres trouvés) — coché par défaut.
   */
  const [fullAnalysis, setFullAnalysis] = useState(true);
  /** Section « Advanced » de l'import (Ghidra) : repliée par défaut, architecture détectée. */
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [arch, setArch] = useState<Arch>("auto");
  const [language, setLanguage] = useState<string | null>(null);
  const [compiler, setCompiler] = useState<string | null>(null);
  const [loader, setLoader] = useState<ImportLoader>("auto");
  const [baseAddress, setBaseAddress] = useState("");
  /** `null` : pas encore demandée ; liste de `GET /api/uv/languages` ensuite. */
  const [languages, setLanguages] = useState<UvLanguage[] | null>(null);
  const [languagesError, setLanguagesError] = useState<string | null>(null);
  /**
   * Bandeau « format inconnu » : l'auto-détection a échoué, on propose `Raw binary`. Compteur
   * (0 = pas de bandeau) pour que chaque échec rejoue le repli, même bandeau déjà affiché.
   */
  const [rawFallback, setRawFallback] = useState(0);
  /** Projets importés ici et pas encore sortis de l'analyse (le repli ne vise qu'eux). */
  const watched = useRef(new Set<string>());
  const picker = useRef<HTMLDivElement | null>(null);
  const focusPicker = useRef(false);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [filter, setFilter] = useState<ProjectFilter>("all");
  const [query, setQuery] = useState("");
  const [backdropPaused, toggleBackdrop] = useBackdropPaused();
  const input = useRef<HTMLInputElement | null>(null);
  const search = useRef<HTMLInputElement | null>(null);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const list = await service.listProjects(signal);
      if (signal?.aborted) return;
      setProjects(list);
      setError(null);
      // un projet importé ici a échoué faute de format reconnu : repli guidé sur `Raw binary`
      for (const project of list) {
        if (!watched.current.has(project.id)) continue;
        if (project.status === "failed" && project.code === UNKNOWN_FORMAT_CODE) {
          watched.current.delete(project.id);
          setRawFallback((count) => count + 1);
        } else if (project.status === "ready" || project.status === "failed" || project.status === "cancelled") {
          watched.current.delete(project.id);
        }
      }
    } catch (cause) {
      if (signal?.aborted) return;
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);

  // la liste des langages n'est demandée qu'à la première ouverture d'« Advanced » (Ghidra)
  const wantLanguages = engine === "ghidra" && advancedOpen;
  useEffect(() => {
    if (!wantLanguages || languages !== null) return;
    const controller = new AbortController();
    service
      .listLanguages(controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return;
        setLanguages(list);
        setLanguagesError(null);
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setLanguagesError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => controller.abort();
  }, [wantLanguages, languages]);

  const active = useMemo(() => projects.some(isActive), [projects]);

  // Suivi périodique : uniquement pendant qu'une analyse tourne.
  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    const timer = window.setInterval(() => void refresh(controller.signal), POLL_INTERVAL_MS);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [active, refresh]);

  // Ctrl P / Cmd P : la recherche rapide (le navigateur n'imprime pas ici).
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "p") {
        event.preventDefault();
        search.current?.focus();
        search.current?.select();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const baseAddressError =
    loader === "raw" && baseAddress.trim() !== "" && !BASE_ADDRESS_PATTERN.test(baseAddress.trim())
      ? "Invalid hex address."
      : null;
  const languageError =
    engine === "ghidra" && loader === "raw" && language === null ? "Language is required for raw binary imports." : null;
  const importBlocked = engine === "ghidra" && (languageError !== null || baseAddressError !== null);

  // repli guidé : « Advanced » s'ouvre sur `Raw binary`, le focus va à l'architecture
  useEffect(() => {
    if (rawFallback === 0) return;
    setAdvancedOpen(true);
    setLoader("raw");
    focusPicker.current = true;
  }, [rawFallback]);

  // le focus attend que le sélecteur soit monté : « Advanced » vient de s'ouvrir, son contenu n'existe
  // qu'au rendu suivant (un `setTimeout` lancé depuis l'effet précédent pouvait passer avant ce rendu)
  useEffect(() => {
    if (!focusPicker.current) return;
    const first = picker.current?.querySelector<HTMLElement>("button");
    if (!first) return; // pas encore monté : on réessaie au prochain rendu
    focusPicker.current = false;
    first.focus();
  }, [rawFallback, advancedOpen]);

  const upload = useCallback(
    async (file: File) => {
      setUploading(true);
      setError(null);
      setNotice(null);
      try {
        const project = await service.upload(file, {
          engine,
          // `analysis` n'existe que pour ghidra : rien n'est envoyé ailleurs
          ...(engine === "ghidra" ? { analysis: fullAnalysis ? ("full" as const) : ("default" as const) } : {}),
          // options d'import Ghidra : rien n'est envoyé tant qu'elles n'ont pas été choisies
          ...(engine === "ghidra" && language ? { language } : {}),
          ...(engine === "ghidra" && language && compiler ? { compiler } : {}),
          ...(engine === "ghidra" && loader === "raw" ? { loader, ...(baseAddress.trim() ? { baseAddress: baseAddress.trim() } : {}) } : {}),
        });
        setRawFallback(0);
        watched.current.add(project.id);
        setNotice(`Imported ${project.name} — analysis queued.`);
        await refresh();
      } catch (cause) {
        if (cause instanceof ServiceError && cause.code === UNKNOWN_FORMAT_CODE) {
          setRawFallback((count) => count + 1);
        } else if (cause instanceof ServiceError && cause.status === 413) {
          setError(`File too large — the service refused the upload (HTTP 413). ${cause.message}`);
        } else {
          setError(cause instanceof Error ? cause.message : String(cause));
        }
      } finally {
        setUploading(false);
      }
    },
    [engine, fullAnalysis, language, compiler, loader, baseAddress, refresh],
  );

  const onPick = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (file) void upload(file);
  };

  const act = async (project: Project, action: "cancel" | "delete" | "open") => {
    setBusy(project.id);
    setError(null);
    setNotice(null);
    try {
      if (action === "cancel") await service.cancelProject(project.id);
      if (action === "delete") await service.deleteProject(project.id);
      if (action === "open") {
        // Le `POST /open` est fait par l'écran du projet, une seule fois : le
        // refaire ici redémarrerait le daemon pour rien.
        onOpen(project.id);
        return;
      }
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
      setConfirming(null);
    }
  };

  const needle = query.trim().toLowerCase();
  const visible = projects.filter(
    (project) => matchesFilter(project, filter) && (needle === "" || project.name.toLowerCase().includes(needle)),
  );
  const filtering = filter !== "all" || needle !== "";

  const small = "text-[calc(12px*var(--uv-ui-scale))]";
  const rowButton =
    "inline-flex h-[26px] items-center rounded-md border border-border bg-well px-[10px] text-[calc(11.5px*var(--uv-ui-scale))] font-medium text-t2 transition hover:border-iris-bright hover:text-t1 disabled:opacity-50";

  return (
    <main className="relative z-10 h-full overflow-hidden text-t1">
      <div className="flex h-full min-h-0 flex-col gap-[11px] p-3">
        {/* 1. Barre du haut : trois blocs opaques */}
        <header className="grid grid-cols-[1fr_auto] items-center gap-3 min-[900px]:grid-cols-[1fr_auto_1fr]">
          <div className="uv-cluster justify-self-start">
            <span
              aria-hidden="true"
              className="grid h-6 w-6 place-items-center rounded-md border border-border bg-elevated"
            >
              <svg width="14" height="14" viewBox="0 0 32 32" fill="none">
                <path d="M9 8v10a7 7 0 0 0 14 0V8" stroke="var(--color-iris-soft)" strokeWidth="3.6" strokeLinecap="round" />
              </svg>
            </span>
            <span className="text-[calc(13px*var(--uv-ui-scale))] font-semibold tracking-[-0.01em] text-t1">
              Ultraviolet
            </span>
            <span data-host-tag="" className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">
              {window.location.host}
            </span>
          </div>

          <label className="uv-cluster order-last col-span-2 w-full justify-between min-[900px]:order-none min-[900px]:col-span-1 min-[900px]:w-[320px]">
            <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true" className="shrink-0 text-t2">
              <circle cx="7" cy="7" r="4.5" />
              <path d="M10.5 10.5L14 14" strokeLinecap="round" />
            </svg>
            <input
              ref={search}
              type="search"
              autoComplete="off"
              aria-label="Search projects"
              placeholder="Filter projects…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className={`min-w-0 flex-1 bg-transparent ${small} text-t1 outline-none placeholder:text-t2`}
            />
            <kbd className="shrink-0 rounded-sm border border-border bg-elevated px-[5px] py-px font-mono text-[calc(10px*var(--uv-ui-scale))] text-t2">
              Ctrl P
            </kbd>
          </label>

          <div className="uv-cluster justify-self-end">
            <button
              type="button"
              onClick={toggleBackdrop}
              aria-pressed={!backdropPaused}
              aria-label="Animated background"
              title={backdropPaused ? "Resume the animated background" : "Pause the animated background"}
              className={[
                "inline-flex h-6 w-7 items-center justify-center rounded-md hover:text-t1",
                backdropPaused ? "text-t2 hover:bg-elevated" : "bg-elevated text-iris-soft",
              ].join(" ")}
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
                <path d="M1.5 9c2.2-4 4.3-4 6.5 0s4.3 4 6.5 0" strokeLinecap="round" />
                <path d="M1.5 5.5c2.2-3 4.3-3 6.5 0s4.3 3 6.5 0" strokeLinecap="round" opacity="0.6" />
              </svg>
            </button>
            <ThemeSelect />
          </div>
        </header>

        {error ? (
          <p role="alert" className="uv-island px-4 py-3 text-body text-danger">
            {error}
          </p>
        ) : null}
        {notice ? (
          <p role="status" className="uv-island px-4 py-3 text-body text-success">
            {notice}
          </p>
        ) : null}

        {/* 2. Grille asymétrique d'îlots */}
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-[11px] min-[900px]:grid-cols-[0.95fr_1.05fr]">
          {/* Colonne gauche : identité + nouvelle analyse */}
          <div className="flex min-h-0 flex-col gap-[11px]">
            <section className="uv-island gap-3 px-[18px] py-4" aria-label="Identity">
              {/* Logo et texte côte à côte à toute largeur : réduit à 170 px sous
                  1100 px, il garde la page dans la fenêtre, quelle que soit la hauteur. */}
              <div className="flex flex-col gap-3 min-[1100px]:flex-row min-[1100px]:items-center min-[1100px]:gap-4 max-[1099px]:flex-row max-[1099px]:items-center max-[1099px]:gap-4">
                <h1 className="m-0 w-full max-w-[420px] font-normal min-[1100px]:w-[clamp(340px,26vw,380px)] min-[1100px]:shrink-0 max-[1099px]:w-[170px] max-[1099px]:shrink-0">
                  <WarezLogo variant="compact" />
                </h1>
                <div className="flex min-w-0 flex-col gap-[6px]">
                  <p
                    data-tagline-part=""
                    className="m-0 font-mono text-[calc(11px*var(--uv-ui-scale))] tracking-[0.06em] text-iris-soft"
                  >
                    ░▒▓█▓▒░ public release ░▒▓█▓▒░
                  </p>
                  <p className="m-0 text-[calc(13px*var(--uv-ui-scale))] leading-[1.5] text-t2">
                    Import a binary, Ultraviolet analyses it locally and gives you decompiled C, disassembly and
                    control-flow graphs. Your file never leaves this machine.
                  </p>
                </div>
              </div>
            </section>

              <section
                aria-label="Import a binary"
                className="uv-island flex-1"
              >
                <div className="uv-island-head">
                  <span className="font-medium text-t1">New analysis</span>
                  <span className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">ELF / PE · x86 &amp; x64</span>
                </div>

                <div className="flex flex-1 flex-col gap-4 p-4">
                  {rawFallback > 0 ? (
                    <div
                      role="alert"
                      data-raw-fallback=""
                      className={`flex items-start gap-1.5 rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 ${small} leading-[1.35] text-danger`}
                    >
                      {UNKNOWN_FORMAT_BANNER}
                    </div>
                  ) : null}
                  <input
                    ref={input}
                    type="file"
                    aria-label="Binary file"
                    tabIndex={-1}
                    className="sr-only"
                    onChange={onPick}
                    disabled={uploading}
                  />
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => input.current?.click()}
                        disabled={uploading || importBlocked}
                        title={importBlocked ? "Fix the import options in Advanced first" : undefined}
                        className="h-8 rounded-md border border-iris-bright bg-uv-solid px-[15px] text-[calc(12.5px*var(--uv-ui-scale))] font-medium text-white transition hover:bg-uv-solid-hover disabled:opacity-50"
                      >
                        {uploading ? "Uploading…" : "Import a binary…"}
                      </button>
                    </div>
                    <p className="m-0 font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">
                      Original file stays read-only; patches saved to patches.json
                    </p>
                  </div>

                  <div className="flex flex-col gap-[7px]">
                    <div className={`flex items-center justify-between ${small} text-t2`}>
                      <span>Analysis engine</span>
                      <span className="font-mono text-[calc(11px*var(--uv-ui-scale))]">chosen at import, kept for life</span>
                    </div>
                    <Segmented
                      label="Analysis engine"
                      fill
                      segments={ENGINES.map((entry) => ({
                        id: entry.id,
                        label: entry.label,
                        pressed: engine === entry.id,
                        onClick: () => setEngine(entry.id),
                      }))}
                    />
                    <p data-engine-help="" className={`m-0 min-h-[36px] ${small} leading-[1.5] text-t2`}>
                      {ENGINE_HELP[engine]}
                    </p>
                    {engine === "ghidra" ? (
                      <label className={`flex cursor-pointer items-start gap-[9px] rounded-md border border-border bg-well px-[10px] py-2 ${small} text-t2`}>
                        <input
                          type="checkbox"
                          aria-label="Full analysis"
                          checked={fullAnalysis}
                          onChange={(event) => setFullAnalysis(event.target.checked)}
                          className="mt-[2px] h-3 w-3 accent-[var(--color-uv-solid)]"
                          disabled={uploading}
                        />
                        <span>
                          <strong className="font-medium text-t1">Full analysis</strong> · enables Decompiler Parameter
                          ID, Aggressive Instruction Finder and Condense Filler Bytes — slower, better prototypes.
                        </span>
                      </label>
                    ) : null}
                    {engine === "ghidra" ? (
                      <div className="flex flex-col gap-2 border-t border-border pt-2.5" data-advanced="">
                        <button
                          type="button"
                          aria-expanded={advancedOpen}
                          aria-controls="import-advanced"
                          onClick={() => setAdvancedOpen((open) => !open)}
                          className={`self-start px-2 text-[calc(11.5px*var(--uv-ui-scale))] font-medium ${CANCEL_CLASS}`}
                        >
                          {advancedOpen ? "▾" : "▸"} Advanced
                        </button>
                        {advancedOpen ? (
                          <div id="import-advanced" className="flex flex-col gap-2.5">
                            <div ref={picker}>
                              <LanguagePicker
                                languages={languages}
                                loadError={languagesError}
                                arch={arch}
                                language={language}
                                disabled={uploading}
                                error={languageError}
                                onChange={(next) => {
                                  setArch(next.arch);
                                  setLanguage(next.language);
                                  setCompiler(null);
                                }}
                              />
                            </div>
                            {arch !== "auto" ? (
                              <label className="flex flex-col gap-1">
                                <span className={`${small} text-t2`}>Compiler</span>
                                <select
                                  aria-label="Compiler"
                                  value={compiler ?? ""}
                                  disabled={uploading || language === null}
                                  onChange={(event) => setCompiler(event.target.value || null)}
                                  className={`h-[26px] w-full rounded-md border bg-well px-2 text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none ${fieldBorder(null)}`}
                                >
                                  <option value="">Default</option>
                                  {(languages?.find((entry) => entry.id === language)?.compilers ?? [])
                                    .filter((entry) => entry.id !== "default")
                                    .map((entry) => (
                                      <option key={entry.id} value={entry.id}>
                                        {entry.name}
                                      </option>
                                    ))}
                                </select>
                              </label>
                            ) : null}
                            <div className="grid grid-cols-2 gap-2.5">
                              <div className="flex flex-col gap-1">
                                <span className={`${small} text-t2`}>Loader</span>
                                <Segmented
                                  label="Loader"
                                  fill
                                  segments={[
                                    {
                                      id: "auto",
                                      label: "Auto-detect",
                                      pressed: loader === "auto",
                                      onClick: () => !uploading && setLoader("auto"),
                                    },
                                    {
                                      id: "raw",
                                      label: "Raw binary",
                                      pressed: loader === "raw",
                                      onClick: () => !uploading && setLoader("raw"),
                                    },
                                  ]}
                                />
                              </div>
                              <label className="flex flex-col gap-1">
                                <span className={`${small} text-t2`}>Base address</span>
                                <input
                                  type="text"
                                  aria-label="Base address"
                                  aria-invalid={baseAddressError !== null}
                                  autoComplete="off"
                                  spellCheck={false}
                                  placeholder="0x08000000"
                                  value={baseAddress}
                                  // le service refuse une adresse de base hors `Raw binary`
                                  disabled={uploading || loader !== "raw"}
                                  title={loader === "raw" ? undefined : "Base address applies to Raw binary imports"}
                                  onChange={(event) => setBaseAddress(event.target.value)}
                                  className={`h-[26px] w-full rounded-md border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none disabled:opacity-50 ${fieldBorder(baseAddressError)}`}
                                />
                              </label>
                            </div>
                            {baseAddressError ? (
                              <p role="alert" className={`m-0 ${small} text-danger`}>
                                {baseAddressError}
                              </p>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>

                  <div className="mt-auto border-t border-border pt-2">
                    <span className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">
                      Local container ready · a few minutes, over 30 for large static binaries
                    </span>
                  </div>
                </div>
              </section>
          </div>

          {/* Colonne droite : projets + release NFO */}
          <div className="flex min-h-0 flex-col gap-[11px]">
            <section className="uv-island min-h-[200px] flex-1" aria-label="Projects">
              <div className="uv-island-head">
                <h2 className="m-0 flex items-center gap-2 text-[calc(12px*var(--uv-ui-scale))] font-medium text-t1">
                  Projects
                  <span data-project-count="" className="font-mono text-[calc(11px*var(--uv-ui-scale))] font-normal text-t2">
                    {filtering ? `${visible.length} of ${projects.length}` : `${projects.length} in volume`}
                  </span>
                </h2>
                <div className="flex items-center gap-3">
                  {active ? (
                    <span className="text-[calc(11px*var(--uv-ui-scale))] text-amber" role="status">
                      Analysis in progress
                    </span>
                  ) : null}
                  <Segmented
                    label="Filter projects"
                    size="sm"
                    segments={(["all", "ready", "active"] as const).map((id) => ({
                      id,
                      label: id === "all" ? "All" : id === "ready" ? "Ready" : "Active",
                      pressed: filter === id,
                      onClick: () => setFilter(id),
                    }))}
                  />
                </div>
              </div>

              <div className="min-h-0 flex-1 overflow-y-auto px-[10px] py-2">
                {loading ? (
                  <p className="m-0 p-3 text-[calc(13px*var(--uv-ui-scale))] text-t2">Loading projects…</p>
                ) : projects.length === 0 ? (
                  <p className="m-0 p-3 text-[calc(13px*var(--uv-ui-scale))] text-t2">
                    No projects yet. Import a binary to start an analysis.
                  </p>
                ) : visible.length === 0 ? (
                  <p className="m-0 p-3 text-[calc(13px*var(--uv-ui-scale))] text-t2">No project matches this filter.</p>
                ) : (
                  <ul className="m-0 flex list-none flex-col gap-1 p-0">
                    {visible.map((project) => {
                      const busyRow = busy === project.id;
                      return (
                        <li
                          key={project.id}
                          data-project={project.id}
                          className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 rounded-md border border-transparent px-[11px] py-[10px] hover:border-border hover:bg-island-head"
                        >
                          <div className="flex min-w-0 flex-col gap-[3px]">
                            <div className="flex min-w-0 items-center gap-2">
                              <span className="truncate font-mono text-[calc(12.5px*var(--uv-ui-scale))] font-semibold text-t1">
                                {project.name}
                              </span>
                              <span className="shrink-0 rounded-sm bg-elevated px-[6px] py-px font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-iris-soft">
                                {project.engine ? ENGINE_LABEL[project.engine] : null}
                              </span>
                            </div>
                            <span className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">
                              {formatBytes(project.size)} · {formatDate(project.createdAt)}
                              {durationLabel(project)}
                            </span>
                            {project.status === "failed" && project.error ? (
                              <span className="text-[calc(11px*var(--uv-ui-scale))] text-danger">{project.error}</span>
                            ) : null}
                          </div>

                          <div className="flex shrink-0 items-center gap-[10px]">
                            <span
                              data-project-status={project.status}
                              className={`font-mono text-[calc(11px*var(--uv-ui-scale))] ${STATUS_CLASS[project.status]}`}
                            >
                              {STATUS_LABEL[project.status]}
                            </span>

                            {isActive(project) ? (
                              <button
                                type="button"
                                onClick={() => void act(project, "cancel")}
                                disabled={busyRow}
                                className={rowButton}
                              >
                                Cancel
                              </button>
                            ) : null}

                            {project.status === "ready" ? (
                              <button
                                type="button"
                                onClick={() => void act(project, "open")}
                                disabled={busyRow}
                                className={`${rowButton} !border-border-top !bg-elevated !text-t1`}
                              >
                                Open
                              </button>
                            ) : null}

                            {confirming === project.id ? (
                              <>
                                <button
                                  type="button"
                                  onClick={() => void act(project, "delete")}
                                  disabled={busyRow}
                                  className={`${rowButton} !border-danger-line !text-danger`}
                                >
                                  Confirm delete
                                </button>
                                <button type="button" onClick={() => setConfirming(null)} className={rowButton}>
                                  Keep
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setConfirming(project.id)}
                                disabled={busyRow}
                                className={rowButton}
                              >
                                Delete
                              </button>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </section>

            <section
              aria-label="Release NFO and credits"
              className="uv-island gap-2 px-[14px] py-3 [@media(max-height:700px)]:gap-1 [@media(max-height:700px)]:py-2 font-mono text-[calc(11px*var(--uv-ui-scale))] leading-[1.55] text-t2"
            >
              <p data-nfo-title="" className="m-0 text-t1">▄▄▄▓▒░ release info ░▒▓▄▄▄</p>
              <dl className="m-0 grid grid-cols-[82px_1fr] gap-x-[10px] gap-y-[2px]">
                <dt>NAME</dt>
                <dd className="m-0">Ultraviolet (no DRM, no key, no telemetry)</dd>
                <dt>GROUP</dt>
                <dd className="m-0">ULTRAViOLET</dd>
                <dt>TYPE</dt>
                <dd className="m-0">decompiler + disassembler + hex viewer, in a browser</dd>
                <dt>FORMAT</dt>
                <dd className="m-0">one image, one command, no cloud</dd>
                <dt>ENGINES</dt>
                <dd className="m-0">Rizin + rz-ghidra (default) · Ghidra</dd>
              </dl>
              <p className="m-0 mt-1 text-t1">▄▄▄▓▒░ greetz ░▒▓▄▄▄</p>
              <p className="m-0">
                to everyone who decompiles their own binaries · to the reverse-engineering scene · no DRM, no key,
                no phone home — your binary never leaves the box
              </p>
              <p className="m-0 flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-[calc(10.5px*var(--uv-ui-scale))]">
                <span>
                  <span data-engine-credit="true">Credits:{" "}</span>
                  Rizin and rz-ghidra (LGPLv3) · Ghidra (Apache 2.0)
                </span>
                <span>docker volume persisted</span>
              </p>
            </section>
          </div>
        </div>
      </div>
    </main>
  );
}
