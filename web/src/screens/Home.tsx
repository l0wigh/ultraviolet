import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { service, ServiceError, type Project } from "../api";
import { ENGINE_LABEL, type Engine } from "../api/types";
import { ThemeSelect } from "../components/ThemeSelect";
import { WarezLogo } from "../components/WarezLogo";
import { formatBytes, formatDate, formatDuration } from "../lib/format";

interface Props {
  /** Ouvre l'espace de travail du projet (le `POST /open` est fait ici). */
  onOpen: (projectId: string) => void;
  /** Mode démo : aucun appel au service, échantillons embarqués seulement. */
  demo?: boolean;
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

const STATUS_CLASS: Record<Project["status"], string> = {
  queued: "border-glass-white-10 text-ash-lilac",
  analyzing: "border-horizon-glow/60 text-lilac-beam",
  ready: "border-success-line/50 text-success",
  failed: "border-danger-line/50 text-danger",
  cancelled: "border-glass-white-10 text-dim-fog",
};

/** Ce que chaque moteur apporte, vérifié dans le code et le README. */
export const ENGINE_HELP: Record<Engine, string> = {
  revng:
    "Default engine. Decompiled C, disassembly and hex view. After patching bytes, fork the patched project to refresh the C.",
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

/**
 * Accueil : les projets importés et l'import d'un binaire.
 *
 * Densité de la charte (grands titres Sora, champ de lumière, cartes vitrées).
 * Le suivi d'une analyse se fait toutes les 2 s et s'arrête dès qu'il n'y a plus
 * rien en cours ; la durée affichée vient du service (`elapsedMs`), jamais d'un
 * chronomètre local qui finirait par diverger.
 */
export function Home({ onOpen, demo = false }: Props) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(!demo);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [dragging, setDragging] = useState(false);
  /** Moteur d'analyse choisi à l'import (`revng` par défaut). */
  const [engine, setEngine] = useState<Engine>("revng");
  /**
   * Profondeur d'analyse Ghidra : `full` active trois analyseurs de plus
   * (~7 % de temps, 3,5× plus de paramètres trouvés) — coché par défaut.
   */
  const [fullAnalysis, setFullAnalysis] = useState(true);
  const [confirming, setConfirming] = useState<string | null>(null);
  const input = useRef<HTMLInputElement | null>(null);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const list = await service.listProjects(signal);
      if (signal?.aborted) return;
      setProjects(list);
      setError(null);
    } catch (cause) {
      if (signal?.aborted) return;
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (demo) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, [demo, refresh]);

  const active = useMemo(() => projects.some(isActive), [projects]);

  // Suivi périodique : uniquement pendant qu'une analyse tourne.
  useEffect(() => {
    if (demo || !active) return;
    const controller = new AbortController();
    const timer = window.setInterval(() => void refresh(controller.signal), POLL_INTERVAL_MS);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [active, demo, refresh]);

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
        });
        setNotice(`Imported ${project.name} — analysis queued.`);
        await refresh();
      } catch (cause) {
        if (cause instanceof ServiceError && cause.status === 413) {
          setError(`File too large — the service refused the upload (HTTP 413). ${cause.message}`);
        } else {
          setError(cause instanceof Error ? cause.message : String(cause));
        }
      } finally {
        setUploading(false);
      }
    },
    [engine, fullAnalysis, refresh],
  );

  const onPick = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (file) void upload(file);
  };

  const onDrop = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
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

  return (
    <main className="relative isolate min-h-full overflow-hidden bg-night-violet">
      <div className="halo-hero" aria-hidden="true" />
      <div className="relative mx-auto flex w-full max-w-[1248px] flex-col gap-8 px-8 py-10">
        <header className="flex flex-wrap items-center gap-x-10 gap-y-4">
          <h1 className="m-0 w-full max-w-[400px] shrink-0 font-normal">
            <WarezLogo />
          </h1>
          <div className="flex min-w-[280px] flex-1 flex-col gap-3">
            <div className="flex items-center justify-between gap-4">
              <span className="w-fit rounded-full border border-glass-white-10 bg-glass-white-04 px-4 py-1 text-caption uppercase tracking-[2px] text-lilac-beam">
                Ultraviolet
              </span>
              <ThemeSelect />
            </div>
            <p className="flex flex-col gap-1 font-mono text-caption uppercase tracking-[3px] text-lilac-beam">
              <span data-tagline-part className="whitespace-nowrap">░▒▓█▓▒░ public release ░▒▓█▓▒░</span>
              <span data-tagline-part className="whitespace-nowrap">local decompiler · disassembler · hex viewer</span>
            </p>
            <p className="max-w-[640px] text-subheading text-ash-lilac">
              Import a binary, Ultraviolet analyses it locally and gives you decompiled C, disassembly and
              control-flow graphs. Your file never leaves this machine.
            </p>
          </div>
        </header>

        {demo ? (
          <section
            role="status"
            className="flex flex-wrap items-center gap-4 rounded-2xl border border-horizon-glow/50 bg-glass-white-04 p-5"
          >
            <p className="text-body text-ash-lilac">
              <strong className="text-soft-quartz">Demo mode.</strong> Bundled samples only — importing and analysing
              binaries is disabled.
            </p>
            <button
              type="button"
              onClick={() => onOpen("demo")}
              className="rounded-full border border-glass-white-10 bg-glass-white-04 px-5 py-[6px] text-body font-medium text-soft-quartz transition hover:border-horizon-glow hover:bg-horizon-glow/15"
            >
              Open demo workspace
            </button>
          </section>
        ) : (
          <section
            aria-label="Import a binary"
            onDragOver={(event) => {
              event.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={[
              "flex flex-col items-center gap-3 rounded-2xl border border-dashed p-5 text-center transition",
              dragging ? "border-horizon-glow bg-horizon-glow/10" : "border-glass-white-10 bg-night-violet",
            ].join(" ")}
          >
            <p className="text-body text-soft-quartz">
              {uploading ? "Uploading…" : "Drop a binary here, or choose a file."}
            </p>
            <label className="flex items-center gap-2 text-caption text-ash-lilac">
              <span>Engine</span>
              <select
                aria-label="Analysis engine"
                value={engine}
                onChange={(event) => setEngine(event.target.value as Engine)}
                className="rounded-full border border-glass-white-10 bg-glass-white-04 px-3 py-[3px] text-caption text-soft-quartz"
              >
                <option value="revng">rev.ng</option>
                <option value="rizin">Rizin (Ghidra decompiler)</option>
                <option value="ghidra">Ghidra</option>
              </select>
            </label>
            {engine === "ghidra" ? (
              <div className="max-w-[520px]">
                <label className="flex items-center gap-2 text-caption text-ash-lilac">
                  <input
                    type="checkbox"
                    aria-label="Full analysis"
                    checked={fullAnalysis}
                    onChange={(event) => setFullAnalysis(event.target.checked)}
                    className="h-3 w-3 accent-[var(--color-horizon-glow)]"
                    disabled={uploading}
                  />
                  <span>Full analysis</span>
                </label>
                <p className="mt-1 text-caption text-dim-fog">
                  Enables Decompiler Parameter ID, Aggressive Instruction Finder, Condense Filler Bytes —
                  slower, better prototypes.
                </p>
              </div>
            ) : null}
            <p data-engine-help className="max-w-[520px] text-caption text-dim-fog">
              {ENGINE_HELP[engine]}
            </p>
            <p className="text-caption text-dim-fog">
              Analysis takes from a few minutes to over 30 minutes for large static binaries.
            </p>
            <input
              ref={input}
              type="file"
              aria-label="Binary file"
              className="sr-only"
              onChange={onPick}
              disabled={uploading}
            />
            <button
              type="button"
              onClick={() => input.current?.click()}
              disabled={uploading}
              className="rounded-full border border-glass-white-10 bg-glass-white-04 px-5 py-[6px] text-body font-medium text-soft-quartz transition hover:border-horizon-glow hover:bg-horizon-glow/15 disabled:opacity-50"
            >
              Choose a binary
            </button>
          </section>
        )}

        {error ? (
          <p role="alert" className="rounded-xl border border-danger-line/40 bg-danger-tint/10 px-4 py-3 text-body text-danger-soft">
            {error}
          </p>
        ) : null}
        {notice ? (
          <p
            role="status"
            className="rounded-xl border border-success-line/40 bg-success-tint/10 px-4 py-3 text-body text-success-soft"
          >
            {notice}
          </p>
        ) : null}

        {demo ? null : (
          <section className="flex flex-col gap-4">
            <div className="flex items-baseline justify-between gap-4">
              <h2 className="font-sora text-[calc(24px*var(--uv-ui-scale))] leading-[36px] font-bold tracking-[-0.48px] text-soft-quartz">
                Projects
              </h2>
              {active ? (
                <span className="text-caption text-lilac-beam" role="status">
                  Analysis in progress
                </span>
              ) : null}
            </div>

            {loading ? (
              <p className="text-body text-dim-fog">Loading projects…</p>
            ) : projects.length === 0 ? (
              <p className="rounded-2xl border border-glass-white-10 bg-night-violet p-6 text-body text-ash-lilac">
                No projects yet. Import a binary to start an analysis.
              </p>
            ) : (
              <ul className="flex flex-col gap-3">
                {projects.map((project) => {
                  const busyRow = busy === project.id;
                  return (
                    <li
                      key={project.id}
                      className="flex flex-wrap items-center gap-4 rounded-2xl border border-glass-white-10 bg-night-violet p-5"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-sora text-[calc(18px*var(--uv-ui-scale))] font-bold text-soft-quartz">
                            {project.name}
                          </span>
                          {project.status !== "ready" ? (
                            <span
                              className={[
                                "rounded-full border px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px]",
                                STATUS_CLASS[project.status],
                              ].join(" ")}
                            >
                              {STATUS_LABEL[project.status]}
                            </span>
                          ) : null}
                          <span
                            className={[
                              "rounded-full border px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] tracking-[1px]",
                              project.engine === "revng" || !project.engine
                                ? "border-glass-white-10 text-dim-fog"
                                : "border-lilac-beam/60 text-lilac-beam",
                            ].join(" ")}
                          >
                            {ENGINE_LABEL[project.engine ?? "revng"]}
                          </span>
                        </div>
                        <p className="mt-1 font-mono text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">
                          {formatBytes(project.size)} · {formatDate(project.createdAt)}
                          {durationLabel(project)}
                        </p>
                        {project.status === "failed" && project.error ? (
                          <p className="mt-1 text-caption text-danger">{project.error}</p>
                        ) : null}
                        {isActive(project) ? (
                          <p className="mt-1 text-caption text-ash-lilac">
                            Analysis may take a few minutes, and over 30 minutes for large static binaries.
                          </p>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {isActive(project) ? (
                          <button
                            type="button"
                            onClick={() => void act(project, "cancel")}
                            disabled={busyRow}
                            className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac transition hover:border-danger-line/60 hover:text-danger-soft disabled:opacity-50"
                          >
                            Cancel
                          </button>
                        ) : null}

                        {project.status === "ready" ? (
                          <button
                            type="button"
                            onClick={() => void act(project, "open")}
                            disabled={busyRow}
                            className="rounded-full border border-horizon-glow/60 bg-horizon-glow/15 px-4 py-[4px] text-[calc(12px*var(--uv-ui-scale))] font-medium text-soft-quartz transition hover:bg-horizon-glow/25 disabled:opacity-50"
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
                              className="rounded-full border border-danger-line/60 bg-danger-tint/15 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-danger-strong disabled:opacity-50"
                            >
                              Confirm delete
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirming(null)}
                              className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
                            >
                              Keep
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirming(project.id)}
                            disabled={busyRow}
                            className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac transition hover:text-soft-quartz disabled:opacity-50"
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
          </section>
        )}

        <section aria-label="Release info" className="font-mono text-caption text-ash-lilac">
          <p className="text-dim-fog">▄▄▄▓▒░ release info ░▒▓▄▄▄</p>
          <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
            <dt className="text-dim-fog">NAME......:</dt>
            <dd>Ultraviolet</dd>
            <dt className="text-dim-fog">GROUP.....:</dt>
            <dd>ULTRAViOLET</dd>
            <dt className="text-dim-fog">TYPE......:</dt>
            <dd>decompiler + disassembler + hex viewer, in a browser</dd>
            <dt className="text-dim-fog">FORMAT....:</dt>
            <dd>one image, one command, no cloud</dd>
            <dt className="text-dim-fog">ENGINES...:</dt>
            <dd>rev.ng (default) · Rizin + rz-ghidra · Ghidra</dd>
          </dl>
        </section>

        <section aria-label="Greetz" className="font-mono text-caption text-ash-lilac">
          <p className="text-dim-fog">▄▄▄▓▒░ greetz ░▒▓▄▄▄</p>
          <p className="mt-2 leading-relaxed">
            to everyone who decompiles their own binaries · to the reverse-engineering scene ·
            no DRM, no key, no phone home — your binary never leaves the box
          </p>
          <p className="mt-2 text-dim-fog">
            ░▒▓█▓▒░  uv!  ░▒▓█▓▒░  ·∙·░▒▓█▓▒░·∙·  ▀▄▀▄▀▄▀▄▀▄
          </p>
        </section>

        <footer className="border-t border-glass-white-10 pt-4 text-caption text-dim-fog">
          <p title="Engine image sha256:aaafb2bc57cdc4d6f499b99453a48dfd622ef5611f5eb57927e43b80d03063ac">
            <span data-engine-credit="true">Credits:{" "}</span>
            <a
              href="https://github.com/revng/revng"
              target="_blank"
              rel="noreferrer noopener"
              className="text-lilac-beam underline decoration-horizon-glow/60 underline-offset-3 hover:text-soft-quartz"
            >
              rev.ng
            </a>{" "}
            (GPLv2) · Rizin and rz-ghidra (LGPLv3) · Ghidra (Apache 2.0)
          </p>
        </footer>
      </div>
    </main>
  );
}
