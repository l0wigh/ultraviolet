/**
 * Barre de commandes, en bas de l'espace de travail.
 *
 * Un seul point d'entrée (`POST /api/uv/command`) pour les deux modes : `uv`
 * (commun aux trois moteurs) et `rizin` (brut, sous liste blanche du service).
 * Toute sortie (uv> et rz>, erreurs comprises) et l'aide s'affichent dans un
 * seul popup flottant au-dessus du dock ; le dock ne garde qu'une ligne d'état
 * courte (clic = rouvre le dernier résultat). L'historique des lignes saisies
 * (↑/↓) est mémorisé par projet.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import type {
  CommandCompletion,
  CommandHelp,
  CommandHelpEntry,
  CommandMode,
  CommandResult,
  Engine,
  FunctionSummary,
  RzHelpEntry,
} from "../api/types";
import { searchFunctions } from "../lib/fuzzy";
import { service } from "../api/service";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";

/** Clé de mémorisation du panneau ouvert/plie. */
/** Replié par défaut : nouvelle clé (« true » = déplié), l'ancienne valeur n'est pas reprise. */
/** Clé d'historique, suffixée par projet. */
export const commandHistoryKey = (projectId: string): string => `uv.commandHistory.${projectId}`;
/** Mode du dock (`uv` ou `rz`), mémorisé par projet Rizin. */
export const commandModeKey = (projectId: string): string => `uv.commandMode.${projectId}`;
/** Debounce de la complétion pendant la frappe. */
export const COMPLETION_DEBOUNCE_MS = 120;
/** 200 entrées au maximum, la plus récente en dernier. */
export const HISTORY_LIMIT = 200;

export interface CommandBarProps {
  projectId: string;
  /** Moteur du projet : filtre l'aide (`entry.engines`). Ce que le moteur sait faire vient de `capabilities`. */
  engine: Engine;
  /** `rz>` et `Ctrl+.` n'existent que si la table accorde `command/rz` ; absent : rien n'est masqué. */
  capabilities?: CapabilityGate;
  /** Fonctions connues, pour la complétion du 2ᵉ argument. */
  functions?: FunctionSummary[];
  /**
   * Exécute une ligne : le parent applique les effets (`navigate`,
   * `functionsChanged`, `reload`, `edit`) et renvoie la réponse du service.
   */
  onRun: (line: string, mode: CommandMode) => Promise<CommandResult>;
  /** Reçoit le focus demandé par la touche `:` (ou un clic sur l'invite). */
  focusSignal?: number;
  /** Rend le focus à la vue (Échap, ou barre pliée). */
  onReleaseFocus?: () => void;
  /** Aide chargée une fois par session ; injectée par les tests. */
  loadHelp?: () => Promise<CommandHelp>;
  /** Une commande est déjà en vol côté espace de travail (touches P/U/C/A). */
  busy?: boolean;
  /** Dernier résultat court (vert = OK, rouge = erreur), à droite du champ. */
  result?: CommandStatus | null;
  /**
   * Suivi du run d'un script (G12), alimenté par le même suivi que le tiroir Scripts. Passe devant l'état
   * propre de la barre et `result` tant qu'il est fourni.
   */
  scriptStatus?: CommandStatus | null;
  /** Actions de patch (PatchBar), rendues à **droite** de la même rangée. */
  actions?: ReactNode;
}

/** Ligne d'état courte à droite du champ. `neutral` : ni ✓ ni ✗ (en cours, arrêté). */
export interface CommandStatus {
  text: string;
  error: boolean;
  neutral?: boolean;
}

/** Dernière sortie (uv> ou rz>) montrée dans le popup. */
interface OutputEntry {
  prompt: "uv" | "rz";
  line: string;
  output: string;
  error: boolean;
  truncated: boolean;
}

function readMode(projectId: string, rzAvailable: boolean): CommandMode {
  if (!rzAvailable) return "uv";
  try {
    return window.localStorage.getItem(commandModeKey(projectId)) === "rz" ? "rz" : "uv";
  } catch {
    return "uv";
  }
}

/** Commandes fréquentes : la puce préremplit le champ, sans l'exécuter. */
export const COMMAND_CHIPS = ["g", "x", "help"] as const;

export function CommandBar({
  projectId,
  engine,
  capabilities = PERMISSIVE_GATE,
  functions = [],
  onRun,
  focusSignal = 0,
  onReleaseFocus,
  loadHelp,
  busy: parentBusy = false,
  result = null,
  scriptStatus = null,
  actions = null,
}: CommandBarProps) {
  const [input, setInput] = useState("");
  const [running, setRunning] = useState(false);
  // `rz>` n'existe que si le moteur du projet l'accorde (rizin) : ailleurs le dock reste en `uv>`
  const rzAvailable = capabilities.can("command", "rz");
  const [storedMode, setStoredMode] = useState<CommandMode>(() => readMode(projectId, rzAvailable));
  /** Popup flottant : aide cliquable ou dernière sortie. */
  const [drawer, setDrawer] = useState<"help" | "output" | null>(null);
  const [rzEntry, setRzEntry] = useState<OutputEntry | null>(null);
  /** Ligne d'état courte à droite du champ (« stdout », ou erreur en rouge). */
  const [status, setStatus] = useState<CommandStatus | null>(null);
  const [copied, setCopied] = useState(false);
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const helpButtonRef = useRef<HTMLButtonElement | null>(null);
  const statusButtonRef = useRef<HTMLButtonElement | null>(null);
  const drawerId = useId();
  const mode: CommandMode = rzAvailable ? storedMode : "uv";
  const [help, setHelp] = useState<CommandHelpEntry[] | null>(null);
  const [rzList, setRzList] = useState<RzHelpEntry[]>([]);
  const [history, setHistory] = useState<string[]>(() => readHistory(projectId));
  const [historyIndex, setHistoryIndex] = useState<number | null>(null);
  /** Popup d'autocomplétion de `/command/complete` (null = fermé). */
  const [completion, setCompletion] = useState<CommandCompletion | null>(null);
  /** Entrée explicitement sélectionnée dans le popup (null = aucune). */
  const [completionIndex, setCompletionIndex] = useState<number | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  /** Entrée sélectionnée du popup, gardée visible pendant ↑/↓. */
  const selectedItemRef = useRef<HTMLLIElement | null>(null);
  /** Une seule commande à la fois (Ghidra : 10 à 18 s). */
  const busy = useRef(false);

  useEffect(() => {
    setHistory(readHistory(projectId));
    setHistoryIndex(null);
    setStoredMode(readMode(projectId, rzAvailable));
    setDrawer(null);
    setRzEntry(null);
    setStatus(null);
  }, [projectId, rzAvailable]);

  const changeMode = useCallback(
    (next: CommandMode) => {
      setStoredMode(next);
      try {
        window.localStorage.setItem(commandModeKey(projectId), next);
      } catch {
        // quota plein : le mode vaut pour la session
      }
    },
    [projectId],
  );

  // `:` (Workspace) : on donne le focus au champ.
  useEffect(() => {
    if (focusSignal === 0) return;
    window.setTimeout(() => inputRef.current?.focus(), 0);
  }, [focusSignal]);

  // Aide : chargée une fois (table de `help` + complétion).
  useEffect(() => {
    let cancelled = false;
    const load = loadHelp ?? (() => service.commandHelp());
    load()
      .then((payload) => {
        if (cancelled) return;
        setHelp(payload.commands ?? []);
        setRzList(payload.rizin ?? []);
      })
      .catch(() => {
        if (!cancelled) setHelp([]);
      });
    return () => {
      cancelled = true;
    };
  }, [loadHelp]);

  const prompt = mode === "uv" ? "uv" : "rz";
  const items = completion?.items ?? [];
  const popupOpen = items.length > 0;
  const currentHelp = completion?.current ?? null;
  /** Une seule commande à la fois, quelle que soit l'origine (barre ou touches). */
  const isRunning = running || parentBusy;

  /**
   * Complétion pendant la frappe : 120 ms de debounce, requête précédente
   * annulée. Un échec ne montre rien et ne bloque jamais la saisie.
   */
  useEffect(() => {
    const segment = mode === "rizin" ? (input.split(";").pop() ?? "") : input;
    // `rz>` : liste blanche courte, l'aide du tiroir suffit (pas de complétion native)
    if (mode === "rz" || segment.trim().length === 0) {
      setCompletion(null);
      setCompletionIndex(null);
      return;
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      service
        .completeCommand(segment, mode, controller.signal)
        .then((payload) => {
          if (controller.signal.aborted) return;
          setCompletion(payload);
          setCompletionIndex(null);
        })
        .catch(() => {
          if (controller.signal.aborted) return;
          // silencieux : la frappe reste possible sans complétion
          setCompletion(null);
          setCompletionIndex(null);
        });
    }, COMPLETION_DEBOUNCE_MS);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [input, mode]);

  // l'entrée sélectionnée reste visible dans le popup (8 lignes max)
  useEffect(() => {
    const element = selectedItemRef.current;
    if (element && typeof element.scrollIntoView === "function") {
      element.scrollIntoView({ block: "nearest" });
    }
  }, [completionIndex]);

  /** Insère `insert` à la place du dernier mot en cours de frappe. */
  const applyInsert = useCallback((insert: string) => {
    setInput((current) => {
      // en mode rizin, on ne remplace que le segment après le dernier `;`
      const cut = mode === "rizin" ? current.lastIndexOf(";") + 1 : 0;
      const head = current.slice(0, cut);
      const tail = current.slice(cut);
      const replaced = tail.replace(/\S*$/, insert);
      return `${head}${replaced}`;
    });
    setCompletion(null);
    setCompletionIndex(null);
    inputRef.current?.focus();
  }, [mode]);

  const run = useCallback(
    async (raw: string) => {
      const line = raw.trim();
      if (line.length === 0 || busy.current) return;
      busy.current = true;
      setRunning(true);
      setInput("");
      setHistoryIndex(null);
      const nextHistory = [...readHistory(projectId), line].slice(-HISTORY_LIMIT);
      writeHistory(projectId, nextHistory);
      setHistory(nextHistory);
      let movedFocus = false;
      setStatus(null);
      setCopied(false);
      try {
        const reply = await onRun(line, mode);
        const output = reply.output ?? "";
        if (mode === "rz") {
          // `rz>` : toute sortie va dans le popup (stdout en monospace)
          setRzEntry({ prompt: "rz", line, output, error: false, truncated: reply.truncated === true });
          setDrawer("output");
          setStatus({ text: "stdout", error: false });
          return;
        }
        // `goto` qui sélectionne une instruction : la vue a pris le focus, on ne
        // le reprend pas (règle C1 inchangée pour toutes les autres commandes)
        movedFocus = Boolean(reply.effects?.navigateAddress);
        const acted =
          reply.effects?.navigate != null ||
          reply.effects?.reload ||
          reply.effects?.functionsChanged ||
          reply.effects?.edit != null ||
          // `script <nom>` : le suivi du run (statut à droite, tiroir) remplace le popup
          reply.runId != null;
        const text = output.trim();
        if (text.length > 0 && (!acted || text.includes("\n"))) {
          setRzEntry({ prompt: "uv", line, output, error: false, truncated: false });
          setDrawer("output");
          setStatus({ text: "stdout", error: false });
        } else {
          // navigation, renommage, patch… : pas de popup, seulement l'état du dock
          setDrawer(null);
          setStatus({ text: text.length > 0 ? text : "done", error: false });
        }
      } catch (cause) {
        // `403 forbidden-command`, `400 invalid-command`, `422` : message du service
        const message = cause instanceof Error ? cause.message : String(cause);
        setRzEntry({ prompt, line, output: message, error: true, truncated: false });
        setDrawer("output");
        setStatus({ text: message.split("\n")[0] ?? "error", error: true });
      } finally {
        busy.current = false;
        setRunning(false);
        // Le focus reste dans la barre, sauf si `goto` a déplacé la vue sur une
        // instruction (`navigateAddress`) ou si une vue le détient déjà — le
        // Listing le prend dans un effet, une fois monté, donc après ce finally.
        const active = document.activeElement;
        const inPane = active instanceof HTMLElement && active.closest("[data-pane]") !== null;
        if (!movedFocus && !inPane) inputRef.current?.focus();
      }
    },
    [mode, onRun, projectId, prompt],
  );

  /** Complétion : 1ᵉʳ mot = commande, 2ᵉ = nom de fonction. */
  const complete = useCallback(() => {
    const text = input;
    const parts = text.split(/\s+/);
    if (parts.length <= 1) {
      const prefix = (parts[0] ?? "").toLowerCase();
      const names = (help ?? []).filter((entry) => entry.engines.includes(engine));
      const match = names
        .flatMap((entry) => [entry.name, ...entry.aliases])
        .filter((name) => name.startsWith(prefix))
        .sort((left, right) => left.localeCompare(right))[0];
      if (match) setInput(`${match} `);
      return;
    }
    // `script <nom>` : le nom du script se complète par le popup du service, pas par une fonction
    if (parts[0]?.toLowerCase() === "script" && parts.length === 2) return;
    const prefix = parts[parts.length - 1] ?? "";
    const match = searchFunctions(functions, prefix, 1)[0];
    if (match) setInput([...parts.slice(0, -1), match.name].join(" "));
  }, [engine, functions, help, input]);

  const onKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLInputElement>) => {
      if (event.key === "Enter") {
        event.preventDefault();
        void run(input);
        return;
      }
      if (event.key === "Tab") {
        event.preventDefault();
        // popup ouvert : on insère l'entrée (sélectionnée ou la première)
        if (popupOpen) {
          applyInsert(items[completionIndex ?? 0]?.insert ?? "");
          return;
        }
        complete();
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        // 1er Échap : ferme le popup ; 2e : rend le focus à la vue
        if (popupOpen) {
          setCompletion(null);
          setCompletionIndex(null);
          return;
        }
        inputRef.current?.blur();
        onReleaseFocus?.();
        return;
      }
      if (event.key === "Enter" && popupOpen && completionIndex !== null) {
        // une entrée est explicitement sélectionnée : on insère
        event.preventDefault();
        applyInsert(items[completionIndex]?.insert ?? "");
        return;
      }
      if (popupOpen && (event.key === "ArrowUp" || event.key === "ArrowDown")) {
        event.preventDefault();
        const last = items.length - 1;
        const current = completionIndex;
        const next =
          event.key === "ArrowDown"
            ? current === null
              ? 0
              : Math.min(last, current + 1)
            : current === null
              ? last
              : Math.max(0, current - 1);
        setCompletionIndex(next);
        return;
      }
      if (event.key === "ArrowUp" || event.key === "ArrowDown") {
        if (history.length === 0) return;
        event.preventDefault();
        const current = historyIndex ?? history.length;
        const next =
          event.key === "ArrowUp"
            ? Math.max(0, current - 1)
            : Math.min(history.length, current + 1);
        setHistoryIndex(next === history.length ? null : next);
        setInput(next === history.length ? "" : history[next]);
      }
    },
    [applyInsert, complete, completionIndex, history, historyIndex, input, items, onReleaseFocus, popupOpen, run],
  );

  // `Ctrl+.` bascule uv ↔ rizin, et seulement pour un projet rizin.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.key !== ".") return;
      if (!rzAvailable) return;
      event.preventDefault();
      changeMode(mode === "rz" ? "uv" : "rz");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [changeMode, mode, rzAvailable]);

  const closeDrawer = useCallback(() => {
    setDrawer(null);
    setCopied(false);
    // retour au champ de saisie
    window.setTimeout(() => inputRef.current?.focus(), 0);
  }, []);

  // Tiroir ouvert : Échap le ferme (avant tout autre Échap), un clic dehors aussi.
  useEffect(() => {
    if (!drawer) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopImmediatePropagation();
      closeDrawer();
    };
    const onDown = (event: MouseEvent) => {
      const target = event.target;
      if (!(target instanceof Node)) return;
      if (drawerRef.current?.contains(target) || helpButtonRef.current?.contains(target) || statusButtonRef.current?.contains(target)) return;
      setDrawer(null);
      setCopied(false);
      // le focus revient au champ s'il était dans le tiroir (ou nulle part)
      window.setTimeout(() => {
        const active = document.activeElement;
        if (!active || active === document.body) inputRef.current?.focus();
      }, 0);
    };
    window.addEventListener("keydown", onKey, true);
    window.addEventListener("mousedown", onDown, true);
    return () => {
      window.removeEventListener("keydown", onKey, true);
      window.removeEventListener("mousedown", onDown, true);
    };
  }, [closeDrawer, drawer]);

  // Aide ouverte : le focus entre dans le tiroir (première commande).
  useEffect(() => {
    if (drawer !== "help") return;
    drawerRef.current?.querySelector<HTMLElement>("button[data-help-row]")?.focus();
  }, [drawer]);

  const prefill = useCallback((text: string) => {
    setInput(text);
    setDrawer(null);
    window.setTimeout(() => inputRef.current?.focus(), 0);
  }, []);

  const copyOutput = useCallback(() => {
    const text = rzEntry?.output ?? "";
    const done = () => {
      setCopied(true);
    };
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(done, done);
    } else {
      done();
    }
  }, [rzEntry]);

  const helpRows = useMemo(
    () => (help ?? []).filter((entry) => entry.engines.includes(engine)),
    [engine, help],
  );

  const helpList = useMemo(
    () =>
      mode === "rz"
        ? rzList.map((entry) => ({ key: entry.name, usage: entry.usage, note: entry.description ?? "", fill: `${entry.name} ` }))
        : helpRows.map((entry) => ({
            key: entry.name,
            usage: entry.usage,
            note: [entry.aliases.length > 0 ? `alias ${entry.aliases.join(", ")}` : "", entry.description ?? ""].filter(Boolean).join(" · "),
            fill: `${entry.name} `,
          })),
    [helpRows, mode, rzList],
  );
  const outputLines = useMemo(() => (rzEntry?.output ? rzEntry.output.replace(/\n$/, "").split("\n").length : 0), [rzEntry]);
  // un résultat posté par l'espace de travail (touches P/U/C/A) remplace l'état de la barre
  useEffect(() => {
    if (result) setStatus(null);
  }, [result]);
  const activeStatus = scriptStatus ? null : status;
  const shownResult = scriptStatus ?? status ?? result;
  const toggleMode = () => changeMode(mode === "rz" ? "uv" : "rz");

  return (
    <section
      aria-label="Command bar"
      data-command-bar=""
      data-command-mode={mode}
      className="relative shrink-0"
    >
      {drawer && typeof document !== "undefined"
        ? createPortal(
            <section
              ref={drawerRef}
              id={drawerId}
              role={drawer === "help" ? "dialog" : "region"}
              aria-label={drawer === "help" ? `${prompt}> commands` : "Command output"}
              data-command-drawer={drawer}
              data-command-popup=""
              className="fixed bottom-[58px] left-3 z-30 flex max-h-[min(60vh,420px)] w-[min(492px,calc(100vw-24px))] flex-col overflow-hidden rounded-xl border border-border bg-island shadow-[0_24px_56px_-8px_rgb(0_0_0/0.9)]"
            >
              <div className="flex h-[34px] shrink-0 items-center justify-between gap-2 border-b border-border bg-island-head px-3 text-[calc(11.5px*var(--uv-ui-scale))]">
                <span className="flex min-w-0 items-center gap-2 font-mono font-semibold text-soft-quartz">
                  <span className="truncate">
                    {drawer === "help" ? `${prompt}> help` : `${rzEntry?.prompt ?? prompt}> ${rzEntry?.line ?? ""}`}
                  </span>
                  <span className="shrink-0 font-normal text-dim-fog">
                    {drawer === "help"
                      ? `${helpList.length} commands`
                      : rzEntry?.error
                        ? "error"
                        : `stdout · ${outputLines} line${outputLines === 1 ? "" : "s"}`}
                  </span>
                  {drawer === "output" && rzEntry?.truncated ? (
                    <span data-rz-truncated="" className="shrink-0 font-normal text-patch-amber">output truncated at 256 KiB</span>
                  ) : null}
                </span>
                <span className="flex shrink-0 items-center gap-2">
                  {drawer === "output" ? (
                    <button
                      type="button"
                      onClick={copyOutput}
                      className="rounded-sm border border-border bg-well px-[7px] py-[2px] text-ash-lilac hover:text-soft-quartz"
                    >
                      {copied ? "Copied" : "Copy"}
                    </button>
                  ) : null}
                  <button
                    type="button"
                    aria-label="Close output"
                    onClick={closeDrawer}
                    className="inline-flex items-center gap-[6px] text-[calc(11px*var(--uv-ui-scale))] text-dim-fog hover:text-soft-quartz"
                  >
                    <kbd className="rounded-sm border border-border px-1 font-mono text-[calc(10px*var(--uv-ui-scale))]">Esc</kbd>
                    <span aria-hidden="true">×</span>
                  </button>
                </span>
              </div>
              {drawer === "help" ? (
                <div className="min-h-0 flex-1 overflow-auto p-1">
                  <table aria-label={`${prompt}> command help`} className="w-full table-fixed text-left text-[calc(12px*var(--uv-ui-scale))]">
                    <tbody>
                      {helpList.map((row) => (
                        <tr key={row.key}>
                          <td className="w-[180px] p-0 align-top">
                            <button
                              type="button"
                              data-help-row=""
                              aria-label={`Prefill ${row.fill.trim()}`}
                              onClick={() => prefill(row.fill)}
                              className="block w-full truncate rounded-md px-2 py-[2px] text-left font-mono text-soft-quartz hover:bg-elevated focus:bg-elevated focus:outline-none"
                            >
                              {row.usage}
                            </button>
                          </td>
                          <td className="px-2 align-top text-ash-lilac">{row.note}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <pre
                  data-rz-output=""
                  aria-live="polite"
                  tabIndex={0}
                  className={[
                    "m-0 min-h-0 flex-1 overflow-auto px-3 py-[10px] font-mono text-[calc(11.5px*var(--uv-ui-scale))] leading-[19px]",
                    rzEntry?.error ? "whitespace-pre-wrap break-words text-danger" : "whitespace-pre text-soft-quartz",
                  ].join(" ")}
                >
                  {rzEntry?.output === "" ? "(no output)" : rzEntry?.output}
                </pre>
              )}
              <div className="flex h-6 shrink-0 items-center justify-between gap-3 border-t border-border px-3 text-[calc(10.5px*var(--uv-ui-scale))] text-dim-fog">
                <span className="truncate">
                  {drawer === "help"
                    ? "Click any row to prefill, nothing runs"
                    : rzEntry?.error
                      ? "Command refused or failed"
                      : rzEntry?.prompt === "rz"
                        ? "Whitelisted rizin stdout · 256 KiB max"
                        : "uv> command output"}
                </span>
                {rzAvailable ? <span className="shrink-0">Ctrl+. switches uv&gt; / rz&gt;</span> : null}
              </div>
            </section>,
            document.body,
          )
        : null}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-2 py-1 min-[1100px]:flex-nowrap">
        <div className="flex min-w-0 flex-1 basis-[420px] items-center gap-2" data-dock-command="">
          {rzAvailable ? (
            <button
              type="button"
              aria-label={`Command mode: ${prompt}. Switch to ${mode === "rz" ? "uv" : "rz"} (Ctrl+.)`}
              title="Ctrl+. switches uv> and rz>"
              onClick={toggleMode}
              className={[
                "shrink-0 rounded-full border px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] hover:text-soft-quartz",
                mode === "rz" ? "border-horizon-glow text-soft-quartz" : "border-glass-white-10 text-lilac-beam",
              ].join(" ")}
            >
              {prompt}&gt;
            </button>
          ) : (
            <span className="shrink-0 font-mono text-[calc(12px*var(--uv-ui-scale))] text-lilac-beam">{prompt}&gt;</span>
          )}
          <button
            ref={helpButtonRef}
            type="button"
            aria-label={`Help: ${mode === "rz" ? "rz" : "uv"} commands`}
            aria-haspopup="dialog"
            aria-expanded={drawer === "help"}
            aria-controls={drawer === "help" ? drawerId : undefined}
            onClick={() => {
              if (drawer === "help") {
                closeDrawer();
              } else {
                setDrawer("help");
              }
            }}
            className="shrink-0 rounded-full border border-glass-white-10 px-2 font-mono text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac hover:text-soft-quartz"
          >
            ?
          </button>
          <input
            ref={inputRef}
            aria-label="Command line"
            placeholder={
              mode === "rz"
                ? "Read-only rizin command, e.g. px 32 @ 0x401000"
                : help
                  ? "Type a command (help for the list)"
                  : "Loading commands…"
            }
            value={input}
            readOnly={isRunning}
            aria-busy={isRunning}
            onChange={(event) => setInput(event.target.value)}
            onKeyDown={onKeyDown}
            spellCheck={false}
            autoComplete="off"
            className="min-w-0 flex-1 rounded-md border border-glass-white-10 bg-glass-white-04 px-2 py-[2px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none aria-busy:opacity-60"
          />
          {/* zone toujours montée : une région aria-live doit exister avant son texte */}
          <span aria-live="polite" className="flex min-w-0 max-w-[40%] shrink items-center">
            {shownResult ? (
              <button
                ref={statusButtonRef}
                type="button"
                data-command-result={shownResult.error ? "error" : "ok"}
                title={activeStatus && rzEntry ? `${shownResult.text} — click to reopen the last output` : shownResult.text}
                disabled={!(activeStatus && rzEntry)}
                onClick={() => setDrawer("output")}
                className={[
                  "min-w-0 truncate text-[calc(11px*var(--uv-ui-scale))] enabled:hover:underline",
                  shownResult.neutral ? "text-t2" : shownResult.error ? "text-danger" : "text-success",
                ].join(" ")}
              >
                {shownResult.neutral ? null : <span aria-hidden="true">{shownResult.error ? "✗ " : "✓ "}</span>}
                <span data-command-notice="">{shownResult.text}</span>
              </button>
            ) : null}
          </span>
          {mode === "uv"
            ? COMMAND_CHIPS.map((chip) => (
                <button
                  key={chip}
                  type="button"
                  aria-label={`Prefill ${chip}`}
                  title={`Prefill “${chip}”`}
                  onClick={() => {
                    setInput(chip === "help" ? "help" : `${chip} `);
                    inputRef.current?.focus();
                  }}
                  className="shrink-0 rounded-full border border-glass-white-10 px-2 font-mono text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac transition hover:text-soft-quartz max-[1099px]:hidden"
                >
                  {chip}
                </button>
              ))
            : null}
          {isRunning ? (
            <span role="status" className="text-[calc(11px*var(--uv-ui-scale))] text-lilac-beam">
              Running…
            </span>
          ) : null}
        </div>
        {actions}
      </div>

      {popupOpen ? (
        <ul
          role="listbox"
          aria-label="Command completions"
          className="max-h-[160px] overflow-y-auto border-t border-border bg-dock-bg"
        >
          {items.map((item, index) => (
            <li
              key={`${item.insert}-${index}`}
              role="option"
              aria-selected={completionIndex === index}
              ref={completionIndex === index ? selectedItemRef : undefined}
            >
              <button
                type="button"
                onMouseDown={(event) => {
                  // mousedown : on garde le focus dans la saisie
                  event.preventDefault();
                  setCompletionIndex(index);
                }}
                onClick={() => applyInsert(item.insert)}
                className={[
                  "flex w-full items-center gap-2 px-2 py-[2px] text-left",
                  completionIndex === index ? "bg-glass-white-04" : "",
                ].join(" ")}
              >
                <span className="w-[220px] shrink-0 truncate font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz">{item.usage}</span>
                <span className="truncate text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">{item.description}</span>
                {item.allowed ? null : <span className="ml-auto text-[calc(10px*var(--uv-ui-scale))] text-ash-lilac">not here</span>}
              </button>
            </li>
          ))}
        </ul>
      ) : null}

      {currentHelp ? (
        <p data-completion-help="" className="border-t border-glass-white-10 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
          <span className="font-mono text-ash-lilac">{currentHelp.usage}</span>
          {" · "}
          {currentHelp.description}
          {currentHelp.example ? ` · e.g. ${currentHelp.example}` : ""}
        </p>
      ) : null}

    </section>
  );
}

/** Historique du projet, tolérant au JSON invalide. */
export function readHistory(projectId: string): string[] {
  try {
    const raw = window.localStorage.getItem(commandHistoryKey(projectId));
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((entry): entry is string => typeof entry === "string") : [];
  } catch {
    return [];
  }
}

export function writeHistory(projectId: string, entries: string[]): void {
  try {
    window.localStorage.setItem(commandHistoryKey(projectId), JSON.stringify(entries.slice(-HISTORY_LIMIT)));
  } catch {
    // quota plein : l'historique de session suffit
  }
}
