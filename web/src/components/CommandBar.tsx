/**
 * Barre de commandes, en bas de l'espace de travail.
 *
 * Un seul point d'entrée (`POST /api/uv/command`) pour les deux modes : `uv`
 * (commun aux trois moteurs) et `rizin` (brut, sous liste blanche du service).
 * Le panneau se plie, la sortie se redimensionne, l'état et l'historique sont
 * mémorisés par projet.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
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

/** Clé de mémorisation du panneau ouvert/plie. */
/** Replié par défaut : nouvelle clé (« true » = déplié), l'ancienne valeur n'est pas reprise. */
export const COMMAND_BAR_OPEN_KEY = "uv.commandBar.expanded";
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
  engine: Engine;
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
  result?: { text: string; error: boolean } | null;
  /** Actions de patch (PatchBar), rendues à **droite** de la même rangée. */
  actions?: ReactNode;
}

/** Dernière sortie `rz>` montrée dans le tiroir. */
interface RzEntry {
  line: string;
  output: string;
  error: boolean;
  truncated: boolean;
}

function readMode(projectId: string, engine: Engine): CommandMode {
  if (engine !== "rizin") return "uv";
  try {
    return window.localStorage.getItem(commandModeKey(projectId)) === "rz" ? "rz" : "uv";
  } catch {
    return "uv";
  }
}

/** Commandes fréquentes : la puce préremplit le champ, sans l'exécuter. */
export const COMMAND_CHIPS = ["g", "x", "help"] as const;

interface LogEntry {
  id: number;
  prompt: "uv" | "rz";
  line: string;
  output: string;
  error: boolean;
}

export function CommandBar({
  projectId,
  engine,
  functions = [],
  onRun,
  focusSignal = 0,
  onReleaseFocus,
  loadHelp,
  busy: parentBusy = false,
  result = null,
  actions = null,
}: CommandBarProps) {
  const storedOpen = typeof window !== "undefined" ? window.localStorage.getItem(COMMAND_BAR_OPEN_KEY) : null;
  const [open, setOpen] = useState(storedOpen === "true");
  const [input, setInput] = useState("");
  const [log, setLog] = useState<LogEntry[]>([]);
  const [running, setRunning] = useState(false);
  const [storedMode, setStoredMode] = useState<CommandMode>(() => readMode(projectId, engine));
  /** Tiroir flottant : aide cliquable ou dernière sortie `rz>`. */
  const [drawer, setDrawer] = useState<"help" | "rz" | null>(null);
  const [rzEntry, setRzEntry] = useState<RzEntry | null>(null);
  /** Refus ou erreur `rz>` du dock, en rouge dans la zone de résultat. */
  const [rzNotice, setRzNotice] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const helpButtonRef = useRef<HTMLButtonElement | null>(null);
  const drawerId = useId();
  // `rz>` n'existe que sur un projet Rizin : ailleurs le dock reste en `uv>`
  const mode: CommandMode = engine === "rizin" ? storedMode : "uv";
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
  const outputRef = useRef<HTMLDivElement | null>(null);
  /** Une seule commande à la fois (Ghidra : 10 à 18 s). */
  const busy = useRef(false);
  const nextId = useRef(1);

  useEffect(() => {
    window.localStorage.setItem(COMMAND_BAR_OPEN_KEY, open ? "true" : "false");
  }, [open]);

  useEffect(() => {
    setHistory(readHistory(projectId));
    setHistoryIndex(null);
    setStoredMode(readMode(projectId, engine));
    setDrawer(null);
    setRzEntry(null);
    setRzNotice(null);
  }, [projectId, engine]);

  const changeMode = useCallback(
    (next: CommandMode) => {
      setStoredMode(next);
      setRzNotice(null);
      try {
        window.localStorage.setItem(commandModeKey(projectId), next);
      } catch {
        // quota plein : le mode vaut pour la session
      }
    },
    [projectId],
  );

  // `:` (Workspace) : on ouvre le panneau et on donne le focus.
  useEffect(() => {
    if (focusSignal === 0) return;
    setOpen(true);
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

  // La sortie suit le bas.
  useEffect(() => {
    const element = outputRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [log, running]);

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
    if (!open) {
      setCompletion(null);
      return;
    }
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
  }, [input, mode, open]);

  // l'entrée sélectionnée reste visible dans le popup (8 lignes max)
  useEffect(() => {
    const element = selectedItemRef.current;
    if (element && typeof element.scrollIntoView === "function") {
      element.scrollIntoView({ block: "nearest" });
    }
  }, [completionIndex]);

  const append = useCallback((entry: Omit<LogEntry, "id">) => {
    setLog((current) => [...current, { ...entry, id: nextId.current++ }]);
  }, []);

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
      // la sortie doit se voir : une commande lancée replié déplie la barre
      setOpen(true);
      setInput("");
      setHistoryIndex(null);
      const nextHistory = [...readHistory(projectId), line].slice(-HISTORY_LIMIT);
      writeHistory(projectId, nextHistory);
      setHistory(nextHistory);
      let movedFocus = false;
      setRzNotice(null);
      try {
        if (mode === "rz") {
          // `rz>` : la sortie va dans le tiroir (stdout en monospace), pas dans le journal
          const raw = await onRun(line, "rz");
          setRzEntry({ line, output: raw.output ?? "", error: false, truncated: raw.truncated === true });
          setDrawer("rz");
          return;
        }
        const result = await onRun(line, mode);
        // `goto` qui sélectionne une instruction : la vue a pris le focus, on ne
        // le reprend pas (règle C1 inchangée pour toutes les autres commandes)
        movedFocus = Boolean(result.effects?.navigateAddress);
        if (movedFocus) movedFocus = true;
        append({ prompt, line, output: result.output ?? "", error: false });
      } catch (cause) {
        // `403 forbidden-command`, `400 invalid-command`, `422` : message du service
        const message = cause instanceof Error ? cause.message : String(cause);
        if (mode === "rz") {
          // le refus est rouge dans le résultat du dock **et** dans le tiroir
          setRzNotice(message);
          setRzEntry({ line, output: message, error: true, truncated: false });
          setDrawer("rz");
        } else {
          append({ prompt, line, output: message, error: true });
        }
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
    [append, mode, onRun, projectId, prompt],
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
      if (engine !== "rizin") return;
      event.preventDefault();
      changeMode(mode === "rz" ? "uv" : "rz");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [changeMode, engine, mode]);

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
      if (drawerRef.current?.contains(target) || helpButtonRef.current?.contains(target)) return;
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
    setOpen(true);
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

  const shownResult = rzNotice ? { text: rzNotice, error: true } : result;
  const toggleMode = () => changeMode(mode === "rz" ? "uv" : "rz");

  return (
    <section
      aria-label="Command bar"
      data-command-bar={open ? "open" : "closed"}
      data-command-mode={mode}
      className="relative shrink-0"
    >
      {drawer ? (
        <div
          ref={drawerRef}
          id={drawerId}
          role={drawer === "help" ? "dialog" : "region"}
          aria-label={drawer === "help" ? (mode === "rz" ? "rz> commands" : "uv> commands") : "rz> output"}
          data-command-drawer={drawer}
          className="absolute bottom-full left-2 z-30 mb-2 flex max-h-[min(50vh,360px)] w-[min(640px,calc(100%-16px))] flex-col overflow-hidden rounded-xl border border-border bg-island shadow-lg"
        >
          <div className="flex shrink-0 items-center gap-2 border-b border-border px-3 py-1 text-[calc(11px*var(--uv-ui-scale))]">
            <span className="font-mono text-lilac-beam">
              {drawer === "help" ? `${mode === "rz" ? "rz" : "uv"}> commands` : `rz> ${rzEntry?.line ?? ""}`}
            </span>
            {drawer === "help" ? (
              <span className="text-dim-fog">click to prefill, nothing runs</span>
            ) : rzEntry?.truncated ? (
              <span data-rz-truncated="" className="text-patch-amber">output truncated at 256 KiB</span>
            ) : null}
            <span className="ml-auto flex items-center gap-2">
              {drawer === "rz" ? (
                <button
                  type="button"
                  onClick={copyOutput}
                  className="rounded-full border border-border px-3 py-[1px] text-ash-lilac hover:text-soft-quartz"
                >
                  {copied ? "Copied" : "Copy"}
                </button>
              ) : null}
              <button
                type="button"
                aria-label="Close drawer"
                onClick={closeDrawer}
                className="rounded-full border border-border px-2 py-[1px] text-ash-lilac hover:text-soft-quartz"
              >
                ✕
              </button>
            </span>
          </div>
          {drawer === "help" ? (
            <div className="min-h-0 flex-1 overflow-auto p-1">
              <table aria-label={mode === "rz" ? "rz> command help" : "uv> command help"} className="w-full table-fixed text-left text-[calc(12px*var(--uv-ui-scale))]">
                <tbody>
                  {(mode === "rz"
                    ? rzList.map((entry) => ({ key: entry.name, usage: entry.usage, note: entry.description, fill: `${entry.name} ` }))
                    : helpRows.map((entry) => ({
                        key: entry.name,
                        usage: entry.usage,
                        note: [entry.aliases.length > 0 ? `alias ${entry.aliases.join(", ")}` : "", entry.description ?? ""]
                          .filter(Boolean)
                          .join(" · "),
                        fill: `${entry.name} `,
                      }))
                  ).map((row) => (
                    <tr key={row.key}>
                      <td className="w-[220px] p-0 align-top">
                        <button
                          type="button"
                          data-help-row=""
                          aria-label={`Prefill ${row.fill.trim()}`}
                          onClick={() => prefill(row.fill)}
                          className="block w-full truncate rounded px-2 py-[2px] text-left font-mono text-soft-quartz hover:bg-elevated focus:bg-elevated focus:outline-none"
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
                "min-h-0 flex-1 overflow-auto px-3 py-2 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px]",
                rzEntry?.error ? "whitespace-pre-wrap break-words text-danger" : "whitespace-pre text-soft-quartz",
              ].join(" ")}
            >
              {rzEntry?.output === "" ? "(no output)" : rzEntry?.output}
            </pre>
          )}
        </div>
      ) : null}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-2 py-1 min-[1100px]:flex-nowrap">
        <div className="flex min-w-0 flex-1 basis-[420px] items-center gap-2" data-dock-command="">
          <button
            type="button"
            aria-label={open ? "Collapse command bar" : "Expand command bar"}
            aria-expanded={open}
            onClick={() => {
              setOpen((current) => !current);
              if (open) onReleaseFocus?.();
            }}
            className="rounded border border-glass-white-10 px-2 text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac hover:text-soft-quartz"
          >
            {open ? "▾" : "▸"}
          </button>
          {engine === "rizin" ? (
            <button
              type="button"
              aria-label={`Command mode: ${prompt}. Switch to ${mode === "rz" ? "uv" : "rz"} (Ctrl+.)`}
              title="Ctrl+. switches uv> and rz>"
              onClick={toggleMode}
              className={[
                "shrink-0 rounded border px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] hover:text-soft-quartz",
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
            className="min-w-0 flex-1 rounded border border-glass-white-10 bg-glass-white-04 px-2 py-[2px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none aria-busy:opacity-60"
          />
          {/* zone toujours montée : une région aria-live doit exister avant son texte */}
          <span
            aria-live="polite"
            data-command-result={shownResult ? (shownResult.error ? "error" : "ok") : undefined}
            title={shownResult?.text}
            className={[
              "min-w-0 max-w-[40%] shrink truncate text-[calc(11px*var(--uv-ui-scale))]",
              shownResult ? (shownResult.error ? "text-danger" : "text-success") : "",
            ].join(" ")}
          >
            {shownResult ? (
              <>
                <span aria-hidden="true">{shownResult.error ? "✗ " : "✓ "}</span>
                <span data-command-notice="">{shownResult.text}</span>
              </>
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
                    setOpen(true);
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
          {open && mode === "uv" ? (
            <button
              type="button"
              aria-label="Clear output"
              onClick={() => setLog([])}
              className="rounded border border-glass-white-10 px-2 text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac hover:text-soft-quartz"
            >
              Clear
            </button>
          ) : null}
        </div>
        {actions}
      </div>

      {open && popupOpen ? (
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

      {open && currentHelp ? (
        <p data-completion-help="" className="border-t border-glass-white-10 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
          <span className="font-mono text-ash-lilac">{currentHelp.usage}</span>
          {" · "}
          {currentHelp.description}
          {currentHelp.example ? ` · e.g. ${currentHelp.example}` : ""}
        </p>
      ) : null}

      {open && (log.length > 0 || input.trim() === "help" || input.trim() === "?") ? (
        <div
          ref={outputRef}
          aria-live="polite"
          data-command-output=""
          className="max-h-[160px] min-h-[48px] overflow-auto border-t border-glass-white-10 px-2 py-1 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px] resize-y"
        >
          {log.map((entry) => (
            <div key={entry.id} data-log-entry={entry.error ? "error" : "output"}>
              <div className="text-lilac-beam">
                {entry.prompt}&gt; <span className="text-soft-quartz">{entry.line}</span>
              </div>
              {entry.output.length > 0 ? (
                <pre
                  className={[
                    "whitespace-pre-wrap",
                    entry.error ? "text-danger" : "text-ash-lilac",
                  ].join(" ")}
                >
                  {entry.output}
                </pre>
              ) : null}
            </div>
          ))}
          {input.trim() === "help" || input.trim() === "?" ? (
            <table aria-label="Command help" className="mt-1 w-full text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac">
              <tbody>
                {helpRows.map((entry) => (
                  <tr key={entry.name}>
                    <td className="w-[120px] pr-2 text-soft-quartz">{entry.usage}</td>
                    <td>{entry.aliases.length > 0 ? `alias ${entry.aliases.join(", ")}` : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
        </div>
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
