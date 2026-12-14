/**
 * Tiroir Scripts (Ghidra, G12, `docs/CONTRACT-scripts.md` et `design/ultraviolet/scripts/SPEC.md`) :
 * plein-largeur, ancré en bas au-dessus de la barre de commandes. Trois colonnes — bibliothèque,
 * éditeur + arguments + Run/Stop, sortie. Le suivi du run (`runner`) vit dans le Workspace : fermer le
 * tiroir n'interrompt ni le sondage ni l'état. Échap ferme, Ctrl+Entrée lance, Ctrl+S enregistre.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { service } from "../api/service";
import type { ScriptInfo } from "../api/types";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { duplicateName, newScriptSource, renameScriptClass, SCRIPT_NAME_PATTERN, scriptClassName, scriptDrafts, scriptPathFor } from "../lib/script-templates";
import type { ScriptRunApi } from "../lib/use-script-run";
import { CANCEL_CLASS, SAVE_CLASS } from "./InlineEditor";
import { SECONDARY_CLASS } from "./InlineRefPopover";
import { matchesQuery, ORIGIN_LABEL, ScriptLibrary } from "./ScriptLibrary";
import { ScriptEditor } from "./ScriptEditor";
import { ScriptOutputPane } from "./ScriptOutputPane";
import { Segmented } from "./Segmented";

type OriginFilter = "all" | "user" | "builtin";

interface Doc {
  path: string;
  /** Texte enregistré. */
  base: string;
  /** Texte de l'éditeur (brouillon). */
  text: string;
  readOnly: boolean;
}

interface Props {
  capabilities?: CapabilityGate;
  runner: ScriptRunApi;
  /** Annule le dernier run (annulation du Workspace) ; rejette si le service refuse. */
  onUndo: () => Promise<void>;
  onClose: () => void;
}

const message = (cause: unknown, fallback: string): string => (cause instanceof Error && cause.message ? cause.message : fallback);

const byCategoryThenName = (a: ScriptInfo, b: ScriptInfo): number =>
  a.category.localeCompare(b.category) || a.name.toLowerCase().localeCompare(b.name.toLowerCase());

export function ScriptsDrawer({ capabilities = PERMISSIVE_GATE, runner, onUndo, onClose }: Props) {
  const canRead = capabilities.can("scripts", "read");
  const canWrite = capabilities.can("scripts", "write");
  const canRun = capabilities.can("scripts", "run");
  const canStop = capabilities.can("scripts", "stop");

  const [scripts, setScripts] = useState<ScriptInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [origin, setOrigin] = useState<OriginFilter>("all");
  const [query, setQuery] = useState("");
  const [doc, setDoc] = useState<Doc | null>(null);
  const [docError, setDocError] = useState<string | null>(null);
  const [args, setArgs] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [undoing, setUndoing] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [newError, setNewError] = useState<string | null>(null);
  const root = useRef<HTMLElement | null>(null);
  const alive = useRef(true);
  const selectToken = useRef(0);

  useEffect(() => {
    alive.current = true;
    root.current?.focus();
    return () => {
      alive.current = false;
    };
  }, []);

  const reload = useCallback(() => {
    setLoading(true);
    setListError(null);
    service.scripts
      .list()
      .then((list) => {
        if (alive.current) setScripts(list);
      })
      .catch((cause: unknown) => {
        if (alive.current) setListError(message(cause, "The scripts could not be loaded."));
      })
      .finally(() => {
        if (alive.current) setLoading(false);
      });
  }, []);
  useEffect(reload, [reload]);

  const select = useCallback(
    (script: Pick<ScriptInfo, "path">) => {
      const token = (selectToken.current += 1);
      setNotice(null);
      setDocError(null);
      service.scripts
        .source(script.path)
        .then((loaded) => {
          if (!alive.current || token !== selectToken.current) return;
          const draft = loaded.readOnly ? undefined : scriptDrafts.get(loaded.path);
          setDoc({ path: loaded.path, base: loaded.source, text: draft ?? loaded.source, readOnly: loaded.readOnly });
        })
        .catch((cause: unknown) => {
          if (alive.current && token === selectToken.current) setDocError(message(cause, "The script could not be opened."));
        });
    },
    [],
  );

  const edit = (text: string) => {
    setDoc((current) => {
      if (!current || current.readOnly) return current;
      if (text === current.base) scriptDrafts.delete(current.path);
      else scriptDrafts.set(current.path, text);
      return { ...current, text };
    });
  };

  const upsert = (info: ScriptInfo) =>
    setScripts((list) => [...list.filter((item) => item.path !== info.path), info].sort(byCategoryThenName));

  const dirty = doc !== null && !doc.readOnly && doc.text !== doc.base;
  const current = doc ? scripts.find((script) => script.path === doc.path) : undefined;

  const save = useCallback(async (): Promise<boolean> => {
    if (!doc || doc.readOnly || !canWrite) return false;
    setSaving(true);
    setNotice(null);
    try {
      const info = await service.scripts.save(doc.path, doc.text);
      scriptDrafts.delete(doc.path);
      if (alive.current) {
        upsert(info);
        setDoc((now) => (now && now.path === doc.path ? { ...now, base: doc.text } : now));
      }
      return true;
    } catch (cause) {
      if (alive.current) setNotice(message(cause, "The script could not be saved."));
      return false;
    } finally {
      if (alive.current) setSaving(false);
    }
  }, [canWrite, doc]);

  const run = useCallback(async () => {
    if (!doc || !canRun || runner.starting || runner.run?.phase === "running") return;
    setNotice(null);
    if (dirty && !(await save())) return;
    try {
      await runner.start(doc.path, args);
    } catch (cause) {
      if (alive.current) setNotice(message(cause, "The script could not be started."));
    }
  }, [args, canRun, dirty, doc, runner, save]);

  const duplicate = async () => {
    if (!doc || !doc.readOnly || !canWrite) return;
    const base = scriptClassName(doc.path.slice(doc.path.lastIndexOf("/") + 1));
    const name = duplicateName(base, scripts);
    if (!SCRIPT_NAME_PATTERN.test(name)) {
      setNotice("This script cannot be duplicated.");
      return;
    }
    setNotice(null);
    try {
      const info = await service.scripts.save(scriptPathFor(name), renameScriptClass(doc.text, base, name));
      if (!alive.current) return;
      upsert(info);
      select(info);
    } catch (cause) {
      if (alive.current) setNotice(message(cause, "The script could not be duplicated."));
    }
  };

  const create = async () => {
    const name = newName.trim();
    if (!SCRIPT_NAME_PATTERN.test(name)) {
      setNewError("Use letters, digits and _, starting with a letter.");
      return;
    }
    if (scripts.some((script) => script.path === scriptPathFor(name))) {
      setNewError("A script with this name already exists.");
      return;
    }
    try {
      const info = await service.scripts.save(scriptPathFor(name), newScriptSource(name));
      if (!alive.current) return;
      upsert(info);
      setCreating(false);
      setNewName("");
      setNewError(null);
      select(info);
    } catch (cause) {
      if (alive.current) setNewError(message(cause, "The script could not be created."));
    }
  };

  const undo = async () => {
    setUndoing(true);
    setNotice(null);
    try {
      await onUndo();
      if (alive.current) runner.markUndone();
    } catch (cause) {
      if (alive.current) setNotice(message(cause, "The change could not be undone."));
    } finally {
      if (alive.current) setUndoing(false);
    }
  };

  const originScripts = useMemo(() => scripts.filter((script) => origin === "all" || script.origin === origin), [origin, scripts]);
  const shownCount = useMemo(() => originScripts.filter((script) => matchesQuery(script, query)).length, [originScripts, query]);
  const running = runner.run?.phase === "running";

  const status = doc
    ? doc.readOnly
      ? "Built-in · Read-only"
      : dirty
        ? "User · Modified"
        : "User"
    : "";

  return (
    <section
      ref={root}
      role="dialog"
      aria-label="Scripts"
      data-scripts-drawer=""
      tabIndex={-1}
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          onClose();
          return;
        }
        if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
          event.preventDefault();
          event.stopPropagation();
          void run();
        }
      }}
      className="uv-island relative h-[380px] max-h-[50vh] shrink-0 outline-none"
    >
      <header className="uv-island-head">
        <span className="flex items-center gap-3 whitespace-nowrap">
          <h2 className="text-[calc(12px*var(--uv-ui-scale))] font-medium text-t1">Scripts</h2>
          <Segmented
            label="Script origin"
            size="sm"
            segments={(["all", "user", "builtin"] as const).map((id) => ({
              id,
              label: id === "all" ? "All" : ORIGIN_LABEL[id],
              pressed: origin === id,
              onClick: () => setOrigin(id),
            }))}
          />
          <span data-script-count="" className="text-[calc(11.5px*var(--uv-ui-scale))] text-t2">
            {shownCount} {shownCount === 1 ? "script" : "scripts"}
          </span>
        </span>
        <span className="flex items-center gap-2">
          {canWrite ? (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
                setNewError(null);
              }}
              className={SECONDARY_CLASS}
            >
              New
            </button>
          ) : null}
          <button type="button" onClick={onClose} className={CANCEL_CLASS}>
            Close
          </button>
        </span>
      </header>

      <div className="grid min-h-0 flex-1 grid-cols-[260px_minmax(0,1fr)_360px]">
        <ScriptLibrary
          scripts={originScripts}
          selected={doc?.path ?? null}
          onSelect={select}
          query={query}
          onQuery={setQuery}
          loading={loading}
          error={listError}
          onRetry={reload}
          top={
            creating ? (
              <form
                data-script-new=""
                onSubmit={(event) => {
                  event.preventDefault();
                  void create();
                }}
                onKeyDown={(event) => {
                  if (event.key !== "Escape") return;
                  event.preventDefault();
                  event.stopPropagation();
                  setCreating(false);
                  setNewError(null);
                }}
                className="flex shrink-0 flex-col gap-1 px-2 pb-2"
              >
                <div className="flex items-center gap-1">
                  <input
                    autoFocus
                    type="text"
                    aria-label="New script name"
                    placeholder="Script name"
                    value={newName}
                    onChange={(event) => {
                      setNewName(event.target.value);
                      setNewError(null);
                    }}
                    spellCheck={false}
                    autoComplete="off"
                    className="h-[26px] min-w-0 flex-1 rounded-md border border-glass-white-10 bg-glass-white-04 px-2 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-t3 focus:border-horizon-glow focus:outline-none"
                  />
                  <button type="submit" className={SAVE_CLASS}>
                    Create
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCreating(false);
                      setNewError(null);
                    }}
                    className={CANCEL_CLASS}
                  >
                    Cancel
                  </button>
                </div>
                {newError ? (
                  <p role="alert" className="text-[calc(11px*var(--uv-ui-scale))] text-danger">
                    {newError}
                  </p>
                ) : null}
              </form>
            ) : null
          }
        />

        <div data-script-editor-column="" className="flex min-h-0 min-w-0 flex-col">
          {doc ? (
            <>
              <div className="flex min-h-[36px] shrink-0 items-center justify-between gap-2 border-b border-border px-3">
                <span className="flex min-w-0 items-baseline gap-2">
                  <span className="min-w-0 truncate font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t1" title={doc.path}>
                    {doc.path}
                  </span>
                  <span data-script-origin="" className="shrink-0 whitespace-nowrap text-[calc(11px*var(--uv-ui-scale))] text-t3">
                    {status}
                  </span>
                </span>
                {canWrite ? (
                  doc.readOnly ? (
                    <button type="button" onClick={() => void duplicate()} className={SECONDARY_CLASS}>
                      Duplicate
                    </button>
                  ) : (
                    <button type="button" onClick={() => void save()} disabled={!dirty || saving} className={SAVE_CLASS}>
                      Save
                    </button>
                  )
                ) : null}
              </div>
              {current?.description ? (
                <p className="shrink-0 px-3 py-1 text-[calc(11.5px*var(--uv-ui-scale))] text-t2">{current.description}</p>
              ) : null}
              <ScriptEditor value={doc.text} readOnly={doc.readOnly || !canRead} onChange={edit} onSave={() => void save()} ariaLabel={`Source of ${doc.path}`} />
            </>
          ) : (
            <div className="flex min-h-0 flex-1 items-center justify-center px-3 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">
              {docError ? <span role="alert" className="text-danger">{docError}</span> : "Select a script to see its source."}
            </div>
          )}

          {notice ? (
            <p role="alert" data-script-notice="" className="shrink-0 px-3 pb-1 text-[calc(11.5px*var(--uv-ui-scale))] text-danger">
              {notice}
            </p>
          ) : null}

          <div className="flex min-h-[36px] shrink-0 items-center gap-2 border-t border-border px-3">
            <label htmlFor="script-args" className="shrink-0 text-[calc(11.5px*var(--uv-ui-scale))] text-t2">
              Args
            </label>
            <input
              id="script-args"
              type="text"
              value={args}
              onChange={(event) => setArgs(event.target.value)}
              placeholder="Optional arguments (e.g. main entry_main)"
              spellCheck={false}
              autoComplete="off"
              className="h-[26px] min-w-0 flex-1 rounded-md border border-glass-white-10 bg-glass-white-04 px-2 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-t3 focus:border-horizon-glow focus:outline-none"
            />
            {running && canStop ? (
              <button type="button" onClick={() => void runner.stop().catch((cause: unknown) => setNotice(message(cause, "The script could not be stopped.")))} className={`${SECONDARY_CLASS} border-danger-line text-danger hover:text-danger`}>
                Stop
              </button>
            ) : (
              <button type="button" onClick={() => void run()} disabled={!doc || !canRun || runner.starting || running} className={SAVE_CLASS}>
                Run
              </button>
            )}
          </div>
        </div>

        <ScriptOutputPane run={runner.run} onUndo={() => void undo()} undoing={undoing} onClear={runner.clear} />
      </div>
    </section>
  );
}
