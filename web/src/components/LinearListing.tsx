/**
 * Listing linéaire (`GET /api/uv/disasm/linear`) : le désassemblage autour d'une
 * adresse, y compris **hors fonction**, pour corriger l'analyse comme dans IDA.
 *
 * Le rendu d'une ligne vient de `DisasmLine`, partagé avec `DisasmView` : même
 * balisage, même adresse façon IDA, mêmes octets optionnels. Les lignes
 * `kind: "undefined"` sont atténuées, un en-tête nomme la fonction quand on y
 * entre, et les touches P/U/C/A corrigent la ligne sélectionnée.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useCodeMetrics } from "../lib/layout-prefs";
import type { LinearLine } from "../api/types";
import { commandForKey } from "../lib/command-keys";
import { patchActionForKey, patchCommand } from "../lib/patch-keys";
import { patchAt } from "../lib/patch-range";
import { PatchAsmEditor } from "./PatchAsmEditor";
import type { Patch } from "../api/types";
import { DisasmLineRow } from "./DisasmLineRow";
import { branchKindOf } from "../lib/branch";
import { branchOutcome } from "../lib/branch-outcome";
import { toggleExplainPreference, useExplainPreference } from "../lib/asm-explain-pref";
import { InlineEditor } from "./InlineEditor";

/** Taille des pages du défilement infini (bornes du contrat : 200 / 2000). */
export const PAGE_AFTER = 500;
export const PAGE_BEFORE = 200;

export interface LinearListingProps {
  /** Ligne courante de l'émulation (mode Debug). */
  emuPc?: string | null;
  /** Drapeaux et registres au moment de la pause (`null` hors pause). */
  emuFlags?: { flags: Record<string, number>; regs: Record<string, string> } | null;
  /** Adresses portant un point d'arrêt. */
  emuBreakpoints?: string[];
  /** Adresses couvertes (liseré --uv-emu-cov). */
  emuCoverage?: string[];
  /** Clic droit sur une pastille : condition / action. */
  onEmuBreakpointMenu?: (address: string) => void;
  /** Adresse sélectionnée, remontée (F2 / F4 suivent la sélection). */
  onEmuCursor?: (address: string | null) => void;
  /** Adresse d'ouverture (celle du champ « G » ou de `navigate`). */
  address: string;
  /** Ouvre la fonction qui contient la ligne (double-clic, en-tête). */
  onOpenFunction: (functionId: string, address?: string) => void;
  /** Envoie une ligne de commande (`p 0x…`), une seule à la fois. */
  onCommand: (line: string) => Promise<void>;
  /** Charge une page ; injecté pour les tests. */
  load?: (address: string, options: { before?: number; after?: number }) => Promise<LinearLine[]>;
  /** Charge la valeur de type courante (éditeur `D`). */
  loadType?: (address: string) => Promise<string>;
  /** Une commande est-elle déjà en vol ? */
  busy?: boolean;
  /** Patchs à surligner (`uv-patched`) et à proposer au revert. */
  patches?: Patch[];
  /** Écrit un patch d'assembleur ; le parent applique les effets. */
  onPatchAsm?: (address: string, asm: string) => Promise<void>;
  /**
   * Le parent demande le focus après un `goto` : on le pose **ici**, une fois la
   * vue montée (et après l'arrivée des lignes), jamais depuis un `setTimeout`
   * lancé à l'aveugle par l'appelant.
   */
  autoFocus?: boolean;
  /** Appelé une fois le focus posé, pour que le parent remette le drapeau à zéro. */
  onFocused?: () => void;
}

/** Normalise une adresse (`0x…`, `…` hexadécimal) en minuscules `0x…`. */
export function normalizeListingAddress(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (trimmed.length === 0) return "";
  return trimmed.startsWith("0x") ? trimmed : `0x${trimmed}`;
}

const addressValue = (address: string): number => Number.parseInt(address, 16);

export function LinearListing({
  emuPc = null,
  emuFlags = null,
  emuBreakpoints = [],
  emuCoverage = [],
  onEmuBreakpointMenu,
  onEmuCursor,
  address,
  onOpenFunction,
  onCommand,
  load,
  loadType,
  busy = false,
  patches = [],
  onPatchAsm,
  autoFocus = false,
  onFocused,
}: LinearListingProps) {
  const start = useMemo(() => normalizeListingAddress(address), [address]);
  const [lines, setLines] = useState<LinearLine[]>([]);
  // Issue d'un saut conditionnel sur la ligne `pc` (le listing n'a pas d'`AsmLine`)
  const emuBranch = useMemo<"taken" | "not-taken" | null>(() => {
    if (!emuPc || !emuFlags) return null;
    const line = lines.find((entry) => entry.address.toLowerCase() === emuPc.toLowerCase());
    if (!line) return null;
    const [mnemonic = ""] = line.disasm.trim().split(/\s+/);
    return branchKindOf(mnemonic) === "cjump" ? branchOutcome(mnemonic, emuFlags.flags, emuFlags.regs) : null;
  }, [emuFlags, emuPc, lines]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** Adresse sélectionnée (celle que les touches corrigent). */
  const [selected, setSelected] = useState(start);

  /** La sélection remonte au parent, quelle qu'en soit l'origine (g, flèches, clic). */
  useEffect(() => {
    onEmuCursor?.(selected ?? null);
  }, [onEmuCursor, selected]);

  /**
   * Mode Debug : à l'arrêt, le listing défile jusqu'à `pc`. Le calcul se fait
   * **après** le rendu des lignes (dépendance sur `lines`), avec la même
   * arithmétique que `g` : `scrollTop` sur le scroller, jamais `scrollIntoView`
   * (qui déplace la page et laissait la ligne hors de vue).
   */
  useEffect(() => {
    if (!emuPc) return;
    const element = scroller.current;
    if (!element) return;
    const index = lines.findIndex((line) => line.address.toLowerCase() === emuPc.toLowerCase());
    if (index < 0) return;
    const height = element.clientHeight || 400;
    element.scrollTop = Math.max(0, index * ROW_HEIGHT - Math.max(0, (height - ROW_HEIGHT) / 2));
    setSelected(lines[index].address);
  }, [emuPc, lines]);
  /** Explication des mnémoniques (préférence partagée avec les vues ASM). */
  const explain = useExplainPreference();
  /** Éditeur d'assembleur ouvert (Shift+A). */
  const [asmEditor, setAsmEditor] = useState<{ address: string; initial: string } | null>(null);
  const [typeEditor, setTypeEditor] = useState<{ address: string; value: string; saving: boolean; error: string | null } | null>(
    null,
  );
  const { rowHeight: ROW_HEIGHT } = useCodeMetrics();
  const scroller = useRef<HTMLDivElement | null>(null);
  /** Évite d'empiler les chargements quand on reste en bas. */
  const loadingPage = useRef(false);
  /** Bornes des pages déjà chargées, pour ne pas redemander deux fois. */
  const lowest = useRef(start);
  const highest = useRef(start);

  const fetchPage = useCallback(
    async (at: string, options: { before?: number; after?: number }) => {
      if (!load) return;
      try {
        setError(null);
        const page = await load(at, options);
        setLines((current) => mergeLines(current, page));
        for (const line of page) {
          const value = addressValue(line.address);
          if (Number.isFinite(value)) {
            if (value < addressValue(lowest.current)) lowest.current = line.address;
            if (value > addressValue(highest.current)) highest.current = line.address;
          }
        }
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [load],
  );

  // Ouverture / changement d'adresse : une page fraîche, sélection sur place.
  useEffect(() => {
    if (start.length === 0) return;
    lowest.current = start;
    highest.current = start;
    setLines([]);
    setSelected(start);
    setLoading(true);
    void fetchPage(start, { before: 0, after: PAGE_AFTER }).finally(() => setLoading(false));
  }, [start, fetchPage]);

  /** Défilement infini : 500 de plus en bas, 200 de plus en haut. */
  const onScroll = useCallback(() => {
    const element = scroller.current;
    if (!element || loadingPage.current) return;
    const nearBottom = element.scrollHeight - element.scrollTop - element.clientHeight < 120;
    const nearTop = element.scrollTop < 40;
    if (!nearBottom && !nearTop) return;
    loadingPage.current = true;
    const target = nearBottom ? highest.current : lowest.current;
    void fetchPage(target, nearBottom ? { before: 0, after: PAGE_AFTER } : { before: PAGE_BEFORE, after: 0 }).finally(
      () => {
        loadingPage.current = false;
      },
    );
  }, [fetchPage]);

  /**
   * Ouverture de l'éditeur : la ligne éditée reste à l'écran, sans remonter ni
   * envoyer le défilement en bas (`block: "nearest"` ne bouge pas s'il faut).
   */
  useEffect(() => {
    if (!asmEditor) return;
    const row = scroller.current?.querySelector<HTMLElement>(`[data-linear-row="${asmEditor.address}"]`);
    if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "nearest" });
  }, [asmEditor]);

  // Focus demandé par un `goto` : uniquement une fois la vue rendue (les lignes
  // peuvent arriver après le changement d'onglet).
  useEffect(() => {
    if (!autoFocus) return;
    const pane = scroller.current;
    if (!pane) return;
    // on attend la fin du chargement : la vue est montée *et* les lignes rendues
    if (loading) return;
    pane.tabIndex = -1;
    pane.focus({ preventScroll: true });
    onFocused?.();
  }, [autoFocus, loading, lines.length, onFocused]);

  /** Touches P/U/C/A sur la ligne sélectionnée (jamais dans un champ). */
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      // Shift+E bascule l'explication des mnémoniques, comme dans les vues ASM
      if (event.key === "E" && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        toggleExplainPreference();
        return;
      }
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;
      if (busy) return;
      const line = lines.find((entry) => entry.address === selected);
      if (!line) return;
      // AVANT `commandForKey`, qui met la touche en minuscule : Shift+A ne doit
      // pas devenir `a <addr>` (define-string)
      const patchAction = patchActionForKey({
        key: event.key,
        shiftKey: event.shiftKey,
        ctrlKey: event.ctrlKey,
        metaKey: event.metaKey,
        altKey: event.altKey,
      });
      if (patchAction) {
        event.preventDefault();
        if (patchAction === "assemble") {
          setAsmEditor({ address: line.address, initial: line.disasm });
          return;
        }
        void onCommand(patchCommand(patchAction, line.address) ?? "").catch(() => undefined);
        return;
      }
      const command = commandForKey(event.key, {
        address: line.address,
        functionStart: Boolean(line.function) && line.address === startOfFunction(lines, line),
      });
      if (!command) return;
      event.preventDefault();
      // le message d'erreur est déjà affiché par le parent
      void onCommand(command).catch(() => undefined);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, lines, onCommand, selected]);

  /** `D` : éditeur de type, puis `d <addr> <type>`. */
  const openTypeEditor = useCallback(async () => {
    const line = lines.find((entry) => entry.address === selected);
    if (!line || busy) return;
    const value = loadType ? await loadType(line.address).catch(() => "") : "";
    setTypeEditor({ address: line.address, value, saving: false, error: null });
  }, [busy, lines, loadType, selected]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "d" || event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;
      if (typeEditor) return;
      event.preventDefault();
      void openTypeEditor();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openTypeEditor, typeEditor]);

  const submitType = useCallback(async () => {
    if (!typeEditor) return;
    const type = typeEditor.value.trim();
    if (type.length === 0) {
      setTypeEditor(null);
      return;
    }
    setTypeEditor({ ...typeEditor, saving: true, error: null });
    try {
      await onCommand(`d ${typeEditor.address} ${type}`);
      setTypeEditor(null);
    } catch (cause) {
      setTypeEditor({ ...typeEditor, saving: false, error: cause instanceof Error ? cause.message : String(cause) });
    }
  }, [onCommand, typeEditor]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="shrink-0 border-b border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog" role="status">
        Linear listing at <span className="font-mono text-soft-quartz">{start || "—"}</span> · {lines.length} lines ·
        P create function · U undefine · C disassemble · D data · A string
      </div>
      {error ? (
        <p role="alert" className="shrink-0 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : null}
      {asmEditor && onPatchAsm ? (
        <div className="shrink-0 border-t border-glass-white-10 p-2">
          <PatchAsmEditor
            address={asmEditor.address}
            initial={asmEditor.initial}
            onCommit={async (address, asm) => {
              await onPatchAsm(address, asm);
              setAsmEditor(null);
            }}
            onCancel={() => setAsmEditor(null)}
          />
        </div>
      ) : null}


      <div
        ref={scroller}
        onScroll={onScroll}
        data-pane="listing"
        aria-label="Linear listing"
        className="ptml min-h-0 flex-1 overflow-auto px-2 py-2 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[20px]"
      >
        {loading && lines.length === 0 ? <p className="text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading…</p> : null}
        {lines.map((line, index) => {
          const header = line.function && line.function !== lines[index - 1]?.function ? line.function : null;
          const patched = patchAt(patches, line.address);
          return (
            <div key={`${line.address}-${index}`}>
              {header ? (
                <button
                  type="button"
                  data-function-header={header}
                  onClick={() => onOpenFunction(header, line.address)}
                  className="mt-1 flex w-full items-center gap-2 border-t border-glass-white-10 px-2 py-1 text-left text-[calc(11px*var(--uv-ui-scale))] text-lilac-beam hover:text-soft-quartz"
                >
                  <span className="truncate font-mono">{header}</span>
                </button>
              ) : null}
              <div
                data-linear-row={line.address}
                data-kind={line.kind}
                className={line.kind === "undefined" ? "opacity-50" : undefined}
                onDoubleClick={() => (line.function ? onOpenFunction(line.function, line.address) : undefined)}
              >
                <DisasmLineRow
                  emuPc={emuPc !== null && line.address === emuPc}
                  emuBranch={emuPc !== null && line.address === emuPc ? emuBranch : null}
                  emuBp={emuBreakpoints.includes(line.address)}
                  emuCovered={emuCoverage.includes(line.address)}
                  onBreakpointMenu={onEmuBreakpointMenu}
                  row={{
                    location: "",
                    address: line.address,
                    section: line.section,
                    bytes: line.bytes,
                    comment: line.comment ?? null,
                    html: escapeHtml(line.disasm),
                    text: line.disasm,
                    tokens: [],
                    operands: [],
                    reference: null,
                  }}
                  selected={line.address === selected}
                  explain={explain}
                  patched={patched}
                  striped={index % 2 !== 0}
                  onClick={() => setSelected(line.address)}
                />
              </div>
            </div>
          );
        })}
      </div>
      {typeEditor ? (
        <div className="shrink-0 border-t border-glass-white-10 p-2" data-type-editor={typeEditor.address}>
          <InlineEditor
            action="retype"
            variant="inline"
            value={typeEditor.value}
            error={typeEditor.error}
            saving={typeEditor.saving}
            disabled={typeEditor.saving}
            onChange={(value) => setTypeEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitType()}
            onCancel={() => setTypeEditor(null)}
          />
        </div>
      ) : null}
    </div>
  );
}

/** Adresse du début de la fonction de cette ligne, si connue. */
function startOfFunction(lines: LinearLine[], line: LinearLine): string {
  for (const entry of lines) {
    if (entry.function === line.function) return entry.address;
  }
  return line.address;
}

/** Ajoute une page en gardant l'ordre et sans doublon d'adresse. */
export function mergeLines(current: LinearLine[], page: LinearLine[]): LinearLine[] {
  const byAddress = new Map<string, LinearLine>();
  for (const line of [...current, ...page]) {
    if (!byAddress.has(line.address)) byAddress.set(line.address, line);
  }
  return [...byAddress.values()].sort((left, right) => addressValue(left.address) - addressValue(right.address));
}

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
};

/** Le listing vient de rizin : il est échappé avant `dangerouslySetInnerHTML`. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"]/g, (character) => HTML_ESCAPES[character]);
}
