import { useCodeMetrics } from "../lib/layout-prefs";
import { Segmented } from "./Segmented";
import { useFollowStop } from "../lib/use-follow-stop";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { DisasmSource } from "../api/disasm";
import type { AddressRef, DisasmLine, OperandFormat, ResolveResult } from "../api/types";
import type { FunctionSummary } from "../api/types";
import {
  lastAddressIn,
  normalizeAddress,
  parseDisasmRows,
  type DisasmRow,
} from "../lib/disasm";
import { fromDisasmRow, type AsmLine } from "../lib/branch";
import { JumpArrowGutter } from "./JumpArrowGutter";
import { AsmGraph } from "./AsmGraph";
import { buildCfg } from "../lib/cfg";
import { blockInfo, formatXrefs } from "../lib/block-labels";
import { rowIndex, visualRows } from "../lib/visual-lines";
import { TargetPreview } from "./TargetPreview";
import { useTargetPreview } from "../lib/use-target-preview";
import { setExplainPreference, toggleExplainPreference, useExplainPreference } from "../lib/asm-explain-pref";
import { PREVIEW_LINES } from "../lib/preview";
import { service } from "../api/service";
import { readArrowsPreference, writeArrowsPreference } from "../lib/asm-arrows-pref";
import { sanitizePtml } from "../lib/sanitize";
import { commandForKey } from "../lib/command-keys";
import { patchActionForKey, patchCommand } from "../lib/patch-keys";
import { usePatchTarget, type PatchTarget } from "../lib/patch-target";
import { patchAt } from "../lib/patch-range";
import { PatchAsmEditor } from "./PatchAsmEditor";
import { PatchMenu } from "./PatchMenu";
import type { Patch } from "../api/types";
import { CallsWindow } from "./CallsWindow";
import type { NavSource } from "../api/nav";
import { serviceNavSource } from "../api/nav";
import type { IndexSource } from "../api/indexSource";
import { focusIsEditable, type EditableAction } from "./PtmlView";
import { NumberFormatMenu } from "./NumberFormatMenu";
import { HexDiffStrip } from "./HexDiffStrip";
import { DisasmLineRow } from "./DisasmLineRow";
import { branchOutcome } from "../lib/branch-outcome";
import { linearToDisasmRow, overlayPatched } from "../lib/patch-overlay";
import { usePatchedLines } from "../lib/use-patched-lines";
import {
  formatFor,
  parseLiteral,
  storeNumberFormat,
  type NumberFormat,
  type NumericLiteral,
} from "../lib/number";


/** Marge de lignes conservée autour de la sélection lors du défilement. */
const SCROLL_MARGIN = 3;

interface Props {
  /** Ligne courante de l'émulation (mode Debug). */
  emuPc?: string | null;
  /**
   * Numéro d'arrêt (`null` hors pause) : la vue ne se recentre sur `pc` qu'une
   * fois par arrêt, même si `pc` est identique. Absent : un arrêt par valeur de `pc`.
   */
  emuStop?: number | null;
  /** Drapeaux et registres au moment de la pause (`null` hors pause). */
  emuFlags?: { flags: Record<string, number>; regs: Record<string, string> } | null;
  emuBreakpoints?: string[];
  /** Adresses couvertes (liseré --uv-emu-cov). */
  emuCoverage?: string[];
  /** Adresse sélectionnée, remontée pour F2 / F4. */
  onEmuCursor?: (address: string | null) => void;
  onEmuBreakpointMenu?: (address: string) => void;
  /** `pc` absent des lignes chargées : aucune fonction connue ne le porte. */
  onEmuPcMissing?: (pc: string) => void;
  projectId: string;
  /** PTML brut du désassemblage, déjà chargé par l'espace de travail. */
  html: string;
  /** Location de la fonction affichée. */
  functionId: string;
  functionName?: string;
  disasm: DisasmSource;
  functions: FunctionSummary[];
  /** Navigation vers une autre fonction, éventuellement à une adresse précise. */
  onNavigate: (functionId: string, address?: string, from?: string) => void;
  /** Adresse hors fonction : ouvrir le listing linéaire (touche `G`). */
  onOpenListing?: (address: string) => void;
  /** Touches P/U/C/A : une ligne de commande, une seule à la fois. */
  onCommand?: (line: string) => Promise<void>;
  /** Patchs : surlignage `uv-patched` (une seule source, `patchAt`). */
  patches?: Patch[];
  /** Écrit un patch d'assembleur (Shift+A) ; le parent applique les effets. */
  onPatchAsm?: (address: string, asm: string) => Promise<void>;
  /** Instruction ciblée, publiée pour la barre de patch du pied. */
  onPatchTarget?: (target: PatchTarget | null) => void;
  /** Adresse demandée de l'extérieur (aller à, xref, marque-page). */
  requestedAddress?: string | null;
  /** Édition : commentaire de fin de ligne (action `comment`). */
  onEdit?: (action: EditableAction, target: string, value: string) => Promise<void>;
  editBusy?: boolean;
  /** Retour arrière (Échap), comme Alt+←. */
  onBack?: () => void;
  /** Ouvre une donnée référencée (V5) : Hex ou Listing à cette adresse. */
  onOpenData?: (address: string) => void;
  /** Change à chaque epoch : les lignes (commentaires) sont relues. */
  epochToken?: string | number;
  /** Sources de navigation (appels, arbre) et d'index (appelants). */
  nav?: NavSource;
  index?: IndexSource;
  /** Synchronisation : adresses correspondant à la ligne C cliquée. */
  syncAddresses?: string[];
  /** Remonte l'adresse sélectionnée (synchronisation vers le C). */
  onSelectedAddress?: (address: string | null) => void;
  /** Vue graphe tenue par le parent (survit aux changements de fonction). */
  graph?: boolean;
  onGraphChange?: (value: boolean) => void;
}

interface XrefsPanel {
  address: string;
  refs: AddressRef[];
  index: number;
}

/**
 * Vue désassemblage façon IDA : ligne sélectionnée au clavier, colonne d'adresse
 * `.text:0000000000404870`, octets optionnels, commentaires alignés.
 */
export function DisasmView({
  projectId,
  html,
  functionId,
  functionName,
  disasm,
  functions,
  onNavigate,
  onOpenListing,
  onCommand,
  patches = [],
  onPatchAsm,
  onPatchTarget,
  requestedAddress,
  onEdit,
  editBusy = false,
  onBack,
  onOpenData,
  epochToken,
  nav = serviceNavSource,
  index,
  syncAddresses,
  onSelectedAddress,
  emuPc = null,
  emuStop,
  emuFlags = null,
  emuBreakpoints = [],
  emuCoverage = [],
  onEmuBreakpointMenu,
  onEmuCursor,
  onEmuPcMissing,
  graph: graphProp,
  onGraphChange,

}: Props) {
  const [lines, setLines] = useState<DisasmLine[] | null>(null);
  const [linesError, setLinesError] = useState<string | null>(null);
  const [display, setDisplay] = useState<Record<string, string>>({});
  const [showBytes, setShowBytes] = useState(false);
  /** Flèches de saut (préférence partagée avec les vues rizin/ghidra). */
  /** Hauteur de ligne dérivée de la taille du code (L3) : 20 px pour 12 px. */
  const { rowHeight: ROW_HEIGHT } = useCodeMetrics();
  const [showArrows, setShowArrows] = useState(() => readArrowsPreference());
  /**
   * Vue graphe : l'état est tenu par `Workspace` (il doit survivre aux
   * changements de fonction) ; repli local quand le composant est monté seul.
   */
  const [localGraph, setLocalGraph] = useState(false);
  const graph = graphProp ?? localGraph;
  const setGraph = (next: boolean | ((current: boolean) => boolean)) => {
    const value = typeof next === "function" ? next(graph) : next;
    if (onGraphChange) onGraphChange(value);
    else setLocalGraph(value);
  };
  /** Explication des mnémoniques (préférence partagée, désactivée par défaut). */
  const explain = useExplainPreference();
  const [selected, setSelected] = useState<string | null>(null);

  /** La sélection remonte au parent, quelle qu'en soit l'origine (g, flèches, clic). */
  useEffect(() => {
    onEmuCursor?.(selected);
  }, [onEmuCursor, selected]);

  // rev.ng : `pc` hors des lignes de la fonction affichée
  useEffect(() => {
    if (!emuPc) return;
    const rows = rowElements.current;
    if (!rows || rows.size === 0 || rows.has(emuPc)) return;
    // hors de la plage affichée seulement : un `pc` d'entrée de fonction peut ne
    // pas être une ligne (label de bloc)
    const numeric = (value: string) => {
      try {
        return BigInt(value);
      } catch {
        return null;
      }
    };
    const wanted = numeric(emuPc);
    const values = [...rows.keys()].map(numeric).filter((value) => value !== null) as bigint[];
    if (wanted !== null && values.length > 0) {
      const low = values.reduce((a, b) => (b < a ? b : a));
      const high = values.reduce((a, b) => (b > a ? b : a));
      if (wanted >= low && wanted <= high) return;
    }
    onEmuPcMissing?.(emuPc);
  }, [emuPc, onEmuPcMissing]);
  const [highlight, setHighlight] = useState<{ text: string; kind: string } | null>(null);
  const [activeOperand, setActiveOperand] = useState<string | null>(null);
  /** Menu « Patch » d'une instruction (clic droit hors immédiat). */
  const [patchMenu, setPatchMenu] = useState<{ x: number; y: number; address: string } | null>(null);
  /** Menu de format d'un immédiat (clic droit), comme dans IDA. */
  const [numberMenu, setNumberMenu] = useState<
    { literal: NumericLiteral; current: NumberFormat | null; baseKey: string; x: number; y: number } | null
  >(null);
  const [comment, setComment] = useState<{ address: string; value: string; error: string | null } | null>(null);
  const [gotoOpen, setGotoOpen] = useState(false);
  const [gotoText, setGotoText] = useState("");
  const [gotoError, setGotoError] = useState<string | null>(null);
  const [gotoIndex, setGotoIndex] = useState(0);
  const [xrefs, setXrefs] = useState<XrefsPanel | null>(null);
  /** Fenêtre « Calls » : null = fermée, sinon l'onglet initial. */
  const [callsTab, setCallsTab] = useState<"callers" | "callees" | null>(null);

  const scroller = useRef<HTMLDivElement | null>(null);
  /** Numéro de la dernière demande de lignes : une réponse tardive est ignorée. */
  const linesRequest = useRef(0);
  const rowElements = useRef(new Map<string, HTMLElement>());
  const lastToken = useRef<HTMLElement | null>(null);
  /** Cible de saut de l'élément cliqué (le nœud peut être remplacé au rendu). */
  const lastReference = useRef<string | null>(null);

  /* --- données du service --- */
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    const request = (linesRequest.current += 1);
    setLines(null);
    setLinesError(null);
    disasm
      .lines(functionId, controller.signal)
      .then((payload) => {
        // Isolation par fonction : une réponse pour une autre fonction ne doit
        // pas remplacer les lignes affichées.
        if (cancelled || request !== linesRequest.current) return;
        if (payload.function === functionId || !payload.function) setLines(payload.lines);
      })
      .catch((cause: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setLinesError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [disasm, functionId, epochToken]);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    disasm
      .display(controller.signal)
      .then((state) => {
        if (!cancelled) setDisplay(state.operands ?? {});
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [disasm, projectId]);

  /* --- lignes rendues --- */
  const report = useMemo(() => sanitizePtml(html), [html]);
  const baseRows = useMemo(
    () => parseDisasmRows(report.html, lines ?? [], display, highlight, functionId),
    [report.html, lines, display, highlight, functionId],
  );
  // Code patché : lignes du Listing linéaire superposées (mêmes résultats sur les
  // trois moteurs, puisque le Listing applique déjà les patchs)
  const patchedLines = usePatchedLines(patches);
  const rows = useMemo(
    () => overlayPatched(baseRows, patchedLines.spans, patchedLines.lines.map(linearToDisasmRow)),
    [baseRows, patchedLines],
  );
  // Issue d'un saut conditionnel sur la ligne `pc`, d'après les drapeaux de la pause
  const emuBranch = useMemo<"taken" | "not-taken" | null>(() => {
    if (!emuPc || !emuFlags) return null;
    const wanted = emuPc.toLowerCase();
    const line = [...rows.values()].map((entry) => fromDisasmRow(entry)).find((entry) => entry.address === wanted);
    return line && line.kind === "cjump" ? branchOutcome(line.mnemonic, emuFlags.flags, emuFlags.regs) : null;
  }, [emuFlags, emuPc, rows]);

  const asmLinesForArrows = useMemo(() => rows.map((row) => fromDisasmRow(row)), [rows]);
  const indexByAddress = useMemo(() => {
    const map = new Map<string, number>();
    rows.forEach((row, index) => map.set(row.address, index));
    return map;
  }, [rows]);

  /**
   * L'adresse demandée (`/at/…`) ne s'applique qu'à son **changement** : sinon
   * chaque recalcul des lignes ramenait la sélection dessus et un clic sur un
   * `call` était perdu (Échap revenait alors au mauvais endroit).
   */
  const lastWanted = useRef<string | null>(null);
  const appliedRequest = useRef<string | null>(null);

  // Sélection initiale : première instruction, ou adresse demandée (une fois
  // par couple fonction/adresse, réessayée tant que la ligne n'existe pas).
  useEffect(() => {
    const wanted = normalizeAddress(requestedAddress ?? null);
    if (wanted !== lastWanted.current) {
      lastWanted.current = wanted;
      appliedRequest.current = null;
    }
    if (rows.length === 0) return;
    if (wanted === null) {
      setSelected((current) => (current && indexByAddress.has(current) ? current : rows[0].address));
      return;
    }
    const key = `${functionId}|${wanted}`;
    if (appliedRequest.current === key) return;
    if (!indexByAddress.has(wanted)) return; // pas encore chargée : on réessaiera
    appliedRequest.current = key;
    setSelected(wanted);
  }, [functionId, indexByAddress, requestedAddress, rows]);

  const selectedIndex = selected ? (indexByAddress.get(selected) ?? -1) : -1;
  const selectedRow = selectedIndex >= 0 ? rows[selectedIndex] : null;

  /* --- lignes visuelles : rendu, gouttière et défilement partent d'ici --- */
  const blocks = useMemo(() => blockInfo(asmLinesForArrows), [asmLinesForArrows]);
  const visual = useMemo(
    () =>
      visualRows(asmLinesForArrows, blocks, (address) => {
        const row = rows.find((entry) => entry.address === address);
        // label déjà rendu par le PTML du moteur : on n'en ajoute pas un second
        return row?.html.includes("data-token=\"asm.label\"") ? "engine" : null;
      }),
    [asmLinesForArrows, blocks, rows],
  );
  const visualIndex = useMemo(() => rowIndex(visual), [visual]);
  const visualSelected = selected ? (visualIndex.get(selected) ?? -1) : -1;

  /* --- aperçu au survol d'une cible (V4) --- */
  const previewText = useCallback((line: AsmLine) => rows.find((row) => row.address === line.address)?.text ?? "", [rows]);
  const loadExternalPreview = useCallback(async (address: string) => {
    // cible hors fonction : le listing linéaire existant
    const page = await service.linearDisasm(address, { before: 0, after: PREVIEW_LINES });
    return page.lines.slice(0, PREVIEW_LINES).map((line) => ({ address: line.address, text: line.disasm }));
  }, []);
  const preview = useTargetPreview({ lines: asmLinesForArrows, textOf: previewText, loadExternal: loadExternalPreview });
  const previewTitle = useCallback((address: string) => address, []);

  /** Arête qui va être suivie (bloc A2), pour l'épaissir en mode graphe. */
  const graphTakenEdge = useMemo(() => {
    if (!emuBranch || emuPc === null) return null;
    const from = buildCfg(asmLinesForArrows).blockOf.get(emuPc.toLowerCase());
    return from ? { from, outcome: emuBranch } : null;
  }, [asmLinesForArrows, emuBranch, emuPc]);

  /** Amène la ligne à l'écran en gardant trois lignes de marge. */
  const scrollTo = useCallback((index: number) => {
    const element = scroller.current;
    if (!element) return;
    // en graphe, le suivi est assuré par `focusAddress` (AsmGraph)
    if (graph) return;
    const top = index * ROW_HEIGHT;
    const height = element.clientHeight || 400;
    const margin = SCROLL_MARGIN * ROW_HEIGHT;
    if (top - margin < element.scrollTop) element.scrollTop = Math.max(0, top - margin);
    else if (top + ROW_HEIGHT + margin > element.scrollTop + height) {
      element.scrollTop = top + ROW_HEIGHT + margin - height;
    }
  }, []);

  useEffect(() => {
    onSelectedAddress?.(selected);
  }, [onSelectedAddress, selected]);

  useEffect(() => {
    if (visualSelected < 0) return;
    scrollTo(visualSelected);
    // Sans focus, ↑/↓ feraient défiler la page au lieu de déplacer la sélection.
    scroller.current?.focus({ preventScroll: true });
  }, [scrollTo, visualSelected]);

  /** Déplacement : on saute les lignes qui ne portent pas d'instruction. */
  const move = useCallback(
    (delta: number) => {
      if (rows.length === 0) return;
      let index = selectedIndex < 0 ? 0 : selectedIndex;
      const step = delta > 0 ? 1 : -1;
      let remaining = Math.abs(delta);
      while (remaining > 0) {
        let next = index + step;
        while (next >= 0 && next < rows.length && rows[next].text.length === 0) next += step;
        if (next < 0 || next >= rows.length) break;
        index = next;
        remaining -= 1;
      }
      setSelected(rows[index].address);
    },
    [rows, selectedIndex],
  );

  const moveTo = useCallback(
    (index: number) => {
      if (rows.length === 0) return;
      const clamped = Math.max(0, Math.min(index, rows.length - 1));
      setSelected(rows[clamped].address);
    },
    [rows],
  );

  const pageRows = useCallback(() => {
    const height = scroller.current?.clientHeight || 400;
    return Math.max(1, Math.floor(height / ROW_HEIGHT) - 1);
  }, []);

  /* --- commentaire de fin de ligne --- */
  const openComment = useCallback(
    (row: DisasmRow | null) => {
      if (!row || !onEdit || editBusy) return;
      setComment({ address: row.address, value: row.comment ?? "", error: null });
    },
    [editBusy, onEdit],
  );

  const submitComment = useCallback(async () => {
    if (!comment || !onEdit) return;
    const row = rows.find((entry) => entry.address === comment.address);
    if (!row) return;
    const value = comment.value;
    try {
      await onEdit("comment", row.location, value);
      // Affichage immédiat ; la relecture des lignes après changement d'epoch
      // confirme la valeur du service.
      setLines((current) =>
        current
          ? current.map((line) =>
              line.address === row.address
                ? { ...line, comment: value.trim() === "" ? undefined : value }
                : line,
            )
          : current,
      );
      setComment(null);
    } catch (cause) {
      setComment((current) =>
        current ? { ...current, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [comment, onEdit, rows]);

  /** Rend le focus à la vue (sinon ↑/↓ ne déplacent plus la sélection). */
  const focusView = useCallback(() => {
    scroller.current?.focus({ preventScroll: true });
  }, []);

  /* --- xrefs --- */
  const openXrefs = useCallback(async () => {
    if (!selectedRow) return;
    try {
      const payload = await disasm.xrefs(selectedRow.address);
      setXrefs({ address: selectedRow.address, refs: payload.refs ?? [], index: 0 });
    } catch (cause) {
      setXrefs({ address: selectedRow.address, refs: [], index: 0 });
      setGotoError(cause instanceof Error ? cause.message : String(cause));
    }
  }, [disasm, selectedRow]);

  const closeXrefs = useCallback(() => {
    setXrefs(null);
    focusView();
  }, [focusView]);

  const followRef = useCallback(
    (ref: AddressRef) => {
      setXrefs(null);
      const target = normalizeAddress(ref.address);
      if (ref.function && ref.function !== functionId) onNavigate(ref.function, target ?? undefined);
      else if (target) setSelected(target);
    },
    [functionId, onNavigate],
  );

  const gotoSuggestions = useMemo(() => {
    const needle = gotoText.trim().toLowerCase();
    if (needle.length === 0) return [];
    return functions
      .filter((item) => item.name.toLowerCase().includes(needle) || item.address.toLowerCase().includes(needle))
      .slice(0, 8);
  }, [functions, gotoText]);

  const runGoTo = useCallback(
    async (query: string) => {
      const text = query.trim();
      if (text.length === 0) return;
      try {
        const result: ResolveResult = await disasm.resolve(text);
        if (!result.function && !result.address) {
          setGotoError("Address not in any function");
          return;
        }
        setGotoError(null);
        setGotoOpen(false);
        const target = normalizeAddress(result.address ?? null);
        // hors de toute fonction : le listing linéaire sait y désassembler, à la
        // différence de la vue de fonction
        if (!result.function && target && onOpenListing) {
          onOpenListing(target);
          return;
        }
        // nom de fonction : on ouvre la fonction sans adresse (la vue courante
        // est conservée) ; adresse d'instruction : on la transmet pour qu'elle
        // soit sélectionnée et centrée
        if (result.kind === "function" && result.function) {
          onNavigate(result.function);
          return;
        }
        if (target) onNavigate(result.function ?? functionId, target);
        else if (result.function) onNavigate(result.function);
      } catch (cause) {
        setGotoError(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [disasm, functionId, onNavigate, onOpenListing],
  );

  /** Éditeur d'assembleur ouvert (Shift+A) sur la ligne sélectionnée. */
  const [asmEditor, setAsmEditor] = useState<{ address: string; initial: string } | null>(null);

  /** La ligne éditée reste à l'écran (jamais de saut en bas du panneau). */
  useLayoutEffect(() => {
    if (!asmEditor) return;
    const row = document.querySelector<HTMLElement>(`[data-row="${asmEditor.address}"]`);
    if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "nearest" });
  }, [asmEditor]);

  /** L'instruction demandée (saut `g`, navigation) est centrée dans la vue. */
  const centeredRequest = useRef<string | null>(null);
  useEffect(() => {
    if (!requestedAddress) return;
    const wanted = normalizeAddress(requestedAddress);
    if (!wanted) return;
    // une fois par couple fonction/adresse : un recalcul des lignes (patch,
    // rafraîchissement) ne doit pas ramener la vue sur l'adresse demandée
    const key = `${functionId}|${wanted}`;
    if (centeredRequest.current === key) return;
    const row = rowElements.current.get(wanted);
    if (!row) return; // pas encore chargée : on réessaiera au prochain rendu
    centeredRequest.current = key;
    if (typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "center" });
  }, [functionId, requestedAddress, rows]);

  /**
   * Debug : à chaque **arrêt** (et seulement alors), la ligne `pc` est
   * sélectionnée et amenée à l'écran, même si `pc` est identique au précédent.
   * Entre deux arrêts l'utilisateur défile librement. En graphe, c'est `AsmGraph`
   * (`followStop`) qui recentre.
   */
  useFollowStop(emuStop !== undefined ? emuStop : emuPc ? `pc:${emuPc}` : null, () => {
    if (!emuPc) return false;
    const wanted = normalizeAddress(emuPc);
    if (!wanted || !indexByAddress.has(wanted)) return false;
    setSelected(wanted);
    if (graph) return true;
    const row = rowElements.current.get(wanted);
    if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "center" });
    return true;
  });

  /** Touches de correction (P/U/C/A) sur la ligne sélectionnée, hors saisie. */
  useEffect(() => {
    if (!onCommand) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;
      const address = selected ?? rows[0]?.address ?? null;
      if (!address) return;
      // AVANT `commandForKey`, qui met la touche en minuscule : sinon Shift+A
      // devenait `a <addr>` (define-string)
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
          const row = rows.find((entry) => entry.address === address);
          setAsmEditor({ address, initial: row?.text ?? "" });
          return;
        }
        void onCommand(patchCommand(patchAction, address) ?? "").catch(() => undefined);
        return;
      }
      const command = commandForKey(event.key, {
        address,
        // la première ligne de la vue est l'entrée de la fonction
        functionStart: address === rows[0]?.address,
      });
      if (!command) return;
      event.preventDefault();
      // le message d'erreur est déjà affiché : pas de rejet non géré
      void onCommand(command).catch(() => undefined);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCommand, rows, selected]);

  /** Barre de patch du pied : même cible et mêmes actions que le menu clic droit. */
  const patchRow = onCommand && selected ? (rows.find((entry) => entry.address === selected) ?? null) : null;
  const patchLine = patchRow ? fromDisasmRow(patchRow) : null;
  usePatchTarget(
    onPatchTarget,
    patchRow && patchLine
      ? {
          address: patchRow.address,
          mnemonic: patchLine.mnemonic,
          conditional: patchLine.kind === "cjump",
          patched: patchAt(patches, patchRow.address) !== null,
          canAssemble: Boolean(onPatchAsm),
        }
      : null,
    (action, address) => {
      if (action === "assemble") {
        setAsmEditor({ address, initial: patchRow?.text ?? "" });
        return;
      }
      void onCommand?.(patchCommand(action, address) ?? "").catch(() => undefined);
    },
  );

  const cycleOperand = useCallback(
    async (format: OperandFormat | null) => {
      if (!activeOperand) return;
      const next: OperandFormat | null =
        format === "char" ? (display[activeOperand] === "char" ? null : "char") : format === "dec" ? "dec" : "hex";
      const applied = next === "hex" ? null : next;
      const updated = { ...display };
      if (applied === null) delete updated[activeOperand];
      else updated[activeOperand] = applied;
      setDisplay(updated);
      try {
        const state = await disasm.setDisplay(activeOperand, applied);
        setDisplay(state.operands ?? {});
      } catch {
        setDisplay(display);
      }
    },
    [activeOperand, disasm, display],
  );

  const applyNumberFormat = useCallback(
    async (format: NumberFormat | null) => {
      if (!numberMenu) return;
      const stored = storeNumberFormat(numberMenu.baseKey, format);
      const previous = display;
      const next = { ...display };
      if (stored.format === null) {
        for (const key of Object.keys(next)) {
          if (key === stored.key || key.startsWith(`${stored.key}~`)) delete next[key];
        }
      } else {
        next[stored.key] = stored.format;
      }
      setDisplay(next);
      try {
        const state = await disasm.setDisplay(stored.key, stored.format);
        const fromService = state.operands ?? {};
        const kept = Object.keys(fromService).some((key) => key === stored.key || key.startsWith(`${stored.key}~`));
        setDisplay(stored.format !== null && !kept ? { ...fromService, ...next } : fromService);
      } catch {
        setDisplay(previous);
      }
    },
    [disasm, display, numberMenu],
  );

  /** Clic droit sur un immédiat : menu de format. */
  const openNumberMenu = useCallback((event: React.MouseEvent<HTMLElement>) => {
    const token = (event.target as HTMLElement).closest<HTMLElement>("[data-operand-key]");
    const text = token ? (token.getAttribute("data-operand-text") ?? token.textContent ?? "") : "";
    const literal = token ? parseLiteral(text) : null;
    if (!token || !literal) {
      // pas un immédiat : le clic droit sur une instruction ouvre le menu « Patch »
      const address = (event.target as HTMLElement).closest("[data-row]")?.getAttribute("data-row") ?? null;
      if (!address || !onCommand) return;
      event.preventDefault();
      setSelected(address);
      setPatchMenu({ x: event.clientX, y: event.clientY, address });
      return;
    }
    event.preventDefault();
    const baseKey = token.getAttribute("data-operand-key") ?? "";
    setNumberMenu({
      literal,
      current: formatFor(display, baseKey),
      baseKey,
      x: event.clientX,
      y: event.clientY,
    });
  }, [display, onCommand]);

  /* --- clavier --- */
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (focusIsEditable()) return;

      // Les panneaux ouverts captent d'abord leurs touches.
      if (xrefs) {
        if (event.key === "Escape") {
          event.preventDefault();
          closeXrefs();
        } else if (event.key === "ArrowDown") {
          event.preventDefault();
          setXrefs({ ...xrefs, index: Math.min(xrefs.refs.length - 1, xrefs.index + 1) });
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          setXrefs({ ...xrefs, index: Math.max(0, xrefs.index - 1) });
        } else if (event.key === "Enter" && xrefs.refs[xrefs.index]) {
          event.preventDefault();
          followRef(xrefs.refs[xrefs.index]);
        }
        return;
      }

      if (gotoOpen) {
        if (event.key === "Escape") {
          event.preventDefault();
          setGotoOpen(false);
          setGotoError(null);
        }
        return;
      }

      if (comment) {
        if (event.key === "Escape") {
          event.preventDefault();
          setComment(null);
        }
        return;
      }

      const modifier = event.ctrlKey || event.metaKey;
      if (event.key === "Alt" ) return;

      if (modifier) {
        if (event.key.toLowerCase() === "x") {
          event.preventDefault();
          setXrefs(null);
          setCallsTab("callees");
        }
        return;
      }

      switch (event.key) {
        case " ":
          event.preventDefault();
          setGraph((current) => !current);
          return;
        case "ArrowDown":
          event.preventDefault();
          move(1);
          return;
        case "ArrowUp":
          event.preventDefault();
          move(-1);
          return;
        case "PageDown":
          event.preventDefault();
          move(pageRows());
          return;
        case "PageUp":
          event.preventDefault();
          move(-pageRows());
          return;
        case "Home":
          event.preventDefault();
          moveTo(0);
          return;
        case "End":
          event.preventDefault();
          moveTo(rows.length - 1);
          return;
        case "Enter":
          event.preventDefault();
          followToken();
          return;
        case "Escape":
          event.preventDefault();
          if (callsTab) {
            setCallsTab(null);
            focusView();
            return;
          }
          // Le surlignage d'un saut n'est pas un panneau : on efface **et** on
          // revient, sinon Échap demanderait deux appuis pour revenir.
          if (highlight) setHighlight(null);
          onBack?.();
          return;
        case ";":
          event.preventDefault();
          openComment(selectedRow);
          return;
        case "x":
        case "X":
          event.preventDefault();
          void openXrefs();
          return;
        case "g":
        case "G":
          event.preventDefault();
          setGotoOpen(true);
          setGotoText("");
          setGotoError(null);
          setGotoIndex(0);
          return;
        case "h":
        case "H":
          event.preventDefault();
          void cycleOperand("dec");
          return;
        case "r":
        case "R":
          event.preventDefault();
          void cycleOperand("char");
          return;
        case "E":
          event.preventDefault();
          toggleExplainPreference();
          return;
        default:
          return;
      }
    };

    /** Entrée / double-clic : suivre la cible de l'élément cliqué. */
    function followToken() {
      const token = lastToken.current ?? selectedRowElement();
      const reference =
        lastReference.current ??
        token?.closest("[data-location-references]")?.getAttribute("data-location-references") ??
        selectedRow?.reference ??
        "";
      const location =
        reference ||
        token?.closest("[data-action-context-location^='/function/']")?.getAttribute("data-action-context-location") ||
        "";
      if (location.startsWith("/function/") || location.startsWith("/dynamic-function/")) {
        // on emmène l'instruction de départ : Échap doit revenir sur le call
        onNavigate(location, undefined, selected ?? undefined);
        return;
      }
      // Cible interne (libellé, bloc) : on sélectionne l'instruction visée.
      const target = lastAddressIn(location);
      if (target && indexByAddress.has(target)) {
        setSelected(target);
        // on passe par la route : le saut entre dans l'historique (Échap revient)
        onNavigate(functionId, target, selected ?? undefined);
        return;
      }
      // Pas de référence sur le jeton : on suit le saut de la ligne elle-même
      if (selectedRow) {
        const line = fromDisasmRow(selectedRow);
        if (line.target && line.kind !== "other" && line.kind !== "ret") {
          onNavigate(line.targetFunction ?? functionId, line.target, line.address);
        }
      }
    }

    function selectedRowElement(): HTMLElement | null {
      return selected ? (rowElements.current.get(selected) ?? null) : null;
    }

    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    comment,
    cycleOperand,
    disasm,
    followRef,
    gotoOpen,
    highlight,
    move,
    moveTo,
    onBack,
    onNavigate,
    openComment,
    openXrefs,
    pageRows,
    rows,
    selected,
    selectedRow,
    xrefs,
    indexByAddress,
    selectedRow?.reference,
    closeXrefs,
  ]);

  /* --- clics --- */
  const onRowClick = (event: React.MouseEvent<HTMLElement>, row: DisasmRow) => {
    setSelected(row.address);
    // Une référence peut ne pas porter de jeton : on accepte les deux.
    const token = (event.target as HTMLElement).closest<HTMLElement>("[data-token], [data-location-references]");
    lastToken.current = token;
    // On mémorise aussi la cible : le nœud cliqué peut être remplacé au rendu.
    lastReference.current =
      token?.closest("[data-location-references]")?.getAttribute("data-location-references") ?? row.reference;
    if (!token) {
      setHighlight(null);
      return;
    }
    const kind = token.getAttribute("data-token") ?? "";
    const text = token.textContent ?? "";
    if (kind === "asm.immediate-value") setActiveOperand(token.getAttribute("data-operand-key"));
    // Les registres se comparent au texte exact (`rax` ne surligne pas `eax`).
    setHighlight(text.trim().length > 0 && kind !== "indentation" ? { text, kind } : null);
  };


  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex h-8 shrink-0 items-center gap-3 border-b border-glass-white-10 px-3 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
        <span className="font-mono text-ash-lilac">{functionName ?? functionId}</span>
        <span>{rows.length} instructions</span>
        <button
          type="button"
          onClick={() => {
            setXrefs(null);
            setCallsTab((current) => (current ? null : "callers"));
          }}
          aria-pressed={Boolean(callsTab)}
          className="ml-auto rounded-full border border-glass-white-10 px-2 py-[1px] hover:text-soft-quartz"
        >
          Calls
        </button>
        <div className="ml-2" title="Graph view (Space)">
          <Segmented
            label="Graph view"
            size="sm"
            segments={[
              { id: "linear", label: "Linear", pressed: !graph, onClick: () => setGraph(false) },
              { id: "cfg", label: "CFG", pressed: graph, onClick: () => setGraph(true) },
            ]}
          />
        </div>
        <label className="ml-2 flex items-center gap-1">
          <input
            type="checkbox"
            checked={showArrows}
            aria-label="Show jump arrows"
            onChange={(event) => {
              setShowArrows(event.target.checked);
              writeArrowsPreference(event.target.checked);
            }}
          />
          Arrows
        </label>
        <label className="ml-2 flex items-center gap-1">
          <input
            type="checkbox"
            aria-label="Show mnemonic explanations"
            checked={explain}
            onChange={(event) => setExplainPreference(event.target.checked)}
          />
          Explain
        </label>
        <label className="ml-2 flex items-center gap-1">
          <input
            type="checkbox"
            checked={showBytes}
            aria-label="Show opcode bytes"
            onChange={(event) => setShowBytes(event.target.checked)}
          />
          Show opcode bytes
        </label>
      </div>

      {asmEditor && onPatchAsm ? (
        <div className="shrink-0 border-b border-glass-white-10 p-2">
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

      {gotoOpen ? (
        <div className="shrink-0 border-b border-glass-white-10 p-2">
          <input
            autoComplete="off"
            spellCheck={false}
            autoFocus
            aria-label="Jump to address or name"
            placeholder="0x401000, 401000, or a function name"
            value={gotoText}
            onChange={(event) => {
              setGotoText(event.target.value);
              setGotoIndex(0);
            }}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                const suggestion = gotoSuggestions[gotoIndex];
                void runGoTo(suggestion ? suggestion.name : gotoText);
              } else if (event.key === "ArrowDown") {
                event.preventDefault();
                setGotoIndex((current) => Math.min(gotoSuggestions.length - 1, current + 1));
              } else if (event.key === "ArrowUp") {
                event.preventDefault();
                setGotoIndex((current) => Math.max(0, current - 1));
              } else if (event.key === "Escape") {
                event.preventDefault();
                setGotoOpen(false);
                setGotoError(null);
              }
            }}
            className="w-72 rounded-full border border-glass-white-10 bg-glass-white-04 px-3 py-[3px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
          />
          {gotoSuggestions.length > 0 ? (
            <ul aria-label="Jump suggestions" className="mt-1">
              {gotoSuggestions.map((item, index) => (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => void runGoTo(item.name)}
                    className={[
                      "flex w-full items-center gap-2 px-2 py-[2px] text-left font-mono text-[calc(12px*var(--uv-ui-scale))]",
                      index === gotoIndex ? "bg-glass-white-04 text-soft-quartz" : "text-ash-lilac",
                    ].join(" ")}
                  >
                    <span className="truncate">{item.name}</span>
                    <span className="ml-auto text-dim-fog">{item.address}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : null}
          {gotoError ? (
            <p role="alert" className="px-2 pt-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
              {gotoError}
            </p>
          ) : null}
        </div>
      ) : null}

      {linesError ? (
        <p role="alert" className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {linesError}
        </p>
      ) : null}

      <div className="flex min-h-0 flex-1">
        {graph ? (
          <AsmGraph
            lines={asmLinesForArrows}
            measureKey={`${showBytes ? "bytes" : "nobytes"}:${ROW_HEIGHT}`}
            renderLine={(address) => {
              const row = rows.find((entry) => entry.address === address);
              if (!row) return null;
              return (
                <DisasmLineRow
                  row={row}
                  compactAddress
                  emuPc={emuPc !== null && row.address === emuPc}
                  emuBp={emuBreakpoints.includes(row.address)}
                  emuCovered={emuCoverage.includes(row.address)}
                  emuBranch={emuPc !== null && row.address === emuPc ? emuBranch : null}
                  onBreakpointMenu={onEmuBreakpointMenu}
                  selected={row.address === selected}
                  highlighted={Boolean(syncAddresses?.includes(row.address))}
                  striped={false}
                  showBytes={showBytes}
                  editingComment={comment?.address === row.address}
                  commentValue={comment?.value ?? ""}
                  commentError={comment?.error ?? null}
                  onCommentChange={(value) => setComment((current) => (current ? { ...current, value } : current))}
                  onCommentSubmit={() => void submitComment()}
                  onCommentCancel={() => setComment(null)}
                  patched={patchAt(patches, row.address)}
                  onOpenData={onOpenData}
                  explain={explain}
                  onClick={(event) => onRowClick(event, row)}
                  onElement={(element) => {
                    if (element) rowElements.current.set(row.address, element);
                    else rowElements.current.delete(row.address);
                  }}
                />
              );
            }}
            maxChars={(blockLines) => Math.max(...blockLines.map((address) => address.length + 28), 32)}
            selected={selected}
            focusAddress={emuPc ?? selected}
            followStop={emuStop !== undefined ? emuStop : emuPc ? `pc:${emuPc}` : null}
            takenEdge={graphTakenEdge}
            onSelect={setSelected}
          />
        ) : (
        <div
          ref={scroller}
          onContextMenu={openNumberMenu}
          data-pane="asm"
          className="ptml uv-code min-h-0 flex-1 overflow-auto px-2 py-2"
          aria-label="Disassembly"
          tabIndex={0}
          onMouseOver={(event) => {
            const element = (event.target as HTMLElement).closest("[data-row]");
            const address = element?.getAttribute("data-row") ?? null;
            if (!address) return;
            const line = asmLinesForArrows.find((entry) => entry.address === address.toLowerCase());
            if (!line?.target) return;
            preview.enter(line.target, previewTitle(line.target), {
              x: Math.min(event.clientX + 16, window.innerWidth - 540),
              y: event.clientY + 18,
            });
          }}
          onMouseOut={preview.close}
          onDoubleClick={(event) => {
            const token = (event.target as HTMLElement).closest<HTMLElement>("[data-location-references]");
            const location = token?.getAttribute("data-location-references") ?? "";
            if (location.startsWith("/function/")) onNavigate(location);
          }}
        >
          <div className="flex items-start" data-asm-layout="flex">
            {showArrows ? (
              <JumpArrowGutter
                lines={asmLinesForArrows}
                selected={selected}
                rowHeight={ROW_HEIGHT}
                rowOf={(address) => visualIndex.get(address) ?? -1}
                rowCount={visual.length}
                onFollow={(target, from) => onNavigate(functionId, target, from)}
              />
            ) : null}
            <div className="uv-code min-w-0 flex-1" data-asm-layout="column">
              {visual.map((line) => {
                if (line.type === "blank") {
                  return (
                    <div
                      key={line.key}
                      data-visual="blank"
                      data-asm-layout="row"
                      style={{ height: ROW_HEIGHT }}
                      aria-hidden="true"
                    />
                  );
                }
                if (line.type === "sep") {
                  return (
                    <div
                      key={line.key}
                      data-visual="sep"
                      data-asm-layout="row"
                      style={{ height: ROW_HEIGHT }}
                      aria-hidden="true"
                    >
                      <div className="border-b border-glass-white-10" style={{ height: ROW_HEIGHT / 2 }} />
                    </div>
                  );
                }
                if (line.type === "label") {
                  return (
                    <div
                      key={line.key}
                      data-block-label={line.label}
                      data-block-xrefs={line.info.xrefs.length}
                      data-asm-layout="label"
                      className="uv-code flex items-center gap-2 whitespace-pre"
                      style={{ height: ROW_HEIGHT }}
                    >
                      <span className="text-lilac-beam">{line.label}:</span>
                      <span className="text-dim-fog">{`; ${formatXrefs(line.info.xrefs)}`}</span>
                    </div>
                  );
                }
                const index = line.index;
                const row = rows[index];
                if (!row) return null;
                const isSelected = row.address === selected;
                const editing = comment?.address === row.address;
            return (
              <DisasmLineRow
                key={row.location}
                row={row}
                emuPc={emuPc !== null && row.address === emuPc}
                emuBp={emuBreakpoints.includes(row.address)}
                emuCovered={emuCoverage.includes(row.address)}
                emuBranch={emuPc !== null && row.address === emuPc ? emuBranch : null}
                onBreakpointMenu={onEmuBreakpointMenu}
                selected={isSelected}
                highlighted={Boolean(syncAddresses?.includes(row.address))}
                striped={index % 2 !== 0}
                showBytes={showBytes}
                editingComment={editing}
                commentValue={comment?.value ?? ""}
                commentError={comment?.error ?? null}
                onCommentChange={(value) => setComment((current) => (current ? { ...current, value } : current))}
                onCommentSubmit={() => void submitComment()}
                onCommentCancel={() => setComment(null)}
                patched={patchAt(patches, row.address)}
                onOpenData={onOpenData}
                explain={explain}
                onClick={(event) => onRowClick(event, row)}
                onElement={(element) => {
                  if (element) rowElements.current.set(row.address, element);
                  else rowElements.current.delete(row.address);
                }}
              />
              );
            })}
            </div>
          </div>
        </div>
        )}

        {callsTab && index ? (
          <CallsWindow
            functionId={functionId}
            functionName={functionName}
            nav={nav}
            index={index}
            initialTab={callsTab}
            epochToken={epochToken ?? 0}
            onClose={() => {
              setCallsTab(null);
              focusView();
            }}
            onOpenFunction={(id, address) => onNavigate(id, address)}
            onOpenAddress={(address) => setSelected(address)}
          />
        ) : null}

        {xrefs ? (
          <aside className="flex w-[300px] shrink-0 flex-col border-l border-glass-white-10" aria-label="Xrefs">
            <div className="flex items-center gap-2 px-2 py-1">
              <p className="truncate text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog">
                Xrefs to {xrefs.address}
              </p>
              <button
                type="button"
                aria-label="Close xrefs"
                title="Close (Esc)"
                onClick={closeXrefs}
                className="ml-auto rounded px-1 text-[calc(13px*var(--uv-ui-scale))] leading-none text-ash-lilac transition hover:bg-glass-white-04 hover:text-soft-quartz"
              >
                ×
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto">
              {xrefs.refs.length === 0 ? (
                <p className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">No reference.</p>
              ) : (
                <ul>
                  {xrefs.refs.map((ref, index) => (
                    <li key={`${ref.function}-${ref.address}-${index}`}>
                      <button
                        type="button"
                        onClick={() => followRef(ref)}
                        className={[
                          "flex w-full flex-col items-start px-2 py-[2px] text-left font-mono text-[calc(11px*var(--uv-ui-scale))]",
                          index === xrefs.index ? "bg-glass-white-04 text-soft-quartz" : "text-ash-lilac",
                        ].join(" ")}
                      >
                        <span>
                          {ref.kind} · {ref.function.split("/").pop()}
                        </span>
                        <span className="text-dim-fog">
                          {ref.address} — {ref.text}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </aside>
        ) : null}

      </div>

      {patchMenu && onCommand ? (() => {
        const row = rows.find((entry) => entry.address === patchMenu.address);
        const run = (action: "nop" | "invert" | "revert") => (address: string) =>
          void onCommand(patchCommand(action, address) ?? "").catch(() => undefined);
        return (
          <PatchMenu
            x={patchMenu.x}
            y={patchMenu.y}
            address={patchMenu.address}
            conditional={row ? fromDisasmRow(row).kind === "cjump" : false}
            patched={patchAt(patches, patchMenu.address) !== null}
            onAssemble={onPatchAsm ? (address) => setAsmEditor({ address, initial: row?.text ?? "" }) : undefined}
            onNop={run("nop")}
            onInvert={run("invert")}
            onRevert={run("revert")}
            onClose={() => setPatchMenu(null)}
          />
        );
      })() : null}

      {numberMenu ? (
        <NumberFormatMenu
          literal={numberMenu.literal}
          current={numberMenu.current}
          x={numberMenu.x}
          y={numberMenu.y}
          onPick={(format) => void applyNumberFormat(format)}
          onClose={() => setNumberMenu(null)}
        />
      ) : null}

      <HexDiffStrip
        instruction={selectedRow ? { address: selectedRow.address, bytes: selectedRow.bytes } : null}
        patch={selectedRow ? patchAt(patches, selectedRow.address) : null}
      />

      <footer className="flex h-7 shrink-0 items-center gap-3 overflow-hidden whitespace-nowrap border-t border-glass-white-10 px-3 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
        <span className="font-mono text-soft-quartz">{selected ?? "—"}</span>
        <span className="ml-auto">
          ↑↓ move · PgUp/PgDn · Home/End · Enter follow · Esc/Alt+← back · X xrefs · ; comment · H/R operand · G jump
        </span>
      </footer>

      {preview.preview ? (
        <TargetPreview
          title={preview.preview.title}
          address={preview.preview.address}
          lines={preview.preview.lines}
          loading={preview.preview.loading}
          x={preview.preview.x}
          y={preview.preview.y}
        />
      ) : null}
    </div>
  );
}
