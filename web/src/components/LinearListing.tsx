/**
 * Listing linéaire (`GET /api/uv/disasm/linear`) : le désassemblage autour d'une
 * adresse, y compris **hors fonction**, pour corriger l'analyse comme dans IDA.
 *
 * Le rendu d'une ligne vient de `DisasmLine`, partagé avec `DisasmView` : même
 * balisage, même adresse façon IDA, mêmes octets optionnels. Les lignes
 * `kind: "undefined"` sont atténuées, un en-tête nomme la fonction quand on y
 * entre, et les touches P/U/C/A corrigent la ligne sélectionnée.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { MenuGroups, MenuItem } from "./MenuItem";
import { patchMenuItems } from "./PatchMenu";
import { useCodeMetrics } from "../lib/layout-prefs";
import type { Engine, LinearLine } from "../api/types";
// G9 : gouttière de signets, éditeurs de commentaire / label / référence (Ghidra)
import type { BookmarkType } from "../api/ghidra-symbols";
import { AddressEditors, type AddressEditor, type AddressEditorChange } from "./AddressEditors";
import { FLASH_CLASS, FLASH_MS } from "../lib/flash";
import { capabilityForKey, commandForKey } from "../lib/command-keys";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { patchActionForKey, patchCommand } from "../lib/patch-keys";
import { patchAt } from "../lib/patch-range";
import { usePatchTarget, type PatchTarget } from "../lib/patch-target";
import { PatchAsmEditor } from "./PatchAsmEditor";
import type { Patch } from "../api/types";
import { DisasmLineRow } from "./DisasmLineRow";
import { escapeHtml } from "../lib/disasm";
import { branchKindOf } from "../lib/branch";
import { branchOutcome } from "../lib/branch-outcome";
import { toggleExplainPreference, useExplainPreference } from "../lib/asm-explain-pref";
import { EditorModal } from "./EditorModal";
import { replaceLinesRange, useListingTypeActions } from "./types-target-actions";
import { keyZone } from "../lib/focus";
import { InlineEditor } from "./InlineEditor";
import { service } from "../api/service";
import { useFollowStop } from "../lib/use-follow-stop";
import { useMenuEscape } from "../lib/use-menu-escape";
import type { RzFunctionInfo, TypeEntry } from "../api/types";

/** Taille des pages du défilement infini (bornes du contrat : 200 / 2000). */
export const PAGE_AFTER = 500;
export const PAGE_BEFORE = 200;

export interface LinearListingProps {
  /** Ligne courante de l'émulation (mode Debug). */
  emuPc?: string | null;
  /** Numéro d'arrêt (`null` hors pause) : recentrage sur `pc` une fois par arrêt. */
  emuStop?: number | null;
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
  /**
   * Ce que le moteur sait faire (`docs/CONTRACT-capabilities.md`) : les touches et le menu
   * masquent les actions que la table n'accorde pas. Absent : rien n'est masqué.
   */
  capabilities?: CapabilityGate;
  /** G9 : moteur du projet ; les commentaires à 5 types, labels et références manuelles sont propres à Ghidra. */
  engine?: Engine;
  /** G9 : type du signet par adresse (gouttière de 18 px, toujours réservée). */
  bookmarkTypes?: ReadonlyMap<string, BookmarkType>;
  /** Actions « fonctions » du clic droit (T3), construites par le service. */
  onEdit?: (
    action:
      | "create-function"
      | "delete-function"
      | "create-global"
      | "convert-global"
      | "rename-global"
      | "retype-global"
      | "delete-global"
      | "rename-flag",
    target: string,
    value: string,
  ) => Promise<void>;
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
  /** Instruction ciblée, publiée pour la barre de patch du pied. */
  onPatchTarget?: (target: PatchTarget | null) => void;
  /**
   * Le parent demande le focus après un `goto` : on le pose **ici**, une fois la
   * vue montée (et après l'arrivée des lignes), jamais depuis un `setTimeout`
   * lancé à l'aveugle par l'appelant.
   */
  autoFocus?: boolean;
  /** Appelé une fois le focus posé, pour que le parent remette le drapeau à zéro. */
  onFocused?: () => void;
  /**
   * Listing en volet à côté du C ou de l'ASM : ses raccourcis (`window`) ne
   * répondent que quand le focus est dans le volet.
   */
  sidePane?: boolean;
}

/** Normalise une adresse (`0x…`, `…` hexadécimal) en minuscules `0x…`. */
export function normalizeListingAddress(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (trimmed.length === 0) return "";
  return trimmed.startsWith("0x") ? trimmed : `0x${trimmed}`;
}

const addressValue = (address: string): number => Number.parseInt(address, 16);

export function LinearListing({
  sidePane = false,
  emuPc = null,
  emuStop,
  emuFlags = null,
  emuBreakpoints = [],
  emuCoverage = [],
  onEmuBreakpointMenu,
  onEmuCursor,
  address,
  onOpenFunction,
  onCommand,
  onEdit,
  capabilities = PERMISSIVE_GATE,
  engine = "rizin",
  bookmarkTypes,
  load,
  loadType,
  busy = false,
  patches = [],
  onPatchAsm,
  onPatchTarget,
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

  // G9 (Ghidra) : éditeur d'adresse ouvert (`;` commentaire, `N` label, « Add reference… ») et ligne qui clignote
  const [addressEditor, setAddressEditor] = useState<AddressEditor | null>(null);
  const [flashed, setFlashed] = useState<string | null>(null);
  const ghidra = engine === "ghidra";
  const onAddressEditorDone = useCallback((change: AddressEditorChange) => {
    setAddressEditor(null);
    if (change.type === "comment") {
      setLines((previous) =>
        previous.map((line) => {
          if (line.address.toLowerCase() !== change.address.toLowerCase()) return line;
          const comments = { ...(line.comments ?? {}) };
          if (change.text.trim() === "") delete comments[change.kind];
          else comments[change.kind] = change.text;
          return { ...line, comments: Object.keys(comments).length > 0 ? comments : undefined };
        }),
      );
    }
    setFlashed(change.address);
    window.setTimeout(() => setFlashed((current) => (current === change.address ? null : current)), FLASH_MS);
  }, []);

  /** Menu contextuel « fonctions » sur une ligne du listing (T3). */
  const [functionMenu, setFunctionMenu] = useState<{
    x: number;
    y: number;
    address: string;
    isFunction: boolean;
    confirmDelete: boolean;
    info: RzFunctionInfo | null;
    disasm: string;
  } | null>(null);

  const openFunctionMenu = useCallback(
    (event: React.MouseEvent<HTMLElement>, line: LinearLine) => {
      event.preventDefault();
      event.stopPropagation();
      setSelected(line.address);
      const address = line.address;
      setFunctionMenu({
        x: event.clientX,
        y: event.clientY,
        address,
        isFunction: Boolean(line.function),
        confirmDelete: false,
        info: null,
        disasm: line.disasm,
      });
      // attributs rizin : seulement si la table les accorde (jamais d'appel voué au 422)
      if (!onEdit || !capabilities.can("function", "info")) return;
      void service
        .rizinFunctionInfo(`/address/${address}`)
        .then((info) => {
          setFunctionMenu((current) => (current && current.address === address ? { ...current, info } : current));
        })
        .catch(() => undefined);
    },
    [capabilities, onEdit],
  );

  const [functionNameEditor, setFunctionNameEditor] = useState<{
    address: string;
    value: string;
    saving: boolean;
    error: string | null;
  } | null>(null);

  const [globalEditor, setGlobalEditor] = useState<{
    kind: "create-name" | "create-type" | "rename-global" | "retype-global" | "rename-flag" | "convert-global";
    address: string;
    value: string;
    name?: string;
    saving: boolean;
    error: string | null;
    types: TypeEntry[];
  } | null>(null);

  const loadTypes = useCallback(
    async () => service.getTypes().then((payload) => payload.types).catch(() => [] as TypeEntry[]),
    [],
  );

  const openGlobalEditor = useCallback(
    async (
      kind: "create-name" | "rename-global" | "retype-global" | "rename-flag" | "convert-global",
      address: string,
      info: RzFunctionInfo,
    ) => {
      const types = kind === "retype-global" || kind === "convert-global" ? await loadTypes() : [];
      const value =
        kind === "create-name"
          ? `g_${address.replace(/^0x/, "")}`
          : kind === "rename-global" || kind === "rename-flag"
            ? info.globalName ?? ""
            : info.globalType ?? "int";
      setGlobalEditor({ kind, address, value, saving: false, error: null, types });
    },
    [loadTypes],
  );

  const submitGlobal = useCallback(async () => {
    if (!globalEditor || !onEdit) return;
    if (globalEditor.kind === "create-name") {
      const name = globalEditor.value.trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
        setGlobalEditor({ ...globalEditor, error: "A C identifier is required." });
        return;
      }
      setGlobalEditor({ ...globalEditor, kind: "create-type", name, value: "int", error: null, types: await loadTypes() });
      return;
    }
    const action =
      globalEditor.kind === "create-type"
        ? "create-global"
        : globalEditor.kind === "convert-global"
          ? "convert-global"
          : globalEditor.kind === "retype-global"
            ? "retype-global"
            : globalEditor.kind === "rename-flag"
              ? "rename-flag"
              : "rename-global";
    const value =
      globalEditor.kind === "create-type"
        ? JSON.stringify({ name: globalEditor.name, type: globalEditor.value.trim() })
        : globalEditor.value.trim();
    setGlobalEditor((current) => (current ? { ...current, saving: true, error: null } : current));
    try {
      await onEdit(action, `/address/${globalEditor.address}`, value);
      setGlobalEditor(null);
    } catch (cause) {
      setGlobalEditor((current) =>
        current ? { ...current, saving: false, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [globalEditor, loadTypes, onEdit]);

  const removeGlobal = useCallback(
    (address: string) => {
      if (!onEdit) return;
      void onEdit("delete-global", `/address/${address}`, "").catch(() => undefined);
    },
    [onEdit],
  );

  const createFunction = useCallback((address: string) => {
    setFunctionMenu(null);
    setFunctionNameEditor({ address, value: `fcn.${address.replace(/^0x/, "")}`, saving: false, error: null });
  }, []);

  const submitFunctionName = useCallback(async () => {
    if (!functionNameEditor || !onEdit) return;
    setFunctionNameEditor((current) => (current ? { ...current, saving: true, error: null } : current));
    try {
      await onEdit("create-function", `/address/${functionNameEditor.address}`, functionNameEditor.value.trim());
      setFunctionNameEditor(null);
    } catch (cause) {
      setFunctionNameEditor((current) =>
        current ? { ...current, saving: false, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [functionNameEditor, onEdit]);

  const deleteFunction = useCallback(
    (address: string) => {
      if (!onEdit) return;
      setFunctionMenu(null);
      void onEdit("delete-function", `/address/${address}`, "").catch(() => undefined);
    },
    [onEdit],
  );

  useMenuEscape(functionMenu !== null, () => setFunctionMenu(null)); // Échap ferme le menu du listing

  useEffect(() => {
    if (!functionMenu) return;
    const close = (event: Event) => {
      if (event.target instanceof HTMLElement && event.target.closest('[role="menu"]')) return;
      setFunctionMenu(null);
    };
    window.addEventListener("pointerdown", close);
    return () => window.removeEventListener("pointerdown", close);
  }, [functionMenu]);

  /** La sélection remonte au parent, quelle qu'en soit l'origine (g, flèches, clic). */
  useEffect(() => {
    onEmuCursor?.(selected ?? null);
  }, [onEmuCursor, selected]);

  /**
   * Mode Debug : à chaque **arrêt**, le listing défile jusqu'à `pc` — et
   * seulement alors (pas à chaque chargement de page par le défilement infini,
   * sinon l'utilisateur ne pouvait plus quitter `pc`). Le calcul se fait
   * **après** le rendu des lignes, avec la même arithmétique que `g` :
   * `scrollTop` sur le scroller, jamais `scrollIntoView` (qui déplace la page).
   * Un changement d'adresse de départ (le `g <pc>` du suivi recharge la page)
   * compte comme un nouvel arrêt : la page fraîche est recentrée elle aussi.
   */
  const stopKey = emuStop !== undefined ? emuStop : emuPc ? `pc:${emuPc}` : null;
  useFollowStop(stopKey === null ? null : `${stopKey}|${start}`, () => {
    if (!emuPc || loading) return false;
    const element = scroller.current;
    if (!element) return false;
    const index = lines.findIndex((line) => line.address.toLowerCase() === emuPc.toLowerCase());
    if (index < 0) return false;
    const height = element.clientHeight || 400;
    // position réelle de la ligne (les en-têtes de fonction/section rendent les
    // hauteurs inégales : `index * ROW_HEIGHT` tombait à côté) ; arithmétique en repli
    // le conteneur `data-linear-row` est en `display: contents` : on mesure son premier enfant
    const rowWrapper = element.querySelector<HTMLElement>(`[data-linear-row="${lines[index].address}"]`);
    const rowElement = (rowWrapper?.firstElementChild as HTMLElement | null) ?? rowWrapper;
    const offset = rowElement && rowElement.getBoundingClientRect().height > 0
      ? rowElement.getBoundingClientRect().top - element.getBoundingClientRect().top + element.scrollTop
      : index * ROW_HEIGHT;
    element.scrollTop = Math.max(0, offset - Math.max(0, (height - ROW_HEIGHT) / 2));
    setSelected(lines[index].address);
    return true;
  });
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

  // `load` est souvent une flèche recréée à chaque rendu du parent : on la lit via une ref
  // pour que fetchPage reste stable et ne relance pas le chargement (qui remettait le scroll à 0).
  const loadRef = useRef(load);
  loadRef.current = load;
  const fetchPage = useCallback(
    async (at: string, options: { before?: number; after?: number }) => {
      const load = loadRef.current;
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
    [],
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
      // volet à côté du C/ASM : les touches ne vont au Listing que s'il a le focus (et jamais s'il ne l'a pas)
      if (keyZone() === "view" || (sidePane && keyZone() !== "listing")) return;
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
      const lineContext = {
        address: line.address,
        functionStart: Boolean(line.function) && line.address === startOfFunction(lines, line),
      };
      const command = commandForKey(event.key, lineContext);
      if (!command) return;
      // l'action n'existe pas pour ce moteur : la touche ne fait rien
      const needed = capabilityForKey(event.key, lineContext);
      if (needed && !capabilities.can(needed.family, needed.action)) return;
      event.preventDefault();
      // le message d'erreur est déjà affiché par le parent
      void onCommand(command).catch(() => undefined);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, capabilities, lines, onCommand, selected]);

  /** `D` : éditeur de type, puis `d <addr> <type>`. */
  const openTypeEditor = useCallback(async () => {
    const line = lines.find((entry) => entry.address === selected);
    if (!line || busy) return;
    const value = loadType ? await loadType(line.address).catch(() => "") : "";
    setTypeEditor({ address: line.address, value, saving: false, error: null });
  }, [busy, lines, loadType, selected]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      // volet à côté du C/ASM : les touches ne vont au Listing que s'il a le focus (et jamais s'il ne l'a pas)
      if (keyZone() === "view" || (sidePane && keyZone() !== "listing")) return;
      if (event.key.toLowerCase() !== "d" || event.ctrlKey || event.metaKey || event.altKey) return;
      if (!capabilities.can("address", "define-data")) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;
      if (typeEditor) return;
      event.preventDefault();
      void openTypeEditor();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [capabilities, openTypeEditor, typeEditor]);

  /** G9 : `;` ouvre l'éditeur de commentaire (5 types), `N` le label — Ghidra, ligne sélectionnée, jamais dans un champ. */
  useEffect(() => {
    if (!ghidra) return;
    const onKey = (event: KeyboardEvent) => {
      if (keyZone() === "view" || (sidePane && keyZone() !== "listing")) return;
      if (event.ctrlKey || event.metaKey || event.altKey || addressEditor) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;
      const line = lines.find((entry) => entry.address === selected);
      if (!line) return;
      if (event.key === ";" && capabilities.can("address", "comment")) {
        event.preventDefault();
        setAddressEditor({ type: "comment", address: line.address });
      } else if (event.key === "n" && !event.shiftKey && capabilities.can("address", "create-name")) {
        event.preventDefault();
        setAddressEditor({ type: "label", address: line.address, name: null });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [addressEditor, capabilities, ghidra, lines, selected, sidePane]);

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

  /** Barre de patch du pied : même cible et mêmes actions que le menu clic droit. */
  const patchLine = lines.find((entry) => entry.address === selected) ?? null;
  const patchMnemonic = patchLine?.disasm.trim().split(/\s+/)[0] ?? "";
  usePatchTarget(
    onPatchTarget,
    patchLine && patchMnemonic
      ? {
          address: patchLine.address,
          mnemonic: patchMnemonic,
          conditional: branchKindOf(patchMnemonic) === "cjump",
          patched: patchAt(patches, patchLine.address) !== null,
          canAssemble: Boolean(onPatchAsm),
        }
      : null,
    (action, address) => {
      if (action === "assemble") {
        setAsmEditor({ address, initial: patchLine?.disasm ?? "" });
        return;
      }
      void onCommand(patchCommand(action, address) ?? "").catch(() => undefined);
    },
  );

  /** G7 : touche `T` et glisser-déposer d'un type sur une ligne de données (`/address/0x…`). */
  const refreshFrom = useCallback(async (at: string) => {
    const page = await loadRef.current?.(at, { before: 0, after: 40 }).catch(() => null);
    if (page) setLines((current) => replaceLinesRange(current, page));
  }, []);
  const typeActions = useListingTypeActions({ capabilities, lines, selected, sidePane, refresh: refreshFrom });

  /** Rappel des touches : seulement celles dont le moteur a l'action. */
  const keyHints = [
    capabilities.can("function", "create-function") ? "P create function" : null,
    capabilities.can("address", "undefine") ? "U undefine" : null,
    capabilities.can("address", "disassemble") ? "C disassemble" : null,
    capabilities.can("address", "define-data") ? "D data" : null,
    capabilities.can("address", "define-string") ? "A string" : null,
  ]
    .filter((hint): hint is string => hint !== null)
    .join(" · ");

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      <div className="shrink-0 border-b border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog" role="status">
        Linear listing at <span className="font-mono text-soft-quartz">{start || "—"}</span> · {lines.length} lines ·
        {keyHints}
      </div>
      {functionMenu ? (() => {
        const fm = functionMenu;
        const edition: ReactNode[] = [];
        const destructive: ReactNode[] = [];
        const patch = patchMenuItems(
          {
            address: fm.address,
            conditional: branchKindOf(fm.disasm.trim().split(/\s+/)[0] ?? "") === "cjump",
            patched: patchAt(patches, fm.address) !== null,
            onAssemble: onPatchAsm ? (target) => setAsmEditor({ address: target, initial: fm.disasm }) : undefined,
            onNop: (target) => void onCommand(patchCommand("nop", target) ?? "").catch(() => undefined),
            onInvert: (target) => void onCommand(patchCommand("invert", target) ?? "").catch(() => undefined),
            onRevert: (target) => void onCommand(patchCommand("revert", target) ?? "").catch(() => undefined),
          },
          () => setFunctionMenu(null),
        );
        if (!onEdit) {
          return (
            <div role="menu" aria-label="Function" style={{ position: "fixed", left: fm.x, top: fm.y }}
              className="z-50 min-w-[200px] rounded-lg border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg">
              <MenuGroups groups={[{ name: "patch", items: patch }]} />
            </div>
          );
        }
        if (ghidra) {
          if (capabilities.can("address", "comment")) edition.push(
            <MenuItem key="g9-comment" shortcut=";" onClick={() => { setFunctionMenu(null); setAddressEditor({ type: "comment", address: fm.address }); }}>
              Edit comment…
            </MenuItem>,
          );
          if (capabilities.can("address", "create-name")) edition.push(
            <MenuItem key="g9-label" shortcut="N" onClick={() => { setFunctionMenu(null); setAddressEditor({ type: "label", address: fm.address, name: fm.info?.name ?? null }); }}>
              {fm.info?.globalKind === "flag" || fm.isFunction ? "Rename label…" : "Create label…"}
            </MenuItem>,
          );
          if (capabilities.can("symbols", "reference-add")) edition.push(
            <MenuItem key="g9-reference" onClick={() => { setFunctionMenu(null); setAddressEditor({ type: "reference", address: fm.address, anchor: { x: fm.x, y: fm.y } }); }}>
              Add reference…
            </MenuItem>,
          );
        }
        if (fm.isFunction) {
          if (capabilities.can("function", "delete-function")) destructive.push(
            fm.confirmDelete ? (
              <div key="delete-fn" className="rounded-md border border-danger-line/40 p-1">
                <p className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz">
                  Delete function at {fm.address}?
                </p>
                <div className="flex gap-1">
                  <button type="button" role="menuitem"
                    onClick={() => deleteFunction(fm.address)}
                    className="rounded-md bg-danger-tint/20 px-2 py-1 text-soft-quartz hover:bg-danger-tint/30">
                    Confirm delete
                  </button>
                  <button type="button" role="menuitem"
                    onClick={() => setFunctionMenu((current) => (current ? { ...current, confirmDelete: false } : current))}
                    className="rounded-md px-2 py-1 text-soft-quartz hover:bg-glass-white-04">
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <MenuItem key="delete-fn" danger
                onClick={() => setFunctionMenu((current) => (current ? { ...current, confirmDelete: true } : current))}>
                Delete function…
              </MenuItem>
            ),
          );
        } else if (capabilities.can("function", "create-function")) {
          edition.push(
            <MenuItem key="create-fn" shortcut="P" onClick={() => createFunction(fm.address)}>
              Create function here…
            </MenuItem>,
          );
        }
        if (!fm.isFunction && fm.info?.globalKind === "global") {
          const info = fm.info;
          if (capabilities.can("global", "rename-global")) edition.push(
            <MenuItem key="rename-global" onClick={() => { setFunctionMenu(null); void openGlobalEditor("rename-global", fm.address, info); }}>
              Rename global…
            </MenuItem>,
          );
          if (capabilities.can("global", "retype-global")) edition.push(
            <MenuItem key="retype-global" onClick={() => { setFunctionMenu(null); void openGlobalEditor("retype-global", fm.address, info); }}>
              Change global type…
            </MenuItem>,
          );
          if (capabilities.can("global", "delete-global")) destructive.push(
            <MenuItem key="remove-global" danger onClick={() => { setFunctionMenu(null); removeGlobal(fm.address); }}>
              Remove global
            </MenuItem>,
          );
        } else if (!fm.isFunction && fm.info?.globalKind === "flag") {
          const info = fm.info;
          if (capabilities.can("global", "rename-flag")) edition.push(
            <MenuItem key="rename-flag" onClick={() => { setFunctionMenu(null); void openGlobalEditor("rename-flag", fm.address, info); }}>
              Rename…
            </MenuItem>,
          );
          if (capabilities.can("global", "convert-global")) edition.push(
            <MenuItem key="convert-global" onClick={() => { setFunctionMenu(null); void openGlobalEditor("convert-global", fm.address, info); }}>
              Convert to typed global…
            </MenuItem>,
          );
        } else if (!fm.isFunction && fm.info?.globalKind === "none" && capabilities.can("global", "create-global")) {
          const info = fm.info;
          edition.push(
            <MenuItem key="create-global" onClick={() => { setFunctionMenu(null); void openGlobalEditor("create-name", fm.address, info); }}>
              Create global variable…
            </MenuItem>,
          );
        }
        return (
          <div
            role="menu"
            aria-label="Function"
            style={{ position: "fixed", left: fm.x, top: fm.y }}
            className="z-50 min-w-[200px] rounded-lg border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg"
          >
            <MenuGroups
              groups={[
                { name: "edition", items: edition },
                { name: "patch", items: patch },
                { name: "destructive", items: destructive },
              ]}
            />
          </div>
        );
      })() : null}
      {typeActions.overlay}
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
                className={`${line.kind === "undefined" ? "opacity-50" : ""}${typeActions.rowClass(line)}${flashed === line.address ? ` ${FLASH_CLASS}` : ""}` || undefined}
                {...typeActions.rowProps(line)}
                onContextMenu={(event) => openFunctionMenu(event, line)}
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
                  comments={line.comments ?? null}
                  repeatedFrom={line.repeatedFrom ?? null}
                  bookmarkType={bookmarkTypes?.get(line.address)}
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
      <AddressEditors
        editor={addressEditor}
        commentsOf={(address) => lines.find((entry) => entry.address.toLowerCase() === address.toLowerCase())?.comments}
        onClose={() => setAddressEditor(null)}
        onDone={onAddressEditorDone}
      />
      {typeEditor ? (
        <EditorModal label="Change type editor" data-type-editor={typeEditor.address} onCancel={() => setTypeEditor(null)}>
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
        </EditorModal>
      ) : null}
      {functionNameEditor ? (
        <EditorModal label="Rename function editor" data-function-name-editor={functionNameEditor.address} onCancel={() => setFunctionNameEditor(null)}>
          <InlineEditor
            action="rename"
            label="Function name"
            variant="inline"
            value={functionNameEditor.value}
            error={functionNameEditor.error}
            saving={functionNameEditor.saving}
            disabled={functionNameEditor.saving}
            onChange={(value) => setFunctionNameEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitFunctionName()}
            onCancel={() => setFunctionNameEditor(null)}
          />
        </EditorModal>
      ) : null}
      {globalEditor ? (
        <EditorModal label="Global editor" data-global-editor={globalEditor.kind} onCancel={() => setGlobalEditor(null)}>
          <InlineEditor
            action={globalEditor.kind === "retype-global" || globalEditor.kind === "convert-global" || globalEditor.kind === "create-type" ? "retype" : "rename"}
            label={
              globalEditor.kind === "create-name"
                ? "Global name"
                : globalEditor.kind === "rename-flag"
                  ? "New flag name"
                  : globalEditor.kind === "rename-global"
                    ? "New global name"
                    : "Global type"
            }
            variant="inline"
            value={globalEditor.value}
            error={globalEditor.error}
            saving={globalEditor.saving}
            disabled={globalEditor.saving}
            types={globalEditor.types}
            onChange={(value) => setGlobalEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitGlobal()}
            onCancel={() => setGlobalEditor(null)}
          />
        </EditorModal>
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



/** Réexport : l'implémentation vit dans `lib/disasm` (partagée avec l'overlay). */
export { escapeHtml } from "../lib/disasm";
