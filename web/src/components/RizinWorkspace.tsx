import type { ReactNode } from "react";
import { WorkIsland } from "./WorkIsland";
import { DisasmTools } from "./DisasmTools";
import { HexDiffStrip } from "./HexDiffStrip";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { persistentConstantActions, useNumberFormats, type DisplayStore } from "./useNumberFormats";
import { NumberFormatMenu } from "./NumberFormatMenu";
import { DecompilerOptionsDrawer, DecompilerOptionsToggle } from "./DecompilerOptionsDrawer";
import { renderCLiteral } from "../lib/number-dom";
import { parseLiteral, renderLiteral } from "../lib/number";
import { serviceDisasmSource } from "../api/disasm";
import type { RizinSource } from "../api/rizin";
import type { Engine } from "../api/types";
import type { RzDecompile, RzDisasm, RzInstruction } from "../api/types";
import { formatBytes, formatIdaAddress } from "../lib/disasm";
import { fromRzInstruction, type AsmLine } from "../lib/branch";
import { JumpArrowGutter } from "./JumpArrowGutter";
import { blockInfo, formatXrefs } from "../lib/block-labels";
import { rowIndex, visualRows } from "../lib/visual-lines";
import { TargetPreview } from "./TargetPreview";
import { useTargetPreview } from "../lib/use-target-preview";
import { AsmComment, AsmCommentLine } from "./AsmComment";
// G9 : éditeurs de commentaire / label / référence, gouttière de signets, flash de confirmation
import { AddressEditors, type AddressEditor, type AddressEditorChange } from "./AddressEditors";
import { BookmarkGutter } from "./BookmarkGutter";
import { ReferenceSource } from "./ReferencePopover";
import { ghidraSymbols as ghidraSymbolsClient, notifySymbolsChanged, type BookmarkType } from "../api/ghidra-symbols";
import { FLASH_CLASS, FLASH_MS } from "../lib/flash";
import type { InlineRefInspector } from "./InlineRefPopover";
import { createRefDetailsLoader, functionAddress as idToAddress } from "../lib/ref-details";
import { EmuBranchBadge, EmuGutter } from "./EmuGutter";
import { branchOutcome } from "../lib/branch-outcome";
import { linearToRz, overlayPatched } from "../lib/patch-overlay";
import { usePatchedLines } from "../lib/use-patched-lines";
import { useFollowStop } from "../lib/use-follow-stop";
import { ResizeHandle } from "./ResizeHandle";
import { DEFAULT_SPLIT, SPLIT_MAX, SPLIT_MIN, setLayoutPrefs, useCodeMetrics, useLayoutPrefs } from "../lib/layout-prefs";
import { setExplainPreference, toggleExplainPreference, useExplainPreference } from "../lib/asm-explain-pref";
import { PREVIEW_LINES } from "../lib/preview";
import { readArrowsPreference, writeArrowsPreference } from "../lib/asm-arrows-pref";
import { AsmGraph } from "./AsmGraph";
import { buildCfg } from "../lib/cfg";
import { CallsWindow } from "./CallsWindow";
import { followIntoView } from "../lib/follow";
import { editorTargetKind, editorTitle } from "../lib/editor-target";
import { EditorModal } from "./EditorModal";
import { InlineEditor } from "./InlineEditor";
import { TypeEditor } from "./TypeEditor";
import { SignatureEditor } from "./SignatureEditor";
import { MenuGroups, MenuItem } from "./MenuItem";
import { patchMenuItems } from "./PatchMenu";
import { service } from "../api/service";
import type { TypeEntry } from "../api/types";
import type { RzFunctionInfo, RzTypeInfo, RzOption } from "../api/types";
import { editorSeed } from "../lib/editor-seed";
import { composeSignature, signatureSeed } from "../lib/signature-seed";
import { restoreScroll, type ScrollPosition } from "../lib/scroll";
import { capabilityForKey, commandForKey } from "../lib/command-keys";
import { patchActionForKey, patchCommand } from "../lib/patch-keys";
import { patchAt } from "../lib/patch-range";
import { usePatchTarget, type PatchTarget } from "../lib/patch-target";
import { PatchAsmEditor } from "./PatchAsmEditor";
import type { Patch } from "../api/types";
import type { NavSource } from "../api/nav";
import type { IndexSource } from "../api/indexSource";
import { focusIsEditable, keyZone } from "../lib/focus";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { ghidraTypes, notifyTypesChanged, TYPE_DRAG_MIME } from "../api/ghidra-types";
import { applyTypeTo, QuickApplyTypePopover } from "./QuickApplyTypePopover";
import { StructEditorDialog } from "./StructEditor";
import { ghidraFunctionMenuItems, useFunctionPanel, useGhidraFunctionMenu } from "./function-panel-host";
import { useDecompilerAdvanced } from "./decompiler-advanced-host";
import { useMenuEscape } from "../lib/use-menu-escape";
import { useEditableTargetType } from "./types-target-actions";
import {
  describeAutoStructError,
  functionAddressOfTarget,
  isApplyTypeTarget,
  isVariableTarget,
  targetLabel,
  variableNameOfTarget,
} from "../lib/type-actions";

/** Adresse d'une location de fonction (`/function/0x401000:ram` → `0x401000`). */
function functionAddress(id: string): string {
  const match = /0x[0-9a-f]+/i.exec(id);
  return match ? match[0].toLowerCase() : id.toLowerCase();
}

/**
 * Une réponse appartient-elle à la fonction demandée ?
 *
 * Le service peut nommer la fonction avec ou sans suffixe d'architecture
 * (`/function/0x401000` vs `/function/0x401000:Code_x86_64`) : on compare donc
 * l'adresse, jamais la chaîne brute — sinon un C parfaitement valide est
 * silencieusement jeté et l'onglet reste vide. La protection contre les
 * réponses périmées repose sur le jeton de requête et `AbortController`, pas
 * sur cette comparaison.
 */
function belongsTo(payloadFunction: string | undefined, functionId: string): boolean {
  if (!payloadFunction) return true;
  return functionAddress(payloadFunction) === functionAddress(functionId);
}

/**
 * Actions d'édition permises par une cible du service.
 * Ghidra expose des cibles plus fines que Rizin : paramètre
 * (`/function/0x…/param/3`), locale (`/function/0x…/local/var_4`) ou fonction
 * (`/function/0x…:<espace>`). Une fonction n'a pas de type à changer.
 */
export function editableActions(
  target: string | null,
  gate: CapabilityGate,
): { rename: boolean; retype: boolean; comment: boolean; signature: boolean } {
  const none = { rename: false, retype: false, comment: false, signature: false };
  if (!target) return none;
  // ce que la cible permet, puis ce que la table du moteur accorde pour sa famille
  const local = (rename: boolean, retype: boolean) => ({
    ...none,
    rename: rename && gate.can("local-variable", "rename"),
    retype: retype && gate.can("local-variable", "retype"),
  });
  if (target.startsWith("/rz-var/")) return local(true, true);
  // type de retour (`int`/`void` de la signature) : type seulement
  if (/^\/function\/[^/]+\/return$/.test(target)) return local(false, true);
  if (/^\/function\/[^/]+\/(param|local)\//.test(target)) return local(true, true);
  // globale : nom et type (ghidra) ; le service peut refuser en 409
  if (/^\/global\/0x[0-9a-f]+$/i.test(target)) {
    return { ...none, rename: gate.can("global", "rename"), retype: gate.can("global", "retype") };
  }
  // segment : renommage du bloc (ghidra), refusé en 422 pour un bloc overlay
  if (/^\/segment\/0x[0-9a-f]+$/i.test(target)) return { ...none, rename: gate.can("segment", "rename") };
  // la fonction elle-même : renommage, commentaire et signature complète
  // (l'espace d'adresses suffixe est celui du langage : `Code_x86_64`, `ram`, `mem`…)
  if (/^\/function\/[^:]+(?::[\w.$-]+)?$/.test(target)) {
    return {
      ...none,
      rename: gate.can("function", "rename"),
      comment: gate.can("function", "comment"),
      signature: gate.can("function", "signature"),
    };
  }
  return none;
}


const MARGIN = 3;

export interface RizinWorkspaceProps {
  /** Ligne courante de l'émulation (mode Debug). */
  emuPc?: string | null;
  /**
   * Numéro d'arrêt (`null` hors pause) : la vue ne se recentre sur `pc` qu'une
   * fois par arrêt, même si `pc` est identique. Absent : un arrêt par valeur de `pc`.
   */
  emuStop?: number | null;
  /** Drapeaux et registres au moment de la pause (`null` hors pause). */
  emuFlags?: { flags: Record<string, number>; regs: Record<string, string> } | null;
  /** Adresses portant un point d'arrêt. */
  emuBreakpoints?: string[];
  /** Adresses couvertes (liseré --uv-emu-cov). */
  emuCoverage?: string[];
  /** Clic droit sur une pastille : condition / action. */
  onEmuBreakpointMenu?: (address: string) => void;
  /** Adresse sélectionnée, remontée pour F2 / F4. */
  onEmuCursor?: (address: string | null) => void;
  /** `pc` absent des instructions chargées : aucune fonction connue ne le porte. */
  onEmuPcMissing?: (pc: string) => void;
  projectId: string;
  functionId: string;
  functionName?: string;
  rizin: RizinSource;
  epochToken: string | number;
  /** Ouvre une autre fonction. */
  onNavigate: (functionId: string, address?: string, from?: string) => void;
  /** Retour à l'instruction précédente (Échap, quand rien n'est à fermer). */
  onBack?: () => void;
  /** Nom d'une cible connue (fonction), pour le titre de l'aperçu. */
  previewName?: (address: string) => string | null;
  /** Ouvre une donnée (chaîne, symbole) dans le Listing : Ctrl/⌘+clic sur une référence, « Open in Listing ». */
  onOpenData?: (address: string) => void;
  /** « Show in Hex » du popover d'une référence : ouvre l'onglet Hex à ce décalage du fichier. */
  onShowInHex?: (fileOffset: number) => void;
  /** Navigation (appels) : même source que pour l'ancien moteur. */
  nav?: NavSource;
  /** Index (fonctions, pour l'arbre d'appels). */
  indexSource?: IndexSource;
  /** Édition par `/edits`, exactement comme l'ancien moteur (N, Y, `;`, undo/redo). */
  onEdit?: (
    action:
      | "rename"
      | "retype"
      | "comment"
      | "signature"
      | "set-cc"
      | "noreturn"
      | "clear-noreturn"
      | "create-function"
      | "delete-function"
      | "create-global"
      | "convert-global"
      | "rename-global"
      | "retype-global"
      | "delete-global"
      | "rename-flag"
      | "create-type"
      | "edit-type"
      | "delete-type",
    target: string,
    value: string,
  ) => Promise<void>;
  /** Nom du moteur, pour les messages destinés à l'utilisateur. */
  engineLabel?: string;
  /** En-tête de l'îlot C : bandeau « Fork & regen » / rappel Ghidra, posé par l'espace de travail. */
  cHeaderExtra?: ReactNode;
  /** Copy et affichage du volet gauche : en-tête de l'îlot de code (maquette v3). */
  codeTools?: ReactNode;
  /** Vue graphe tenue par le parent (survit aux changements de fonction). */
  graph?: boolean;
  onGraphChange?: (value: boolean) => void;
  /** Moteur du projet (choix du rendu : `SignatureEditor` rizin, `InlineEditor` ghidra). */
  engine?: Engine;
  /**
   * Ce que le moteur sait faire (G3, `docs/CONTRACT-capabilities.md`) : le menu contextuel masque
   * les actions que la table n'accorde pas. Absent : rien n'est masqué.
   */
  capabilities?: CapabilityGate;
  /** Adresse hors fonction : ouvrir le listing linéaire. */
  onOpenListing?: (address: string) => void;
  /** Touches P/U/C/A : une ligne de commande à la fois. */
  onCommand?: (line: string) => Promise<void>;
  /** Patchs : surlignage `uv-patched` (une seule source, `patchAt`). */
  patches?: Patch[];
  /** Écrit un patch d'assembleur (Shift+A) ; le parent applique les effets. */
  onPatchAsm?: (address: string, asm: string) => Promise<void>;
  /** Instruction ciblée, publiée pour la barre de patch du pied. */
  onPatchTarget?: (target: PatchTarget | null) => void;
  /** Adresse demandée de l'extérieur. */
  requestedAddress?: string | null;
  /** Magasin `/display` (injectable pour les tests). */
  displayStore?: DisplayStore;
  /**
   * Instruction qui utilise la string d'une ref cliquée (tiroir « N refs ») : sa
   * ligne est mise en valeur, en C comme en ASM (et dans les deux panneaux du
   * split), jusqu'à la prochaine navigation (changement d'adresse demandée).
   */
  refMark?: { id: string; address: string } | null;
  /** G9 : type du signet par adresse (gouttière de 18 px, fournie par le panneau Bookmarks). */
  bookmarkTypes?: ReadonlyMap<string, BookmarkType>;
  /** Split view (état venu de l'espace de travail). */
  split?: boolean;
  /** Vue choisie dans la **barre unique** de `Workspace`. */
  view?: "c" | "disassembly";
  /** Bascule de vue demandée par Tab : remonte à `Workspace`. */
  onSwitchView?: (view: "c" | "disassembly") => void;
}

/**
 * Design v3 § 3 : mnémonique dans sa colonne (42 px), opérandes en UN bloc
 * contigu (168 px). Les jetons du moteur ne sont pas retouchés.
 */
function splitAsmColumns<T extends { token?: string; text: string }>(
  tokens: T[],
  render: (token: T, position: number) => ReactNode,
): ReactNode {
  let lead = 0;
  while (lead < tokens.length && (tokens[lead]!.token ?? "").startsWith("asm.mnemonic")) lead += 1;
  if (lead === 0) return tokens.map(render);
  let start = lead;
  while (start < tokens.length && !tokens[start]!.text.trim()) start += 1;
  return (
    <>
      <span data-asm-mnemonic>
        {tokens.slice(0, lead).map((token, position) => render(token, position))}
        {start < tokens.length ? " " : null}
      </span>
      {start < tokens.length ? (
        <span data-asm-operands>
          {tokens.slice(start).map((token, position) => render(token, start + position))}
        </span>
      ) : null}
    </>
  );
}

/**
 * Espace de travail d'un projet **Rizin** : les deux onglets C et Disassembly
 * sont alimentés par `rz/decompile` et `rz/disasm`, avec l'ergonomie du bloc A
 * (sélection au clavier, commentaire `;` aligné, octets, G, appels cliquables)
 * et le split view du bloc B, construit directement sur `lines[].addresses`.
 *
 * Ce que Rizin ne fournit pas (types, hex, appels, noms/exports/segments,
 * undo/redo) n'est pas proposé ici ; l'espace de travail grise les onglets
 * correspondants avec l'infobulle « Not available with the Rizin engine ».
 */
export function RizinWorkspace({
  projectId,
  functionId,
  functionName,
  rizin,
  epochToken,
  onNavigate,
  onBack,
  previewName,
  onOpenData,
  onShowInHex,
  engineLabel = "Rizin",
  cHeaderExtra = null,
  codeTools = null,
  engine = "rizin",
  capabilities = PERMISSIVE_GATE,
  bookmarkTypes,
  graph: graphProp,
  onGraphChange,
  onOpenListing,
  onCommand,
  patches = [],
  onPatchAsm,
  onPatchTarget,
  nav,
  indexSource,
  onEdit,
  requestedAddress,
  refMark = null,
  split = false,
  view = "disassembly",
  onSwitchView,
  displayStore,
  emuPc = null,
  emuStop,
  emuFlags = null,
  emuBreakpoints = [],
  emuCoverage = [],
  onEmuBreakpointMenu,
  onEmuPcMissing,
  onEmuCursor,
}: RizinWorkspaceProps) {
  const tab = view;
  /** Formats de nombres choisis (clic droit) : `/display` est par projet. */
  const numbers = useNumberFormats(displayStore ?? serviceDisasmSource);
  // G8 : tiroir « Decompiler options » (Ghidra uniquement — Rizin a ses propres options)
  const ghidraOptions = engine === "ghidra" && capabilities.can("decompiler", "options");
  const [optionsOpen, setOptionsOpen] = useState(false);
  const optionsToggle = ghidraOptions ? (
    <DecompilerOptionsToggle open={optionsOpen} onToggle={() => setOptionsOpen((open) => !open)} />
  ) : null;
  const optionsDrawer = ghidraOptions && optionsOpen ? <DecompilerOptionsDrawer /> : null;
  /** Options propres à l'ASM : cachées en vue C seule, présentes en ASM et en Split. */
  const asmOptions = split || view !== "c";
  const [disasm, setDisasm] = useState<RzDisasm | null>(null);
  const [decompiled, setDecompiled] = useState<RzDecompile | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [comment, setComment] = useState<{ address: string; value: string; error: string | null } | null>(null);
  // G9 (Ghidra) : éditeur d'adresse ouvert (commentaire à 5 types, label, référence) et ligne qui clignote
  const [addressEditor, setAddressEditor] = useState<AddressEditor | null>(null);
  const [flashAddress, setFlashAddress] = useState<string | null>(null);
  const ghidraSymbols = engine === "ghidra";
  /** Hauteur de ligne dérivée de la taille du code (L3) : 20 px pour 12 px. */
  const { rowHeight: ROW_HEIGHT } = useCodeMetrics();
  const layout = useLayoutPrefs();
  const [splitRatio, setSplitRatio] = useState(layout.split);
  useEffect(() => setSplitRatio(layout.split), [layout.split]);
  const [showBytes, setShowBytes] = useState(false);
  /** Flèches de saut dans la gouttière (préférence mémorisée, active par défaut). */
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
  const [goTo, setGoTo] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** G6 : popover « Apply type to… » (touche T / menu), éditeur de struct ouvert par « Auto create structure », survol d'un dépôt. */
  const [quickApply, setQuickApply] = useState<{ target: string; name: string; anchor: { x: number; y: number } | null } | null>(null);
  const [structEditorPath, setStructEditorPath] = useState<string | null>(null);
  const [dropOver, setDropOver] = useState<string | null>(null);
  /** Pliage de la ligne « N warnings » affichée au-dessus du C. */
  const [warningsOpen, setWarningsOpen] = useState(false);
  /** Cible `/rz-var/…` du dernier span cliqué dans le C (pour N et Y). */
  const [selectedSpan, setSelectedSpan] = useState<string | null>(null);
  /** Fenêtre Calls (Callers / Callees / arbre), comme en l'ancien moteur. */
  const [callsTab, setCallsTab] = useState<"callers" | "callees" | null>(null);
  /** Ligne C visée par Tab (et sélection de ligne dans le C). */
  const [cJump, setCJump] = useState<number | null>(null);
  const scroller = useRef<HTMLDivElement | null>(null);
  /** Un éditeur en ligne est-il ouvert ? (le clavier lui appartient alors) */
  const editorRef = useRef(false);
  /** Garde synchrone : une édition à la fois (le service met 35-40 s). */
  const submitting = useRef(false);
  /** Conteneur du C en split (défilement de suivi). */
  const cScroller = useRef<HTMLDivElement | null>(null);
  /** Liste du panneau Xrefs : y placer le focus à l'ouverture. */
  const xrefList = useRef<HTMLUListElement | null>(null);
  const requestToken = useRef(0);
  /** Sérialise Tab : deux appuis rapprochés ne lisent pas le même état périmé. */
  const switching = useRef(false);

  // Désassemblage : clé (projet, fonction, artefact) + rejet des réponses périmées.
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    const token = (requestToken.current += 1);
    setDisasm(null);
    setError(null);
    rizin
      .disasm(functionId, controller.signal)
      .then((payload) => {
        if (cancelled || token !== requestToken.current) return;
        if (!belongsTo(payload.function, functionId)) return; // document d'une autre fonction
        setDisasm(payload);
      })
      .catch((cause: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [functionId, projectId, epochToken, rizin]);

  /**
   * Défilement conservé quand une édition recharge l'artefact de la **même**
   * fonction ; un changement de fonction repart du haut.
   *
   * La position est lue dans un `useLayoutEffect` sur `epochToken` : il court
   * avant l'effet de chargement, donc pendant que l'ancien C est encore monté
   * (jsdom ne calcule pas de mise en page, mais un vrai navigateur si).
   */
  const cFullScroller = useRef<HTMLDivElement | null>(null);
  const cScroll = useRef<ScrollPosition | null>(null);
  const lastFunction = useRef(functionId);
  const resetScroll = useRef(false);
  const firstEpoch = useRef(true);

  useLayoutEffect(() => {
    if (firstEpoch.current) {
      firstEpoch.current = false;
      return;
    }
    const pane = cScroller.current ?? cFullScroller.current;
    if (lastFunction.current !== functionId) {
      // autre fonction : rien à conserver, on repartira du haut
      lastFunction.current = functionId;
      cScroll.current = null;
      resetScroll.current = true;
      asmScroll.current = null;
      asmReset.current = true;
      return;
    }
    if (pane) cScroll.current = { top: pane.scrollTop, left: pane.scrollLeft };
  }, [epochToken, functionId]);

  // Décompilation : même discipline, chargée à la demande.
  useEffect(() => {
    if (!split && tab !== "c") return;
    let cancelled = false;
    const controller = new AbortController();
    // même fonction : on garde l'ancien C affiché (pas de flash, pas de saut) ;
    // nouvelle fonction : on vide pour ne pas montrer le C précédent
    if (lastFunction.current !== functionId) setDecompiled(null);
    rizin
      .decompile(functionId, controller.signal)
      .then((payload) => {
        if (cancelled) return;
        if (!belongsTo(payload.function, functionId)) return;
        setDecompiled(payload);
      })
      .catch((cause: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [functionId, projectId, epochToken, rizin, split, tab]);

  // Restaure la position une fois le nouveau C monté (bornée si plus court).
  useLayoutEffect(() => {
    const pane = cScroller.current ?? cFullScroller.current;
    if (!pane) return;
    if (resetScroll.current) {
      resetScroll.current = false;
      cScroll.current = null;
      pane.scrollTop = 0;
      pane.scrollLeft = 0;
      return;
    }
    if (cScroll.current) {
      restoreScroll(pane, cScroll.current);
      cScroll.current = null;
    }
  }, [decompiled, functionId]);

  /**
   * Même règle pour le désassemblage : une édition qui le recharge garde la
   * position ; changer de fonction repart du haut.
   */
  const asmScroll = useRef<ScrollPosition | null>(null);
  const asmReset = useRef(false);
  useLayoutEffect(() => {
    if (firstEpoch.current) return;
    if (lastFunction.current === functionId && scroller.current) {
      asmScroll.current = { top: scroller.current.scrollTop, left: scroller.current.scrollLeft };
    }
  }, [epochToken, functionId]);
  useLayoutEffect(() => {
    if (asmReset.current) {
      asmReset.current = false;
      asmScroll.current = null;
      if (scroller.current) {
        scroller.current.scrollTop = 0;
        scroller.current.scrollLeft = 0;
      }
      return;
    }
    if (asmScroll.current) {
      restoreScroll(scroller.current, asmScroll.current);
      asmScroll.current = null;
    }
  }, [disasm, functionId]);

  /** Éditeur d'assembleur ouvert (Shift+A) sur l'instruction sélectionnée. */
  const [asmEditor, setAsmEditor] = useState<{ address: string; initial: string } | null>(null);

  /** La ligne éditée reste à l'écran (jamais de saut en bas du panneau). */
  useLayoutEffect(() => {
    if (!asmEditor) return;
    const row = scroller.current?.querySelector<HTMLElement>(`[data-row="${asmEditor.address}"]`);
    if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "nearest" });
  }, [asmEditor]);

  const baseInstructions = useMemo(() => disasm?.instructions ?? [], [disasm]);
  // Code patché : le Listing linéaire applique déjà les patchs, quel que soit le
  // moteur ; on superpose ses lignes à celles de la fonction.
  const patchedLines = usePatchedLines(patches);
  const instructions = useMemo(
    () => overlayPatched(baseInstructions, patchedLines.spans, patchedLines.lines.map(linearToRz)),
    [baseInstructions, patchedLines],
  );
  /** Touches de correction (P/U/C/A) sur l'instruction sélectionnée. */
  useEffect(() => {
    if (!onCommand) return;
    const onKey = (event: KeyboardEvent) => {
      // le Listing en volet détient ses propres raccourcis quand il a le focus
      if (keyZone() === "listing") return;
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;
      const address = selected ?? instructions[0]?.address ?? null;
      if (!address) return;
      // AVANT `commandForKey` (qui met la touche en minuscule)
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
          const current = instructions.find((entry) => entry.address === address);
          setAsmEditor({ address, initial: current?.operands ? `${current.mnemonic} ${current.operands}` : (current?.mnemonic ?? "") });
          return;
        }
        void onCommand(patchCommand(patchAction, address) ?? "").catch(() => undefined);
        return;
      }
      const lineContext = {
        address,
        functionStart: address.toLowerCase() === instructions[0]?.address?.toLowerCase(),
      };
      const command = commandForKey(event.key, lineContext);
      if (!command) return;
      // l'action n'existe pas pour ce moteur : la touche ne fait rien
      const needed = capabilityForKey(event.key, lineContext);
      if (needed && !capabilities.can(needed.family, needed.action)) return;
      event.preventDefault();
      // le message d'erreur est déjà affiché : pas de rejet non géré
      void onCommand(command).catch(() => undefined);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [capabilities, instructions, onCommand, selected]);


  /**
   * Adresse demandée (`/at/…`, `g`, xref) : appliquée **une fois par couple
   * (fonction, adresse)**, et réessayée tant que la ligne n'existe pas — la
   * navigation change de fonction avant que ses instructions soient chargées.
   * Une fois appliquée, un clic de l'utilisateur n'est plus écrasé.
   */
  const lastWanted = useRef<string | null>(null);
  const appliedRequest = useRef<string | null>(null);
  useEffect(() => {
    const wanted = requestedAddress?.toLowerCase() ?? null;
    if (wanted !== lastWanted.current) {
      lastWanted.current = wanted;
      appliedRequest.current = null;
    }
    if (instructions.length === 0) return;
    if (wanted === null) {
      setSelected((current) =>
        current && instructions.some((instruction) => instruction.address === current)
          ? current
          : instructions[0].address,
      );
      return;
    }
    const key = `${functionId}|${wanted}`;
    if (appliedRequest.current === key) return;
    const found = instructions.find((instruction) => instruction.address.toLowerCase() === wanted);
    if (!found) return; // pas encore chargée : on réessaiera au prochain rendu
    appliedRequest.current = key;
    setSelected(found.address);
  }, [functionId, instructions, requestedAddress]);

  const index = instructions.findIndex((instruction) => instruction.address === selected);
  const current = index >= 0 ? instructions[index] : null;

  /* --- lignes visuelles : source commune du rendu, des flèches et du défilement --- */
  const asmLines = useMemo(() => instructions.map((instruction) => fromRzInstruction(instruction)), [instructions]);
  // Issue d'un saut conditionnel sur la ligne `pc`, d'après les drapeaux de la pause
  const emuBranch = useMemo<"taken" | "not-taken" | null>(() => {
    if (!emuPc || !emuFlags) return null;
    const line = asmLines.find((entry) => entry.address === emuPc.toLowerCase());
    return line && line.kind === "cjump" ? branchOutcome(line.mnemonic, emuFlags.flags, emuFlags.regs) : null;
  }, [asmLines, emuFlags, emuPc]);
  const blocks = useMemo(() => blockInfo(asmLines), [asmLines]);
  // bloc du pc + arête qui va être suivie (bloc A2 : `emuBranch`)
  const graphCfg = useMemo(() => buildCfg(asmLines), [asmLines]);
  const takenEdge = useMemo(() => {
    if (!emuBranch || !emuPc) return null;
    const from = graphCfg.blockOf.get(emuPc.toLowerCase());
    return from ? { from, outcome: emuBranch } : null;
  }, [emuBranch, emuPc, graphCfg]);
  const visual = useMemo(
    () => visualRows(asmLines, blocks, (address) => {
      const instruction = instructions.find((entry) => entry.address.toLowerCase() === address);
      return instruction?.label ?? null;
    }, {
      commentsOf: (address) => instructions.find((entry) => entry.address.toLowerCase() === address)?.comments,
      userLabels: engine === "ghidra",
    }),
    [asmLines, blocks, instructions, engine],
  );
  const visualIndex = useMemo(() => rowIndex(visual), [visual]);
  /** Indice **visuel** de la sélection (les labels et séparateurs décalent). */
  const visualSelected = selected ? (visualIndex.get(selected.toLowerCase()) ?? -1) : -1;

  /* --- aperçu au survol d'une cible (V4) --- */
  const previewText = useCallback(
    (line: AsmLine) => {
      const instruction = instructions.find((entry) => entry.address.toLowerCase() === line.address);
      return instruction ? `${instruction.mnemonic} ${instruction.operands}`.trim() : "";
    },
    [instructions],
  );
  const loadExternalPreview = useCallback(async (address: string) => {
    // cible hors fonction : le listing linéaire existant, aucune route nouvelle
    const page = await service.linearDisasm(address, { before: 0, after: PREVIEW_LINES });
    return page.lines.slice(0, PREVIEW_LINES).map((line) => ({ address: line.address, text: line.disasm }));
  }, []);
  const preview = useTargetPreview({
    lines: asmLines,
    textOf: previewText,
    loadExternal: loadExternalPreview,
  });
  /** Survol d'une ligne qui saute : on prépare l'aperçu de sa cible. */
  const onPreviewHover = (event: React.MouseEvent<HTMLElement>) => {
    // une référence en ligne a son propre aperçu (popover) : la bulle de cible ne
    // doit ni la recouvrir au survol, ni rester derrière le popover ouvert
    if ((event.target as HTMLElement).closest("[data-inline-ref]") || document.querySelector("[data-inline-ref-popover]")) {
      preview.close();
      return;
    }
    const element = (event.target as HTMLElement).closest("[data-row]");
    const address = element?.getAttribute("data-row")?.toLowerCase() ?? null;
    if (!address) return;
    const line = asmLines.find((entry) => entry.address === address);
    if (!line?.target) return;
    preview.enter(line.target, previewTitle(line.target), {
      x: Math.min(event.clientX + 16, window.innerWidth - 540),
      y: event.clientY + 18,
    });
  };

  /** Nom lisible d'une cible (fonction connue, sinon l'adresse). */
  const previewTitle = useCallback((address: string) => previewName?.(address) ?? address, [previewName]);

  /**
   * Amène une ligne visuelle dans la vue, sur **tous** les scrollers ASM montés.
   * Il y en a deux selon le mode (onglet, et volet du split) et `scroller.current`
   * ne pointe que sur le dernier monté : en split, le volet ASM ne défilait pas.
   */
  const scrollVisualIntoView = useCallback(
    (visual: number, height?: number | null) => {
      if (visual < 0) return;
      // en graphe, le suivi est assuré par `AsmGraph` (géométrie propre, pas de lignes de hauteur fixe)
      if (graph) return;
      const nodes = typeof document === "undefined"
        ? []
        : [...document.querySelectorAll<HTMLElement>("[data-asm-scroller]")];
      const targets = nodes.length > 0 ? nodes : (scroller.current ? [scroller.current] : []);
      const top = visual * ROW_HEIGHT;
      const margin = MARGIN * ROW_HEIGHT;
      for (const element of targets) {
        const visible = height ?? element.clientHeight ?? 0;
        const pixels = visible > 0 ? visible : 400;
        if (top - margin < element.scrollTop) element.scrollTop = Math.max(0, top - margin);
        else if (top + ROW_HEIGHT + margin > element.scrollTop + pixels) {
          element.scrollTop = top + ROW_HEIGHT + margin - pixels;
        }
      }
    },
    [ROW_HEIGHT, graph],
  );

  // la sélection remonte, quelle qu'en soit l'origine (g, flèches, clic)
  useEffect(() => {
    onEmuCursor?.(selected ?? null);
  }, [onEmuCursor, selected]);

  // la vue suit `pc` : même défilement que `g`, **une fois par arrêt** (pas à chaque
  // rendu : l'utilisateur défile librement entre deux arrêts)
  const stopKey = emuStop !== undefined ? emuStop : emuPc ? `pc:${emuPc}` : null;
  useFollowStop(stopKey, () => {
    if (!emuPc) return false;
    const visual = visualIndex.get(emuPc.toLowerCase());
    if (visual === undefined) {
      // `pc` peut désigner un **label de bloc** (première instruction d'une
      // fonction appelée) : on ne conclut « hors fonction » que si l'adresse
      // sort de la plage réellement affichée, sinon on sélectionne l'instruction
      // précédente la plus proche.
      const numeric = (value: string) => {
        try {
          return BigInt(value);
        } catch {
          return null;
        }
      };
      const wanted = numeric(emuPc);
      const values = instructions.map((instruction) => numeric(instruction.address)).filter((value) => value !== null) as bigint[];
      if (wanted !== null && values.length > 0) {
        const low = values.reduce((a, b) => (b < a ? b : a));
        const high = values.reduce((a, b) => (b > a ? b : a));
        if (wanted >= low && wanted <= high) {
          setSelected(emuPc);
          onEmuCursor?.(emuPc);
          return true;
        }
      }
      if (instructions.length > 0) onEmuPcMissing?.(emuPc);
      return false;
    }
    scrollVisualIntoView(visual);
    setSelected(emuPc);
    onEmuCursor?.(emuPc);
    return true;
  });

  useEffect(() => {
    if (visualSelected < 0) return;
    scrollVisualIntoView(visualSelected);
    scroller.current?.focus({ preventScroll: true });
  }, [scrollVisualIntoView, visualSelected]);

  /** Ligne C correspondant à une adresse (donnée par le service, aucune analyse). */
  const cLineFor = useCallback(
    (address: string): number | null => {
      if (!decompiled) return null;
      const found = decompiled.lines.findIndex((line) =>
        line.addresses.some((entry) => entry.toLowerCase() === address.toLowerCase()),
      );
      if (found >= 0) return found;
      // instruction sans expression C propre : ligne de la précédente mappée
      const wanted = Number.parseInt(address, 16);
      if (!Number.isFinite(wanted)) return null;
      let best: { line: number; address: number } | null = null;
      for (const [index, line] of decompiled.lines.entries()) {
        for (const entry of line.addresses) {
          const value = Number.parseInt(entry, 16);
          if (value <= wanted && (best === null || value > best.address)) best = { line: index, address: value };
        }
      }
      return best?.line ?? null;
    },
    [decompiled],
  );

  const move = useCallback(
    (delta: number) => {
      if (instructions.length === 0) return;
      const next = Math.max(0, Math.min(instructions.length - 1, (index < 0 ? 0 : index) + delta));
      setSelected(instructions[next].address);
    },
    [index, instructions],
  );

  /** G9 : un commentaire, un label ou une référence a changé — la ligne se met à jour et clignote (SPEC § 3). */
  const onAddressEditorDone = useCallback((change: AddressEditorChange) => {
    setAddressEditor(null);
    if (change.type === "comment" || change.type === "label") {
      setDisasm((previous) =>
        previous
          ? {
              ...previous,
              instructions: previous.instructions.map((instruction) => {
                if (instruction.address.toLowerCase() !== change.address.toLowerCase()) return instruction;
                if (change.type === "label") {
                  return { ...instruction, label: change.action === "delete-name" ? undefined : change.name };
                }
                const comments = { ...(instruction.comments ?? {}) };
                if (change.text.trim() === "") delete comments[change.kind];
                else comments[change.kind] = change.text;
                return {
                  ...instruction,
                  comments: Object.keys(comments).length > 0 ? comments : undefined,
                  ...(change.kind === "eol" ? { comment: change.text.trim() === "" ? undefined : change.text } : {}),
                };
              }),
            }
          : previous,
      );
    }
    setFlashAddress(change.address);
    window.setTimeout(() => setFlashAddress((current) => (current === change.address ? null : current)), FLASH_MS);
    (scroller.current ?? cScroller.current)?.focus({ preventScroll: true });
  }, []);

  /** G9 : « Delete label » du menu — pas d'éditeur, l'écriture passe par le client puis les vues se rechargent. */
  const ghidraDeleteLabel = useCallback(async (address: string, name: string) => {
    try {
      await ghidraSymbolsClient.label("delete-name", address, name);
      notifySymbolsChanged();
      onAddressEditorDone({ type: "label", address, action: "delete-name", name: "" });
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : String(cause));
    }
  }, [onAddressEditorDone]);

  const submitComment = useCallback(async () => {
    if (!comment) return;
    try {
      // même route que l'ancien moteur : `/edits`, cible `/address/<adresse>`
      if (!onEdit) throw new Error("Editing is not available.");
      await onEdit("comment", `/address/${comment.address}`, comment.value);
      setDisasm((previous) =>
        previous
          ? {
              ...previous,
              instructions: previous.instructions.map((instruction) =>
                instruction.address === comment.address
                  ? { ...instruction, comment: comment.value.trim() === "" ? undefined : comment.value }
                  : instruction,
              ),
            }
          : previous,
      );
      setComment(null);
    } catch (cause) {
      // 400/409/503/504 : message lisible sous le champ, la vue reste utilisable
      const message = cause instanceof Error ? cause.message : String(cause);
      setComment((current) => (current ? { ...current, error: message } : current));
      setNotice(message);
    }
  }, [comment, rizin]);


  /** Éditeur en ligne (mêmes dialogues que l'ancien moteur, via `/edits`). */
  const [editor, setEditor] = useState<{
    action: "rename" | "retype" | "comment" | "signature";
    target: string;
    value: string;
    /** Retour d'une signature rizin : valeur séparée, jamais re-découpée. */
    returnType?: string;
    /** Nom actuel de la cible, pour le badge de la card (« _ » compris). */
    targetName?: string;
    error: string | null;
    saving: boolean;
    types: TypeEntry[];
  } | null>(null);
  editorRef.current = editor !== null;

  /** Registre surligné (toutes ses occurrences) et panneau Xrefs. */
  const [registerHighlight, setRegisterHighlight] = useState<string | null>(null);
  /** Référence active dans le panneau Xrefs (navigation ↑/↓/Entrée). */
  const [xrefIndex, setXrefIndex] = useState(0);
  /** Dernier jeton numérique cliqué (H/R agissent dessus en priorité). */
  const [lastNumberPosition, setLastNumberPosition] = useState<number | null>(null);
  const [addressXrefs, setAddressXrefs] = useState<{
    address: string;
    refs: { kind: string; address: string; text?: string; function?: string; source?: "auto" | "manual"; comment?: string }[];
  } | null>(null);

  // à l'ouverture du panneau Xrefs, le focus passe dans la liste
  useEffect(() => {
    if (addressXrefs) xrefList.current?.focus({ preventScroll: true });
  }, [addressXrefs]);


  /** X : références vers l'adresse de l'instruction (ou la cible d'un appel). */
  const openAddressXrefs = useCallback(async () => {
    if (!current) return;
    const address = current.target && current.kind && current.kind !== "other" ? current.target : current.address;
    try {
      const payload = await serviceDisasmSource.xrefs(address);
      setXrefIndex(0);
      setAddressXrefs({ address, refs: payload.refs ?? [] });
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : String(cause));
    }
  }, [current]);

  /** Menu contextuel d'édition : fonctions (T3), variables, commentaires. */
  const [editMenu, setEditMenu] = useState<{
    x: number;
    y: number;
    target: string;
    text: string;
    rename: boolean;
    retype: boolean;
    comment: boolean;
    signature: boolean;
    info: RzFunctionInfo | null;
    typeInfo: RzTypeInfo | null;
    loading: boolean;
    ccOpen: boolean;
    confirmDelete: boolean;
    confirmDeleteType: boolean;
    /** Ouvert sur une ligne du désassemblage : le groupe « Patch » s'applique. */
    asmRow?: boolean;
  } | null>(null);
  /** G7 : type de base (éditable) de la cible du menu du C, pour « Edit type… ». */
  const editableType = useEditableTargetType(editMenu && !editMenu.asmRow ? editMenu.target : null, capabilities);

  /** Nom de fonction pour « Create function here » (éditeur en place, pas de prompt). */
  const [functionNameEditor, setFunctionNameEditor] = useState<{
    target: string;
    value: string;
    saving: boolean;
    error: string | null;
  } | null>(null);

  /** Options du décompilateur (T6), ouvertes sur le fond du C. */
  const [optionsMenu, setOptionsMenu] = useState<{
    x: number;
    y: number;
    options: RzOption[];
    more: boolean;
  } | null>(null);
  /** Occurrences surlignées dans le C (T6). */
  const [highlight, setHighlight] = useState<{ target: string | null; text: string } | null>(null);

  /** Saisie globale/donnée (T4) : nom ou type, dans l'éditeur en place. */
  const [globalEditor, setGlobalEditor] = useState<{
    kind: "create-name" | "create-type" | "rename-global" | "retype-global" | "rename-flag" | "convert-global";
    target: string;
    address: string;
    value: string;
    name?: string;
    /** Nom actuel de la globale ou du flag, pour le badge de la card. */
    targetName?: string;
    saving: boolean;
    error: string | null;
    types: TypeEntry[];
  } | null>(null);

  /** Éditeur de type natif (T5) : déclaration C, création/édition. */
  const [typeEditor, setTypeEditor] = useState<{
    mode: "create" | "edit" | "new-struct";
    name: string | null;
    declaration: string;
    saving: boolean;
    error: string | null;
    applyTo?: { target: string; kind: "var" | "global" };
  } | null>(null);
  const [pendingApply, setPendingApply] = useState<{ typeName: string; target: string; kind: "var" | "global" } | null>(null);

  /** Ouvre l'éditeur en ligne, prérempli avec la valeur courante du service. */
  const openEditor = useCallback(
    async (
      action: "rename" | "retype" | "comment" | "signature",
      target: string,
      tokenText?: string,
    ) => {
      // valeur courante et types du service (mêmes routes que l'ancien moteur)
      const types =
        action === "retype" || (action === "signature" && engine === "rizin")
          ? await service.getTypes().then((payload) => payload.types).catch(() => [])
          : [];
      const payload = await service.getCurrentValue(target).catch(() => null);
      // le texte du jeton cliqué fait foi (`stdout` plutôt que `/global/0x427288`) ;
      // à défaut seulement, le nom courant du service, puis la cible elle-même
      const text =
        tokenText ??
        document.querySelector<HTMLElement>(`[data-span-target="${target}"]`)?.textContent ??
        "";
      /** Nom affiché dans le badge de la card : le jeton cliqué, à défaut la cible. */
      const shown = text || target.replace(/^\/[a-z-]+\//, "");
      // signature : le service la donne en canonique ; à défaut on reprend la
      // ligne de la signature affichée dans le C (span de la fonction)
      const signatureLine = (() => {
        if (action !== "signature") return null;
        const span = decompiled?.spans?.find((entry) => entry.target === target);
        if (!span) return null;
        return decompiled?.code?.split("\n")[span.line] ?? null;
      })();
      if (action === "signature" && engine === "rizin") {
        const seed = signatureSeed({ serviceSignature: payload?.signature ?? null, cLine: signatureLine });
        setEditor({ action, target, value: seed.rest, returnType: seed.returnType, targetName: shown, error: null, saving: false, types });
        return;
      }
      const current = editorSeed({ action, target, tokenText: text, current: payload ?? {}, signatureLine });
      setEditor({ action, target, value: current, targetName: shown, error: null, saving: false, types });
    },
    [decompiled, engine],
  );

  /** Valide l'éditeur : même route `/edits` que l'ancien moteur, erreurs sous le champ. */
  const submitEditor = useCallback(async () => {
    if (!editor || !onEdit || submitting.current) return;
    submitting.current = true;
    setEditor((current) => (current ? { ...current, saving: true, error: null } : current));
    try {
      const sent =
        editor.action === "signature" && editor.returnType !== undefined
          ? composeSignature(editor.returnType, editor.value)
          : editor.value;
      await onEdit(editor.action, editor.target, sent);
      setEditor(null);
      setNotice(editor.action === "comment" ? "Comment saved" : "Saved");
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      setEditor((current) => (current ? { ...current, saving: false, error: message } : current));
    } finally {
      submitting.current = false;
    }
  }, [editor, onEdit]);

  /** N (renommage) et Y (type) sur le span sélectionné du C (`/rz-var/…`). */
  const editName = useCallback(
    async (action: "rename" | "retype") => {
      const target = selectedSpan;
      const allowed = editableActions(target, capabilities);
      if (!target || (action === "rename" ? !allowed.rename : !allowed.retype)) {
        setNotice(`This name can't be edited with the ${engineLabel} engine`);
        return;
      }
      if (!onEdit) {
        setNotice("Editing is not available.");
        return;
      }
      await openEditor(action, target);
    },
    [capabilities, engineLabel, onEdit, openEditor, selectedSpan],
  );

  /** G6 : touche T / menu « Apply type… » → popover de recherche de type pour la cible. */
  const openQuickApply = useCallback(
    (target: string | null, text: string | null, anchor: { x: number; y: number } | null = null) => {
      if (!capabilities.can("type", "apply-type")) return;
      if (!isApplyTypeTarget(target)) {
        setNotice("Select a variable, global or address first.");
        return;
      }
      setQuickApply({ target, name: targetLabel(target, text), anchor });
    },
    [capabilities],
  );

  /** G6 : « Auto create structure » — flash des occurrences (400 ms), appel, puis éditeur de la struct créée. */
  const autoCreateStructure = useCallback(
    async (target: string, text: string) => {
      const address = functionAddressOfTarget(target);
      const variable = variableNameOfTarget(target, text);
      if (!address || !variable) return;
      setNotice(null);
      setHighlight({ target, text });
      try {
        const [result] = await Promise.all([
          ghidraTypes.autoStruct(address, variable),
          new Promise<void>((resolve) => window.setTimeout(resolve, 400)),
        ]);
        notifyTypesChanged({ paths: [result.type.path], functions: [address] });
        window.setTimeout(() => setHighlight(null), 450);
        setStructEditorPath(result.type.path);
      } catch (cause) {
        setHighlight(null);
        setNotice(describeAutoStructError(cause));
      }
    },
    [],
  );

  /** G6 : dépôt d'un type (glissé depuis l'onglet Types) sur une cible du C. */
  const dropTypeOn = useCallback(async (target: string, typePath: string) => {
    try {
      const result = await applyTypeTo(target, typePath);
      setNotice(`Applied ${result.after}`);
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : String(cause));
    }
  }, []);

  /** Clic droit : fonction (C ou ligne d'appel), ou adresse ASM. */
  const openEditMenu = useCallback((event: React.MouseEvent<HTMLElement>) => {
    // `GET /rizin/function` et `/rizin/type` (attributs, types) : seulement si la table les accorde
    const withFunctionInfo = (
      base: {
        x: number;
        y: number;
        target: string;
        text: string;
        rename: boolean;
        retype: boolean;
        comment: boolean;
        signature: boolean;
        asmRow?: boolean;
      },
    ) => {
      setEditMenu({
        ...base,
        info: null,
        typeInfo: null,
        loading: capabilities.can("function", "info") || capabilities.can("type", "info"),
        ccOpen: false,
        confirmDelete: false,
        confirmDeleteType: false,
      });
      const wanted = base.target;
      const typeMatch = /^\/type\/([A-Za-z_][A-Za-z0-9_]*)$/.exec(wanted);
      if (typeMatch) {
        if (!capabilities.can("type", "info")) {
          setEditMenu((current) => (current && current.target === wanted ? { ...current, loading: false } : current));
          return;
        }
        void service
          .rizinTypeInfo(typeMatch[1]!)
          .then((typeInfo) => {
            setEditMenu((current) => (current && current.target === wanted ? { ...current, typeInfo, loading: false } : current));
          })
          .catch(() => {
            setEditMenu((current) => (current && current.target === wanted ? { ...current, loading: false } : current));
          });
        return;
      }
      if (!capabilities.can("function", "info")) return;
      void service
        .rizinFunctionInfo(wanted)
        .then((info) => {
          setEditMenu((current) => (current && current.target === wanted ? { ...current, info, loading: false } : current));
        })
        .catch(() => {
          setEditMenu((current) => (current && current.target === wanted ? { ...current, loading: false } : current));
        });
    };

    const span = (event.target as HTMLElement).closest<HTMLElement>("[data-span-target]");
    if (span) {
      const target = span.getAttribute("data-span-target") ?? "";
      const allowed = editableActions(target, capabilities);
      if (!allowed.rename && !allowed.retype && !allowed.signature && !capabilities.can("function", "info")) return;
      event.preventDefault();
      event.stopPropagation();
      setSelectedSpan(target);
      withFunctionInfo({
        x: event.clientX,
        y: event.clientY,
        target,
        text: span.textContent ?? "",
        rename: allowed.rename,
        retype: allowed.retype,
        comment: allowed.comment,
        signature: allowed.signature,
      });
      return;
    }
    const row = (event.target as HTMLElement).closest<HTMLElement>("[data-row]");
    const address = row?.getAttribute("data-row");
    if (!address) {
      if (engine !== "ghidra" && capabilities.can("decompiler", "options")) {
        event.preventDefault();
        event.stopPropagation();
        void service
          .rizinOptions()
          .then((payload) => setOptionsMenu({ x: event.clientX, y: event.clientY, options: payload.options, more: false }))
          .catch((cause) => setNotice(cause instanceof Error ? cause.message : String(cause)));
      }
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    withFunctionInfo({
      x: event.clientX,
      y: event.clientY,
      target: `/address/${address}`,
      text: "",
      rename: false,
      retype: false,
      comment: capabilities.can("address", "comment"),
      signature: false,
      asmRow: true,
    });
  }, [capabilities]);

  /** Applique une action « fonction » du menu (commandes construites côté service). */
  const runFunctionAction = useCallback(
    async (action: "set-cc" | "noreturn" | "clear-noreturn" | "create-function" | "delete-function", target: string, value: string) => {
      if (!onEdit) {
        setNotice("Editing is not available.");
        return;
      }
      try {
        await onEdit(action, target, value);
        setNotice("Saved");
      } catch (cause) {
        setNotice(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [onEdit],
  );

  // G8 : menus variable / appel, slice Shift+S (`decompiler-advanced-host`)
  const decompilerAdvanced = useDecompilerAdvanced({
    functionId,
    decompiled,
    capabilities,
    ghidra: engine === "ghidra",
    selectedSpan,
    pane: () => cScroller.current ?? cFullScroller.current,
    notify: setNotice,
  });
  // Échap ferme le menu contextuel du C / de l'ASM et rend le focus à la vue
  useMenuEscape(editMenu !== null || optionsMenu !== null, () => { setEditMenu(null); setOptionsMenu(null); }, () =>
    (cScroller.current ?? cFullScroller.current)?.focus({ preventScroll: true }));
  // G7 : panneau Function (touche F) et état de la fonction du menu côté Ghidra (`function-panel-host`)
  const functionPanel = useFunctionPanel({
    functionId,
    functionName,
    capabilities,
    refreshKey: epochToken,
    openSignatureEditor: (target, name) => void openEditor("signature", target, name),
  });
  const ghidraMenu = useGhidraFunctionMenu(editMenu?.target ?? null, capabilities);

  /** « Create function here » : nom dans l'éditeur en place (pas de prompt natif). */
  const loadTypes = useCallback(
    async () => service.getTypes().then((payload) => payload.types).catch(() => [] as TypeEntry[]),
    [],
  );

  /** Ouvre la saisie globale selon la cible (nom, type, nom de flag). */
  const openGlobalEditor = useCallback(
    async (
      kind: "create-name" | "rename-global" | "retype-global" | "rename-flag" | "convert-global",
      target: string,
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
      setGlobalEditor({ kind, target, address, value, name: undefined, targetName: kind === "rename-global" || kind === "rename-flag" ? info.globalName ?? address : address, saving: false, error: null, types });
    },
    [loadTypes],
  );

  /** Valide la saisie globale : deux temps pour create (nom puis type). */
  const submitGlobalEditor = useCallback(async () => {
    if (!globalEditor || !onEdit) return;
    if (globalEditor.kind === "create-name") {
      const name = globalEditor.value.trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
        setGlobalEditor({ ...globalEditor, error: "A C identifier is required." });
        return;
      }
      const types = await loadTypes();
      setGlobalEditor({ ...globalEditor, kind: "create-type", name, value: "int", error: null, types });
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
      await onEdit(action, globalEditor.target, value);
      setGlobalEditor(null);
      setNotice("Saved");
    } catch (cause) {
      setGlobalEditor((current) =>
        current ? { ...current, saving: false, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [globalEditor, loadTypes, onEdit]);

  const removeGlobal = useCallback(
    async (target: string) => {
      if (!onEdit) return;
      try {
        await onEdit("delete-global", target, "");
        setNotice("Global removed");
      } catch (cause) {
        setNotice(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [onEdit],
  );

  const definitionName = (declaration: string): string | null => {
    const compound = /\b(?:struct|union|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/.exec(declaration);
    if (compound) return compound[1]!;
    const typedef = /^typedef\s+.+?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;/s.exec(declaration.trim());
    return typedef?.[1] ?? null;
  };

  const openTypeEditor = useCallback(
    (
      mode: "create" | "edit" | "new-struct",
      options: { name?: string; declaration?: string; applyTo?: { target: string; kind: "var" | "global" } } = {},
    ) => {
      const declaration =
        options.declaration ??
        (mode === "new-struct" ? "struct NewStruct { int field; };" : "struct NewType { int field; };");
      setTypeEditor({
        mode,
        name: options.name ?? null,
        declaration,
        saving: false,
        error: null,
        ...(options.applyTo ? { applyTo: options.applyTo } : {}),
      });
    },
    [],
  );

  const submitTypeEditor = useCallback(async () => {
    if (!typeEditor || !onEdit) return;
    const name = typeEditor.mode === "edit" ? typeEditor.name : definitionName(typeEditor.declaration);
    if (!name) {
      setTypeEditor((current) =>
        current ? { ...current, error: "The declaration must name a struct/union/enum or a typedef." } : current,
      );
      return;
    }
    setTypeEditor((current) => (current ? { ...current, saving: true, error: null } : current));
    try {
      await onEdit(typeEditor.mode === "edit" ? "edit-type" : "create-type", `/type/${name}`, typeEditor.declaration);
      if (typeEditor.mode !== "edit" && typeEditor.applyTo) {
        setPendingApply({
          typeName: name,
          target: typeEditor.applyTo.target,
          kind: typeEditor.applyTo.kind,
        });
      }
      setTypeEditor(null);
      setNotice("Type saved");
    } catch (cause) {
      setTypeEditor((current) =>
        current ? { ...current, saving: false, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [onEdit, typeEditor]);

  const applyPendingType = useCallback(async () => {
    if (!pendingApply || !onEdit) return;
    try {
      await onEdit(
        pendingApply.kind === "global" ? "retype-global" : "retype",
        pendingApply.target,
        pendingApply.typeName,
      );
      setNotice(`Applied ${pendingApply.typeName}`);
      setPendingApply(null);
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : String(cause));
    }
  }, [onEdit, pendingApply]);

  /** « Create function here » : nom dans l'éditeur en place (pas de prompt natif). */
  const createFunctionHere = useCallback((target: string) => {
    const address = target.replace(/^\/address\//, "");
    setFunctionNameEditor({
      target,
      value: `fcn.${address.replace(/^0x/, "")}`,
      saving: false,
      error: null,
    });
  }, []);

  /** Valide « Create function here » via `/edits` (même chemin que le menu). */
  const submitFunctionName = useCallback(async () => {
    if (!functionNameEditor || !onEdit) return;
    setFunctionNameEditor((current) => (current ? { ...current, saving: true, error: null } : current));
    try {
      await onEdit("create-function", functionNameEditor.target, functionNameEditor.value.trim());
      setFunctionNameEditor(null);
      setNotice("Saved");
    } catch (cause) {
      setFunctionNameEditor((current) =>
        current ? { ...current, saving: false, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [functionNameEditor, onEdit]);

  useEffect(() => {
    if (!editMenu) return;
    const close = (event: Event) => {
      if (event.target instanceof HTMLElement && event.target.closest('[role="menu"]')) return;
      setEditMenu(null);
    };
    window.addEventListener("pointerdown", close);
    return () => window.removeEventListener("pointerdown", close);
  }, [editMenu]);

  useEffect(() => {
    if (!highlight) return;
    const clear = () => setHighlight(null);
    window.addEventListener("pointerdown", clear);
    return () => window.removeEventListener("pointerdown", clear);
  }, [highlight]);

  useEffect(() => {
    if (!optionsMenu) return;
    const close = (event: Event) => {
      if (event.target instanceof HTMLElement && event.target.closest('[role="menu"]')) return;
      setOptionsMenu(null);
    };
    window.addEventListener("pointerdown", close);
    return () => window.removeEventListener("pointerdown", close);
  }, [optionsMenu]);

  /** Clic droit sur le fond du C : options ; sur un littéral : formats. */
  const openCContextMenu = useCallback(
    (event: React.MouseEvent<HTMLElement>) => {
      const target = event.target as HTMLElement;
      if (target.closest("[data-number-key]")) {
        openNumberMenu(event);
        return;
      }
      openEditMenu(event);
    },
    [openEditMenu],
  );

  /** Applique une option (allowlist/néanté service) et régénère le C. */
  const changeOption = useCallback(
    async (key: string, value: boolean | number) => {
      try {
        const payload = await service.setRizinOption(key, value);
        setOptionsMenu((current) => (current ? { ...current, options: payload.options } : current));
        const next = await rizin.decompile(functionId).catch(() => null);
        if (next) setDecompiled(next);
      } catch (cause) {
        setNotice(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [functionId, rizin],
  );

  /** Ouvre le panneau Xrefs existant sur une adresse (fonction/globale/ASM). */
  const showReferences = useCallback(async (address: string) => {
    try {
      const payload = await serviceDisasmSource.xrefs(address);
      setXrefIndex(0);
      setAddressXrefs({ address, refs: payload.refs ?? [] });
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : String(cause));
    }
  }, []);

  /**
   * Aperçu d'une référence en ligne (popover) : détails lus dans l'index du
   * projet, navigation vers les références croisées. Un chargeur par projet et
   * par époque d'index : `names` et `segments` ne sont lus qu'une fois.
   */
  const refInspector = useMemo<InlineRefInspector>(() => {
    const load = createRefDetailsLoader({
      names: nav ? () => nav.names() : undefined,
      segments: nav ? () => nav.segments() : undefined,
      xrefs: (address) => serviceDisasmSource.xrefs(address),
      // le type d'une globale n'existe que côté Ghidra (Rizin répond 422)
      currentValue: engine === "ghidra" ? (target) => service.getCurrentValue(target) : undefined,
    });
    return {
      load,
      functionName: (id) => {
        const address = idToAddress(id);
        return address ? (previewName?.(address) ?? null) : null;
      },
      onOpenListing: (address) => onOpenData?.(address),
      onShowHex: onShowInHex,
      onNavigateXref: (xref) => {
        if (xref.function?.startsWith("/")) {
          if (xref.function !== functionId) onNavigate(xref.function, xref.address);
          else setSelected(xref.address);
        } else {
          // l'instruction n'appartient à aucune fonction connue : le Listing sait l'afficher
          onOpenData?.(xref.address);
        }
      },
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nav, engine, projectId, epochToken, functionId, onNavigate, onOpenData, onShowInHex, previewName]);

  /** Surligne les occurrences d'une cible (ou du texte si pas de cible). */
  const highlightOccurrences = useCallback((target: string | null, text: string) => {
    setHighlight({ target: target && target.startsWith("/") ? target : null, text });
  }, []);

  const runGoTo = useCallback(
    (value: string) => {
      const text = value.trim().toLowerCase();
      if (text.length === 0) return;
      const match = instructions.find(
        (instruction) =>
          instruction.address.toLowerCase() === text ||
          instruction.address.toLowerCase() === `0x${text}` ||
          instruction.label?.toLowerCase() === text,
      );
      if (!match) {
        // hors de cette fonction : le listing linéaire sait désassembler là
        const address = /^(0x)?[0-9a-f]+$/.test(text) ? (text.startsWith("0x") ? text : `0x${text}`) : null;
        if (address && onOpenListing) {
          setNotice(null);
          setGoTo(null);
          onOpenListing(address);
          return;
        }
        setNotice("Address not in this function");
        return;
      }
      setNotice(null);
      setSelected(match.address);
      setGoTo(null);
      // instruction au milieu de la fonction : on montre le désassemblage et on
      // centre la ligne, sinon elle resterait invisible depuis le C
      if (match.address.toLowerCase() !== instructions[0]?.address?.toLowerCase()) {
        onSwitchView?.("disassembly");
        window.setTimeout(() => {
          // défilement **du scroller**, calculé avec la hauteur de ligne réelle :
          // `scrollIntoView` déplaçait la page et laissait la ligne sous le
          // panneau « Called by » quand la police du code grossit
          const visual = visualIndex.get(match.address.toLowerCase());
          if (visual !== undefined) {
            // centrage sur la ligne visée, sur tous les scrollers montés
            const nodes = [...document.querySelectorAll<HTMLElement>("[data-asm-scroller]")];
            for (const element of nodes.length > 0 ? nodes : scroller.current ? [scroller.current] : []) {
              const height = element.clientHeight || 400;
              element.scrollTop = Math.max(0, visual * ROW_HEIGHT - Math.max(0, (height - ROW_HEIGHT) / 2));
            }
          }
          // le focus quitte le champ de saut : Shift+J doit agir tout de suite
          scroller.current?.focus({ preventScroll: true });
        }, 0);
      } else {
        onSwitchView?.("c");
      }
    },
    [instructions, onOpenListing, onSwitchView],
  );

  /** Tab : bascule entre les deux vues à la position correspondante (via `lines`). */
  // état courant lisible depuis un gestionnaire asynchrone (pas de fermeture périmée)
  const live = useRef({ tab, selected, decompiled, cJump });
  live.current = { tab, selected, decompiled, cJump };

  /** Tab : bascule entre les deux vues à la position correspondante (via `lines`). */
  const switchView = useCallback(async () => {
    if (switching.current) return; // une seule bascule à la fois
    switching.current = true;
    try {
      const { tab: currentTab, selected: currentSelected } = live.current;
      if (currentTab === "disassembly") {
        if (!currentSelected) {
          setNotice("Select an instruction first.");
          return;
        }
        const payload = live.current.decompiled ?? (await rizin.decompile(functionId).catch(() => null));
        if (!payload) {
          setNotice("The C view is not available.");
          return;
        }
        if (!live.current.decompiled) setDecompiled(payload);
        const line = payload.lines.findIndex((entry) =>
          entry.addresses.some((address) => address.toLowerCase() === currentSelected.toLowerCase()),
        );
        if (line < 0) {
          setNotice("No C line for this instruction");
          return;
        }
        setNotice(null);
        setCJump(line);
        onSwitchView?.("c");
        return;
      }
      const line = live.current.cJump ?? 0;
      const addresses = live.current.decompiled?.lines[line]?.addresses ?? [];
      if (addresses.length === 0) {
        setNotice("No instruction for this line");
        return;
      }
      setNotice(null);
      setSelected(addresses[0]);
      onSwitchView?.("disassembly");
    } finally {
      switching.current = false;
    }
  }, [functionId, rizin]);

  /** Dernier jeton numérique cliqué dans le désassemblage (adresse + index). */
  const numberSelection =
    lastNumberPosition === null ? null : { address: current?.address ?? "", position: lastNumberPosition };

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (keyZone() === "listing") return;
      // un éditeur ouvert capture le clavier (suggestions, Échap, Entrée)
      if (editorRef.current || focusIsEditable()) return;
      if (goTo !== null) {
        if (event.key === "Escape") setGoTo(null);
        return;
      }
      if (comment || addressEditor) return; // G9 : l'éditeur d'adresse ouvert capture le clavier
      if (decompilerAdvanced.handleKey(event)) return; // G8 : Shift+S (slice), Échap (efface le slice)
      if (event.key.toLowerCase() === "x" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        // même raccourci que l'ancien moteur : Ctrl+X ouvre la fenêtre sur Callees
        setCallsTab("callees");
        return;
      }
      if (highlight) {
        if (event.key === "Escape") {
          event.preventDefault();
          setHighlight(null);
          return;
        }
      }
      if (addressXrefs) {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          setXrefIndex((index) => Math.min(addressXrefs.refs.length - 1, index + 1));
          return;
        }
        if (event.key === "ArrowUp") {
          event.preventDefault();
          setXrefIndex((index) => Math.max(0, index - 1));
          return;
        }
        if (event.key === "Enter") {
          event.preventDefault();
          const ref = addressXrefs.refs[xrefIndex];
          if (ref) {
            if (ref.function && ref.function !== functionId) onNavigate(ref.function, ref.address);
            else setSelected(ref.address);
            setAddressXrefs(null);
            scroller.current?.focus({ preventScroll: true });
          }
          return;
        }
        if (event.key === "Escape") {
          event.preventDefault();
          setAddressXrefs(null);
          scroller.current?.focus({ preventScroll: true });
          return;
        }
      }

      const pageRows = Math.max(1, Math.floor((scroller.current?.clientHeight || 400) / ROW_HEIGHT));
      /** Clé de format du premier opérande immédiat de l'instruction courante. */
      const immediateKey = (): string | null => {
        if (!current) return null;
        const tokens = current.tokens ?? [];
        const fallback = tokens.findIndex((token) => parseLiteral(token.text));
        const chosen =
          numberSelection && numberSelection.address === current.address
            ? numberSelection.position
            : fallback;
        return chosen === null || chosen < 0 ? null : `rz-asm:${current.address}:${chosen}`;
      };

      switch (event.key) {
        case "PageDown":
          event.preventDefault();
          move(pageRows);
          return;
        case "PageUp":
          event.preventDefault();
          move(-pageRows);
          return;
        case "Home":
          event.preventDefault();
          if (instructions.length > 0) setSelected(instructions[0].address);
          return;
        case "End":
          event.preventDefault();
          if (instructions.length > 0) setSelected(instructions[instructions.length - 1].address);
          return;
        case "h":
        case "H": {
          event.preventDefault();
          const key = immediateKey();
          if (key) void numbers.setFormat(key, "dec");
          return;
        }
        case "r":
        case "R": {
          event.preventDefault();
          const key = immediateKey();
          if (key) void numbers.setFormat(key, "char");
          return;
        }
        case "ArrowDown":
          event.preventDefault();
          move(1);
          return;
        case "ArrowUp":
          event.preventDefault();
          move(-1);
          return;
        case ";":
          event.preventDefault();
          if (current && ghidraSymbols && capabilities.can("address", "comment")) {
            // G9 : le sélecteur des 5 types remplace le champ en place
            setAddressEditor({ type: "comment", address: current.address });
            return;
          }
          if (current) setComment({ address: current.address, value: current.comment ?? "", error: null });
          return;
        case "g":
        case "G":
          event.preventDefault();
          setGoTo("");
          return;
        case " ":
          event.preventDefault();
          setGraph((current) => !current);
          return;
        case "x":
        case "X":
          event.preventDefault();
          void openAddressXrefs();
          return;
        case "E":
          event.preventDefault();
          toggleExplainPreference();
          return;
        case "Escape":
          // Échap ferme d'abord ce qui est ouvert, puis revient (façon IDA)
          if (addressXrefs) {
            setAddressXrefs(null);
            scroller.current?.focus({ preventScroll: true });
            return;
          }
          if (registerHighlight) {
            setRegisterHighlight(null);
            return;
          }
          if (goTo !== null) {
            setGoTo(null);
            scroller.current?.focus({ preventScroll: true });
            return;
          }
          onBack?.();
          return;
        case "n":
        case "N":
        case "y":
        case "Y":
          // G9 : `N` sur une ligne de l'ASM Ghidra crée ou renomme le label de l'adresse
          if (ghidraSymbols && view !== "c" && current && event.key === "n" && capabilities.can("address", "create-name")) {
            event.preventDefault();
            setAddressEditor({ type: "label", address: current.address, name: current.label ?? null });
            return;
          }
          event.preventDefault();
          void editName(event.key.toLowerCase() === "y" ? "retype" : "rename");
          return;
        case "t":
        case "T":
          // G6 : même convention que `y` (minuscule ou majuscule), sur le span sélectionné du C
          if (!capabilities.can("type", "apply-type")) return;
          event.preventDefault();
          openQuickApply(selectedSpan, document.querySelector<HTMLElement>(`[data-span-target="${selectedSpan}"]`)?.textContent ?? null);
          return;
        case "f":
        case "F":
          // G7 : panneau Function de la fonction courante (Ghidra, capacité `attributes`)
          functionPanel.handleKey(event);
          return;
        case "Tab":
          event.preventDefault();
          void switchView();
          return;
        case "Enter": {
          event.preventDefault();
          if (!current) return;
          // suit **tout** saut ou appel : interne à la fonction, ou vers une
          // autre fonction quand le service la nomme
          const line = fromRzInstruction(current);
          if (!line.target || line.kind === "other" || line.kind === "ret") return;
          onNavigate(line.targetFunction ?? functionId, line.target, line.address);
          return;
        }
        default:
          return;
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    addressEditor,
    addressXrefs,
    capabilities,
    ghidraSymbols,
    view,
    decompilerAdvanced.handleKey,
    functionPanel,
    highlight,
    openQuickApply,
    selectedSpan,
    xrefIndex,
    comment,
    current,
    editName,
    goTo,
    instructions,
    move,
    numbers,
    onNavigate,
    onBack,
    openAddressXrefs,
    registerHighlight,
    rizin,
    switchView,
  ]);

  /** Rend la liste visuelle : instructions, labels de bloc et séparateurs. */
  const renderVisualRows = () =>
    visual.map((row) => {
      if (row.type === "blank") {
        return (
          <div
            key={row.key}
            data-visual="blank"
            data-asm-layout="row"
            className="uv-code"
            style={{ height: ROW_HEIGHT }}
            aria-hidden="true"
          />
        );
      }
      if (row.type === "sep") {
        return (
          <div
            key={row.key}
            data-visual="sep"
            data-asm-layout="row"
            style={{ height: ROW_HEIGHT }}
            aria-hidden="true"
          >
            <div className="border-b border-glass-white-10" style={{ height: ROW_HEIGHT / 2 }} />
          </div>
        );
      }
      if (row.type === "comment") {
        return (
          <div key={row.key} data-visual="comment" data-asm-layout="row" style={{ height: ROW_HEIGHT }}>
            <AsmCommentLine kind={row.kind} text={row.text} first={row.first} last={row.last} height={ROW_HEIGHT} />
          </div>
        );
      }
      if (row.type === "label") {
        return (
          <div
            key={row.key}
            data-block-label={row.label}
            data-emu-pc={emuPc !== null && row.address.toLowerCase() === emuPc ? "true" : undefined}
            data-block-xrefs={row.info.xrefs.length}
            data-asm-layout="label"
            className="uv-code flex items-center gap-2 whitespace-pre"
            style={{ height: ROW_HEIGHT }}
          >
            <span className={row.user ? "text-amber font-semibold" : "text-lilac-beam"}>{row.label}:</span>
            {row.info.xrefs.length > 0 ? <span className="text-dim-fog">{`; ${formatXrefs(row.info.xrefs)}`}</span> : null}
          </div>
        );
      }
      if (row.type !== "insn") return null;
      const instruction = instructions[row.index];
      return instruction ? renderInstruction(instruction) : null;
    });

  const renderInstruction = (instruction: RzInstruction, compactAddress = false) => {
    const isSelected = instruction.address === selected;
    const patched = patchAt(patches, instruction.address);
    return (
      <div
        key={instruction.address}
        data-row={instruction.address}
        data-selected={isSelected ? "true" : "false"}
        data-ref-mark={instruction.address.toLowerCase() === markAddress ? "true" : undefined}
        data-uv-patched={patched ? "true" : undefined}
        title={patched ? `patched: ${patched.original} → ${patched.patched}` : undefined}
        data-emu-pc={instruction.address === emuPc ? "true" : undefined}
        data-emu-bp={emuBreakpoints.includes(instruction.address) ? "true" : undefined}
        data-emu-covered={emuCoverage.includes(instruction.address) ? "true" : undefined}
        onClick={() => {
          setSelected(instruction.address);
          onEmuCursor?.(instruction.address);
        }}
        onContextMenu={handleRowContextMenu}
        className={[
          "flex w-max min-w-full items-baseline whitespace-pre uv-code",
          instruction.address === emuPc
            ? "bg-emu-pc/20"
            : instruction.address.toLowerCase() === markAddress
              ? "rounded-sm bg-horizon-glow/20"
              : isSelected
                ? "bg-elevated"
                : "",
          patched ? "uv-patched" : "",
          flashAddress === instruction.address ? FLASH_CLASS : "",
        ]
          .filter(Boolean)
          .join(" ")}
      >
        <EmuGutter
          address={instruction.address}
          pc={instruction.address === emuPc}
          bp={emuBreakpoints.includes(instruction.address)}
          covered={emuCoverage.includes(instruction.address)}
          onBreakpointMenu={onEmuBreakpointMenu}
        />
        <BookmarkGutter type={bookmarkTypes?.get(instruction.address)} />
        <span className="uv-asm-addr ml-2">
          {formatIdaAddress(".text", instruction.address, compactAddress)}
        </span>
        {patched ? (
          <span aria-hidden="true" data-patched-glyph="" title="patched byte" className="ml-2 shrink-0">
            ●
          </span>
        ) : null}
        {showBytes ? <span className="ml-2 w-[180px] shrink-0 text-ash-lilac/70">{formatBytes(instruction.bytes)}</span> : null}
        <span
          className="ml-2 shrink-0 whitespace-pre"
          data-asm-body
        >
          {instruction.tokens && instruction.tokens.length > 0 ? (
            // Les jetons du service contiennent déjà mnémonique **et** opérandes :
            // on ne rend rien d'autre (sinon les opérandes apparaissent en double).
            splitAsmColumns(
            instruction.tokens,
            (token, position) =>
              token.token === "asm.label" && (instruction.targetFunction || /^bb_0x[0-9a-f]+$/i.test(token.text)) ? (
                <button
                  key={`${position}-${token.text}`}
                  type="button"
                  onClick={(event) => {
                    event.stopPropagation();
                    if (instruction.targetFunction) {
                      onNavigate(instruction.targetFunction);
                      return;
                    }
                    // `bb_0x401020` : on saute à l'instruction de ce bloc
                    const address = /^bb_(0x[0-9a-f]+)$/i.exec(token.text)?.[1];
                    if (address) setSelected(address);
                  }}
                  className="hover:underline"
                >
                  <span data-token={token.token}>{token.text}</span>
                </button>
              ) : (
                token.token === "asm.immediate-value" && parseLiteral(token.text) ? (
                  <span
                    key={`${position}-${token.text}`}
                    data-token={token.token}
                    data-number-key={`rz-asm:${instruction.address}:${position}`}
                    data-number-text={token.text}
                    data-number-address={instruction.address}
                    onClick={() => setLastNumberPosition(position)}
                  >
                    {renderLiteral(parseLiteral(token.text)!, numbers.formatOf(`rz-asm:${instruction.address}:${position}`))}
                  </span>
                ) : (
                  <span
                    key={`${position}-${token.text}`}
                    data-token={token.token || undefined}
                    data-register={token.token === "asm.register" ? token.text : undefined}
                    onClick={
                      token.token === "asm.register" ? () => setRegisterHighlight(token.text) : undefined
                    }
                    className={
                      token.token === "asm.register"
                        ? registerHighlight === token.text
                          ? "cursor-pointer bg-horizon-glow/30"
                          : "cursor-pointer"
                        : undefined
                    }
                  >
                    {token.text}
                  </span>
                )
              ),
            )
          ) : (
            <>
              <span data-asm-mnemonic>
              <span data-token="asm.mnemonic">
                {instruction.mnemonic}
              </span>
              {instruction.operands ? " " : null}
              </span>
              {instruction.operands ? (
                <span data-asm-operands>
                  {instruction.targetFunction ? (
                    <button
                      type="button"
                      onClick={(event) => {
                        event.stopPropagation();
                        onNavigate(instruction.targetFunction as string, instruction.target);
                      }}
                      className="text-lilac-beam hover:underline"
                      data-token="asm.label"
                    >
                      {instruction.operands}
                    </button>
                  ) : (
                    <span data-token="asm.operands">{instruction.operands}</span>
                  )}
                </span>
              ) : null}
            </>
          )}
        </span>
        {instruction.address === emuPc && emuBranch ? <EmuBranchBadge branch={emuBranch} /> : null}
        {comment?.address === instruction.address ? (
          <input
            autoComplete="off"
            autoFocus
            aria-label="Line comment"
            value={comment.value}
            onChange={(event) => setComment({ ...comment, value: event.target.value })}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                void submitComment();
              } else if (event.key === "Escape") {
                event.preventDefault();
                setComment(null);
              }
            }}
            className="ml-2 w-[200px] rounded-md border border-glass-white-10 bg-glass-white-04 px-1 text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz"
          />
        ) : (
          <AsmComment
            comment={instruction.comment ?? null}
            comments={instruction.comments ?? null}
            repeatedFrom={instruction.repeatedFrom ?? null}
            ref={instruction.ref ?? null}
            mnemonicText={`${instruction.mnemonic} ${instruction.operands}`}
            explain={explain}
            onOpenData={onOpenData}
            inspect={refInspector}
          />
        )}
      </div>
    );
  };


  /**
   * Clic droit sur un littéral : menu de format. Le menu vit dans
   * `useNumberFormats` (`numbers.menu`) — un état local ici laisserait
   * `numbers.pick` sans menu, et le choix ne s'appliquerait jamais.
   */
  const openNumberMenu = (event: React.MouseEvent<HTMLElement>) => {
    const token = (event.target as HTMLElement).closest<HTMLElement>("[data-number-key]");
    if (!token) return;
    const text = token.getAttribute("data-number-text") ?? token.textContent ?? "";
    if (!parseLiteral(text)) return;
    event.preventDefault();
    event.stopPropagation();
    numbers.open(
      token.getAttribute("data-number-key") ?? "",
      text,
      event.clientX,
      event.clientY,
      token.getAttribute("data-number-address"),
    );
  };

  /** Clic droit sur une instruction : menu des nombres d'abord, sinon édition. */
  const handleRowContextMenu = useCallback(
    (event: React.MouseEvent<HTMLElement>) => {
      const token = (event.target as HTMLElement).closest<HTMLElement>("[data-number-key]");
      const text = token?.getAttribute("data-number-text") ?? token?.textContent ?? "";
      if (token && parseLiteral(text)) {
        openNumberMenu(event);
        return;
      }
      openEditMenu(event);
    },
    // `openNumberMenu` et `openEditMenu` sont stables (état local / `numbers`)
    [openEditMenu],
  );


  /** Rend une ligne de C avec les `spans` du service (`data-token`, comme l'ancien moteur). */
  const renderCodeLine = (text: string, line: number) => {
    if (text.length === 0) return <span> </span>;

    // Règle : le texte affiché est **exactement** `text`. Le service peut
    // renvoyer des spans en double ou qui se chevauchent (1 565 chevauchements
    // mesurés sur la fixture réelle) ; en cas de recouvrement, on garde celui
    // qui a un `target` (donc cliquable) et on rogne l'autre. Un caractère
    // n'est jamais imprimé deux fois.
    const spans = (decompiled?.spans ?? [])
      .filter((span) => span.line === line && span.end > span.start)
      .sort((a, b) => a.start - b.start || b.end - a.end || (b.target ? 1 : 0) - (a.target ? 1 : 0));

    const parts: React.ReactNode[] = [];
    const occurrences = new Map<string, number>();
    const instruction = decompiled?.lines[line]?.addresses[0] ?? null;
    let cursor = 0;
    let position = 0;
    for (const span of spans) {
      const from = Math.max(span.start, cursor);
      const to = Math.min(span.end, text.length);
      if (to <= from) continue; // entièrement déjà émis
      if (from > cursor) parts.push(<span key={`t${position++}`}>{text.slice(cursor, from)}</span>);
      const slice = text.slice(from, to);
      const token = span.token ?? (span.kind ? `c.${span.kind}` : "c.plain");
      const highlighted =
        highlight !== null &&
        ((span.target && highlight.target !== null && span.target === highlight.target) ||
          (highlight.target === null && span.target === undefined && slice === highlight.text));
      if (token === "c.constant" && parseLiteral(slice)) {
        const occurrence = (occurrences.get(slice) ?? 0) + 1;
        occurrences.set(slice, occurrence);
        const info = renderCLiteral(slice, {
          functionId,
          instruction,
          occurrence,
          operands: numbers.operands,
        });
        parts.push(
          <span
            key={`n${position++}`}
            data-token={token}
            data-token-id={span.id}
            data-number-key={info.key}
            data-number-text={slice}
            data-number-address={instruction ?? undefined}
            title={info.tooltip ?? undefined}
          >
            {info.rendered}
          </span>,
        );
        cursor = to;
        continue;
      }
      const dropKey = `${line}:${from}`;
      const droppable = span.target !== undefined && isApplyTypeTarget(span.target) && capabilities.can("type", "apply-type");
      parts.push(
        span.target ? (
          <button
            key={`s${position++}`}
            type="button"
            data-span-target={span.target}
            onClick={() => onNavigate(span.target as string)}
            onContextMenu={openEditMenu}
            {...(droppable
              ? {
                  // G6 : un type glissé depuis l'onglet Types s'applique à la cible (SPEC § 1.3)
                  onDragEnter: (event: React.DragEvent<HTMLElement>) => {
                    if (!event.dataTransfer?.types?.includes(TYPE_DRAG_MIME)) return;
                    event.preventDefault();
                    setDropOver(dropKey);
                  },
                  onDragOver: (event: React.DragEvent<HTMLElement>) => {
                    if (!event.dataTransfer?.types?.includes(TYPE_DRAG_MIME)) return;
                    event.preventDefault();
                    event.dataTransfer.dropEffect = "copy";
                    setDropOver(dropKey);
                  },
                  onDragLeave: () => setDropOver((current) => (current === dropKey ? null : current)),
                  onDrop: (event: React.DragEvent<HTMLElement>) => {
                    const typePath = event.dataTransfer?.getData(TYPE_DRAG_MIME);
                    setDropOver(null);
                    if (!typePath) return;
                    event.preventDefault();
                    void dropTypeOn(span.target as string, typePath);
                  },
                }
              : {})}
            className={`hover:underline ${highlighted ? "rounded-sm bg-horizon-glow/20" : ""}${dropOver === dropKey ? " outline-[1px] outline-horizon-glow bg-horizon-glow/15" : ""}`}
          >
            <span data-token={token} data-token-id={span.id} onClick={() => setSelectedSpan(span.target as string)}>
              {slice}
            </span>
          </button>
        ) : (
          <span key={`s${position++}`} data-token={token} data-token-id={span.id} className={highlighted ? "rounded-sm bg-horizon-glow/20" : undefined}>
            {slice}
          </span>
        ),
      );
      cursor = to;
    }
    if (cursor < text.length) parts.push(<span key="tail">{text.slice(cursor)}</span>);
    return <>{parts}</>;
  };

  const codeLines = decompiled?.code.split("\n") ?? [];
  /** Ligne C de l'instruction sélectionnée : calculée **une fois** par rendu.
   *  (La calculer dans la boucle des 1 300 lignes faisait un balayage complet
   *  par ligne — coût quadratique, vue figée sur les grosses fonctions.) */
  const syncLine = selected ? cLineFor(selected) : null;
  /** Mise en valeur d'une ref de string : valable tant que l'adresse demandée est la sienne. */
  const markAddress =
    refMark !== null &&
    refMark.id === functionId &&
    requestedAddress != null &&
    refMark.address === requestedAddress.toLowerCase()
      ? refMark.address
      : null;
  const markLine = markAddress ? cLineFor(markAddress) : null;

  // C seul : défilement jusqu'à la ligne qui utilise la string
  useEffect(() => {
    if (split || tab !== "c" || markLine === null) return;
    const pane = cFullScroller.current;
    const line = pane?.querySelector(`[data-c-line="${markLine + 1}"]`) as HTMLElement | null;
    followIntoView(pane, line);
  }, [split, tab, markLine, decompiled]);

  // split : la vue C suit la ligne surlignée (seulement si elle sort de l'écran)
  useEffect(() => {
    if (!split || syncLine === null) return;
    const pane = cScroller.current;
    const line = pane?.querySelector(`[data-c-line="${syncLine + 1}"]`) as HTMLElement | null;
    followIntoView(pane, line);
  }, [split, syncLine, selected]);

  /** Barre de patch du pied : même cible et mêmes actions que le menu clic droit. */
  const patchInstruction =
    onCommand && asmOptions && selected
      ? (instructions.find((entry) => entry.address.toLowerCase() === selected.toLowerCase()) ?? null)
      : null;
  usePatchTarget(
    onPatchTarget,
    patchInstruction
      ? {
          address: patchInstruction.address,
          mnemonic: patchInstruction.mnemonic,
          conditional: fromRzInstruction(patchInstruction).kind === "cjump",
          patched: patchAt(patches, patchInstruction.address) !== null,
          canAssemble: Boolean(onPatchAsm),
        }
      : null,
    (action, address) => {
      if (action === "assemble") {
        setAsmEditor({
          address,
          initial: patchInstruction?.operands ? `${patchInstruction.mnemonic} ${patchInstruction.operands}` : (patchInstruction?.mnemonic ?? ""),
        });
        return;
      }
      void onCommand?.(patchCommand(action, address) ?? "").catch(() => undefined);
    },
  );

  const selectedInstruction = selected ? (instructions.find((item) => item.address === selected) ?? null) : null;
  const selectedPatch = selected ? patchAt(patches, selected) : null;
  const toolbar = (
    <DisasmTools
      instructions={asmOptions ? instructions.length : undefined}
      onCalls={nav ? () => setCallsTab((open) => (open ? null : "callers")) : undefined}
      callsOpen={callsTab !== null}
      graph={asmOptions ? graph : undefined}
      onGraph={asmOptions ? setGraph : undefined}
      showArrows={showArrows}
      onArrows={(value) => {
        setShowArrows(value);
        writeArrowsPreference(value);
      }}
      explain={explain}
      onExplain={setExplainPreference}
      showBytes={showBytes}
      onBytes={setShowBytes}
    />
  );
  const warningsNode = <>{optionsDrawer}{(decompiled?.warnings?.length ?? 0) > 0 && (view === "c" || split) ? (
        <div className="shrink-0 border-b border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
          <button
            type="button"
            onClick={() => setWarningsOpen((open) => !open)}
            aria-expanded={warningsOpen}
            className="hover:text-soft-quartz"
          >
            {`${warningsOpen ? "▾" : "▸"} ${decompiled?.warnings?.length} warnings`}
          </button>
          {warningsOpen ? (
            <ul className="mt-1 max-h-40 overflow-auto font-mono text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac">
              {(decompiled?.warnings ?? []).map((warning, position) => (
                <li key={position}>{warning}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}</>;
  const statusNodes = (
    <>
      {notice ? (
        <p role="status" className="shrink-0 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-lilac-beam">
          {notice}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : null}

      {goTo !== null ? (
        <div className="shrink-0 border-b border-glass-white-10 p-2">
          <input
            autoComplete="off"
            spellCheck={false}
            autoFocus
            aria-label="Jump to address or name"
            value={goTo}
            onChange={(event) => setGoTo(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                runGoTo(goTo);
              } else if (event.key === "Escape") {
                event.preventDefault();
                setGoTo(null);
              }
            }}
            className="w-64 rounded-md border border-glass-white-10 bg-glass-white-04 px-3 py-[3px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz"
          />
        </div>
      ) : null}
    </>
  );
  const hexStrip = <HexDiffStrip instruction={selectedInstruction} patch={selectedPatch} />;

  return (
    <div className="flex h-full min-h-0 flex-col gap-(--uv-gutter)">
      {split ? (
        <div className="split-view min-h-0 flex-1">
          <WorkIsland
            title="Decompiled C"
            meta={engineLabel}
            aside={<>{optionsToggle}{cHeaderExtra}{codeTools}</>}
            pane="c"
            label="Rizin C"
            basis={`${splitRatio} ${splitRatio} 0%`}
          >
            {warningsNode}
            {decompilerAdvanced.bar}
            <div
              ref={cScroller}
              data-pane="c"
              onContextMenu={openCContextMenu}
              onContextMenuCapture={decompilerAdvanced.onContextMenuCapture}
              onMouseOver={decompilerAdvanced.onPointerOver}
              className="ptml min-h-0 flex-1 overflow-auto whitespace-pre px-3 py-2 uv-code text-muted-steel"
            >
              {decompiled ? (
                codeLines.map((text, line) => {
                  const links = decompiled.lines[line]?.addresses ?? [];
                  const inSync = syncLine === line;
                  return (
                    <div
                      key={line}
                      data-c-line={line + 1}
                      data-emu-pc={
                        emuPc !== null && line === 0 && emuPc.toLowerCase() === functionAddress(functionId).toLowerCase()
                          ? "true"
                          : undefined
                      }
                      data-ref-mark={markLine === line ? "true" : undefined}
                      className={
                        markLine === line
                          ? "block min-h-[18px] rounded-sm bg-horizon-glow/20"
                          : inSync
                            ? "bg-ultraviolet-core/30"
                            : "block min-h-[18px]"
                      }
                    >
                      {links.length > 0 ? (
                        <button
                          type="button"
                          onClick={() => setSelected(links[0])}
                          className="w-full text-left"
                        >
                          {renderCodeLine(text, line)}
                        </button>
                      ) : (
                        renderCodeLine(text, line)
                      )}
                    </div>
                  );
                })
              ) : (
                <p className="text-dim-fog">Decompiling…</p>
              )}
            </div>
          </WorkIsland>
          <ResizeHandle
            label="Resize split"
            value={splitRatio}
            min={SPLIT_MIN}
            max={SPLIT_MAX}
            onChange={(value) => {
              setSplitRatio(value);
              setLayoutPrefs({ split: value });
            }}
            onReset={() => {
              setSplitRatio(DEFAULT_SPLIT);
              setLayoutPrefs({ split: DEFAULT_SPLIT });
            }}
          />
          <WorkIsland
            title="Disassembly"
            meta={engineLabel}
            aside={toolbar}
            pane="asm"
            label="Rizin disassembly"
            basis={`${1 - splitRatio} ${1 - splitRatio} 0%`}
          >
            {statusNodes}
            {graph ? (
              <AsmGraph
                lines={asmLines}
                renderLine={(address) => {
                  const instruction = instructions.find((item) => item.address === address);
                  return instruction ? renderInstruction(instruction, true) : null;
                }}
                measureKey={ROW_HEIGHT}
                maxChars={(blockLines) =>
                  Math.max(...blockLines.map((address) => address.length + 24), 28)
                }
                selected={selected}
                focusAddress={emuPc ?? selected}
                followStop={stopKey}
                takenEdge={takenEdge}
                onSelect={setSelected}
              />
            ) : (
            <div
              aria-description="↑↓ move · PgUp/PgDn · Home/End · Enter follow · Esc/Alt+← back · X xrefs · ; comment · N rename · H/R operand · G jump"
              ref={scroller}
              data-pane="asm"
              data-asm-scroller
              tabIndex={0}
              aria-label="Disassembly"
              onMouseOver={onPreviewHover}
              onMouseOut={preview.close}
              className="ptml uv-code min-h-0 flex-1 overflow-auto px-2 py-1"
            >
              <div className="flex" data-asm-layout="flex">
                {showArrows ? (
                  <JumpArrowGutter
                    lines={asmLines}
                    selected={selected}
                    rowHeight={ROW_HEIGHT}
                    rowOf={(address) => visualIndex.get(address.toLowerCase()) ?? -1}
                    rowCount={visual.length}
                    onFollow={(target, from) => onNavigate(functionId, target, from)}
                  />
                ) : null}
                <div className="uv-code min-w-0 flex-1" data-asm-layout="column">
                  {renderVisualRows()}
                </div>
              </div>
            </div>
            )}
            {hexStrip}
          </WorkIsland>
        </div>
      ) : (
        <WorkIsland
          title={tab === "c" ? "Decompiled C" : "Disassembly"}
          meta={engineLabel}
          aside={tab === "c" ? <>{optionsToggle}{cHeaderExtra}{codeTools}</> : <>{toolbar}{codeTools}</>}
        >
          {tab === "c" ? warningsNode : null}
          {tab === "c" ? decompilerAdvanced.bar : null}
          {statusNodes}
        <div className="min-h-0 flex-1 overflow-hidden">
          {tab === "c" ? (
            <div
              ref={cFullScroller}
              data-pane="c"
              onContextMenu={openCContextMenu}
              onContextMenuCapture={decompilerAdvanced.onContextMenuCapture}
              onMouseOver={decompilerAdvanced.onPointerOver}
              className="ptml h-full overflow-auto whitespace-pre px-3 py-2 uv-code text-muted-steel"
            >
              {decompiled ? (
                codeLines.map((text, line) => {
                  const links = decompiled.lines[line]?.addresses ?? [];
                  return (
                    <div
                      key={line}
                      data-c-line={line + 1}
                      data-ref-mark={markLine === line ? "true" : undefined}
                      className={markLine === line ? "block min-h-[18px] rounded-sm bg-horizon-glow/20" : "block min-h-[18px]"}
                    >
                      {links.length > 0 ? (
                        <button type="button" onClick={() => setSelected(links[0])} className="w-full text-left">
                          {renderCodeLine(text, line)}
                        </button>
                      ) : (
                        renderCodeLine(text, line)
                      )}
                    </div>
                  );
                })
              ) : (
                <p className="text-dim-fog">Decompiling…</p>
              )}
            </div>
          ) : graph ? (
              <AsmGraph
                lines={asmLines}
                renderLine={(address) => {
                  const instruction = instructions.find((item) => item.address === address);
                  return instruction ? renderInstruction(instruction, true) : null;
                }}
                measureKey={ROW_HEIGHT}
                maxChars={(blockLines) =>
                  Math.max(...blockLines.map((address) => address.length + 24), 28)
                }
                selected={selected}
                focusAddress={emuPc ?? selected}
                followStop={stopKey}
                takenEdge={takenEdge}
                onSelect={setSelected}
              />
            ) : (
            <div
              aria-description="↑↓ move · PgUp/PgDn · Home/End · Enter follow · Esc/Alt+← back · X xrefs · ; comment · N rename · H/R operand · G jump"
              ref={scroller}
              data-pane="asm"
              data-asm-scroller
              tabIndex={0}
              aria-label="Disassembly"
              onMouseOver={onPreviewHover}
              onMouseOut={preview.close}
              className="ptml uv-code h-full overflow-auto px-2 py-1"
            >
              <div className="flex" data-asm-layout="flex">
                {showArrows ? (
                  <JumpArrowGutter
                    lines={asmLines}
                    selected={selected}
                    rowHeight={ROW_HEIGHT}
                    rowOf={(address) => visualIndex.get(address.toLowerCase()) ?? -1}
                    rowCount={visual.length}
                    onFollow={(target, from) => onNavigate(functionId, target, from)}
                  />
                ) : null}
                <div className="min-w-0 flex-1" data-asm-layout="column">
                  {renderVisualRows()}
                </div>
              </div>
            </div>
          )}
        </div>
          {tab === "c" ? null : hexStrip}
        </WorkIsland>
      )}

      {/* fenêtres et éditeurs du bas : un seul îlot, absent tant que rien n'est ouvert */}
      <div className="uv-island shrink-0 empty:hidden">
      {callsTab && nav && indexSource ? (
        <CallsWindow
          functionId={functionId}
          functionName={functionName ?? ""}
          nav={nav}
          index={indexSource}
          initialTab={callsTab}
          epochToken={epochToken}
          onClose={() => setCallsTab(null)}
          onOpenFunction={(id, address) => onNavigate(id, address)}
          onOpenAddress={(address) => setSelected(address)}
        />
      ) : null}

      {addressXrefs ? (
        <aside className="shrink-0 border-b border-glass-white-10" aria-label="Xrefs">
          <div className="flex items-center gap-2 px-2 py-1">
            <p className="truncate text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog">
              Xrefs to {addressXrefs.address}
            </p>
            <button
              type="button"
              aria-label="Close xrefs"
              title="Close (Esc)"
              onClick={() => {
                setAddressXrefs(null);
                scroller.current?.focus({ preventScroll: true });
              }}
              className="ml-auto rounded-sm px-1 text-dim-fog hover:text-soft-quartz"
            >
              ×
            </button>
          </div>
          <ul
            ref={xrefList}
            tabIndex={-1}
            aria-label="Xrefs list"
            className="max-h-40 overflow-auto px-2 pb-1 text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
          >
            {addressXrefs.refs.length === 0 ? <li className="text-dim-fog">No reference</li> : null}
            {addressXrefs.refs.map((ref, position) => (
              <li
                key={`${ref.address}-${position}`}
                data-active={position === xrefIndex ? "true" : "false"}
                className={position === xrefIndex ? "truncate bg-glass-white-04" : "truncate"}
              >
                <button
                  type="button"
                  onClick={() => {
                    if (ref.function && ref.function !== functionId) onNavigate(ref.function, ref.address);
                    else setSelected(ref.address);
                  }}
                  className="w-full text-left hover:text-soft-quartz"
                >
                  {ref.kind} {ref.address} {ref.text ?? ""}
                  {ref.source ? <> <ReferenceSource source={ref.source} /></> : null}
                  {ref.comment ? <span data-xref-comment className="text-t3">{` ; ${ref.comment}`}</span> : null}
                </button>
              </li>
            ))}
          </ul>
        </aside>
      ) : null}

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

      {editor && editor.action === "signature" && engine === "rizin" ? (
        <div className="shrink-0 border-b border-glass-white-10 p-2">
          <SignatureEditor
            value={editor.value}
            returnType={editor.returnType ?? ""}
            error={editor.error}
            saving={editor.saving}
            disabled={editor.saving}
            types={editor.types}
            lockReturn
            onChange={(value) => setEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitEditor()}
            onCancel={() => setEditor(null)}
          />
        </div>
      ) : null}

      <AddressEditors
        editor={addressEditor}
        commentsOf={(address) => instructions.find((entry) => entry.address.toLowerCase() === address.toLowerCase())?.comments}
        onClose={() => setAddressEditor(null)}
        onDone={onAddressEditorDone}
      />
      {editor && !(editor.action === "signature" && engine === "rizin") ? (
        <EditorModal label={`${editorTitle(editor.action, editorTargetKind(editor.target))} editor`} onCancel={() => setEditor(null)}>
          <InlineEditor
            variant="inline"
            action={editor.action}
            targetKind={editorTargetKind(editor.target)}
            targetName={editor.targetName}
            value={editor.value}
            error={editor.error}
            saving={editor.saving}
            disabled={editor.saving}
            types={editor.types}
            onChange={(value) => setEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitEditor()}
            onCancel={() => setEditor(null)}
          />
        </EditorModal>
      ) : null}

      {functionNameEditor ? (
        <EditorModal label="Rename function editor" onCancel={() => setFunctionNameEditor(null)}>
          <InlineEditor
            variant="inline"
            action="rename"
            targetKind="fn"
            targetName={functionNameEditor.target.replace(/^\/address\//, "")}
            label="Function name"
            value={functionNameEditor.value}
            error={functionNameEditor.error}
            saving={functionNameEditor.saving}
            disabled={functionNameEditor.saving}
            onChange={(value) =>
              setFunctionNameEditor((current) => (current ? { ...current, value } : current))
            }
            onSubmit={() => void submitFunctionName()}
            onCancel={() => setFunctionNameEditor(null)}
          />
        </EditorModal>
      ) : null}

      {globalEditor ? (
        <EditorModal label="Global editor" data-global-editor={globalEditor.kind} onCancel={() => setGlobalEditor(null)}>
          <InlineEditor
            variant="inline"
            targetKind={globalEditor.kind === "rename-flag" ? "flag" : globalEditor.kind === "create-name" ? "addr" : "global"}
            targetName={globalEditor.targetName}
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
            value={globalEditor.value}
            error={globalEditor.error}
            saving={globalEditor.saving}
            disabled={globalEditor.saving}
            types={globalEditor.types}
            onChange={(value) => setGlobalEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitGlobalEditor()}
            onCancel={() => setGlobalEditor(null)}
          />
        </EditorModal>
      ) : null}

      {typeEditor ? (
        <div className="shrink-0 border-b border-border bg-well/60 p-3" data-type-editor-panel={typeEditor.mode}>
          <TypeEditor
            title={
              typeEditor.mode === "edit"
                ? `Edit type ${typeEditor.name ?? ""}`
                : typeEditor.mode === "new-struct"
                  ? "New struct"
                  : "New type"
            }
            {...(typeEditor.mode === "edit" && typeEditor.name ? { targetKind: "type" as const, targetName: typeEditor.name } : {})}
            value={typeEditor.declaration}
            error={typeEditor.error}
            saving={typeEditor.saving}
            disabled={typeEditor.saving}
            onChange={(declaration) => setTypeEditor((current) => (current ? { ...current, declaration } : current))}
            onSubmit={() => void submitTypeEditor()}
            onCancel={() => setTypeEditor(null)}
          />
        </div>
      ) : null}

      {pendingApply ? (
        <div role="status" className="flex shrink-0 flex-wrap items-center gap-2 border-b border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz">
          <span>Type {pendingApply.typeName} created.</span>
          <button type="button" onClick={() => void applyPendingType()} className="rounded-md border border-horizon-glow/60 px-2 py-[1px]">
            Apply to {pendingApply.kind === "global" ? "global" : "variable"}
          </button>
          <button type="button" onClick={() => setPendingApply(null)} className="rounded-md border border-glass-white-10 px-2 py-[1px] text-ash-lilac">
            Dismiss
          </button>
        </div>
      ) : null}
      </div>

      {/* popups à la souris (position fixed) : hors de l'îlot du bas, sinon ils le rendent « non vide »
          et sa barre de 2 px (bordures) apparaît entre le code et la barre de commande */}
      {quickApply ? (
        <QuickApplyTypePopover
          target={quickApply.target}
          targetName={quickApply.name}
          anchor={quickApply.anchor}
          onClose={() => setQuickApply(null)}
          onApplied={(result) => setNotice(`Applied ${result.after}`)}
        />
      ) : null}
      {structEditorPath ? <StructEditorDialog path={structEditorPath} onClose={() => setStructEditorPath(null)} /> : null}
      {functionPanel.element}
      {decompilerAdvanced.popovers}
      {editMenu ? (() => {
        const m = editMenu;
        const isAddress = m.target.startsWith("/address/");
        const close = () => setEditMenu(null);
        const navigation: React.ReactNode[] = [];
        const edition: React.ReactNode[] = [];
        const destructive: React.ReactNode[] = [];
        const patch: React.ReactNode[] = [];

        if (m.asmRow && onCommand) {
          const address = m.target.replace("/address/", "");
          const row = instructions.find((entry) => entry.address.toLowerCase() === address.toLowerCase());
          patch.push(
            ...patchMenuItems(
              {
                address,
                conditional: row ? fromRzInstruction(row).kind === "cjump" : false,
                patched: patchAt(patches, address) !== null,
                onAssemble: onPatchAsm
                  ? (target) => setAsmEditor({ address: target, initial: row?.operands ? `${row.mnemonic} ${row.operands}` : (row?.mnemonic ?? "") })
                  : undefined,
                onNop: (target) => void onCommand(patchCommand("nop", target) ?? "").catch(() => undefined),
                onInvert: (target) => void onCommand(patchCommand("invert", target) ?? "").catch(() => undefined),
                onRevert: (target) => void onCommand(patchCommand("revert", target) ?? "").catch(() => undefined),
              },
              close,
            ),
          );
        }

        if (m.target.startsWith("/function/") || isAddress) {
          navigation.push(
            <MenuItem key="refs" shortcut={isAddress ? "X" : undefined}
              onClick={() => {
                const address = /0x[0-9a-f]+/i.exec(m.target)?.[0];
                close();
                if (address) void showReferences(address);
              }}>
              Show references
            </MenuItem>,
          );
        }
        if (m.text.length > 0) {
          navigation.push(
            <MenuItem key="highlight" onClick={() => { close(); highlightOccurrences(m.target, m.text); }}>
              Highlight occurrences
            </MenuItem>,
          );
        }

        if (m.rename) {
          edition.push(
            <MenuItem key="rename" shortcut="N" onClick={() => { close(); void openEditor("rename", m.target, m.text); }}>
              Rename
            </MenuItem>,
          );
        }
        if (m.signature) {
          edition.push(
            <MenuItem key="signature" onClick={() => { close(); void openEditor("signature", m.target, m.text); }}>
              Edit signature…
            </MenuItem>,
          );
        }
        if (m.comment) {
          edition.push(
            <MenuItem key="comment" shortcut={isAddress ? ";" : undefined}
              onClick={() => {
                close();
                if (isAddress && ghidraSymbols) setAddressEditor({ type: "comment", address: m.target.replace("/address/", "") });
                else void openEditor("comment", m.target, m.text);
              }}>
              {isAddress ? (ghidraSymbols ? "Edit comment…" : "Comment") : "Comment function…"}
            </MenuItem>,
          );
        }
        // G9 (Ghidra) : label, référence manuelle, commentaire à 5 types sur une adresse
        if (isAddress && ghidraSymbols) {
          const address = m.target.replace("/address/", "");
          const row = instructions.find((entry) => entry.address.toLowerCase() === address.toLowerCase());
          if (capabilities.can("address", "create-name")) {
            edition.push(
              <MenuItem key="label" shortcut="N" onClick={() => { close(); setAddressEditor({ type: "label", address, name: row?.label ?? null }); }}>
                {row?.label ? "Rename label…" : "Create label…"}
              </MenuItem>,
            );
          }
          if (row?.label && capabilities.can("address", "delete-name")) {
            destructive.push(
              <MenuItem key="label-delete" danger onClick={() => { close(); void ghidraDeleteLabel(address, row.label ?? ""); }}>
                Delete label
              </MenuItem>,
            );
          }
          if (capabilities.can("symbols", "reference-add")) {
            edition.push(
              <MenuItem key="add-reference" onClick={() => { close(); setAddressEditor({ type: "reference", address, target: row?.target ?? null, anchor: { x: m.x, y: m.y } }); }}>
                Add reference…
              </MenuItem>,
            );
          }
        }
        if (m.retype) {
          edition.push(
            <MenuItem key="retype" shortcut="Y" onClick={() => { close(); void openEditor("retype", m.target, m.text); }}>
              {m.target.endsWith("/return") ? "Change return type…" : "Change type…"}
            </MenuItem>,
          );
        }
        if (isApplyTypeTarget(m.target) && capabilities.can("type", "apply-type")) {
          edition.push(
            <MenuItem key="apply-type" shortcut="T"
              onClick={() => { close(); openQuickApply(m.target, m.text, { x: m.x, y: m.y }); }}>
              Apply type…
            </MenuItem>,
          );
        }
        if (editableType) {
          edition.push(
            <MenuItem key="edit-type" onClick={() => { close(); setStructEditorPath(editableType.path); }}>
              Edit type…
            </MenuItem>,
          );
        }
        if (isVariableTarget(m.target) && capabilities.can("type", "auto-struct")) {
          edition.push(
            <MenuItem key="auto-struct" onClick={() => { close(); void autoCreateStructure(m.target, m.text); }}>
              Auto create structure
            </MenuItem>,
          );
        }
        if (m.info?.isFunction) {
          if (m.info.ccList.length > 0 && capabilities.can("function", "set-cc")) {
            edition.push(
              <div key="cc" className="relative">
                <button type="button" role="menuitem" aria-haspopup="menu" aria-expanded={m.ccOpen}
                  onClick={() => setEditMenu((current) => (current ? { ...current, ccOpen: !current.ccOpen } : current))}
                  className="flex w-full items-center justify-between rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04">
                  <span>Calling convention</span>
                  <span aria-hidden="true">▸</span>
                </button>
                {m.ccOpen ? (
                  <div role="menu" aria-label="Calling convention" className="ml-2 border-l border-glass-white-10 pl-1">
                    {m.info.ccList.map((cc) => (
                      <button key={cc} type="button" role="menuitemradio" aria-checked={cc === m.info?.cc}
                        onClick={() => { close(); void runFunctionAction("set-cc", m.target, cc); }}
                        className="block w-full rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04">
                        {cc === m.info?.cc ? "✓ " : ""}{cc}
                      </button>
                    ))}
                  </div>
                ) : null}
              </div>,
            );
          }
          if (capabilities.can("function", m.info.noreturn ? "clear-noreturn" : "noreturn")) {
            edition.push(
              <MenuItem key="noreturn"
                onClick={() => {
                  const action = m.info?.noreturn ? "clear-noreturn" : "noreturn";
                  close();
                  void runFunctionAction(action, m.target, "");
                }}>
                {m.info.noreturn ? "Clear noreturn" : "Mark as noreturn"}
              </MenuItem>,
            );
          }
        } else if (m.info && !m.info.isFunction && capabilities.can("function", "create-function")) {
          edition.push(
            <MenuItem key="create-fn" onClick={() => { close(); createFunctionHere(m.target); }}>
              Create function here…
            </MenuItem>,
          );
        }

        // G7 (Ghidra) : convention d'appel, noreturn, panneau Function ; « Create function here… » (C et ASM)
        edition.push(
          ...ghidraFunctionMenuItems({
            target: m.target,
            state: ghidraMenu,
            capabilities,
            close,
            run: (action, target, value) => void runFunctionAction(action, target, value),
            openPanel: functionPanel.open,
            createHere: createFunctionHere,
          }),
        );

        // G8 (Ghidra) : variable (split, merge, slice) et appel (override de signature)
        edition.push(...decompilerAdvanced.menuItems(m, close));

        // « Delete function… » : l'adresse vient de `GET /rizin/function` (rizin) ou, quand la table ne
        // l'accorde pas (ghidra, pas de `info`), de la cible `/function/0x…` elle-même. Un seul rendu pour les deux.
        const entryTarget = /^\/function\/(0x[0-9a-f]+)(?::[A-Za-z0-9_]+)?$/i.exec(m.target);
        const deletable: { address: string; name: string } | null = m.info?.isFunction
          ? { address: m.info.address, name: m.info.name ?? m.target }
          : !m.info && !capabilities.can("function", "info") && entryTarget
            ? { address: entryTarget[1]!, name: m.text.length > 0 ? m.text : m.target }
            : ghidraMenu?.status === "function"
              ? { address: ghidraMenu.info.address, name: ghidraMenu.info.name }
              : null;
        if (deletable && capabilities.can("function", "delete-function")) destructive.push(
          m.confirmDelete ? (
            <div key="delete-fn" className="rounded-md border border-danger-line/40 p-1">
              <p className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz">
                Delete function {deletable.name}?
              </p>
              <div className="flex gap-1">
                <button type="button" role="menuitem"
                  onClick={() => { const address = deletable.address; close(); if (address) void runFunctionAction("delete-function", `/address/${address}`, ""); }}
                  className="rounded-md bg-danger-tint/20 px-2 py-1 text-soft-quartz hover:bg-danger-tint/30">
                  Confirm delete
                </button>
                <button type="button" role="menuitem"
                  onClick={() => setEditMenu((current) => (current ? { ...current, confirmDelete: false } : current))}
                  className="rounded-md px-2 py-1 text-soft-quartz hover:bg-glass-white-04">
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <MenuItem key="delete-fn" danger
              onClick={() => setEditMenu((current) => (current ? { ...current, confirmDelete: true } : current))}>
              Delete function…
            </MenuItem>
          ),
        );

        if (!m.info?.isFunction && m.info?.globalKind === "global") {
          const info = m.info;
          if (capabilities.can("global", "rename-global")) edition.push(
            <MenuItem key="rename-global" onClick={() => { close(); void openGlobalEditor("rename-global", `/address/${info.address}`, info.address, info); }}>
              Rename global…
            </MenuItem>,
          );
          if (capabilities.can("global", "retype-global")) edition.push(
            <MenuItem key="retype-global" onClick={() => { close(); void openGlobalEditor("retype-global", `/address/${info.address}`, info.address, info); }}>
              Change global type…
            </MenuItem>,
          );
          if (capabilities.can("global", "delete-global")) destructive.push(
            <MenuItem key="remove-global" danger onClick={() => { close(); void removeGlobal(`/address/${info.address}`); }}>
              Remove global
            </MenuItem>,
          );
        } else if (!m.info?.isFunction && m.info?.globalKind === "flag") {
          const info = m.info;
          if (capabilities.can("global", "rename-flag")) edition.push(
            <MenuItem key="rename-flag" onClick={() => { close(); void openGlobalEditor("rename-flag", `/address/${info.address}`, info.address, info); }}>
              Rename…
            </MenuItem>,
          );
          if (capabilities.can("global", "convert-global")) edition.push(
            <MenuItem key="convert-global" onClick={() => { close(); void openGlobalEditor("convert-global", `/address/${info.address}`, info.address, info); }}>
              Convert to typed global…
            </MenuItem>,
          );
        } else if (!m.info?.isFunction && m.info && m.info.globalKind === "none" && capabilities.can("global", "create-global")) {
          const info = m.info;
          edition.push(
            <MenuItem key="create-global" onClick={() => { close(); void openGlobalEditor("create-name", `/address/${info.address}`, info.address, info); }}>
              Create global variable…
            </MenuItem>,
          );
        }

        if ((m.target.startsWith("/rz-var/") || m.info?.globalKind === "global") && capabilities.can("type", "create-type")) {
          const kind = m.info?.globalKind === "global" ? "global" : "var";
          edition.push(
            <MenuItem key="new-struct" onClick={() => { close(); openTypeEditor("new-struct", { applyTo: { target: m.target, kind } }); }}>
              New struct from scratch…
            </MenuItem>,
            <MenuItem key="create-type" onClick={() => { close(); openTypeEditor("create", { applyTo: { target: m.target, kind } }); }}>
              Create type…
            </MenuItem>,
          );
        }
        if (m.typeInfo) {
          const typeInfo = m.typeInfo;
          if (capabilities.can("type", "edit-type")) edition.push(
            <MenuItem key="edit-type"
              onClick={() => {
                close();
                openTypeEditor("edit", {
                  name: typeInfo.name,
                  declaration: typeInfo.declaration ?? `struct ${typeInfo.name} { int field; };`,
                });
              }}>
              Edit type {typeInfo.name}…
            </MenuItem>,
          );
          if (capabilities.can("type", "delete-type")) destructive.push(
            m.confirmDeleteType ? (
              <div key="delete-type" className="rounded-md border border-danger-line/40 p-1">
                <p className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz">
                  Delete {typeInfo.name}
                  {typeInfo.usages.length > 0
                    ? ` (used by ${typeInfo.usages.length}: ${typeInfo.usages.slice(0, 3).join(", ")})`
                    : ""}
                  ?
                </p>
                <div className="flex gap-1">
                  <button type="button" role="menuitem"
                    onClick={() => { close(); void onEdit?.("delete-type", `/type/${typeInfo.name}`, "").catch((cause) => setNotice(cause instanceof Error ? cause.message : String(cause))); }}
                    className="rounded-md bg-danger-tint/20 px-2 py-1 text-soft-quartz hover:bg-danger-tint/30">
                    Confirm delete
                  </button>
                  <button type="button" role="menuitem"
                    onClick={() => setEditMenu((current) => (current ? { ...current, confirmDeleteType: false } : current))}
                    className="rounded-md px-2 py-1 text-soft-quartz hover:bg-glass-white-04">
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <MenuItem key="delete-type" danger
                onClick={() => setEditMenu((current) => (current ? { ...current, confirmDeleteType: true } : current))}>
                Delete type {typeInfo.name}
                {typeInfo.usages.length > 0 ? ` (${typeInfo.usages.length} uses)` : ""}…
              </MenuItem>
            ),
          );
        }

        return (
          <div
            role="menu"
            aria-label="Edit"
            style={{ position: "fixed", left: m.x, top: m.y }}
            className="z-50 min-w-[200px] rounded-lg border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg"
          >
            <MenuGroups
              groups={[
                { name: "navigation", items: navigation },
                { name: "edition", items: edition },
                { name: "patch", items: patch },
                { name: "destructive", items: destructive },
              ]}
            />
          </div>
        );
      })() : null}

      {optionsMenu ? (
        <div
          role="menu"
          aria-label="Decompiler options"
          style={{ position: "fixed", left: optionsMenu.x, top: optionsMenu.y }}
          className="z-50 max-h-[70vh] min-w-[240px] overflow-auto rounded-lg border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg"
        >
          <p className="px-2 py-1 text-[calc(10px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog">Decompiler options</p>
          {optionsMenu.options
            .filter((option) => option.type === "boolean")
            .slice(0, 4)
            .map((option) => (
              <button
                key={option.key}
                type="button"
                role="menuitemcheckbox"
                aria-checked={option.value === true}
                onClick={() => void changeOption(option.key, option.value !== true)}
                className="flex w-full items-center justify-between rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04"
              >
                <span>{option.label}</span>
                <span aria-hidden="true">{option.value === true ? "✓" : ""}</span>
              </button>
            ))}
          <button
            type="button"
            role="menuitem"
            aria-expanded={optionsMenu.more}
            onClick={() => setOptionsMenu((current) => (current ? { ...current, more: !current.more } : current))}
            className="block w-full rounded-md px-2 py-1 text-left text-lilac-beam hover:bg-glass-white-04"
          >
            More…
          </button>
          {optionsMenu.more ? (
            <div className="mt-1 border-t border-glass-white-10 pt-1">
              {optionsMenu.options
                .filter((option) => option.type === "boolean")
                .slice(4)
                .map((option) => (
                  <button
                    key={option.key}
                    type="button"
                    role="menuitemcheckbox"
                    aria-checked={option.value === true}
                    onClick={() => void changeOption(option.key, option.value !== true)}
                    className="flex w-full items-center justify-between rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04"
                  >
                    <span>{option.label}</span>
                    <span aria-hidden="true">{option.value === true ? "✓" : ""}</span>
                  </button>
                ))}
              {optionsMenu.options
                .filter((option) => option.type === "integer")
                .map((option) => (
                  <label key={option.key} className="flex items-center justify-between gap-2 px-2 py-1 text-soft-quartz">
                    <span className="truncate">{option.label}</span>
                    <input
                      type="number"
                      aria-label={option.label}
                      min={option.min}
                      max={option.max}
                      defaultValue={Number(option.value)}
                      autoComplete="off"
                      onKeyDown={(event) => {
                        if (event.key !== "Enter") return;
                        const value = Number((event.target as HTMLInputElement).value);
                        void changeOption(option.key, value);
                      }}
                      className="w-20 rounded-md border border-glass-white-10 bg-glass-white-04 px-1 py-[1px] font-mono text-soft-quartz"
                    />
                  </label>
                ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {numbers.menu ? (
        <NumberFormatMenu
          literal={numbers.menu.literal}
          current={numbers.menu.current}
          x={numbers.menu.x}
          y={numbers.menu.y}
          // G8 : projet Ghidra, conversion persistante (equate) sur l'instruction de la constante
          persistent={
            engine === "ghidra" && numbers.menu.address && capabilities.can("address", "convert")
              ? persistentConstantActions(numbers.menu.address, numbers.menu.text)
              : undefined
          }
          onPick={(format) => {
            void numbers.pick(format);
          }}
          onClose={numbers.close}
        />
      ) : null}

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
