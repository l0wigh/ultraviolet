import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { normalizeAddress } from "../lib/disasm";
import { forkAndWait, type ForkPhase } from "../lib/fork-patched";
import { service, type EditState, type FunctionSummary, type ProjectSource, type SourceStatus } from "../api";
import { DaemonError } from "../api/daemon";
import { followIntoView } from "../lib/follow";
import { CommandPalette } from "../components/CommandPalette";
import { SearchPanel } from "../components/SearchPanel";
import { SidePanel } from "../components/SidePanel";
import { LinearListing } from "../components/LinearListing";
import { CommandBar } from "../components/CommandBar";
import { PatchBanner, readBannerDismissed, writeBannerDismissed } from "../components/PatchBanner";
import { PatchBar } from "../components/PatchBar";
import type { PatchTarget } from "../lib/patch-target";
import { WorkIsland } from "../components/WorkIsland";
import { Segmented } from "../components/Segmented";
import { BackdropToggle } from "../components/BackdropToggle";
import { SettingsPopover } from "../components/SettingsPopover";
import { DebugBar } from "../components/DebugBar";
import { DebugDrawer, type DebugTab } from "../components/DebugDrawer";
import { StartDebugDialog } from "../components/StartDebugDialog";
import { BreakpointDialog } from "../components/BreakpointDialog";
import { useEmu } from "../lib/use-emu";
import { emuApi } from "../lib/emu-api";
import { ResizeHandle } from "../components/ResizeHandle";
import {
  DEFAULT_SPLIT,
  SIDEBAR_WIDTH,
  SPLIT_MAX,
  SPLIT_MIN,
  readLayout,
  setLayoutPrefs,
  useLayoutPrefs,
} from "../lib/layout-prefs";
import { normalizeEditState, redoLabel, undoLabel } from "../lib/edit-state";
import type { Patch } from "../api/types";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { restoreScroll, type ScrollPosition } from "../lib/scroll";
import { HexView } from "../components/HexView";
import { RizinWorkspace } from "../components/RizinWorkspace";
import { serviceRizinSource, type RizinSource } from "../api/rizin";
import { DisasmView } from "../components/DisasmView";
import type { DisplayStore } from "../components/useNumberFormats";
import { serviceDisasmSource, type DisasmSource } from "../api/disasm";
import { serviceNavSource, type NavSource } from "../api/nav";
import { serviceBinarySource } from "../api/binary";
import type { IndexSource } from "../api/indexSource";
import type { EditAction, Engine, SearchHit } from "../api/types";
import { ENGINE_LABEL } from "../api/types";
import { PtmlView, focusIsEditable } from "../components/PtmlView";
import { CapabilityStore } from "../lib/capabilities";
import { buildSyncMap, nearestCLine, type SyncMap } from "../lib/sync";
import { sanitizePtml } from "../lib/sanitize";

type Tab = "c" | "disassembly" | "hex" | "listing";

/** Clé de mémorisation du split view. */

export const SPLIT_KEY = "ultraviolet.split";

/** Délai avant l'unique nouvelle tentative automatique (moteur indisponible). */
export const AUTO_RETRY_DELAY_MS = 2000;

interface Props {
  functions: FunctionSummary[];
  /**
   * Projet affiché. Entre dans la clé de cache : deux binaires peuvent partager
   * le même epoch et les mêmes adresses, seul l'identifiant les distingue.
   */
  projectId: string;
  /** Nom du projet ouvert, affiché dans l'en-tête. */
  projectName?: string;
  /** Profondeur d'analyse du projet (`full` = ghidra avec analyseurs en plus). */
  analysis?: "default" | "full";
  /** Magasin `/display` (injectable pour les tests). */
  displayStore?: DisplayStore;
  /** Source des documents PTML (moteur du projet ouvert, ou démo). */
  source: ProjectSource;
  /** Lectures indexées (service ou échantillons en démo). */
  index: IndexSource;
  status: SourceStatus | null;
  loading: boolean;
  error: string | null;
  selectedId: string | null;
  /** Instruction sélectionnée, lue dans l'URL (`…/at/0x…`) : historique du suivi. */
  at?: string | null;
  /** Sélection d'une fonction, et éventuellement d'une instruction (`/at/`). */
  onSelect: (id: string, at?: string | null) => void;
  /** Écrit l'instruction courante dans l'URL sans créer d'entrée. */
  onReplaceSelection?: (id: string, at?: string | null) => void;
  onHome: () => void;
  /** Relecture de la liste des fonctions (les noms ont pu changer après édition). */
  onFunctionsChanged?: () => void;
  /** Source du désassembleur (le service réel par défaut). */
  disasm?: DisasmSource;
  /** Source de navigation : appels, arbre, noms, exports, segments. */
  nav?: NavSource;
  /** Moteur du projet ouvert (`default` si absent). */
  engine?: Engine;
  /** Source Rizin (injectable dans les tests). */
  rizin?: RizinSource;
  /** Délai de la reprise automatique (les tests le raccourcissent). */
  autoRetryDelayMs?: number;
}

interface Failure {
  message: string;
  /** Le moteur est tombé : message d'attente ou bouton Retry. */
  engine: boolean;
  /** Bouton Retry affiché (après l'unique tentative automatique). */
  retriable: boolean;
}

/** Une adresse `0x…` ou rien : un nom de fonction ne doit jamais devenir un `/at/`. */
function hexAddress(value: string | null | undefined): string | null {
  return value && /0x[0-9a-f]/i.test(value) ? normalizeAddress(value) : null;
}

/** Panne du moteur : 502 (erreur interne) ou 503 (redémarrage / indisponible). */
function isEngineFailure(cause: unknown): boolean {
  if (cause instanceof DaemonError) return cause.status === 502 || cause.status === 503;
  const text = cause instanceof Error ? cause.message : String(cause);
  return /502|503|engine (unavailable|stopped|restarting)/i.test(text);
}

/**
 * Espace de travail — densité « dense » : espacements 4 à 16px, titres 14 à
 * 20px, halo violet uniquement sur l'élément actif (jamais en fond de panneau).
 *
 * Chargement des artefacts : un seul onglet à la fois, à la demande, jamais de
 * préchargement. Ce qui est déjà chargé est gardé en cache (fonction + artefact
 * + epoch). La sérialisation des requêtes, elle, est dans la source
 * (`ArtifactQueue`) : même si deux vues demandaient en même temps, une seule
 * requête part vers le moteur.
 */
/** Bouton discret des blocs de la barre du haut (design v3 § 4.A). */
const CLUSTER_BUTTON =
  "inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md px-0 text-t2 transition hover:bg-elevated hover:text-t1 disabled:opacity-40";

export function Workspace({
  functions,
  projectId,
  projectName,
  analysis = "default",
  displayStore,
  source,
  index,
  status,
  loading,
  error,
  selectedId,
  at = null,
  onSelect,
  onReplaceSelection,
  onHome,
  onFunctionsChanged,
  disasm = serviceDisasmSource,
  nav = serviceNavSource,
  engine = "revng",
  rizin = serviceRizinSource,
  autoRetryDelayMs = AUTO_RETRY_DELAY_MS,
}: Props) {
  /** Mise en page (L1/L2/L3) : barre latérale, split, polices. */
  const layout = useLayoutPrefs();
  const [splitRatio, setSplitRatio] = useState(layout.split);
  useEffect(() => setSplitRatio(layout.split), [layout.split]);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  /** Ligne à mettre en évidence après un résultat de recherche. */
  const [focusLine, setFocusLine] = useState<number | null>(null);
  /** Offset demandé par « Show in hex » depuis l'onglet Strings. */
  const [hexTarget, setHexTarget] = useState<number | null>(null);
  /**
   * Adresse visée dans le désassemblage. Elle vient de l'URL (`/at/…`) : c'est
   * l'entrée d'historique qui rend Échap/Alt+← capables de revenir sur
   * l'instruction d'où l'on vient. Les usages internes (synchronisation C→ASM,
   * xref local) la posent sans créer d'entrée.
   */
  const [disasmTarget, setDisasmTarget] = useState<string | null>(at);
  /** `/at/` posé par un clic de ref de string : la vue (C, ASM, Split) ne change pas. */
  const keepViewAt = useRef<string | null>(null);
  useEffect(() => {
    setDisasmTarget(at);
    // Un `/at/` désigne toujours une instruction : la vue qui l'affiche est le
    // désassemblage. Sans ça, revenir sur un appel depuis le C d'une fonction
    // (Échap) laissait le C affiché, donc aucune ligne sélectionnée.
    // sauf quand c'est le suivi de `pc` qui l'a posé (l'URL se règle après la fin du
    // suivi) : il garde l'onglet actif, Listing compris
    const followed =
      tabRef.current === "listing" &&
      emuActiveRef.current &&
      at?.toLowerCase() === emuRef.current?.state?.pc?.toLowerCase();
    const kept = keepViewAt.current !== null && keepViewAt.current === at?.toLowerCase();
    keepViewAt.current = null;
    if (at && !followed && !kept) setTab("disassembly");
  }, [at]);
  /** Split view : deux vues côte à côte, désactivé par défaut, état mémorisé. */
  /**
   * Vue graphe ASM : état local, non persisté. Il vit ici pour **survivre aux
   * changements de fonction et d'onglet** (suivi de pc, `g`, navigation) et ne
   * retombe à `false` qu'au rechargement ou à l'ouverture d'un autre projet.
   */
  const [graph, setGraph] = useState(false);
  const [splitPref, setSplit] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SPLIT_KEY) === "1";
    } catch {
      return false;
    }
  });
  const split = splitPref;
  /**
   * Instruction qui utilise la string dont on vient de cliquer une ref (tiroir
   * « N refs » de l'onglet Strings). La vue garde son mode (C, ASM, Split) ; le
   * code met cette zone en valeur tant qu'on ne navigue pas ailleurs.
   */
  const [refMark, setRefMark] = useState<{ id: string; address: string } | null>(null);
  /**
   * Documents déjà chargés, **indexés par projet, epoch, fonction et artefact**.
   *
   * L'ancienne version gardait un simple `{ c, disassembly }` : le document d'une
   * fonction précédente y restait et était réaffiché pour la suivante (C d'une
   * fonction, en-tête d'une autre, lignes d'une troisième dans le split).
   */
  const documents = useRef(new Map<string, string>());
  /** Documents du split, avec la clé de la fonction à laquelle ils appartiennent. */
  const [splitDocs, setSplitDocs] = useState<{ key: string; c?: string; disassembly?: string }>({ key: "" });

  // autre projet → retour en vue linéaire
  useEffect(() => {
    setGraph(false);
  }, [projectId]);
  /** Surlignage « en face » : lignes C (depuis le désassemblage) et adresses (depuis le C). */
  const [syncLines, setSyncLines] = useState<number[]>([]);
  const [syncAddresses, setSyncAddresses] = useState<string[]>([]);
  const [asmSelected, setAsmSelected] = useState<string | null>(null);
  /** Message de synchronisation (Tab sans correspondance). */
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  /** Correspondance mémorisée pour la fonction courante (évite de re-parser 3 Mo). */
  const syncCache = useRef<{ key: string; map: SyncMap } | null>(null);
  /** Jeton des demandes de correspondance : une réponse périmée est ignorée. */
  const syncToken = useRef(0);
  const [cLine, setCLine] = useState<number | null>(null);

  const applySplit = (value: boolean) => {
    setSplit(value);
    try {
      window.localStorage.setItem(SPLIT_KEY, value ? "1" : "0");
    } catch {
      // stockage indisponible : le mode reste utilisable pour la session
    }
  };
  /**
   * Refus prouvés (`422 unsupported-target`) : valables pour toute la session
   * du projet, donc recréés quand le projet change.
   */
  const capabilities = useMemo(() => new CapabilityStore(), [projectId]);
  /** Diagnostics d'affichage : uniquement sur demande explicite (`?debug=1`). */
  const debug = useMemo(() => new URLSearchParams(window.location.search).get("debug") === "1", []);
  const [tab, setTab] = useState<Tab>("c");
  const [content, setContent] = useState<{ tab: Tab; value: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [report, setReport] = useState<{
    locations: number;
    dropped: number;
    actions: number;
    actionNames: string[];
    tokens: Record<string, number>;
  }>({ locations: 0, dropped: 0, actions: 0, actionNames: [], tokens: {} });

  /** Cache local : `epoch:artefact:fonction` → document déjà chargé. */
  const cache = useRef(new Map<string, string>());
  /** Clés qui ont déjà consommé leur tentative automatique. */
  const autoRetried = useRef(new Set<string>());
  const retryTimer = useRef<number | null>(null);
  /** Incrémenté pour relancer le chargement d'une clé après un échec. */
  const [reloadTick, setReloadTick] = useState(0);
  /** Panneau affiché, pour le bouton Copy (textContent brut). */
  const panel = useRef<HTMLDivElement | null>(null);
  const [copyState, setCopyState] = useState<"idle" | "done" | "error">("idle");
  /** Historique d'édition du service (persistant, donc relu à l'ouverture). */
  const [edits, setEdits] = useState<EditState | null>(null);
  const [editBusy, setEditBusy] = useState(false);
  /** Erreur d'historique (undo/redo), affichée discrètement dans la barre. */
  const [historyNotice, setHistoryNotice] = useState<string | null>(null);
  /** Adresse du listing linéaire ouvert (hors fonction). */
  const [listingAddress, setListingAddress] = useState<string | null>(null);
  /** Message de la dernière commande (sortie ou erreur 4xx, non bloquante). */
  /** Dernier résultat court d'une commande, montré à droite de la barre de commandes (pied). */
  const [commandResult, setCommandResult] = useState<{ text: string; error: boolean } | null>(null);
  const setCommandNotice = useCallback((text: string | null, error = true) => {
    setCommandResult(text === null ? null : { text, error });
  }, []);
  /** Instruction ciblée dans une vue ASM ou le Listing (barre de patch du pied). */
  const [patchTarget, setPatchTarget] = useState<PatchTarget | null>(null);
  const [commandRunning, setCommandRunning] = useState(false);
  /** Une seule commande à la fois (Ghidra prend 10 à 18 s). */
  const commandBusy = useRef(false);
  /** Incrémenté par `:` : la barre de commandes prend le focus. */
  const [commandFocus, setCommandFocus] = useState(0);
  /** Élément qui avait le focus avant `:` — rendu par le 2ᵉ Échap. */
  const previousFocus = useRef<HTMLElement | null>(null);
  /** Patchs d'octets du projet et état de synchronisation du moteur. */
  const [patches, setPatches] = useState<Patch[]>([]);
  const [engineSync, setEngineSync] = useState<"live" | "stale">("live");
  /** Bandeau « patch pas dans le C » fermé pour la session (par projet et moteur). */
  const [bannerDismissed, setBannerDismissed] = useState(() => readBannerDismissed(projectId, engine));
  useEffect(() => setBannerDismissed(readBannerDismissed(projectId, engine)), [projectId, engine]);
  /** Fork & regen : état affiché par le bandeau (un seul fork à la fois). */
  const [forkPhase, setForkPhase] = useState<ForkPhase>("idle");
  const [forkError, setForkError] = useState<string | null>(null);
  const forkRunning = useRef(false);
  const forkAbort = useRef<AbortController | null>(null);
  useEffect(() => () => forkAbort.current?.abort(), []);
  const forkPatched = useCallback(async () => {
    if (forkRunning.current) return;
    forkRunning.current = true;
    setForkError(null);
    const controller = new AbortController();
    forkAbort.current = controller;
    try {
      const id = await forkAndWait(service, setForkPhase, controller.signal);
      window.location.hash = `#/project/${id}`;
    } catch (cause) {
      if (controller.signal.aborted) return;
      const message = cause instanceof Error ? cause.message : String(cause);
      setForkError(message);
      // visible aussi quand le bandeau est fermé (bouton Fork du panneau latéral)
      setCommandNotice(`Fork failed: ${message}`);
    } finally {
      forkRunning.current = false;
      if (!controller.signal.aborted) setForkPhase("idle");
    }
  }, [setCommandNotice]);
  const patchBanner = (
    <PatchBanner
      engine={engine}
      patchCount={patches.length}
      stale={engineSync === "stale"}
      dismissed={bannerDismissed}
      onDismiss={() => {
        writeBannerDismissed(projectId, engine);
        setBannerDismissed(true);
      }}
      onFork={() => void forkPatched()}
      forkPhase={forkPhase}
      forkError={forkError}
    />
  );
  /** Position de défilement à restaurer après un rechargement (top **et** left). */
  const pendingScroll = useRef<ScrollPosition | null>(null);
  /** Document affiché : sert à distinguer un rechargement d'un changement de cible. */
  const shownDoc = useRef<string | null>(null);
  const demo = status?.kind === "samples";
  /** Pastille d'état du moteur : rien en fonctionnement normal. */
  // (rizin et ghidra rendent leur propre vue : un échec du chemin PTML de rev.ng ne les concerne pas)
  const engineBadge: { text: string; tone: "info" | "error" } | null =
    (engine === "revng" && failure?.engine) || error || status?.ok === false
    ? { text: "Engine stopped", tone: "error" }
    : loading
      ? { text: "Starting engine…", tone: "info" }
      : demo
        ? { text: "Demo samples", tone: "info" }
        : null;

  const current = useMemo(
    () => functions.find((item) => item.id === selectedId) ?? null,
    [functions, selectedId],
  );

  const epoch = status?.epoch ?? 0;
  /** Clé d'un document : projet, epoch, fonction, artefact. */
  const docKey = useCallback(
    (functionId: string, kind: "c" | "disassembly") => `${projectId}:${epoch}:${functionId}:${kind}`,
    [epoch, projectId],
  );
  const currentDocKey = current ? `${projectId}:${epoch}:${current.id}` : "";
  const cacheKey = current && tab !== "listing" ? `${projectId}:${epoch}:${tab}:${current.id}` : null;

  useEffect(
    () => () => {
      if (retryTimer.current !== null) window.clearTimeout(retryTimer.current);
    },
    [],
  );

  // Palette (Ctrl/Cmd+P) et recherche dans le code (Ctrl/Cmd+Shift+F).
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      // `:` seul : la barre de commandes prend le focus (hors champ de saisie)
      if (event.key === ":" && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
        if (focusIsEditable()) return;
        event.preventDefault();
        // on retient la vue qui avait le focus pour le rendre au 2ᵉ Échap
        const active = document.activeElement;
        previousFocus.current = active instanceof HTMLElement && active !== document.body ? active : null;
        setCommandFocus((tick) => tick + 1);
        return;
      }
      const modifier = event.ctrlKey || event.metaKey;
      if (!modifier) return;
      const key = event.key.toLowerCase();
      if (key === "p" && !event.shiftKey) {
        event.preventDefault();
        setPaletteOpen(true);
        return;
      }
      if (key === "f" && event.shiftKey) {
        event.preventDefault();
        setSearchOpen(true);
        return;
      }
      // Ctrl+B : barre latérale (palette Ctrl+P, recherche Ctrl+Shift+F ; B est libre)
      if (key === "b" && !event.shiftKey) {
        event.preventDefault();
        // lecture du magasin à l'instant de l'appui (pas de fermeture figée)
        setLayoutPrefs({ sidebarOpen: !readLayout().sidebarOpen });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Historique : les entrées viennent de l'URL, donc du navigateur.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!event.altKey || event.ctrlKey || event.metaKey) return;
      if (event.key === "ArrowLeft") {
        event.preventDefault();
        window.history.back();
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        window.history.forward();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // L'historique vit côté service : on le relit à l'ouverture du projet.
  useEffect(() => {
    if (demo) return;
    let alive = true;
    service
      .getEdits()
      .then((state) => {
        if (alive) setEdits(state);
      })
      .catch(() => {
        /* pas d'historique disponible : les boutons restent désactivés */
      });
    return () => {
      alive = false;
    };
  }, [demo]);

  /**
   * Après une opération réussie, l'epoch change : on jette le cache d'artefacts
   * et la liste des fonctions, puis on recharge ce qui est affiché en gardant la
   * fonction, l'onglet et la position de défilement.
   */
  const afterEdit = useCallback(
    (next: EditState) => {
      setEdits(normalizeEditState(next));
      // même fonction, même onglet : on garde la position de la vue
      pendingScroll.current = panel.current
        ? { top: panel.current.scrollTop, left: panel.current.scrollLeft }
        : null;
      cache.current.clear();
      autoRetried.current.clear();
      setReloadTick((tick) => tick + 1);
      onFunctionsChanged?.();
    },
    [onFunctionsChanged],
  );

  const applyEdit = useCallback(
    async (action: EditAction, target: string, value: string) => {
      setEditBusy(true);
      setHistoryNotice(null);
      try {
        afterEdit(await service.applyEdit(action, target, value));
      } finally {
        setEditBusy(false);
      }
    },
    [afterEdit],
  );

  /**
   * Focus de la vue visée par un `g`/`goto`. Le Listing le pose lui-même
   * (`autoFocus`) une fois monté : un `setTimeout(0)` ici tirait avant que le
   * panneau existe quand on venait de l'onglet C.
   */
  const [listingFocus, setListingFocus] = useState(false);

  const focusPane = useCallback((pane: "asm" | "listing") => {
    if (pane === "listing") {
      setListingFocus(true);
      return;
    }
    window.setTimeout(() => {
      const element = document.querySelector<HTMLElement>('[data-pane="asm"]');
      if (!element) return;
      element.tabIndex = -1;
      element.focus();
    }, 0);
  }, []);

  /**
   * Nombre de navigations que **nous** avons poussées dans ce projet. Échap ne
   * remonte que dans ce cas : il ne peut donc jamais ramener à l'accueil, même
   * après un rechargement de la page (le compteur repart à zéro).
   */
  const pushed = useRef(0);

  /** Retour à l'instruction précédente (Échap, Alt+← restant natif). */
  const goBack = useCallback(() => {
    if (pushed.current <= 0) return;
    if (window.history.length <= 1) return;
    pushed.current -= 1;
    window.history.back();
  }, []);

  const openListing = useCallback(
    (address: string, options: { focus?: boolean } = {}) => {
      // ouverture demandée par l'utilisateur : le suivi de pc ne doit plus
      // rabattre la vue sur son adresse
      navVersion.current += 1;
      setListingAddress(address);
      setFocusLine(null);
      setTab("listing");
      if (options.focus) focusPane("listing");
    },
    [focusPane],
  );

  /**
   * Ouvre une fonction, et **l'instruction** si l'adresse n'est pas son entrée.
   *
   * `g 0x1001846` (main commence en `0x10017c0`) doit montrer l'instruction :
   * on bascule sur le désassemblage, l'instruction est sélectionnée et centrée.
   * Le début de la fonction, lui, ouvre toujours le C.
   */
  const openFunctionAt = useCallback(
    (functionId: string, address?: string | null, from?: string | null, keepView = false) => {
      const entry = functions.find((entry) => entry.id === functionId)?.address ?? null;
      const wanted = hexAddress(address);
      // Suivre un saut : l'entrée courante est réécrite en `/at/<origine>` (par
      // remplacement, donc sans entrée en plus) pour qu'Échap retrouve
      // exactement la ligne d'où l'on est parti. L'origine est la ligne
      // sélectionnée au moment de l'appui, pas l'`at` de l'URL : après un saut
      // interne, on peut cliquer un `call` et le suivre.
      const origin = hexAddress(from);
      if (origin && selectedId && origin !== (at?.toLowerCase() ?? null)) {
        onReplaceSelection?.(selectedId, origin);
      }
      // sans adresse (navigation par nom), on garde la vue courante
      if (wanted === null) {
        setDisasmTarget(null);
        pushed.current += 1;
        onSelect(functionId, null);
        return;
      }
      const inside = entry !== null && wanted !== entry.toLowerCase();
      // toute navigation qui n'est pas le suivi de pc est une navigation
      // utilisateur : elle désarme le repli Listing, y compris quand elle garde
      // la vue (cas du `g` en session), sinon le repli ramenait la vue sur pc
      if (!followingRef.current) navVersion.current += 1;
      if (keepViewRef.current > 0) {
        // suivi de `pc` : on garde l'onglet actif (Disassembly ou Listing) au
        // lieu d'ouvrir le C comme le fait `g` sur une entrée de fonction
        const keep = tabRef.current === "listing" ? "listing" : "disassembly";
        pushed.current += 1;
        onSelect(functionId, wanted);
        setDisasmTarget(wanted);
        setTab(keep);
        if (keep === "disassembly") focusPane("asm");
        return;
      }
      // `/at/` : un nouvel `at` crée une entrée d'historique, même quand la
      // fonction ne change pas (saut interne)
      pushed.current += 1;
      onSelect(functionId, inside ? wanted : null);
      setDisasmTarget(inside ? wanted : null);
      // clic de ref : on reste dans le mode choisi (C ou ASM, Split inclus)
      const stay = keepView && (tabRef.current === "c" || tabRef.current === "disassembly") ? tabRef.current : null;
      keepViewAt.current = stay && inside ? wanted.toLowerCase() : null;
      setTab(stay ?? (inside ? "disassembly" : "c"));
      // `g` vers une instruction : le focus passe à la vue, pas au C
      if (inside && stay !== "c") focusPane("asm");
    },
    [at, focusPane, functions, onReplaceSelection, onSelect, selectedId],
  );

  /** Ouvre le listing linéaire à cette adresse (aucune fonction ne la porte). */
  // Les patchs suivent le projet et chaque rechargement (une édition peut en
  // créer : `nop`, `invert`, éditeur d'assembleur).
  useEffect(() => {
    if (demo) return;
    let cancelled = false;
    service
      .patches()
      .then((payload) => {
        if (cancelled) return;
        setPatches(payload.patches ?? []);
        setEngineSync(payload.engineSync ?? "live");
      })
      .catch(() => {
        if (!cancelled) setPatches([]);
      });
    return () => {
      cancelled = true;
    };
  }, [demo, projectId, reloadTick, status?.epoch]);

  /** Applique une réponse de patch : liste, synchronisation et effets. */
  const applyPatchResult = useCallback((payload: { patches: Patch[]; engineSync: "live" | "stale"; effects?: { reload?: boolean; functionsChanged?: boolean } }) => {
    setPatches(payload.patches ?? []);
    setEngineSync(payload.engineSync ?? "live");
    if (payload.effects?.reload) {
      cache.current.clear();
      setReloadTick((tick) => tick + 1);
    }
    if (payload.effects?.functionsChanged) onFunctionsChanged?.();
  }, [onFunctionsChanged]);

  const revertPatch = useCallback(
    async (id: string) => {
      try {
        applyPatchResult(await service.revertPatch(id));
      } catch (cause) {
        setCommandNotice(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [applyPatchResult],
  );

  const revertAllPatches = useCallback(async () => {
    try {
      const payload = await service.revertAllPatches();
      setPatches(payload.patches ?? []);
      setEngineSync(payload.engineSync ?? "live");
      setReloadTick((tick) => tick + 1);
    } catch (cause) {
      setCommandNotice(cause instanceof Error ? cause.message : String(cause));
    }
  }, []);

  /** Écrit un patch d'assembleur (Shift+A) puis rafraîchit la vue. */
  const patchAsm = useCallback(
    async (address: string, asm: string) => {
      const payload = await service.createPatch({ kind: "asm", address, asm });
      applyPatchResult(payload as { patches: Patch[]; engineSync: "live" | "stale"; effects?: { reload?: boolean } });
    },
    [applyPatchResult],
  );

  /**
   * La fonction affichée peut disparaître sous nos pieds (`undo`, `delfunc`,
   * `U`, Ctrl+Z) : on vérifie auprès de l'index et on retombe sur le listing
   * linéaire à son adresse plutôt que de garder une vue morte.
   */
  const ensureSelectedStillExists = useCallback(async () => {
    if (!selectedId) return;
    const address = /0x[0-9a-f]+/i.exec(selectedId)?.[0]?.toLowerCase() ?? null;
    if (!address) return;
    const payload = await index.functions().catch(() => null);
    // index pas encore prêt : on ne conclut rien
    if (!payload || !payload.ready) return;
    if (payload.value.some((entry) => entry.id === selectedId)) return;
    openListing(address);
  }, [index, openListing, selectedId]);

  /**
   * Une seule porte pour les touches P/U/C/D/A et la barre de commandes :
   * `POST /api/uv/command` ; le service décrit les effets, l'UI les applique.
   */
  const runLine = useCallback(
    async (line: string, mode: "uv" | "rizin" | "rz" = "uv", fromBar = false) => {
      /** Depuis le dock, la barre affiche elle-même l'état et la sortie (popup). */
      const notice = (text: string | null, error = true) => {
        if (!fromBar) setCommandNotice(text, error);
      };
      // en session, un `g` demandé par l'utilisateur garde l'onglet actif
      // (Disassembly reste Disassembly) ; hors session on garde la règle du goto
      const userGoto = emuActiveRef.current && /^g\s/i.test(line) && keepViewRef.current === 0;
      if (userGoto) keepViewRef.current += 1;
      if (commandBusy.current) throw new Error("A command is already running.");
      commandBusy.current = true;
      setCommandRunning(true);
      notice(null);
      try {
        // en session, `g <adresse>` suit le même chemin que le champ « Jump to
        // address » : `resolve` puis ouverture de la fonction, ce qui garde la
        // vue et sélectionne l'instruction demandée (le `goto` du moteur peut ne
        // pas connaître la fonction et renvoyer un Listing)
        if (userGoto) {
          const address = line.trim().split(/\s+/)[1] ?? "";
          const resolved = await disasm.resolve(address).catch(() => null);
          const neutral = {
            ok: true,
            command: "goto",
            output: "",
            effects: { reload: false, functionsChanged: false, navigate: null },
          } as unknown as Awaited<ReturnType<typeof service.runCommand>>;
          if (resolved?.function) {
            // une ligne de la fonction résolue : on garde l'onglet actif et la
            // ligne demandée devient la sélection (Ghidra, rev.ng)
            openFunctionAt(resolved.function, resolved.address ?? address);
            notice("OK", false);
            return neutral;
          }
          // pas de fonction (rizin sur un binaire strippé : `resolve` rend une
          // donnée) : repli sur le Listing à l'adresse demandée, comme avant la
          // conservation d'onglet — c'est lui qui sait afficher une adresse
          // quelconque et la sélectionner
          openListing(resolved?.address ?? address);
        }
        const result = await service.runCommand(line, mode);
        // `effects.edit` : Undo/Redo à jour sans second appel
        if (result.effects.edit) setEdits(normalizeEditState(result.effects.edit));
        // `goto` rend l'identifiant interne de la vue (`/function/0x…:Code_x86_64`)
        // dans `output` : c'est de la navigation (déjà appliquée), pas un message.
        // résultat court pour le pied ; la sortie elle-même est affichée par le popup de la barre
        notice("OK", false);
        const navigate = result.effects.navigate;
        // `navigateAddress` (goto) : on ouvre la fonction **et** l'instruction,
        // même si `navigate` porte aussi une adresse de repli
        if (navigate && !navigate.startsWith("/address/") && result.effects.navigateAddress) {
          openFunctionAt(navigate, result.effects.navigateAddress);
        } else if (navigate && navigate.startsWith("/address/")) {
          // `goto` sur une adresse hors fonction : Listing, avec le focus
          openListing(navigate.slice("/address/".length), { focus: true });
        } else if (navigate) {
          // `navigateAddress` (goto) : même règle que le champ `G` — on ouvre le
          // désassemblage et on sélectionne l'instruction. Absent : comportement
          // historique (le C de la fonction), compatible service plus ancien.
          const instruction = result.effects.navigateAddress ?? null;
          if (instruction) {
            openFunctionAt(navigate, instruction);
          } else {
            onSelect(navigate);
            setTab("c");
          }
        }
        if (result.effects.functionsChanged) {
          onFunctionsChanged?.();
          // `undo`, `delfunc` ou `u` peuvent supprimer la fonction affichée
          void ensureSelectedStillExists();
        }
        if (result.effects.reload) {
          cache.current.clear();
          setReloadTick((tick) => tick + 1);
        }
        return result;
      } catch (cause) {
        // 400/403/422 : le message du service suffit, la vue reste utilisable
        notice(cause instanceof Error ? cause.message : String(cause));
        throw cause;
      } finally {
        commandBusy.current = false;
        setCommandRunning(false);
        // un `g` utilisateur ne doit pas laisser le suivi désactivé
        if (userGoto) keepViewRef.current = Math.max(0, keepViewRef.current - 1);
      }
    },
    [ensureSelectedStillExists, onFunctionsChanged, onSelect, openListing],
  );

  const stepHistory = useCallback(
    async (direction: "undo" | "redo") => {
      if (editBusy) return;
      setEditBusy(true);
      setHistoryNotice(null);
      try {
        afterEdit(direction === "undo" ? await service.undoEdit() : await service.redoEdit());
        // l'annulation peut supprimer la fonction affichée
        void ensureSelectedStillExists();
      } catch (cause) {
        setHistoryNotice(cause instanceof Error ? cause.message : String(cause));
      } finally {
        setEditBusy(false);
      }
    },
    [afterEdit, editBusy],
  );

  // Ctrl/Cmd+Z et Ctrl/Cmd+Shift+Z, ignorés dans un champ de saisie.
  useEffect(() => {
    if (!edits) return;
    const onKey = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
      if (focusIsEditable()) return;
      const key = event.key.toLowerCase();
      if (key !== "z") return;
      event.preventDefault();
      void stepHistory(event.shiftKey ? "redo" : "undo");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [edits, stepHistory]);

  // Restaure le défilement une fois le nouveau contenu monté ; changé de
  // fonction ou d'onglet, on repart du haut.
  useLayoutEffect(() => {
    if (!content || !panel.current) return;
    const doc = `${current?.id ?? ""}:${content.tab}`;
    if (shownDoc.current !== doc) {
      shownDoc.current = doc;
      pendingScroll.current = null;
      panel.current.scrollTop = 0;
      panel.current.scrollLeft = 0;
      return;
    }
    restoreScroll(panel.current, pendingScroll.current);
    pendingScroll.current = null;
  }, [content, current?.id]);

  /** Copie une valeur (chaîne de l'onglet Strings, ou texte du panneau). */
  const copyToClipboard = useCallback(async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopyState("done");
    } catch {
      setCopyState("error");
    }
    window.setTimeout(() => setCopyState("idle"), 1500);
  }, []);

  const copy = useCallback(async () => {
    const text = panel.current?.textContent ?? "";
    try {
      await navigator.clipboard.writeText(text);
      setCopyState("done");
    } catch {
      setCopyState("error");
    }
    window.setTimeout(() => setCopyState("idle"), 1500);
  }, []);

  const retry = useCallback(
    (key: string) => {
      cache.current.delete(key);
      setFailure(null);
      setReloadTick((tick) => tick + 1);
    },
    [],
  );

  useEffect(() => {
    if (tab === "hex") {
      // l'onglet Hex lit le binaire, pas un artefact du moteur
      setContent(null);
      setFailure(null);
      setBusy(false);
      return;
    }

    if (tab === "listing") {
      // le listing linéaire vient de `/disasm/linear`, pas d'un artefact PTML
      setContent(null);
      setFailure(null);
      setBusy(false);
      return;
    }

    if (!current || !cacheKey) {
      setContent(null);
      setFailure(null);
      return;
    }

    const cached = cache.current.get(cacheKey);
    if (cached !== undefined) {
      setContent({ tab, value: cached });
      setFailure(null);
      setBusy(false);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    setBusy(true);
    // rechargement du **même** document (édition) : on garde l'ancien contenu
    // affiché, sinon la vue se vide et le défilement saute
    const sameDocument = shownDoc.current === `${current.id}:${tab}`;
    if (!sameDocument) setContent(null);

    (async () => {
      try {
        const value = (await source.getPtml(current.id, tab, controller.signal)).html;
        if (cancelled) return;
        cache.current.set(cacheKey, value);
        documents.current.set(docKey(current.id, tab), value);
        setFailure(null);
        setContent({ tab, value });
      } catch (cause) {
        if (cancelled || controller.signal.aborted) return;
        if (isEngineFailure(cause)) {
          if (!autoRetried.current.has(cacheKey)) {
            autoRetried.current.add(cacheKey);
            setFailure({ message: "The engine stopped unexpectedly. Retrying…", engine: true, retriable: false });
            retryTimer.current = window.setTimeout(() => retry(cacheKey), autoRetryDelayMs);
          } else {
            setFailure({ message: "Engine unavailable", engine: true, retriable: true });
          }
        } else {
          setFailure({
            message: cause instanceof Error ? cause.message : String(cause),
            engine: false,
            retriable: true,
          });
        }
      } finally {
        if (!cancelled) setBusy(false);
      }
    })();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [cacheKey, current, tab, source, retry, reloadTick, autoRetryDelayMs]);

  useEffect(() => {
    if (!split || !current) return;
    let cancelled = false;
    const controller = new AbortController();
    const key = currentDocKey;
    const functionId = current.id;

    // nouvelle fonction : rien de l'ancienne ne doit rester affiché
    setSplitDocs({ key });

    (async () => {
      for (const kind of ["c", "disassembly"] as const) {
        const cached = documents.current.get(docKey(functionId, kind));
        if (cached !== undefined) {
          setSplitDocs((previous) =>
            previous.key === key && previous[kind] === cached ? previous : { ...previous, key, [kind]: cached },
          );
          continue;
        }
        try {
          const value = (await source.getPtml(functionId, kind, controller.signal)).html;
          // réponse périmée (autre fonction) : on l'ignore, elle ne sera pas publiée
          if (cancelled || controller.signal.aborted) return;
          documents.current.set(docKey(functionId, kind), value);
          setSplitDocs((previous) => (previous.key === key ? { ...previous, key, [kind]: value } : previous));
        } catch {
          return;
        }
      }
    })();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [current, currentDocKey, docKey, source, split]);

  /**
   * Correspondance C ↔ instructions de la fonction courante.
   *
   * Tab a besoin des deux artefacts ; s'ils ne sont pas déjà en mémoire (split
   * jamais ouvert, onglet jamais visité), on les charge ici, un à la fois, avant
   * de basculer. La correspondance est mémorisée pour la fonction et l'epoch.
   */
  const ensureSyncMap = useCallback(async (): Promise<SyncMap | null> => {
    if (!current) return null;
    const key = `${projectId}:${epoch}:${current.id}`;
    if (syncCache.current?.key === key) return syncCache.current.map;
    const functionId = current.id;
    const token = (syncToken.current += 1);
    for (const kind of ["c", "disassembly"] as const) {
      const cacheKey = docKey(functionId, kind);
      if (documents.current.has(cacheKey)) continue;
      try {
        const value = (await source.getPtml(functionId, kind)).html;
        if (token !== syncToken.current) return null; // réponse périmée
        documents.current.set(cacheKey, value);
      } catch {
        return null;
      }
    }
    if (token !== syncToken.current) return null;
    const c = documents.current.get(docKey(functionId, "c"));
    const asm = documents.current.get(docKey(functionId, "disassembly"));
    if (!c || !asm) return null;
    const map = buildSyncMap(sanitizePtml(c).html, sanitizePtml(asm).html);
    syncCache.current = { key, map };
    return map;
  }, [current, docKey, epoch, projectId, source]);

  /** Correspondance C ↔ instructions, calculée dès que les deux documents sont là. */
  // split rev.ng : le volet C suit l'instruction sélectionnée, mais c'est
  // PtmlView qui le fait (Range + API Custom Highlight), sur son propre
  // conteneur : rien à orchestrer ici, et aucun marqueur DOM à chercher.


  const syncMap = useMemo(() => {
    if (splitDocs.key !== currentDocKey || !splitDocs.c || !splitDocs.disassembly) return null;
    return buildSyncMap(sanitizePtml(splitDocs.c).html, sanitizePtml(splitDocs.disassembly).html);
  }, [currentDocKey, splitDocs]);

  // …et le désassemblage suit la ligne C sélectionnée (sens inverse).
  useEffect(() => {
    if (!split || cLine === null) return;
    const address = syncMap?.addressesByLine.get(cLine)?.[0];
    if (!address) return;
    const scrollerElement = document.querySelector('.split-view [aria-label="Disassembly"]');
    const row = document.querySelector(`[data-row="${address}"]`) as HTMLElement | null;
    if (!scrollerElement || !row) return;
    followIntoView(scrollerElement as HTMLElement, row);
  }, [cLine, split, syncMap]);

  // Split : Ctrl/Cmd+Shift+S (le navigateur garde Ctrl+Maj+S pour « enregistrer
  // la page » ; on prévient la boîte de dialogue quand l'événement est annulable).
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (focusIsEditable()) return;
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === "s") {
        event.preventDefault();
        setSplit((current) => {
          const next = !current;
          try {
            window.localStorage.setItem(SPLIT_KEY, next ? "1" : "0");
          } catch {
            // stockage indisponible
          }
          return next;
        });
        return;
      }
      // Tab hors split : bascule entre C et Disassembly à la même position.
      //
      // Limite assumée : la correspondance vient du PTML des deux vues, donc il
      // faut que les deux artefacts soient en mémoire. Ils sont chargés ici à la
      // demande (un à la fois, via la file du moteur) si besoin ; Tab peut donc
      // attendre le chargement. Sans sélection (aucune instruction pointée,
      // aucune ligne C cliquée), Tab ne bascule pas et affiche un message.
      if (event.key === "Tab" && !split && !event.ctrlKey && !event.metaKey && !event.altKey) {
        if (focusIsEditable()) return;
        // en Rizin, c'est `RizinWorkspace` qui gère Tab : un seul gestionnaire,
        // sinon deux bascules se disputent la même touche.
        // rizin et ghidra ont leur propre gestion de Tab (RizinWorkspace)
        if (engine !== "revng") return;
        event.preventDefault();
        void (async () => {
          const map = syncMap ?? (await ensureSyncMap());
          if (!map) {
            setSyncNotice("Sync unavailable: the other view is still loading.");
            return;
          }
          if (tab === "disassembly") {
            if (!asmSelected) {
              setSyncNotice("Select an instruction first.");
              return;
            }
            // une instruction sans expression C prend la ligne de la précédente
            const { line, exact } = nearestCLine(map, asmSelected);
            if (line === null) {
              setSyncNotice("No C line for this instruction");
              return;
            }
            setSyncNotice(exact ? null : "No C line for this instruction: showing the closest previous one");
            setFocusLine(line);
            setTab("c");
            return;
          }
          if (cLine === null) {
            setSyncNotice("Click a C line first.");
            return;
          }
          const address = map.addressesByLine.get(cLine)?.[0];
          if (!address) {
            setSyncNotice("No instruction for this line");
            return;
          }
          setSyncNotice(null);
          setFocusLine(null);
          setDisasmTarget(address);
          setTab("disassembly");
        })();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [asmSelected, cLine, ensureSyncMap, split, splitPref, syncMap, tab]);

  const emuRef = useRef<ReturnType<typeof useEmu> | null>(null);
  const emu = useEmu(projectId);
  // Un patch change `patches.json`, pas la session en cours : on relit l'état
  // pour que `patchesStale` s'affiche aussitôt (bannière sous la barre de debug).
  const refreshEmu = emu.refreshState;
  useEffect(() => {
    if (emu.active) void refreshEmu();
  }, [patches, emu.active, refreshEmu]);

  /** Session active, lisible depuis `runLine` (créé une fois). */
  const emuActiveRef = useRef(false);
  emuActiveRef.current = emu.active;
  /** Onglet courant, lisible depuis les callbacks sans re-création. */
  const tabRef = useRef(tab);
  tabRef.current = tab;
  /** Suivi de `pc` en cours : la navigation ne doit pas changer d'onglet. */
  const keepViewRef = useRef(0);
  const emuFormat = /\.(exe|dll)$/i.test(projectName ?? "") ? "pe" : "elf";
  emuRef.current = emu;
  const [emuCursor, setEmuCursor] = useState<string | null>(null);
  const emuCursorRef = useRef<string | null>(null);
  emuCursorRef.current = emuCursor;
  const [emuTab, setEmuTab] = useState<DebugTab>("registers");
  const [emuMemory, setEmuMemory] = useState("0x0");
  const [emuNotice, setEmuNotice] = useState<string | null>(null);


  /**
   * À chaque arrêt, la vue va sur `pc` :
   * - Listing ouvert : il navigue jusqu'à `pc` (comme `g`) ;
   * - onglet C : on bascule sur l'ASM (ou le volet ASM du split) pour montrer le
   *   marqueur, le C suivant par la synchronisation existante ;
   * - `pc` hors de toute fonction connue : le Listing prend le relais
   *   (`onEmuPcMissing`, émis par les vues).
   */
  const lastStopHandled = useRef<number | null>(null);
  useEffect(() => {
    const current = emu.state;
    const pc = current?.pc;
    if (!pc || current?.status !== "paused") return;
    // une fois par **arrêt** (et non par pc) : un pas sur une boucle d'une
    // instruction ramène la vue sur pc ; un simple rafraîchissement d'état,
    // lui, ne bouge rien (l'utilisateur peut défiler librement).
    if (lastStopHandled.current === emu.stopId) return;
    lastStopHandled.current = emu.stopId;
    setEmuCursor(pc);
    // Toujours par `g <pc>`, y compris quand le Listing est déjà ouvert : c'est
    // la commande qui met l'URL (`/address/…` ou `/fn/…/at/…`) à jour et qui
    // recharge le listing ; un `openListing` direct laissait l'URL et les lignes
    // sur l'adresse précédente.
    //
    // `g` sur l'**entrée** d'une fonction ouvre le C (règle du `goto`). En mode
    // Debug on ne veut pas : l'onglet actif est conservé, sinon la vue quitte le
    // désassemblage à chaque appel et le marqueur disparaît — « pas de refresh à
    // chaque instruction ».
    followingRef.current = true;
    keepViewRef.current += 1;
    void runLine(`g ${pc}`)
      .then(() => {
        // la navigation a pu se régler après la réponse : on réaffirme l'onglet
        if (tabRef.current !== "c") setTab(tabRef.current);
      })
      .catch(() => undefined)
      .then(() => {
        followedNavVersion.current = navVersion.current;
      })
      .finally(() => {
        keepViewRef.current = Math.max(0, keepViewRef.current - 1);
        followingRef.current = false;
      });
  }, [emu.state, emu.stopId, openListing, runLine, tab]);

  /** `pc` introuvable dans les vues ASM : aucune fonction connue ne le porte. */
  /**
   * `pc` absent de la vue affichée. Deux cas très différents :
   *  - le **suivi** vient de changer de pc et la vue n'a pas encore la fonction
   *    → le Listing prend le relais (comportement voulu) ;
   *  - l'utilisateur a **navigué** (`g`, clic, barre latérale) et regarde une
   *    autre fonction → il ne faut rien faire, sinon la vue est ramenée de force
   *    sur pc et F2 pose le point d'arrêt au mauvais endroit.
   * On distingue les deux par un compteur de navigations utilisateur.
   */
  const navVersion = useRef(0);
  const followedNavVersion = useRef(-1);
  /** Le suivi de pc est en train de naviguer (ne pas compter comme utilisateur). */
  const followingRef = useRef(false);
  const handleEmuPcMissing = useCallback(
    (pc: string) => {
      // navigation utilisateur depuis le dernier suivi : on n'écrase pas sa vue
      if (navVersion.current !== followedNavVersion.current) return;
      if (pc === emuMemory) return;
      setEmuMemory(pc);
      openListing(pc);
    },
    [emuMemory, openListing],
  );

  /**
   * Plage du code : une valeur de registre qui tombe dedans ouvre `g`, sinon la
   * vue Mémoire. Calculée (jamais posée en état) pour ne pas boucler quand le
   * parent rend une nouvelle liste de fonctions.
   */
  const emuCodeRange = useMemo(() => {
    if (functions.length === 0) return null;
    const addresses = functions.map((entry) => {
      try {
        return BigInt(entry.address);
      } catch {
        return 0n;
      }
    });
    const low = addresses.reduce((a, b) => (b < a ? b : a));
    const high = addresses.reduce((a, b) => (b > a ? b : a));
    return { low, high: high + 0x4000n };
  }, [functions]);

  const followEmuAddress = useCallback(
    (value: string) => {
      let address: bigint;
      try {
        address = BigInt(value);
      } catch {
        return;
      }
      if (emuCodeRange && address >= emuCodeRange.low && address <= emuCodeRange.high) {
        const target = `0x${address.toString(16)}`;
        const owner = functions.find((entry) => entry.address.toLowerCase() === target);
        if (owner) openFunctionAt(owner.id, target);
        else openListing(target);
        return;
      }
      // mémoire : la vue Mémoire s'y place
      setEmuMemory(`0x${address.toString(16)}`);
      setEmuTab("memory");
      emu.setDrawerOpen(true);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [emuCodeRange, functions, openFunctionAt, openListing],
  );

  /**
   * Touches du mode Debug. Aucune n'était prise : les raccourcis existants sont
   * Ctrl+P (palette), Ctrl+Shift+F (recherche), Ctrl+B, Entrée/Échap/Alt+←
   * dans les vues, N/Y/`;` pour l'édition et Shift+E pour les explications.
   */
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const session = emuRef.current;
      if (!session) return;
      const alias: Record<string, string> = {
        f9: "F9",
        f7: "F7",
        f8: "F8",
        f4: "F4",
        f2: "F2",
        f5: "F5",
        f3: "F3",
      };
      const key = alias[event.key.toLowerCase()] ?? event.key;
      if (!["F9", "F7", "F8", "F4", "F2", "F5"].includes(key)) return;
      // les champs de saisie gardent leurs touches
      if (focusIsEditable()) return;

      // les répétitions de touche (F7/F8 maintenues) doivent produire un pas
      // chacune : on ne filtre pas `event.repeat`, la file de useEmu sérialise
      // les commandes et aucune n'est perdue
      // F2 pose un point d'arrêt **même sans session** : on les pose avant de
      // démarrer, ils sont mémorisés par projet puis reposés au démarrage.
      if (key === "F2") {
        event.preventDefault();
        // la ligne **sélectionnée** (`at`) passe avant tout : c'est elle que `g`
        // et un clic mettent à jour. Le curseur d'émulation est souvent resté sur
        // `pc` (la vue le pose à l'arrêt) et posait donc le point d'arrêt sur pc
        // au lieu de la cible, puis `pc` en dernier repli.
        const target = at ?? emuCursorRef.current ?? session.state?.pc;
        if (target) void session.toggleBreakpoint(target);
        return;
      }
      const finished = session.state?.status === "exited" || session.state?.status === "faulted";

      // F9 : démarre (boîte) ou continue ; sur une session terminée, on relance
      if (key === "F9" && !event.shiftKey) {
        event.preventDefault();
        if (!session.active || finished) session.openStart();
        else void session.cont();
        return;
      }

      // tout le reste demande une session en cours
      if (!session.active) return;
      if (key === "F5" && event.shiftKey && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        void session.restart();
        return;
      }
      if (key === "F5" && event.shiftKey) {
        event.preventDefault();
        void session.stop();
        return;
      }
      if (key === "F7") {
        event.preventDefault();
        if (event.shiftKey) void session.stepBack();
        else void session.step();
        return;
      }
      if (key === "F8") {
        event.preventDefault();
        if (event.shiftKey) void session.stepOut();
        else void session.stepOver();
        return;
      }
      if (key === "F4") {
        event.preventDefault();
        const target = emuCursorRef.current;
        if (target) void session.runTo(target);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  /** Copy du code : en-tête de l'îlot de code (maquette v3). */
  const codeTools = (
    <span data-code-tools="" className="flex shrink-0 items-center gap-1">
      <button
        type="button"
        onClick={() => void copy()}
        disabled={!current || content === null}
        aria-label="Copy"
        className="inline-flex h-[22px] items-center rounded-md border border-border px-[9px] text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac transition hover:text-soft-quartz disabled:opacity-40"
      >
        {copyState === "done" ? "Copied" : copyState === "error" ? "Copy failed" : "Copy"}
      </button>
    </span>
  );

  return (
    <div className="relative z-10 flex h-full min-h-0 flex-col gap-[11px] p-3 text-[calc(12px*var(--uv-ui-scale))] leading-[18px] text-t1">
      <header
        data-epoch={status?.epoch ?? ""}
        data-topbar=""
        className="grid shrink-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-[11px] min-[1000px]:h-9 min-[1000px]:grid-cols-[minmax(0,1fr)_minmax(120px,24vw)_minmax(0,1fr)]"
      >
        {/* Bloc 1 : tuile « U », bascule du navigateur, précédent / suivant, fil d'Ariane */}
        <div data-topbar-block="identity" className="uv-cluster order-1 min-[1000px]:order-none min-w-0 justify-self-start max-w-full overflow-hidden">
          <button
            type="button"
            onClick={onHome}
            aria-label="Projects"
            title="Projects"
            className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-border bg-elevated text-[calc(12px*var(--uv-ui-scale))] font-bold text-iris-soft transition hover:border-iris-bright"
          >
            U
          </button>
          <button
            type="button"
            aria-label="Toggle sidebar"
            aria-pressed={layout.sidebarOpen}
            title="Toggle sidebar (Ctrl+B)"
            onClick={() => setLayoutPrefs({ sidebarOpen: !layout.sidebarOpen })}
            className={[
              CLUSTER_BUTTON,
              layout.sidebarOpen ? "bg-elevated text-iris-soft" : "",
            ].join(" ")}
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
              <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11" strokeLinecap="round" />
            </svg>
          </button>
          <button
            type="button"
            onClick={() => window.history.back()}
            title="Back (Alt+←)"
            aria-label="Back"
            className={CLUSTER_BUTTON}
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
              <path d="M12.5 8h-9M7 4.5 3.5 8 7 11.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
          <button
            type="button"
            onClick={() => window.history.forward()}
            title="Forward (Alt+→)"
            aria-label="Forward"
            className={CLUSTER_BUTTON}
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
              <path d="M3.5 8h9M9 4.5 12.5 8 9 11.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
          {projectName ? (
            <span
              className="min-w-0 max-w-[160px] shrink truncate font-mono text-[calc(12px*var(--uv-ui-scale))] text-t2"
              title={projectName}
            >
              {projectName}
            </span>
          ) : null}
          <span className="min-w-0 truncate text-[calc(12px*var(--uv-ui-scale))] font-semibold text-t1" data-current-function="">
            <span aria-hidden="true" className="pr-[6px] font-normal text-t3">/</span>
            {current?.name ?? "no function"}
          </span>
          {current ? (
            <span className="max-[1399px]:hidden shrink-0 rounded-sm bg-elevated px-[6px] font-mono text-[calc(11px*var(--uv-ui-scale))] text-iris-soft">{current.address}</span>
          ) : null}
          {/* texte discret ; la pastille ne sert qu'aux états anormaux (arrêt, démarrage, démo) */}
          <span data-engine-label="" className="shrink-0 max-[1599px]:hidden text-[calc(11px*var(--uv-ui-scale))] text-t3">
            {ENGINE_LABEL[engine]}
          </span>
          {analysis === "full" ? (
            <span
              title="Full analysis: Decompiler Parameter ID, Aggressive Instruction Finder, Condense Filler Bytes"
              className="shrink-0 text-[calc(11px*var(--uv-ui-scale))] text-iris-soft"
            >
              full
            </span>
          ) : null}
          {engineBadge ? (
            <span
              role="status"
              className={[
                "shrink-0 rounded-full border px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))]",
                engineBadge.tone === "error" ? "border-danger-line/50 text-danger" : "border-horizon-glow/60 text-iris-soft",
              ].join(" ")}
              title={status?.detail ?? ""}
            >
              {engineBadge.text}
            </span>
          ) : null}
        </div>

        {/* Bloc 2 : lanceur Ctrl P (ouvre la palette existante) */}
        <button
          type="button"
          data-topbar-block="launcher"
          aria-label="Command palette"
          title="Command palette (Ctrl+P)"
          onClick={() => setPaletteOpen(true)}
          className="uv-cluster order-3 w-full min-w-0 justify-between min-[1000px]:max-w-[350px] min-[1000px]:justify-self-center text-t2 hover:border-iris-bright hover:text-t1 min-[1000px]:order-none"
        >
          <span className="flex min-w-0 items-center gap-2">
            <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true" className="shrink-0">
              <circle cx="7" cy="7" r="4.5" />
              <path d="M10.5 10.5L14 14" strokeLinecap="round" />
            </svg>
            <span className="truncate text-[calc(12px*var(--uv-ui-scale))]">Search symbols, xrefs, or :cmd…</span>
          </span>
          <kbd className="shrink-0 rounded-sm border border-border bg-elevated px-[5px] py-px font-mono text-[calc(10px*var(--uv-ui-scale))] text-t2">
            Ctrl P
          </kbd>
        </button>

        <div className="contents min-[1000px]:flex min-[1000px]:min-w-0 min-[1000px]:items-center min-[1000px]:justify-end min-[1000px]:gap-[6px]">
          {/* Bloc 3 : sélecteur de vue autonome */}
          <div data-topbar-block="views" className="uv-cluster order-4 justify-self-end min-[1000px]:order-none">
            <Segmented
              bare
              label="View"
              segments={[
                {
                  id: "c",
                  label: "C",
                  pressed: tab === "c" && !split,
                  onClick: () => {
                    applySplit(false);
                    setTab("c");
                  },
                },
                {
                  id: "disassembly",
                  label: "ASM",
                  title: "Disassembly",
                  pressed: tab === "disassembly" && !split,
                  onClick: () => {
                    applySplit(false);
                    setTab("disassembly");
                  },
                },
                {
                  id: "split",
                  label: "Split",
                  title: "Split view (Ctrl+Shift+S)",
                  pressed: split && (tab === "c" || tab === "disassembly"),
                  onClick: () => {
                    if (split && (tab === "c" || tab === "disassembly")) {
                      applySplit(false);
                      return;
                    }
                    applySplit(true);
                    if (tab !== "c" && tab !== "disassembly") setTab("c");
                  },
                },
                {
                  id: "hex",
                  label: "Hex",
                  pressed: tab === "hex",
                  onClick: () => setTab("hex"),
                },
                ...(listingAddress
                  ? [
                      {
                        id: "listing",
                        label: "Listing",
                        title: `Linear listing at ${listingAddress}`,
                        pressed: tab === "listing",
                        onClick: () => setTab("listing"),
                      },
                    ]
                  : []),
                {
                  id: "debug",
                  label: "Debug",
                  ariaLabel: "Debug",
                  // une session n'allume pas le segment : la vue courante reste la seule
                  // allumée, la session se lit au point vert
                  live: emu.active,
                  title: emu.active ? "Debug session running (F9)" : "Debug (F9)",
                  onClick: () => {
                    // après `exited` / `faulted`, Debug relance : la boîte se rouvre
                    const finished = emu.state?.status === "exited" || emu.state?.status === "faulted";
                    if (!emu.active || finished) emu.openStart();
                    else emu.setDrawerOpen(!emu.drawerOpen);
                  },
                },
              ]}
            />
          </div>

          {/* Bloc 4 : annuler / rétablir, fond animé, réglages (thème et compteur y vivent) */}
          <div data-topbar-block="actions" className="uv-cluster order-2 min-w-0 justify-self-end max-w-full max-[1099px]:gap-[2px] max-[1099px]:px-[5px] min-[1000px]:order-none">
          <span className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
            {editBusy ? "Saving…" : busy ? "Loading…" : ""}
          </span>
          {syncNotice ? (
            <span role="status" className="min-w-0 max-w-[200px] truncate pr-1 text-[calc(11px*var(--uv-ui-scale))] text-lilac-beam" title={syncNotice}>
              {syncNotice}
            </span>
          ) : null}
          {historyNotice ? (
            <span role="alert" className="pr-1 text-[calc(11px*var(--uv-ui-scale))] text-danger" title={historyNotice}>
              {historyNotice}
            </span>
          ) : null}
            <button
              type="button"
              onClick={() => void stepHistory("undo")}
              disabled={!edits?.canUndo || editBusy}
              aria-label="Undo"
              title={
                edits?.canUndo && undoLabel(edits)
                  ? `Undo: ${undoLabel(edits)}`
                  : "Nothing to undo"
              }
              className={CLUSTER_BUTTON}
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
                <path d="M4 6h6.5a3.5 3.5 0 1 1 0 7H8M4 6l2.5-2.5M4 6l2.5 2.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
            <button
              type="button"
              onClick={() => void stepHistory("redo")}
              disabled={!edits?.canRedo || editBusy}
              aria-label="Redo"
              title={
                edits?.canRedo && redoLabel(edits)
                  ? `Redo: ${redoLabel(edits)}`
                  : "Nothing to redo"
              }
              className={CLUSTER_BUTTON}
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
                <path d="M12 6H5.5a3.5 3.5 0 1 0 0 7H8M12 6 9.5 3.5M12 6 9.5 8.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
            <BackdropToggle />
            <SettingsPopover functionCount={functions.length} />
          </div>
        </div>
      </header>
      {emu.active ? (
        <DebugBar
          state={emu.state}
          canStepBack={(emu.state?.historyDepth ?? 0) > 0}
          onContinue={emu.cont}
          onPause={emu.pause}
          onStep={emu.step}
          onStepOver={emu.stepOver}
          onStepOut={emu.stepOut}
          onStepBack={emu.stepBack}
          onStop={emu.stop}
          onOpenDrawer={() => emu.setDrawerOpen(!emu.drawerOpen)}
          drawerOpen={emu.drawerOpen}
          coverageOn={emu.coverageOn}
          snapshots={emu.snapshots}
          snapshotsDisabled={emuFormat === "pe"}
          onToggleCoverage={emu.toggleCoverage}
          onSnapshot={(name) => void emu.takeSnapshot(name)}
          onRestore={(name) => void emu.restoreSnapshot(name)}
          error={emu.error}
          errorCode={emu.errorCode}
          onDismissError={emu.clearError}
          onRestart={() => void emu.restart()}
          queued={emu.queued}
          onRunTo={() => {
            const target = emuCursorRef.current;
            if (target) void emu.runTo(target);
          }}
        />
      ) : null}

      {emu.active && emu.state?.patchesStale ? (
        <div role="status" data-emu-stale="" className="flex shrink-0 items-center gap-3 border-b border-warning-line/40 bg-warning-tint/10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-warning-soft">
          <span>Patches changed since this debug session started: it still runs the previous code.</span>
          <button
            type="button"
            onClick={() => void emu.restart()}
            className="ml-auto rounded-full border border-warning-line/60 px-3 py-[2px] text-[calc(11px*var(--uv-ui-scale))] text-warning-strong"
          >
            Restart session
          </button>
        </div>
      ) : null}

      <div className="flex min-h-0 flex-1 gap-[11px]">
        {layout.sidebarOpen ? (
          <>
            <div
              data-sidebar
              style={{ width: SIDEBAR_WIDTH }}
              // aucune largeur concurrente et aucun `overflow-hidden` : le
              // rognage à 280 px coupait 40 px de la barre (onglets, tableau)
              className="uv-island min-h-0 shrink-0"
            >
        <SidePanel
          engine={engine}
          demo={demo}
          functions={functions}
          selectedId={selectedId}
          onSelect={(id) => {
            setFocusLine(null);
            onSelect(id);
          }}
          index={index}
          epochToken={`${projectId}:${status?.epoch ?? 0}:${reloadTick}`}
          nav={nav}
          onOpenName={(entry) => {
            if (entry.target.startsWith("/function/") || entry.target.startsWith("/dynamic-function/")) {
              onSelect(entry.target);
              setTab("c");
              return;
            }
          }}
          onOpenSegment={(entry) => {
            if (entry.fileOffset === undefined) return;
            setHexTarget(entry.fileOffset);
            setTab("hex");
          }}
          onOpenRef={(ref) => {
            if (!functions.some((entry) => entry.id === ref.function)) return;
            // la vue garde son mode (C, ASM, Split) : pas de bascule en Split ;
            // l'instruction qui utilise la string est mise en valeur
            setRefMark({ id: ref.function, address: ref.address.toLowerCase() });
            openFunctionAt(ref.function, ref.address, null, true);
          }}
          onCopyString={(value) => void copyToClipboard(value)}
          onShowInHex={(offset) => {
            setHexTarget(offset);
            setTab("hex");
          }}
          onEdit={demo ? undefined : applyEdit}
          onSegmentRenamed={() => setReloadTick((tick) => tick + 1)}
          patches={patches}
          onRevertPatch={(id) => void revertPatch(id)}
          onRevertAllPatches={() => void revertAllPatches()}
          onOpenPatch={(address) => openListing(address)}
          exportBinaryHref={service.patchExportUrl()}
          exportDifHref={service.patchExportUrl("dif")}
          onForkPatched={
            engine === "revng"
              ? forkPatched
              : undefined
          }
          loadingFunctions={loading}
          errorFunctions={error}
        />
            </div>
          </>
        ) : null}

        <section className="flex min-h-0 min-w-0 flex-1 flex-col gap-[11px]">
          {/* min-h-0 : autorise le rétrécissement ; c'est PtmlView qui porte le
              défilement, ce conteneur ne fait que clipper. La garde de rendu
              évite qu'une vue en erreur laisse un écran noir. */}
          <ErrorBoundary onRetry={() => setReloadTick((tick) => tick + 1)}>
          <div className="flex min-h-0 flex-1 flex-col">
            {/* rizin **et** ghidra passent par `RizinWorkspace` (routes `rz/*`) :
                `PtmlView` et `emit-c` sont réservés au moteur rev.ng. */}
            {tab === "listing" && listingAddress ? (
              <WorkIsland title="Listing" meta={listingAddress} aside={codeTools}>
              <LinearListing
                emuPc={emu.active && emu.state?.status === "paused" ? (emu.state.pc ?? null) : null}
                emuStop={emu.active && emu.state?.status === "paused" ? emu.stopId : null}
                emuFlags={
                  emu.active && emu.state?.status === "paused"
                    ? { flags: emu.state.flags ?? {}, regs: emu.state.regs ?? {} }
                    : null
                }
                emuBreakpoints={emu.breakpointAddresses}
                emuCoverage={emu.coverageOn ? emu.coverage : []}
                onEmuBreakpointMenu={(address: string) => emu.setBpMenu(address)}
                onEmuCursor={setEmuCursor}
                address={listingAddress}
                onOpenFunction={(id) => {
                  onSelect(id);
                  setTab("c");
                }}
                onCommand={demo ? async () => undefined : (line: string) => runLine(line).then(() => undefined)}
                onEdit={demo ? undefined : applyEdit}
                busy={commandRunning}
                patches={patches}
                onPatchAsm={demo ? undefined : patchAsm}
                onPatchTarget={setPatchTarget}
                autoFocus={listingFocus}
                onFocused={() => setListingFocus(false)}
                load={(address, options) =>
                  service.linearDisasm(address, options).then((payload) => payload.lines)
                }
                loadType={
                  demo
                    ? undefined
                    : async (address) =>
                        (await service.getCurrentValue(`/address/${address}`).catch(() => null))?.type ?? ""
                }
              />
</WorkIsland>
            ) : engine !== "revng" && current && (tab === "c" || tab === "disassembly") ? (
              <RizinWorkspace
                graph={graph}
                onGraphChange={setGraph}
                emuPc={emu.active && emu.state?.status === "paused" ? (emu.state.pc ?? null) : null}
                emuStop={emu.active && emu.state?.status === "paused" ? emu.stopId : null}
                emuFlags={
                  emu.active && emu.state?.status === "paused"
                    ? { flags: emu.state.flags ?? {}, regs: emu.state.regs ?? {} }
                    : null
                }
                emuBreakpoints={emu.breakpointAddresses}
                emuCoverage={emu.coverageOn ? emu.coverage : []}
                onEmuBreakpointMenu={(address) => emu.setBpMenu(address)}
                onEmuCursor={setEmuCursor}
                onEmuPcMissing={handleEmuPcMissing}
                onBack={goBack}
                previewName={(address) =>
                  functions.find((entry) => entry.address.toLowerCase() === address.toLowerCase())?.name ?? null
                }
                onOpenData={(address) => openListing(address)}
                displayStore={displayStore}
                projectId={projectId}
                functionId={current.id}
                functionName={current.name}
                rizin={rizin}
                nav={nav}
                indexSource={index}
                onEdit={demo ? undefined : applyEdit}
                source={source}
                epochToken={`${projectId}:${status?.epoch ?? 0}:${reloadTick}`}
                split={split}
                refMark={refMark}
                view={tab === "c" ? "c" : "disassembly"}
                onSwitchView={(next) => setTab(next)}
                requestedAddress={disasmTarget}
                onNavigate={(id, address, from) => openFunctionAt(id, address, from)}
                engineLabel={ENGINE_LABEL[engine]}
                cHeaderExtra={patchBanner}
                codeTools={codeTools}
                engine={engine}
                onOpenListing={openListing}
                onCommand={demo ? undefined : (line: string) => runLine(line).then(() => undefined)}
                patches={patches}
                onPatchAsm={demo ? undefined : patchAsm}
                onPatchTarget={setPatchTarget}
              />
            ) : tab === "hex" ? (
              <WorkIsland title="Hex" aside={codeTools}>
              <HexView
                projectId={projectId}
                onPatched={() => setReloadTick((tick) => tick + 1)}
                patches={patches}
                binary={serviceBinarySource}
                index={index}
                functionAddress={current?.address ?? null}
                initialOffset={hexTarget}
                onOpenFunction={(id) => {
                  setTab("c");
                  setFocusLine(null);
                  onSelect(id);
                }}
              />
</WorkIsland>
            ) : split ? (
              <div className="split-view min-h-0 flex-1" aria-label="Split view">
                <WorkIsland
                  title="Decompiled C"
                  meta={ENGINE_LABEL[engine]}
                  aside={<>{patchBanner}{codeTools}</>}
                  pane="c"
                  basis={`0 0 ${splitRatio * 100}%`}
                >
                  <div className="min-h-0 flex-1 overflow-hidden">
                    {splitDocs.key === currentDocKey && splitDocs.c && current ? (
                      <PtmlView
                        html={splitDocs.c}
                        onNavigate={(id) => openFunctionAt(id)}
                        onEdit={demo ? undefined : applyEdit}
                        editBusy={editBusy}
                        functionId={current.id}
                        syncLine={syncLines[0] ?? null}
                        numberStore={disasm}
                        onLineClick={(line) => {
                          setCLine(line);
                          setSyncAddresses(syncMap?.addressesByLine.get(line) ?? []);
                        }}
                      />
                    ) : (
                      <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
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
                  meta={ENGINE_LABEL[engine]}
                  pane="asm"
                  basis={`0 0 ${(1 - splitRatio) * 100}%`}
                >
                  <div className="min-h-0 flex-1 overflow-hidden">
                    {splitDocs.key === currentDocKey && splitDocs.disassembly && current ? (
                      <DisasmView
                        graph={graph}
                        onGraphChange={setGraph}
                        emuPc={emu.active && emu.state?.status === "paused" ? (emu.state.pc ?? null) : null}
                emuStop={emu.active && emu.state?.status === "paused" ? emu.stopId : null}
                emuFlags={
                  emu.active && emu.state?.status === "paused"
                    ? { flags: emu.state.flags ?? {}, regs: emu.state.regs ?? {} }
                    : null
                }
                        emuBreakpoints={emu.breakpointAddresses}
                emuCoverage={emu.coverageOn ? emu.coverage : []}
                        onEmuBreakpointMenu={(address: string) => emu.setBpMenu(address)}
                        onEmuCursor={setEmuCursor}
                        onEmuPcMissing={handleEmuPcMissing}
                        projectId={projectId}
                        html={splitDocs.disassembly}
                        functionId={current.id}
                        functionName={current.name}
                        disasm={disasm}
                        nav={nav}
                        index={index}
                        functions={functions}
                        requestedAddress={disasmTarget}
                        epochToken={`${projectId}:${status?.epoch ?? 0}:${reloadTick}`}
                        syncAddresses={syncAddresses}
                        onSelectedAddress={(address) => {
                          setAsmSelected(address);
                          {
                            // tableau égal : on garde la référence, sinon l'effet de
                            // DisasmView (qui dépend de ce callback) reboucle à l'infini
                            const next = address ? (syncMap?.linesByAddress.get(address) ?? []) : [];
                            setSyncLines((previous) =>
                              previous.length === next.length && previous.every((line, index) => line === next[index])
                                ? previous
                                : next,
                            );
                          }
                        }}
                        onNavigate={(id, address, from) => openFunctionAt(id, address, from)}
                        onEdit={demo ? undefined : applyEdit}
                        editBusy={editBusy}
                        onBack={goBack}
                        onOpenData={(address) => openListing(address)}
                        onCommand={demo ? undefined : (line: string) => runLine(line).then(() => undefined)}
                        patches={patches}
                        onPatchAsm={demo ? undefined : patchAsm}
                        onPatchTarget={setPatchTarget}
                      />
                    ) : (
                      <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
                    )}
                  </div>
                </WorkIsland>
              </div>
            ) : !current ? (
              <WorkIsland title="Workspace">
                <p className="p-4 text-[calc(13px*var(--uv-ui-scale))] text-dim-fog">
                  Pick a function on the left. Content is produced by the local engine and sanitised before it is
                  displayed.
                </p>
              </WorkIsland>
            ) : failure ? (
              <WorkIsland title="Workspace">
              <div className="flex h-full flex-col items-center justify-center gap-4 p-6 text-center">
                <p role="alert" className="max-w-[520px] text-body text-danger-soft">
                  {failure.message}
                </p>
                {failure.engine ? (
                  <p className="max-w-[520px] text-caption text-dim-fog">
                    Your project is safe. The rest of the interface stays usable while the engine comes back.
                  </p>
                ) : null}
                {failure.retriable ? (
                  <button
                    type="button"
                    onClick={() => cacheKey && retry(cacheKey)}
                    className="rounded-md border border-horizon-glow/60 bg-horizon-glow/15 px-4 py-[5px] text-body font-medium text-soft-quartz transition hover:bg-horizon-glow/25"
                  >
                    Retry
                  </button>
                ) : null}
              </div>
</WorkIsland>
            ) : content && content.tab === "disassembly" && tab === "disassembly" && current ? (
              <WorkIsland title="Disassembly" meta={ENGINE_LABEL[engine]} aside={codeTools}>
              <DisasmView
                graph={graph}
                onGraphChange={setGraph}
                emuPc={emu.active && emu.state?.status === "paused" ? (emu.state.pc ?? null) : null}
                emuStop={emu.active && emu.state?.status === "paused" ? emu.stopId : null}
                emuFlags={
                  emu.active && emu.state?.status === "paused"
                    ? { flags: emu.state.flags ?? {}, regs: emu.state.regs ?? {} }
                    : null
                }
                emuBreakpoints={emu.breakpointAddresses}
                emuCoverage={emu.coverageOn ? emu.coverage : []}
                onEmuBreakpointMenu={(address: string) => emu.setBpMenu(address)}
                onEmuCursor={setEmuCursor}
                onEmuPcMissing={handleEmuPcMissing}
                projectId={projectId}
                html={content.value}
                functionId={current.id}
                functionName={current.name}
                disasm={disasm}
                functions={functions}
                requestedAddress={disasmTarget}
                epochToken={`${projectId}:${status?.epoch ?? 0}:${reloadTick}`}
                nav={nav}
                index={index}
                onSelectedAddress={setAsmSelected}
                onNavigate={(id, address, from) => openFunctionAt(id, address, from)}
                onEdit={demo ? undefined : applyEdit}
                editBusy={editBusy}
                onBack={() => window.history.back()}
                onOpenListing={openListing}
                onCommand={demo ? undefined : (line: string) => runLine(line).then(() => undefined)}
                patches={patches}
                onPatchAsm={demo ? undefined : patchAsm}
                onPatchTarget={setPatchTarget}
              />
</WorkIsland>
            ) : content && content.tab === tab ? (
              <WorkIsland title="Decompiled C" meta={ENGINE_LABEL[engine]} aside={<>{tab === "c" ? patchBanner : null}{codeTools}</>}>
              <PtmlView
                html={content.value}
                hostRef={panel}
                pane="c"
                onEdit={demo ? undefined : applyEdit}
                editBusy={editBusy}
                focusLine={focusLine}
                numberStore={disasm}
                capabilities={capabilities}
                loadTypes={demo ? undefined : async () => (await service.getTypes()).types}
                loadCurrent={demo ? undefined : (target) => service.getCurrentValue(target)}
                onNavigate={(id) => openFunctionAt(id)}
                onLineClick={setCLine}
                onSanitized={(value) => setReport((previous) => ({ ...previous, ...value }))}
              />
              </WorkIsland>
            ) : (
              <WorkIsland title="Workspace">
                <p className="p-4 text-[calc(13px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
              </WorkIsland>
            )}
          </div>
          </ErrorBoundary>

          {debug ? (
            <footer className="flex h-7 shrink-0 items-center gap-2 overflow-hidden whitespace-nowrap border-t border-glass-white-10 px-3 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
              <span className="ml-auto shrink-0 font-mono text-dim-fog">
                refs {report.locations} · dropped {report.dropped} · actions {report.actions} ·{" "}
                {Object.keys(report.tokens).length} tokens
              </span>
            </footer>
          ) : null}
        </section>
      </div>

      {/* Dock du bas : un seul îlot `--dock-bg` (barre de patch + ligne de commande) */}
      {/* `overflow: visible` : le tiroir flottant sort de l'îlot, au-dessus de la barre */}
      <div data-dock="" className="uv-island relative min-h-9 shrink-0" style={{ background: "var(--color-dock-bg)", overflow: "visible", borderRadius: "var(--radius-lg)" }}>
      <CommandBar
        actions={<PatchBar target={patchTarget} />}
        result={commandResult}
        projectId={projectId}
        engine={engine}
        functions={functions}
        onRun={
          demo
            ? async () => ({
                ok: true as const,
                command: "",
                output: "",
                effects: { reload: false, functionsChanged: false, navigate: null },
              })
            : (line, mode) => runLine(line, mode, true)
        }
        focusSignal={commandFocus}
        onReleaseFocus={() => {
          // la vue qui avait le focus avant `:`, sinon le panneau courant
          const remembered = previousFocus.current;
          if (remembered?.isConnected && typeof remembered.focus === "function") {
            remembered.focus();
            return;
          }
          const pane = document.querySelector<HTMLElement>(
            '[data-pane="c"], [data-pane="asm"], [data-pane="listing"]',
          );
          if (!pane) return;
          pane.tabIndex = -1;
          pane.focus();
        }}
        busy={commandRunning}
      />
      </div>

      {paletteOpen ? (
        <CommandPalette
          functions={functions}
          onOpen={(id) => {
            setFocusLine(null);
            onSelect(id);
          }}
          onClose={() => setPaletteOpen(false)}
        />
      ) : null}

      {searchOpen ? (
        <SearchPanel
          index={index}
          epochToken={`${projectId}:${status?.epoch ?? 0}:${reloadTick}`}
          onOpenHit={(hit: SearchHit) => {
            setSearchOpen(false);
            setFocusLine(hit.line);
            onSelect(hit.function);
          }}
          onClose={() => setSearchOpen(false)}
        />
      ) : null}

      {emu.active && emu.drawerOpen ? (
        <DebugDrawer
          state={emu.state}
          active={emu.active}
          breakpoints={emu.breakpoints}
          tab={emuTab}
          onTab={setEmuTab}
          memoryAddress={emuMemory}
          onSetRegister={(name, value) => void emu.setRegister(name, value)}
          onFollow={followEmuAddress}
          onOpenData={openListing}
          onEditBreakpoint={(address) => emu.setBpMenu(address)}
          onRemoveBreakpoint={emu.removeBreakpoint}
          // un clic sur une ligne (trace, point d'arrêt, watchpoint) fait `g <pc>`
          onGoTo={(address) => void runLine(`g ${address}`).catch(() => undefined)}
          onStdin={(text) => void emuApi.stdin(text)}
          watchpoints={emu.watchpoints}
          onRemoveWatch={(address) => void emu.removeWatchpoint(address)}
          onWatch={(address, size, access) => void emu.addWatchpoint(address, size, access)}
          onMakePatch={(address, size) => {
            void emuApi
              .toPatch(address, size)
              .then((result) => {
                // `patch: null` : les octets sont identiques au fichier
                if (!result.patch) {
                  setEmuNotice("Memory matches the file: nothing to patch.");
                  return;
                }
                setEmuNotice(`Patch created at ${address} (${size} bytes).`);
                setReloadTick((tick) => tick + 1);
              })
              .catch((cause: unknown) =>
                setEmuNotice(cause instanceof Error ? cause.message : "patch error"),
              );
          }}
          onEditByte={(address, hex) => void emuApi.writeMemory(address, hex).catch(() => undefined)}
          notice={emuNotice}
          onNotice={setEmuNotice}
          symbols={(address) =>
            functions.find((entry) => entry.address.toLowerCase() === address.toLowerCase())?.name ?? null
          }
        />
      ) : null}

      {emu.startOpen ? (
        <StartDebugDialog
          projectName={projectName ?? "project"}
          initial={emu.lastStart}
          defaultEntry={current?.address ?? null}
          stdinMode={emu.stdinMode}
          format={emuFormat}
          error={emu.error}
          errorCode={emu.errorCode}
          onCancel={emu.closeStart}
          onStart={(input) => void emu.start(input)}
        />
      ) : null}

      {emu.bpMenu && emu.breakpoints.some((bp) => bp.address === emu.bpMenu) ? (
        <BreakpointDialog
          breakpoint={emu.breakpoints.find((bp) => bp.address === emu.bpMenu)!}
          onCancel={() => emu.setBpMenu(null)}
          onSave={(patch) => {
            const address = emu.bpMenu!;
            emu.setBpMenu(null);
            void emu.updateBreakpoint(address, patch);
          }}
        />
      ) : null}
    </div>
  );
}
