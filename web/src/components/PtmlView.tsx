import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { sanitizePtml, tokenInventory } from "../lib/sanitize";
import type { TypeEntry } from "../api/types";
import type { CapabilityStore } from "../lib/capabilities";
import { completeType, filterTypes } from "../lib/type-expr";
import { rangeForLine } from "../lib/c-line";
import { applyNumberFormats, numberKeyAt, tooltipForToken } from "../lib/number-dom";
import { useNumberFormats, type DisplayStore } from "./useNumberFormats";
import { NumberFormatMenu } from "./NumberFormatMenu";
import { followRectIntoView } from "../lib/follow";
import { clearSyncHighlight, setSyncHighlight } from "../lib/highlight";

/** Actions que ce bloc sait réellement appliquer. Les autres restent inactives. */
export type EditableAction = "rename" | "comment" | "retype";


interface Props {
  /** PTML brut, tel que renvoyé par le moteur (jamais injecté tel quel). */
  html: string;
  /** Appelé quand l'utilisateur clique une référence vers une fonction. */
  onNavigate: (id: string) => void;
  /** Remonté à chaque rendu pour la barre d'état (diagnostic de nettoyage). */
  onSanitized?: (report: {
    locations: number;
    dropped: number;
    actions: number;
    actionNames: string[];
    tokens: Record<string, number>;
  }) => void;
  /** Conteneur exposé au parent (bouton Copy). */
  hostRef?: React.RefObject<HTMLDivElement | null>;
  /**
   * Applique une intention d'édition. Le rejet porte le message du service,
   * affiché sous le champ.
   */
  onEdit?: (action: EditableAction, target: string, value: string) => Promise<void>;
  /** Une opération est en cours : menu et champs désactivés. */
  editBusy?: boolean;
  /**
   * Ligne à mettre en évidence à l'affichage (1 = première ligne) : utilisé par
   * la recherche dans le code pour ouvrir un résultat.
   */
  focusLine?: number | null;
  /** Refus déjà prouvés (`422 unsupported-target`), par famille de cible. */
  capabilities?: CapabilityStore;
  /** Types applicables, pour l'autocomplétion de « Change type… ». */
  loadTypes?: (signal?: AbortSignal) => Promise<TypeEntry[]>;
  /** Nom et type courants d'une cible, pour préremplir les champs. */
  loadCurrent?: (target: string) => Promise<{ name?: string; type?: string }>;
  /** Clic sur le code : numéro de ligne (1 = première), pour la synchronisation. */
  onLineClick?: (line: number) => void;
  /** Ligne C à surligner « en face » d'une instruction sélectionnée. */
  syncLine?: number | null;
  /**
   * Formats de nombres choisis (clic droit sur un littéral). Absent : les
   * littéraux gardent le rendu du moteur, seule l'infobulle des suffixes reste.
   */
  numberStore?: DisplayStore;
  /**
   * Fonction attendue : si le document reçu appartient à une autre fonction, il
   * n'est pas affiché (défense en profondeur contre un artefact périmé).
   */
  functionId?: string;
}

/** Durée du surlignage quand on saute vers une ligne. */
const FLASH_MS = 1200;

const NO_INSTRUCTION = "No instruction on this line — comments attach to machine instructions";

interface Target {
  element: HTMLElement;
  location: string;
  actions: string[];
}

interface MenuItem {
  action: EditableAction;
  target: Target;
  label: string;
  /** Raison du refus prouvé (`422`), si la famille de cible a été refusée. */
  disabledReason?: string;
}

interface MenuState {
  items: MenuItem[];
  x: number;
  y: number;
  notice: string | null;
}

interface EditorState {
  action: EditableAction;
  target: Target;
  x: number;
  y: number;
  error: string | null;
  /** Contenu courant du champ (contrôlé : l'autocomplétion l'écrit). */
  value: string;
  /** Le type courant est en cours de lecture. */
  loading?: boolean;
}

function readTarget(element: Element): Target | null {
  const location = element.getAttribute("data-action-context-location");
  if (!location) return null;
  const actions = (element.getAttribute("data-allowed-actions") ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  // Le désassemblage ne déclare pas d'actions : une instruction est commentable.
  const resolved = actions.length === 0 && location.startsWith("/instruction/") ? ["comment"] : actions;
  return { element: element as HTMLElement, location, actions: resolved };
}

/** Toute la chaîne d'ancêtres portant une cible, du plus proche au plus lointain. */
function resolveChain(node: HTMLElement | null, container: HTMLElement): Target[] {
  const chain: Target[] = [];
  let current: HTMLElement | null = node;
  while (current && container.contains(current)) {
    const target = readTarget(current);
    if (target) chain.push(target);
    current = current.parentElement;
  }
  return chain;
}

/** Plus proche élément de la chaîne qui autorise `action` (nom PTML compris). */
function nearestFor(chain: Target[], action: string): Target | null {
  return chain.find((target) => target.actions.includes(action)) ?? null;
}

function shortText(target: Target): string {
  const text = (target.element.textContent ?? "").replace(/\s+/g, " ").trim();
  return text.length > 32 ? `${text.slice(0, 32)}…` : text;
}

function renameLabel(target: Target): string {
  return `Rename ${shortText(target) || "target"}`;
}

function retypeLabel(target: Target): string {
  return `Change type ${shortText(target) || "target"}`;
}

function commentLabel(target: Target): string {
  if (target.location.startsWith("/instruction/")) return "Comment line";
  if (target.location.startsWith("/function/")) return "Comment function";
  return `Comment ${shortText(target) || "target"}`;
}

/**
 * Cible `/instruction/…` de la ligne cliquée, quand le clic tombe hors de tout
 * jeton (espace, `;`, indentation). Une ligne du PTML est la suite d'éléments
 * frères comprise entre deux sauts de ligne.
 */
function instructionOnLine(node: HTMLElement, container: HTMLElement): Target | null {
  // Conteneur de ligne : premier ancêtre dont les enfants comportent un saut de
  // ligne (dans le PTML, une ligne = une suite de frères entre deux « \n »).
  let anchor: HTMLElement | null = node;
  let parent: HTMLElement | null = null;
  while (anchor && anchor !== container) {
    const up: HTMLElement | null = anchor.parentElement;
    if (!up) return null;
    const hasNewline = Array.from(up.childNodes as NodeListOf<Node>).some(
      (child: Node) => child.nodeType === Node.TEXT_NODE && (child.textContent ?? "").includes("\n"),
    );
    if (hasNewline) {
      parent = up;
      break;
    }
    anchor = up;
  }
  if (!parent || !anchor) return null;

  const children: Node[] = Array.from(parent.childNodes as NodeListOf<Node>);
  const index = children.indexOf(anchor);
  if (index < 0) return null;

  const breaksLine = (child: Node | undefined) =>
    child !== undefined && child.nodeType === Node.TEXT_NODE && (child.textContent ?? "").includes("\n");

  let start = index;
  while (start > 0 && !breaksLine(children[start - 1])) start -= 1;
  let end = index;
  while (end < children.length - 1 && !breaksLine(children[end])) end += 1;

  for (let cursor = start; cursor <= end; cursor += 1) {
    const child: Node = children[cursor];
    if (!(child instanceof HTMLElement)) continue;
    const match: Element | null = child.matches("[data-action-context-location^='/instruction/']")
      ? child
      : child.querySelector("[data-action-context-location^='/instruction/']");
    if (match) {
      const target = readTarget(match);
      if (target) return target;
    }
  }
  return null;
}

/** Numéro de ligne (1 = première) d'un nœud dans son conteneur. */
export function lineOfNode(container: HTMLElement, node: Node): number | null {
  const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  let line = 1;
  for (let current = walker.nextNode(); current; current = walker.nextNode()) {
    if (node === current || node.contains(current) || current.contains(node)) return line;
    const text = current.textContent ?? "";
    for (const char of text) if (char === "\n") line += 1;
  }
  return null;
}

/** Le focus est-il dans un champ de saisie ? (les raccourcis y sont ignorés) */
export function focusIsEditable(): boolean {
  const element = document.activeElement as HTMLElement | null;
  if (!element) return false;
  const tag = element.tagName.toLowerCase();
  return tag === "input" || tag === "textarea" || tag === "select" || element.isContentEditable;
}

/**
 * Rendu PTML réel : nettoyage, coloration par `data-token`, navigation et
 * édition en ligne (renommer / commenter).
 *
 * Clics : cible `/function/…` → navigation ; cible interne (label de bloc,
 * instruction, adresse) → défilement jusqu'à sa définition ; sinon rien.
 *
 * Édition : le menu contextuel rassemble les actions de TOUTE la chaîne
 * d'ancêtres portant une cible — pour chaque action, l'ancêtre le plus proche
 * qui l'autorise. Sur `return strlen(x);`, un clic droit sur `strlen` propose
 * donc « Rename strlen » (la fonction appelée) et « Comment line » (l'instruction).
 * Un clic hors jeton prend l'instruction de la ligne.
 */
export function PtmlView({
  html,
  onNavigate,
  onSanitized,
  hostRef,
  onEdit,
  editBusy = false,
  focusLine,
  capabilities,
  loadTypes,
  loadCurrent,
  onLineClick,
  syncLine,
  functionId,
  numberStore,
}: Props) {
  const local = useRef<HTMLDivElement | null>(null);
  const numbers = useNumberFormats(numberStore);
  const host = hostRef ?? local;
  const report = useMemo(() => sanitizePtml(html), [html]);
  /** Ce document est-il bien celui de la fonction attendue ? */
  const belongs = useMemo(() => {
    if (!functionId) return true;
    const wanted = functionId.toLowerCase();
    // la fonction porte sa location `c.function` (et ses instructions aussi)
    const locations = [...report.html.matchAll(/data-action-context-location="(\/function\/[^"]+)"/gi)].map((match) =>
      (match[1] ?? "").toLowerCase(),
    );
    return locations.some((location) => location === wanted);
  }, [functionId, report.html]);
  const tokens = useMemo(() => tokenInventory(report.html), [report.html]);

  const [menu, setMenu] = useState<MenuState | null>(null);
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [saving, setSaving] = useState(false);
  /** Types chargés à la première ouverture de « Change type… ». */
  const types = useRef<TypeEntry[]>([]);
  const [typesReady, setTypesReady] = useState(false);
  const hovered = useRef<Target[]>([]);
  const selected = useRef<Target[]>([]);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<HTMLFormElement | null>(null);
  /** Valeur initiale du champ : sert à savoir s'il a été modifié. */
  const initialValue = useRef("");

  // On ne remonte qu'un changement réel : le parent passe une nouvelle fonction
  // à chaque rendu, et sans ce garde-fou l'effet → setState → rendu boucle.
  const signature = JSON.stringify([report.locations, report.dropped, report.actions, report.actionNames, tokens]);
  const lastSignature = useRef("");
  useEffect(() => {
    if (lastSignature.current === signature) return;
    lastSignature.current = signature;
    onSanitized?.({
      locations: report.locations,
      dropped: report.dropped,
      actions: report.actions,
      actionNames: report.actionNames,
      tokens,
    });
  }, [signature, report, tokens, onSanitized]);

  // Nouveau contenu (changement de fonction ou d'onglet) : rien ne reste ouvert.
  useEffect(() => {
    setMenu(null);
    setEditor(null);
  }, [report.html]);

  /**
   * Littéraux numériques : clé stable, infobulle des suffixes, et rendu du
   * format choisi (le texte du moteur, lui, n'est pas modifié).
   */
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    applyNumberFormats(element, functionId ?? "", numbers.operands);
  }, [report.html, numbers.operands, functionId, host]);

  /**
   * Ligne C suivie (split view) : on construit un `Range` sur les nœuds de
   * texte existants (aucun `span` inséré, donc le clic sur une expression reste
   * intact), on le surligne via l'API CSS Custom Highlight, et on fait suivre le
   * seul conteneur défilant — centré si la ligne n'est pas entièrement visible.
   */
  useEffect(() => {
    const element = host.current;
    if (!element || syncLine == null) return;
    const range = rangeForLine(element, syncLine);
    if (!range) {
      clearSyncHighlight();
      return;
    }
    setSyncHighlight(range);
    const rect = range.getBoundingClientRect?.();
    if (rect) followRectIntoView(element, { top: rect.top, bottom: rect.bottom });
    return () => clearSyncHighlight();
  }, [syncLine, report.html, host]);

  useEffect(() => {
    const element = host.current;
    if (!element || focusLine == null) return;
    element.setAttribute("data-focus-line", String(focusLine));

    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    const nodes: { node: Text; start: number; end: number }[] = [];
    let offset = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node as Text;
      nodes.push({ node: text, start: offset, end: offset + text.length });
      offset += text.length;
    }

    let lineStart = 0;
    let seen = 1;
    for (let index = 0; index < offset && seen < focusLine; index += 1) {
      // on avance de ligne en ligne dans le texte concaténé
      const node = nodes.find((entry) => index >= entry.start && index < entry.end);
      const char = node ? (node.node.textContent ?? "")[index - node.start] : "";
      if (char === "\n") seen += 1;
      lineStart = index + 1;
    }
    let lineEnd = offset;
    for (let index = lineStart; index < offset; index += 1) {
      const node = nodes.find((entry) => index >= entry.start && index < entry.end);
      const char = node ? (node.node.textContent ?? "")[index - node.start] : "";
      if (char === "\n") {
        lineEnd = index;
        break;
      }
    }

    const marks: HTMLElement[] = [];
    for (const entry of nodes) {
      const from = Math.max(entry.start, lineStart);
      const to = Math.min(entry.end, lineEnd);
      if (from >= to) continue;
      const range = document.createRange();
      range.setStart(entry.node, from - entry.start);
      range.setEnd(entry.node, to - entry.start);
      const mark = document.createElement("span");
      mark.setAttribute("data-search-hit", "1");
      mark.className = "bg-horizon-glow/40";
      range.surroundContents(mark);
      marks.push(mark);
    }
    marks[0]?.scrollIntoView?.({ block: "center" });

    const timer = window.setTimeout(() => {
      for (const mark of marks) mark.classList.remove("bg-horizon-glow/40");
    }, 2000);
    return () => window.clearTimeout(timer);
  }, [focusLine, report.html, host]);

  /** Position du panneau d'édition, relative au conteneur. */
  const place = useCallback(
    (element: HTMLElement) => {
      const container = host.current?.getBoundingClientRect();
      const rect = element.getBoundingClientRect();
      if (!container) return { x: 8, y: 8 };
      return {
        x: Math.max(8, rect.left - container.left),
        y: Math.max(8, rect.bottom - container.top + (host.current?.scrollTop ?? 0) + 6),
      };
    },
    [host],
  );

  const closeEditorIfPristine = useCallback(() => {
    setEditor((current) => (current && current.value !== initialValue.current ? current : null));
  }, []);

  const openEditor = useCallback(
    (action: EditableAction, target: Target) => {
      if (!onEdit || editBusy) return;
      // `retype` s'appuie sur l'action PTML `editType`, `rename` et `comment` sur
      // leur propre nom.
      const required = action === "retype" ? "editType" : action;
      if (!target.actions.includes(required)) return;
      // famille déjà refusée par le service : on ne propose pas l'action
      if (capabilities?.rejection(target.location)) return;
      setMenu(null);

      const initial = action === "rename" ? (target.element.textContent ?? "").trim() : "";
      initialValue.current = initial;
      setEditor({ action, target, ...place(target.element), error: null, value: initial });

      if (action !== "retype") return;
      // Le type courant vient du service : le champ est prérempli, jamais deviné.
      if (loadCurrent) {
        setEditor((current) => (current ? { ...current, loading: true } : current));
        loadCurrent(target.location)
          .then((value) => {
            const type = value?.type ?? "";
            setEditor((current) => {
              if (!current || current.target.location !== target.location) return current;
              initialValue.current = type;
              return { ...current, loading: false, value: type };
            });
          })
          .catch(() => {
            setEditor((current) =>
              current && current.target.location === target.location ? { ...current, loading: false } : current,
            );
          });
      }
      if (loadTypes && !typesReady) {
        loadTypes()
          .then((list) => {
            types.current = list;
            setTypesReady(true);
          })
          .catch(() => setTypesReady(true));
      }
    },
    [capabilities, editBusy, loadCurrent, loadTypes, onEdit, place, typesReady],
  );

  // Fermeture : clic extérieur, défilement, redimensionnement, perte de focus.
  useEffect(() => {
    if (!menu && !editor) return;

    const onPointerDown = (event: PointerEvent) => {
      const node = event.target as Node | null;
      if (!node) return;
      if (menuRef.current?.contains(node) || editorRef.current?.contains(node)) return;
      setMenu(null);
      closeEditorIfPristine();
    };
    const closeMenu = () => setMenu(null);
    const onBlur = () => {
      setMenu(null);
    };

    document.addEventListener("pointerdown", onPointerDown, true);
    window.addEventListener("resize", closeMenu);
    window.addEventListener("blur", onBlur);
    const scroller = host.current;
    scroller?.addEventListener("scroll", closeMenu, { passive: true });

    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      window.removeEventListener("resize", closeMenu);
      window.removeEventListener("blur", onBlur);
      scroller?.removeEventListener("scroll", closeMenu);
    };
  }, [closeEditorIfPristine, editor, menu, host]);

  const findDefinition = useCallback(
    (location: string): Element | null => {
      for (const anchor of host.current?.querySelectorAll("[data-location-definition]") ?? []) {
        if (anchor.getAttribute("data-location-definition") === location) return anchor;
      }
      return null;
    },
    [host],
  );

  const onClick = useCallback(
    (event: React.MouseEvent<HTMLDivElement>) => {
      const target = event.target as HTMLElement | null;
      if (!target) return;
      const node = target.closest<HTMLElement>(
        "[data-action-context-location], [data-location-references], [data-token='asm.instruction-address']",
      );
      if (!node || !host.current?.contains(node)) return;

      selected.current = resolveChain(node, host.current);
      // numéro de ligne du nœud cliqué : sert à la synchronisation C ↔ asm
      if (onLineClick) {
        const container = host.current;
        const line = lineOfNode(container, node);
        if (line !== null) onLineClick(line);
      }

      // Une adresse d'instruction désigne l'instruction qui la porte.
      const candidate =
        node.getAttribute("data-action-context-location") ??
        node.getAttribute("data-location-references") ??
        node
          .closest<HTMLElement>("[data-action-context-location^='/instruction/']")
          ?.getAttribute("data-action-context-location") ??
        "";

      if (candidate.startsWith("/function/")) {
        event.preventDefault();
        onNavigate(candidate);
        return;
      }

      const anchor = findDefinition(candidate);
      if (!anchor) return;
      event.preventDefault();
      (anchor as HTMLElement).scrollIntoView?.({ block: "center" });
      anchor.setAttribute("data-flash", "1");
      window.setTimeout(() => anchor.removeAttribute("data-flash"), FLASH_MS);
    },
    [findDefinition, onLineClick, onNavigate],
  );

  const onMouseOver = useCallback(
    (event: React.MouseEvent<HTMLDivElement>) => {
      const container = host.current;
      if (!container) return;
      hovered.current = resolveChain(event.target as HTMLElement, container);
      // Infobulle des littéraux suffixés (`33UL`), posée uniquement au survol.
      const literal = tooltipForToken(event.target);
      if (literal && literal.element.getAttribute("title") !== literal.tooltip) {
        literal.element.setAttribute("title", literal.tooltip);
      }
    },
    [host],
  );

  const onContextMenu = useCallback(
    (event: React.MouseEvent<HTMLDivElement>) => {
      const container = host.current;
      if (!container) return;
      const node = event.target as HTMLElement;
      if (!node) return;

      // Un littéral numérique a son propre menu (format d'affichage).
      const literalToken = node.closest<HTMLElement>('[data-token="c.constant"]');
      if (literalToken && numberStore) {
        const text = literalToken.getAttribute("data-number-text") ?? literalToken.textContent ?? "";
        const key = numberKeyAt(container, literalToken, functionId ?? "");
        if (text.length > 0) {
          event.preventDefault();
          event.stopPropagation();
          numbers.open(key, text, event.clientX, event.clientY);
          return;
        }
      }

      if (!onEdit) return;

      const chain = resolveChain(node, container);
      const line = nearestFor(chain, "comment") ? null : instructionOnLine(node, container);
      const fullChain = line ? [...chain, line] : chain;

      const items: MenuItem[] = [];
      const rename = nearestFor(fullChain, "rename");
      const comment = nearestFor(fullChain, "comment");
      // `editType` du PTML : la cible accepte le typage (variables, arguments, globales…).
      const retype = nearestFor(fullChain, "editType");
      if (rename) {
        items.push({
          action: "rename",
          target: rename,
          label: renameLabel(rename),
          disabledReason: capabilities?.rejection(rename.location)?.message,
        });
      }
      if (comment) items.push({ action: "comment", target: comment, label: commentLabel(comment) });
      if (retype) {
        items.push({
          action: "retype",
          target: retype,
          label: retypeLabel(retype),
          disabledReason: capabilities?.rejection(retype.location)?.message,
        });
      }

      event.preventDefault();
      selected.current = fullChain;
      setEditor(null);
      setMenu({
        items,
        x: event.clientX,
        y: event.clientY,
        notice: comment ? null : NO_INSTRUCTION,
      });
    },
    [onEdit, host, capabilities],
  );

  // Raccourcis N, ; et Y sur la cible survolée (ou la dernière cliquée).
  useEffect(() => {
    if (!onEdit) return;
    const onKey = (event: KeyboardEvent) => {
      if (focusIsEditable() || event.ctrlKey || event.metaKey || event.altKey) return;
      if (event.key === "Escape") {
        setMenu(null);
        closeEditorIfPristine();
        return;
      }
      if (editor) return;
      const chain = hovered.current.length > 0 ? hovered.current : selected.current;
      if (event.key === "n" || event.key === "N") {
        const target = nearestFor(chain, "rename");
        if (!target) return;
        event.preventDefault();
        openEditor("rename", target);
      } else if (event.key === ";") {
        const target = nearestFor(chain, "comment");
        if (!target) return;
        event.preventDefault();
        openEditor("comment", target);
      } else if (event.key === "y" || event.key === "Y") {
        const target = nearestFor(chain, "editType");
        if (!target) return;
        event.preventDefault();
        openEditor("retype", target);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [closeEditorIfPristine, editor, onEdit, openEditor]);

  const submit = async () => {
    if (!editor || !onEdit) return;
    const value = editor.value;
    setSaving(true);
    try {
      await onEdit(editor.action, editor.target.location, value);
      setEditor(null);
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      const code = (cause as { code?: string } | null)?.code;
      // Refus prouvé : la famille de cible est retenue pour toute la session.
      if (code === "unsupported-target") capabilities?.markUnsupported(editor.target.location, message);
      setEditor((current) => (current ? { ...current, error: message } : current));
    } finally {
      setSaving(false);
    }
  };

  const disabled = editBusy || saving;

  return (
    <div className="relative flex h-full min-h-0 flex-col">
      {!belongs ? (
        <p role="alert" className="p-4 text-[12px] text-red-300">
          This document belongs to another function.
        </p>
      ) : null}

      <div
        ref={host}
        hidden={!belongs}
        // h-full : sans hauteur définie, la boîte grandit avec le contenu et le
        // parent doit la clipper au lieu de laisser défiler. overflow-auto donne
        // le défilement vertical et horizontal (white-space: pre dans index.css).
        className="ptml h-full overflow-auto px-4 py-3 font-mono text-[13px] leading-[20px] text-muted-steel"
        onClick={onClick}
        onMouseOver={onMouseOver}
        onContextMenu={onContextMenu}
        // Contenu déjà nettoyé par sanitizePtml (liste blanche de balises et d'attributs).
        dangerouslySetInnerHTML={{ __html: report.html }}
      />

      {numbers.menu ? (
        <NumberFormatMenu
          literal={numbers.menu.literal}
          current={numbers.menu.current}
          x={numbers.menu.x}
          y={numbers.menu.y}
          onPick={(format) => void numbers.pick(format)}
          onClose={numbers.close}
        />
      ) : null}

      {menu ? (
        <div
          ref={menuRef}
          role="menu"
          aria-label="Edit actions"
          style={{ left: menu.x, top: menu.y }}
          className="fixed z-20 min-w-[220px] rounded-xl border border-glass-white-10 bg-night-violet py-1 shadow-lg"
        >
          {menu.items.map((item) => (
            <button
              key={item.action}
              type="button"
              role="menuitem"
              onClick={() => openEditor(item.action, item.target)}
              disabled={disabled || Boolean(item.disabledReason)}
              title={item.disabledReason ?? (item.action === "rename" ? "N" : item.action === "retype" ? "Y" : ";")}
              className="block w-full px-3 py-[5px] text-left text-[12px] text-soft-quartz transition hover:bg-glass-white-04 disabled:cursor-not-allowed disabled:text-dim-fog"
            >
              {item.label}
            </button>
          ))}
          {menu.notice ? (
            <p
              role="note"
              title="Comments attach to machine instructions, not to declarations"
              className="max-w-[220px] px-3 py-[5px] text-left text-[11px] leading-[15px] text-dim-fog"
            >
              {menu.notice}
            </p>
          ) : null}
          <div className="my-1 h-px bg-glass-white-10" role="separator" />
          <button
            type="button"
            role="menuitem"
            disabled
            title="Coming later"
            className="block w-full px-3 py-[5px] text-left text-[12px] text-dim-fog"
          >
            Code switch
          </button>
        </div>
      ) : null}

      {editor ? (
        <form
          ref={editorRef}
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
          style={{ left: editor.x, top: editor.y }}
          className="absolute z-20 flex w-[340px] flex-col gap-2 rounded-xl border border-horizon-glow/50 bg-night-violet p-3 shadow-lg"
        >
          <label className="text-[11px] uppercase tracking-[1px] text-dim-fog" htmlFor="editable-value">
            {editor.action === "rename" ? "New name" : editor.action === "retype" ? "New type" : "Comment"}
          </label>
          {editor.action === "comment" ? (
            <textarea
              id="editable-value"
              name="value"
              aria-label="Comment"
              autoFocus
              rows={4}
              value={editor.value}
              disabled={disabled}
              placeholder="Leave empty to remove the comment"
              onChange={(event) =>
                setEditor((current) => (current ? { ...current, value: event.target.value } : current))
              }
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  event.preventDefault();
                  setEditor(null);
                }
                if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }}
              className="w-full rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[12px] text-soft-quartz focus:border-horizon-glow focus:outline-none"
            />
          ) : (
            <input
              id="editable-value"
              name="value"
              aria-label={editor.action === "retype" ? "New type" : "New name"}
              aria-autocomplete={editor.action === "retype" ? "list" : undefined}
              autoFocus
              value={editor.value}
              disabled={disabled}
              placeholder={editor.action === "retype" ? "int32_t *" : undefined}
              onChange={(event) =>
                setEditor((current) => (current ? { ...current, value: event.target.value } : current))
              }
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  event.preventDefault();
                  setEditor(null);
                }
                if (event.key === "Enter") {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }}
              className="rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[12px] text-soft-quartz focus:border-horizon-glow focus:outline-none"
            />
          )}
          {editor.action === "retype" ? (
            <ul aria-label="Type suggestions" className="max-h-[132px] overflow-y-auto">
              {filterTypes(types.current, editor.value, 6).map((type) => (
                <li key={type.name}>
                  <button
                    type="button"
                    onClick={() =>
                      setEditor((current) =>
                        current ? { ...current, value: completeType(current.value, type.name) } : current,
                      )
                    }
                    className="flex w-full items-center gap-2 px-1 py-[2px] text-left font-mono text-[12px] text-ash-lilac hover:bg-glass-white-04 hover:text-soft-quartz"
                  >
                    <span className="truncate">{type.name}</span>
                    <span className="ml-auto text-[10px] text-dim-fog">{type.kind}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : null}
          {editor.error ? (
            <p role="alert" className="text-[12px] text-red-300">
              {editor.error}
            </p>
          ) : null}
          <div className="flex items-center gap-2">
            <button
              type="submit"
              disabled={disabled}
              className="rounded-full border border-horizon-glow/60 bg-horizon-glow/15 px-3 py-[3px] text-[12px] text-soft-quartz disabled:opacity-50"
            >
              {saving ? "Saving…" : "Save"}
            </button>
            <button
              type="button"
              onClick={() => setEditor(null)}
              className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[12px] text-ash-lilac"
            >
              Cancel
            </button>
            <span className="ml-auto text-[11px] text-dim-fog">
              {editor.action === "comment" ? "Ctrl+Enter to save" : "Enter to save"}
            </span>
          </div>
        </form>
      ) : null}
    </div>
  );
}
