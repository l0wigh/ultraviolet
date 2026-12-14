/**
 * Client des symboles Ghidra (bloc G9, `docs/CONTRACT-symbols.md`).
 *
 * Partagé par le panneau Functions (mode Tree), l'onglet Bookmarks, `Ctrl+D`, l'éditeur de commentaire,
 * les menus de label et de référence. Les éditions passent par le journal (undo/redo).
 */
import { API_BASE } from "./service";
import type { EditState } from "./types";

export type TreeKind = "global" | "namespace" | "class" | "function" | "method" | "label";

export interface SymbolNode {
  kind: TreeKind;
  /** Nom démanglé. */
  name: string;
  /** Adresse du service (fonction, méthode, label). */
  address?: string;
  /** Descendants fonction / méthode / label, sur les nœuds avec enfants. */
  count?: number;
  children?: SymbolNode[];
}

export interface SymbolTreeBody {
  epoch: number;
  engine: "ghidra";
  root: SymbolNode;
  truncated: boolean;
}

export type BookmarkType = "Note" | "Warning" | "Error" | "Analysis" | "Info";
/** Les trois types qu'un utilisateur peut poser. */
export type UserBookmarkType = "Note" | "Warning" | "Error";
export const USER_BOOKMARK_TYPES: readonly UserBookmarkType[] = ["Note", "Warning", "Error"];
export const BOOKMARK_FILTERS = ["All", "Note", "Error", "Warning", "Analysis"] as const;
export type BookmarkFilter = (typeof BOOKMARK_FILTERS)[number];

export interface Bookmark {
  /** `b<id>` : stable tant que le signet existe. */
  id: string;
  type: BookmarkType;
  category: string;
  /** Adresse du service. */
  address: string;
  comment: string;
  readOnly: boolean;
}

export interface BookmarksBody {
  epoch: number;
  engine: "ghidra";
  bookmarks: Bookmark[];
  counts: Record<BookmarkType, number>;
}

export type ReferenceType = "data" | "call" | "jump";
export const REFERENCE_TYPES: readonly ReferenceType[] = ["data", "call", "jump"];
export type ReferenceSource = "auto" | "manual";

export interface Reference {
  from: string;
  to: string;
  type: ReferenceType;
  /** `-1` : référence sans opérande. */
  operandIndex: number;
  source: ReferenceSource;
}

export type CommentKind = "eol" | "pre" | "post" | "plate" | "repeatable";
export const COMMENT_KINDS: readonly CommentKind[] = ["eol", "pre", "post", "plate", "repeatable"];
export const COMMENT_KIND_LABELS: Readonly<Record<CommentKind, string>> = {
  eol: "EOL",
  pre: "Pre",
  post: "Post",
  plate: "Plate",
  repeatable: "Repeatable",
};

/** Les cinq commentaires distincts d'une ligne du flux ASM (champ absent = aucun). */
export type LineComments = Partial<Record<CommentKind, string>>;

/** Commentaire repeatable d'une adresse référencée par la ligne (« propagé dans les xrefs »). */
export interface RepeatedFrom {
  address: string;
  text: string;
}

export type LabelAction = "create-name" | "rename-flag" | "rename-global" | "delete-name";

export interface SymbolEditResult extends Partial<EditState> {
  action?: string;
  target?: string;
  before?: string;
  after?: string;
}

export class GhidraSymbolsError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "GhidraSymbolsError";
  }
}

async function toError(response: Response): Promise<GhidraSymbolsError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: { code?: unknown; message?: unknown } };
    const error = body?.error ?? {};
    return new GhidraSymbolsError(
      response.status,
      typeof error.code === "string" ? error.code : fallback,
      typeof error.message === "string" ? error.message : `Request failed with status ${response.status}`,
    );
  } catch {
    return new GhidraSymbolsError(response.status, fallback, `Request failed with status ${response.status}`);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) throw await toError(response);
  return (await response.json()) as T;
}

const JSON_HEADERS = { "Content-Type": "application/json" } as const;

/** Cible de journal d'un commentaire : `eol` garde la cible d'adresse, les autres types ajoutent `/comment/<kind>`. */
export function commentTarget(address: string, kind: CommentKind): string {
  return kind === "eol" ? `/address/${address}` : `/address/${address}/comment/${kind}`;
}

export const ghidraSymbols = {
  tree(signal?: AbortSignal): Promise<SymbolTreeBody> {
    return call<SymbolTreeBody>("/symbols/tree", { signal });
  },
  bookmarks(filter?: { type?: BookmarkType; category?: string }, signal?: AbortSignal): Promise<BookmarksBody> {
    const query = new URLSearchParams();
    if (filter?.type) query.set("type", filter.type);
    if (filter?.category) query.set("category", filter.category);
    const suffix = query.toString();
    return call<BookmarksBody>(`/bookmarks${suffix ? `?${suffix}` : ""}`, { signal });
  },
  addBookmark(
    body: { address: string; type: UserBookmarkType; category?: string; comment?: string },
    signal?: AbortSignal,
  ): Promise<{ bookmark: Bookmark } & Partial<EditState>> {
    return call("/bookmarks", { method: "POST", headers: JSON_HEADERS, body: JSON.stringify(body), signal });
  },
  removeBookmark(id: string, signal?: AbortSignal): Promise<{ bookmark: Bookmark } & Partial<EditState>> {
    return call(`/bookmarks?${new URLSearchParams({ id }).toString()}`, { method: "DELETE", signal });
  },
  addReference(
    body: { from: string; to: string; type: ReferenceType; operandIndex: number },
    signal?: AbortSignal,
  ): Promise<{ reference: Reference } & Partial<EditState>> {
    return call("/references", { method: "POST", headers: JSON_HEADERS, body: JSON.stringify(body), signal });
  },
  removeReference(
    ref: { from: string; to: string; operandIndex: number },
    signal?: AbortSignal,
  ): Promise<{ reference: Reference } & Partial<EditState>> {
    const query = new URLSearchParams({ from: ref.from, to: ref.to, operandIndex: String(ref.operandIndex) });
    return call(`/references?${query.toString()}`, { method: "DELETE", signal });
  },
  /** Commentaire d'une adresse, un des cinq types (`eol` par défaut côté service). `text: ""` efface. */
  comment(address: string, kind: CommentKind, text: string, signal?: AbortSignal): Promise<SymbolEditResult> {
    return call("/edits", {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ action: "comment", target: `/address/${address}`, value: text, kind }),
      signal,
    });
  },
  /** Création, renommage ou suppression d'un label (`delete-name` : `name` ignoré). */
  label(action: LabelAction, address: string, name: string, signal?: AbortSignal): Promise<SymbolEditResult> {
    return call("/edits", {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ action, target: `/address/${address}`, value: action === "delete-name" ? "" : name }),
      signal,
    });
  },
};

/** Un label, un signet ou une référence a changé : les vues (arbre, signets, xrefs, listing) se rechargent. */
export const SYMBOLS_CHANGED_EVENT = "uv:symbols-changed";

export function notifySymbolsChanged(): void {
  if (typeof window !== "undefined") window.dispatchEvent(new CustomEvent(SYMBOLS_CHANGED_EVENT));
}
