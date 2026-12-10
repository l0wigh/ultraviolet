/**
 * Données du popover d'aperçu d'une référence en ligne (`InlineRefPopover`).
 *
 * Tout vient de routes **déjà exposées** par le service, aucune API ajoutée :
 *  - `GET /index/names`     → genre du symbole à cette adresse (global, import…) ;
 *  - `GET /index/segments`  → section et décalage dans le fichier (« Show in Hex ») ;
 *  - `GET /xrefs/address`   → références croisées vers l'adresse ;
 *  - `GET /edits/current?target=/global/<addr>` → type d'une globale (Ghidra seulement,
 *    Rizin répond 422 : le champ est alors absent).
 *
 * Une source qui échoue ne casse rien : son champ reste `null` et le popover
 * le masque. Aucune valeur n'est inventée.
 */
import type { AsmRef } from "../components/AsmComment";
import type { AddressXrefs, CurrentValue, NameEntry, NamesPayload, SegmentEntry, SegmentsPayload } from "../api/types";

/** Genre affiché dans le badge du popover. */
export type RefDisplayKind = "string" | "global" | "data" | "import" | "function";

export interface RefXref {
  /** Identifiant de fonction (`/function/0x…:Code_x86_64`) ou, faute de fonction, l'adresse. */
  function: string | null;
  /** Adresse de l'instruction qui référence. */
  address: string;
  kind: string;
  text?: string;
}

export interface RefDetails {
  kind: RefDisplayKind;
  /** Nom du symbole, s'il en a un (sinon le texte de la ref fait foi). */
  name: string | null;
  /** Section (`.rodata`, `.bss`…), absente si aucun segment ne contient l'adresse. */
  section: string | null;
  /** Type C d'une globale (Ghidra). */
  type: string | null;
  /**
   * Valeur lue du binaire. Le service n'en expose aucune pour une globale : le
   * chargeur ne la renseigne pas, le popover la masque.
   */
  value: string | null;
  /** Décalage dans le fichier, `null` pour une zone sans octets (`.bss`). */
  fileOffset: number | null;
  /** `null` : le service n'a pas répondu (le popover n'affiche pas « aucune »). */
  xrefs: RefXref[] | null;
}

export interface RefDetailSources {
  names?: () => Promise<NamesPayload>;
  segments?: () => Promise<SegmentsPayload>;
  xrefs: (address: string) => Promise<AddressXrefs>;
  /** Type courant d'une cible `/global/<addr>` ; absent pour un moteur qui n'en a pas. */
  currentValue?: (target: string) => Promise<CurrentValue>;
}

/** `0x00401000` et `0x401000` désignent la même adresse. */
export function normalizeAddress(address: string): string {
  const parsed = Number.parseInt(address.replace(/^0x/i, ""), 16);
  return Number.isFinite(parsed) ? `0x${parsed.toString(16)}` : address.toLowerCase();
}

const IMPORT_PREFIX = /^(?:reloc|imp|sym\.imp|plt)\./i;

/**
 * Genre d'une référence : le service envoie `string | data | function` ; l'index
 * des noms précise `global` et `import` quand il les connaît.
 */
export function classifyRef(ref: AsmRef, name: NameEntry | undefined): RefDisplayKind {
  if (ref.kind === "string") return "string";
  if (name?.kind === "import" || name?.relayOf || IMPORT_PREFIX.test(ref.text)) return "import";
  if (name?.kind === "global") return "global";
  return ref.kind === "function" ? "function" : "data";
}

/** Segment qui contient l'adresse (`end` exclu), s'il y en a un. */
export function segmentAt(segments: SegmentEntry[], address: string): SegmentEntry | null {
  const wanted = Number.parseInt(address.replace(/^0x/i, ""), 16);
  if (!Number.isFinite(wanted)) return null;
  for (const segment of segments) {
    const start = Number.parseInt(segment.start.replace(/^0x/i, ""), 16);
    const end = Number.parseInt(segment.end.replace(/^0x/i, ""), 16);
    if (Number.isFinite(start) && Number.isFinite(end) && wanted >= start && wanted < end) return segment;
  }
  return null;
}

/** Décalage dans le fichier d'une adresse, `null` hors des octets du fichier (`.bss`). */
export function fileOffsetAt(segment: SegmentEntry | null, address: string): number | null {
  if (!segment || segment.fileOffset === undefined) return null;
  const start = Number.parseInt(segment.start.replace(/^0x/i, ""), 16);
  const wanted = Number.parseInt(address.replace(/^0x/i, ""), 16);
  if (!Number.isFinite(start) || !Number.isFinite(wanted)) return null;
  const inside = wanted - start;
  return inside >= 0 && inside < segment.fileSize ? segment.fileOffset + inside : null;
}

/** Références du service → liste d'affichage (une entrée par site référent). */
export function toRefXrefs(payload: AddressXrefs | null): RefXref[] | null {
  if (!payload || !Array.isArray(payload.refs)) return null;
  return payload.refs.map((ref) => ({
    function: ref.function || null,
    address: ref.address,
    kind: ref.kind,
    text: ref.text,
  }));
}

/** Adresse d'entrée d'un identifiant de fonction (`/function/0x4047bc:Code_x86_64` → `0x4047bc`). */
export function functionAddress(id: string): string | null {
  return /0x[0-9a-f]+/i.exec(id)?.[0]?.toLowerCase() ?? null;
}

/**
 * Chargeur de détails. `names` et `segments` sont lus une fois par chargeur
 * (un chargeur par projet et par époque d'index) ; les références croisées,
 * elles, sont relues à chaque ouverture.
 */
export function createRefDetailsLoader(sources: RefDetailSources): (ref: AsmRef) => Promise<RefDetails> {
  let names: Promise<Map<string, NameEntry> | null> | null = null;
  let segments: Promise<SegmentEntry[] | null> | null = null;

  const loadNames = () =>
    (names ??= (sources.names?.() ?? Promise.resolve(null))
      .then((payload) => {
        if (!payload) return null;
        const byAddress = new Map<string, NameEntry>();
        for (const entry of payload.names ?? []) {
          const key = normalizeAddress(entry.address);
          const known = byAddress.get(key);
          // un import ou une globale prime sur un label de même adresse
          if (!known || known.kind === "label" || known.kind === "function") byAddress.set(key, entry);
        }
        return byAddress;
      })
      .catch(() => {
        names = null; // l'index peut ne pas être prêt : on réessaiera
        return null;
      }));

  const loadSegments = () =>
    (segments ??= (sources.segments?.() ?? Promise.resolve(null))
      .then((payload) => payload?.segments ?? null)
      .catch(() => {
        segments = null;
        return null;
      }));

  return async (ref) => {
    const address = normalizeAddress(ref.address);
    const [nameMap, segmentList, xrefPayload] = await Promise.all([
      loadNames(),
      loadSegments(),
      sources.xrefs(ref.address).catch(() => null),
    ]);
    const entry = nameMap?.get(address);
    const base = classifyRef(ref, entry);
    const segment = segmentList ? segmentAt(segmentList, ref.address) : null;
    const typed =
      sources.currentValue && (base === "global" || base === "data")
        ? await sources.currentValue(`/global/${address}`).catch(() => null)
        : null;
    // Ghidra connaît une variable globale à cette adresse (elle en donne le type) : c'en est une,
    // même si l'index des noms ne l'a pas classée `global`.
    const kind: RefDisplayKind = base === "data" && typed?.type ? "global" : base;
    return {
      kind,
      name: kind === "string" ? null : (entry?.name ?? null),
      section: segment?.name ?? null,
      type: typed?.type ?? null,
      value: null,
      fileOffset: fileOffsetAt(segment, ref.address),
      xrefs: toRefXrefs(xrefPayload),
    };
  };
}
