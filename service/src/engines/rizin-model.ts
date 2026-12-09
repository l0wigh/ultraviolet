/**
 * Modèle Rizin de parité (`rizin-p1`) : les routes de l'ancien moteur servies au **même
 * format**, à partir des commandes Rizin.
 *
 * Sources (aucune donnée inventée) :
 *  - fonctions : `aflj` ;
 *  - imports   : `iij` (`plt` = adresse du stub) ;
 *  - exports   : `iEj` ;
 *  - segments  : `iSSj` (`perm` réelles, ex. `-r--`, `r-x`) ;
 *  - sections  : `iSj` (`perm`, `vaddr`, `paddr`) ;
 *  - chaînes   : `izj` (déjà mis en forme par `formatStrings`) ;
 *  - callees   : `pdfj` (`axfj` est vide pour `main` : les appels passent par la PLT) ;
 *  - appelants : `axtj`, remontés à la fonction contenante.
 *
 * Toutes les adresses sont déjà dans l'espace Ultraviolet (`-B`), et tous les
 * noms passent par `cleanSymbolName` : aucune fuite `sym.`, `fcn.`, `str.`,
 * `entry.`, `data.`.
 */
import { cleanSymbolName, displayName, type RzNameContext } from "./rizin-format";

const hex = (value: number): string => `0x${value.toString(16)}`;

export interface RzFunction {
	address: number;
	name: string;
	size: number;
}

export interface RzImport {
	name: string;
	/** Adresse du stub PLT (`iij.plt`), ou `null`. */
	address: number | null;
}

export interface RzExport {
	name: string;
	address: number;
	/** Offset fichier (`iEj.paddr`) : permet de rebaser un export hors espace. */
	paddr: number;
	size: number;
	type: string;
}

export interface RzSegmentEntry {
	name: string;
	start: number;
	end: number;
	fileOffset: number;
	fileSize: number;
	memorySize: number;
	perms: string;
	functions: number;
}

export interface RzSectionEntry {
	name: string;
	address: number | null;
	fileOffset: number;
	fileSize: number;
	/** `vsize` de `iSj` : ce que la section occupe en mémoire. */
	memorySize: number;
	perms: string;
}

export interface RzString {
	address: string;
	fileOffset: number;
	section?: string;
	encoding: "ascii" | "utf-16le";
	value: string;
	length: number;
}

export interface RzModel {
	functions: RzFunction[];
	imports: RzImport[];
	exports: RzExport[];
	segments: RzSegmentEntry[];
	sections: RzSectionEntry[];
	strings: RzString[];
}

export type NameKind = "function" | "import" | "string" | "global" | "label";

export interface NameEntry {
	name: string;
	address: string;
	kind: NameKind;
	target: string;
	renamed: boolean;
}

export interface CalleeEntry {
	target: string;
	name: string;
	kind: "function" | "import";
	count: number;
	sites: string[];
	indirect?: boolean;
}

export interface DataRefEntry {
	address: string;
	name?: string;
	kind: "string" | "data";
	sites: string[];
}

/** Fonctions triées, noms nettoyés (`aflj`). */
export function parseRizinFunctions(raw: Array<Record<string, unknown>>): RzFunction[] {
	const functions: RzFunction[] = [];
	for (const entry of raw) {
		const address = typeof entry.offset === "number" ? entry.offset : null;
		const name = typeof entry.name === "string" ? entry.name : null;
		if (address === null || name === null) continue;
		functions.push({
			address,
			name: displayName(name, address) ?? hex(address),
			size: typeof entry.size === "number" ? entry.size : 0,
		});
	}
	return functions.sort((left, right) => left.address - right.address);
}

/** Imports (`iij`) : cibles `/dynamic-function/<nom>`, comme avant. */
export function parseRizinImports(raw: Array<Record<string, unknown>>): RzImport[] {
	const imports: RzImport[] = [];
	for (const entry of raw) {
		const name = typeof entry.name === "string" ? entry.name : null;
		if (!name) continue;
		imports.push({ name, address: typeof entry.plt === "number" && entry.plt > 0 ? entry.plt : null });
	}
	return imports.sort((left, right) => left.name.localeCompare(right.name));
}

/** Exports (`iEj`). */
export function parseRizinExports(raw: Array<Record<string, unknown>>): RzExport[] {
	const exports: RzExport[] = [];
	for (const entry of raw) {
		const name = typeof entry.name === "string" ? entry.name : null;
		const address = typeof entry.vaddr === "number" ? entry.vaddr : null;
		if (!name || address === null) continue;
		exports.push({
			name: cleanSymbolName(name, { nameAt: () => null, functionAt: () => null }),
			address,
			paddr: typeof entry.paddr === "number" ? entry.paddr : 0,
			size: typeof entry.size === "number" ? entry.size : 0,
			type: typeof entry.type === "string" ? entry.type : "OBJ",
		});
	}
	return exports.sort((left, right) => left.address - right.address);
}

/** Segments (`iSSj`) avec permissions **réelles** et nombre de fonctions. */
export function parseRizinSegments(
	raw: Array<Record<string, unknown>>,
	functions: RzFunction[],
	context: RzNameContext,
): RzSegmentEntry[] {
	const segments: RzSegmentEntry[] = [];
	raw.forEach((entry, index) => {
		const vaddr = typeof entry.vaddr === "number" ? entry.vaddr : null;
		if (vaddr === null) return;
		const memorySize = typeof entry.vsize === "number" ? entry.vsize : 0;
		const fileSize = typeof entry.size === "number" ? entry.size : 0;
		if (memorySize === 0 && fileSize === 0) return;
		const end = vaddr + Math.max(memorySize, fileSize);
		segments.push({
			name: typeof entry.name === "string" && entry.name.length > 0 ? entry.name : `seg_${index}`,
			start: vaddr,
			end,
			fileOffset: typeof entry.paddr === "number" ? entry.paddr : 0,
			fileSize,
			memorySize: memorySize || fileSize,
			// `perm` de rizin est déjà `r-x` / `-r--` : on le normalise sur 3 cases.
			perms: typeof entry.perm === "string" ? entry.perm.slice(-3) : "---",
			functions: functions.filter((fn) => fn.address >= vaddr && fn.address < end).length,
		});
	});
	void context;
	return segments.sort((left, right) => left.start - right.start);
}

/** Sections (`iSj`) : adresses déjà dans notre espace, offsets fichier bruts. */
export function parseRizinSections(raw: Array<Record<string, unknown>>): RzSectionEntry[] {
	const sections: RzSectionEntry[] = [];
	for (const entry of raw) {
		const vaddr = typeof entry.vaddr === "number" ? entry.vaddr : null;
		const fileSize = typeof entry.size === "number" ? entry.size : 0;
		if (vaddr === null) continue;
		// rizin rend `UT64_MAX` pour les sections sans adresse.
		const address = vaddr === 0xffffffffffffffff ? null : vaddr;
		sections.push({
			name: typeof entry.name === "string" ? entry.name : "",
			address,
			fileOffset: typeof entry.paddr === "number" ? entry.paddr : 0,
			fileSize,
			memorySize: typeof entry.vsize === "number" ? entry.vsize : fileSize,
			perms: typeof entry.perm === "string" ? entry.perm.slice(-3) : "---",
		});
	}
	return sections.sort((left, right) => (left.address ?? 0) - (right.address ?? 0));
}

/**
 * Segments **chargés** (`PT_LOAD`) d'un ELF, au format `SegmentEntry`.
 *
 * `iSSj` liste tous les en-têtes de programme (13 sur `ls` : `ehdr`, `PHDR`,
 * `INTERP`, `NOTE`, `GNU_RELRO`…). Le contrat ne veut que les segments
 * **chargés**, nommés d'après leur section principale quand on la connaît
 * (`.text`, `.rodata`…), sinon `seg_<n>` — et avec les permissions réelles du
 * `PT_LOAD`, pas celles d'une section.
 *
 * Sur `ls`, les quatre `PT_LOAD` portent `.rela.dyn`, `.text`, `.rodata` et
 * `.data.rel.ro`, comme avant.
 */
export function loadedSegments(
	raw: Array<Record<string, unknown>>,
	sections: RzSectionEntry[],
	functions: RzFunction[],
): RzSegmentEntry[] {
	const loads: Array<{ entry: Record<string, unknown>; index: number }> = [];
	raw.forEach((entry, index) => {
		const name = typeof entry.name === "string" ? entry.name : "";
		if (!/^LOAD\d*$/i.test(name)) return;
		if (typeof entry.vaddr !== "number") return;
		loads.push({ entry, index });
	});
	const segments: RzSegmentEntry[] = [];
	loads.forEach(({ entry }, position) => {
		const start = entry.vaddr as number;
		const memorySize = typeof entry.vsize === "number" ? entry.vsize : 0;
		const fileSize = typeof entry.size === "number" ? entry.size : 0;
		const end = start + Math.max(memorySize, fileSize);
		if (end <= start) return;
		// Section principale : la plus grande section **adossée à des octets du
		// fichier** (on écarte les `NOBITS` comme `.bss`, que l'ancien moteur ne prend pas
		// pour nommer le segment) ; à défaut, la plus grande tout court.
		const inside = sections.filter(
			(section) =>
				section.address !== null &&
				section.address >= start &&
				section.address < end &&
				section.memorySize > 0 &&
				section.name.length > 0 &&
				section.name !== ".tbss",
		);
		const backed = inside.filter((section) => section.fileSize > 0);
		const pool = backed.length > 0 ? backed : inside;
		const mainSection = pool.sort((left, right) => right.memorySize - left.memorySize)[0] ?? null;
		segments.push({
			name: mainSection ? mainSection.name : `seg_${position}`,
			start,
			end,
			fileOffset: typeof entry.paddr === "number" ? entry.paddr : 0,
			fileSize,
			memorySize: memorySize || fileSize,
			perms: typeof entry.perm === "string" ? entry.perm.slice(-3) : "---",
			functions: functions.filter((fn) => fn.address >= start && fn.address < end).length,
		});
	});
	return segments.sort((left, right) => left.start - right.start);
}

/**
 * Segments de repli quand `iSSj` est vide — c'est le cas d'un **PE**, dont
 * rizin n'expose pas les `PT_LOAD` : on prend alors les sections (`iSj`), qui
 * portent les mêmes informations (adresse, offset, taille, permissions).
 */
export function segmentsFromSections(sections: RzSectionEntry[], functions: RzFunction[]): RzSegmentEntry[] {
	const segments: RzSegmentEntry[] = [];
	for (const section of sections) {
		if (section.address === null) continue;
		if (section.memorySize === 0 && section.fileSize === 0) continue;
		const end = section.address + Math.max(section.memorySize, section.fileSize);
		segments.push({
			name: section.name,
			start: section.address,
			end,
			fileOffset: section.fileOffset,
			fileSize: section.fileSize,
			memorySize: section.memorySize || section.fileSize,
			perms: section.perms,
			functions: functions.filter((fn) => fn.address >= section.address! && fn.address < end).length,
		});
	}
	return segments.sort((left, right) => left.start - right.start);
}

/** `index/names` : fonctions, imports, chaînes et exports. */
export function buildRizinNames(model: Pick<RzModel, "functions" | "imports" | "exports" | "strings">): NameEntry[] {
	const names: NameEntry[] = [];
	for (const entry of model.functions) {
		names.push({
			name: entry.name,
			address: hex(entry.address),
			kind: "function",
			target: `/function/${hex(entry.address)}:Code_x86_64`,
			renamed: false,
		});
	}
	for (const entry of model.imports) {
		if (entry.address === null) continue;
		names.push({
			name: entry.name,
			address: hex(entry.address),
			kind: "import",
			target: `/dynamic-function/${entry.name}`,
			renamed: false,
		});
	}
	for (const entry of model.strings) {
		names.push({
			name: entry.value.length > 40 ? `${entry.value.slice(0, 40)}…` : entry.value,
			address: entry.address,
			kind: "string",
			target: `/string/${entry.address}`,
			renamed: false,
		});
	}
	for (const entry of model.exports) {
		names.push({
			name: entry.name,
			address: hex(entry.address),
			kind: entry.type === "FUNC" ? "function" : "global",
			target: `/function/${hex(entry.address)}:Code_x86_64`,
			renamed: false,
		});
	}
	return names;
}

/** Fonction qui contient une adresse (bornes `aflj`), ou `null`. */
export function containingFunction(functions: RzFunction[], address: number): RzFunction | null {
	let best: RzFunction | null = null;
	for (const entry of functions) {
		const end = entry.address + Math.max(entry.size, 1);
		if (address < entry.address || address >= end) continue;
		if (!best || entry.size < best.size) best = entry;
	}
	return best;
}

/**
 * Callees d'une fonction, **construits depuis `pdfj`** : `axfj` est vide quand
 * les appels passent par la PLT. Un `call sym.imp.X` vise
 * `/dynamic-function/X` ; un `call` vers une fonction connue vise
 * `/function/0x…`. Les sites sont les adresses d'instruction réelles.
 */
export function calleesFromDisassembly(options: {
	ops: Array<Record<string, unknown>>;
	functions: RzFunction[];
	strings: RzString[];
	context: RzNameContext;
	/** Imports connus : un `call` vers leur stub PLT **est** cet import. */
	imports?: RzImport[];
}): { callees: CalleeEntry[]; data: DataRefEntry[]; indirectSites: string[] } {
	const { ops, functions, strings, context, imports = [] } = options;
	/** Sites d'appel dont la cible n'est pas dans l'instruction (`call [rax]`). */
	const indirectSites: string[] = [];
	const byAddress = new Map(functions.map((entry) => [entry.address, entry] as const));
	// `call fcn.00404670` sur `ls` vise le stub PLT de `free` : sans cette
	// table, la cible sortirait comme fonction (l'ancien moteur, lui, rend l'import).
	const byPlt = new Map(imports.filter((entry) => entry.address !== null).map((entry) => [entry.address!, entry.name] as const));
	const callees = new Map<string, CalleeEntry>();
	const dataRefs = new Map<string, DataRefEntry>();
	for (const op of ops) {
		const offset = typeof op.offset === "number" ? op.offset : null;
		const raw = typeof op.disasm === "string" ? op.disasm : "";
		if (offset === null || raw.length === 0) continue;
		const site = hex(offset);
		const type = typeof op.type === "string" ? op.type : "";
		const jump = typeof op.jump === "number" ? op.jump : null;

		// 1. Appel : import (PLT) ou fonction.
		if (type === "call" || type === "ucall" || type === "icall" || type === "rcall") {
			const imported = /(?:^|\s)(?:sym\.imp\.|imp\.)([\w.]+)/.exec(raw);
			if (imported) {
				const name = imported[1]!;
				const key = `/dynamic-function/${name}`;
				const existing = callees.get(key);
				if (existing) {
					existing.count += 1;
					existing.sites.push(site);
				} else {
					callees.set(key, { target: key, name, kind: "import", count: 1, sites: [site] });
				}
				continue;
			}
			if (jump !== null && byPlt.has(jump)) {
				const name = byPlt.get(jump)!;
				const key = `/dynamic-function/${name}`;
				const existing = callees.get(key);
				if (existing) {
					existing.count += 1;
					existing.sites.push(site);
				} else {
					callees.set(key, { target: key, name, kind: "import", count: 1, sites: [site] });
				}
				continue;
			}
			if (jump !== null) {
				const entry = byAddress.get(jump);
				const key = `/function/${hex(jump)}:Code_x86_64`;
				const name = entry ? entry.name : displayName(context.nameAt(jump), jump) ?? `sub_${jump.toString(16)}`;
				const existing = callees.get(key);
				if (existing) {
					existing.count += 1;
					existing.sites.push(site);
				} else {
					callees.set(key, { target: key, name, kind: "function", count: 1, sites: [site] });
				}
				continue;
			}
			// Appel indirect : la cible n'est pas dans l'instruction. On ne
			// publie **pas** de pseudo-cible (`"indirect"` n'est pas une
			// localisation) : les sites partent dans `indirectSites`.
			indirectSites.push(site);
			continue;
		}

		// 2. Référence de données : chaîne ou donnée pointée par `ptr`/`val`.
		const target = typeof op.ptr === "number" && op.ptr > 0 ? op.ptr : typeof op.val === "number" && op.val > 0 ? op.val : null;
		if (target === null) continue;
		const string = strings.find((entry) => Number.parseInt(entry.address, 16) === target);
		if (string) {
			const key = `/string/${string.address}`;
			const existing = dataRefs.get(key);
			if (existing) existing.sites.push(site);
			else dataRefs.set(key, { address: string.address, name: string.value, kind: "string", sites: [site] });
			continue;
		}
		const key = hex(target);
		const existing = dataRefs.get(key);
		if (existing) existing.sites.push(site);
		else dataRefs.set(key, { address: key, kind: "data", sites: [site] });
	}
	return { callees: [...callees.values()], data: [...dataRefs.values()], indirectSites };
}

/**
 * Appelants nommés (`axtj`) : `function` est l'identifiant de la fonction
 * contenante et `name` son nom ; si aucune fonction ne contient le site,
 * `function` vaut l'adresse du site et `name` `sub_<adresse>` (documenté au
 * contrat `rizin-parity-1`).
 */
export function namedCallers(
	raw: Array<Record<string, unknown>>,
	functions: RzFunction[],
): Array<{ function: string; name: string; count: number; sites: string[] }> {
	const byFunction = new Map<string, { function: string; name: string; count: number; sites: string[] }>();
	for (const entry of raw) {
		const from = typeof entry.from === "number" ? entry.from : null;
		if (from === null) continue;
		const owner = containingFunction(functions, from);
		const address = owner ? owner.address : from;
		const name = owner ? owner.name : `sub_${from.toString(16)}`;
		const key = `/function/${hex(address)}:Code_x86_64`;
		const site = hex(from);
		const existing = byFunction.get(key);
		if (existing) {
			existing.count += 1;
			if (!existing.sites.includes(site)) existing.sites.push(site);
			continue;
		}
		byFunction.set(key, { function: key, name, count: 1, sites: [site] });
	}
	return [...byFunction.values()];
}

/** `search` : fonctions, imports, chaînes et exports dont le nom contient `needle`. */
export function searchRizinModel(model: RzModel, needle: string, limit: number): Array<{
	function: string;
	name: string;
	line: number;
	text: string;
}> {
	const wanted = needle.toLowerCase();
	const hits: Array<{ function: string; name: string; line: number; text: string }> = [];
	for (const entry of model.functions) {
		if (entry.name.toLowerCase().includes(wanted)) {
			hits.push({
				function: `/function/${hex(entry.address)}:Code_x86_64`,
				name: entry.name,
				line: 0,
				text: entry.name,
			});
		}
	}
	for (const entry of model.imports) {
		if (entry.name.toLowerCase().includes(wanted)) {
			hits.push({ function: `/dynamic-function/${entry.name}`, name: entry.name, line: 0, text: entry.name });
		}
	}
	for (const entry of model.strings) {
		if (entry.value.toLowerCase().includes(wanted)) {
			hits.push({ function: `/string/${entry.address}`, name: entry.value, line: 0, text: entry.value });
		}
	}
	return hits.slice(0, limit);
}

/** `resolve` : adresse ou nom → fonction / instruction / donnée / rien. */
export function resolveRizinModel(
	model: RzModel,
	query: string,
): {
	q: string;
	kind: "function" | "instruction" | "data" | "none";
	function?: string;
	address?: string;
	name?: string;
	segment?: string;
} {
	const wanted = query.trim();
	if (/^(0x)?[0-9a-fA-F]+$/.test(wanted)) {
		const numeric = Number.parseInt(wanted.replace(/^0x/i, ""), 16);
		if (Number.isFinite(numeric)) {
			const owner = containingFunction(model.functions, numeric);
			if (owner) {
				const kind = owner.address === numeric ? "function" : "instruction";
				return {
					q: wanted,
					kind,
					function: `/function/${hex(owner.address)}:Code_x86_64`,
					address: hex(numeric),
					...(kind === "function" ? { name: owner.name } : {}),
				};
			}
			const segment = model.segments.find((entry) => numeric >= entry.start && numeric < entry.end);
			if (segment) return { q: wanted, kind: "data", address: hex(numeric), segment: hex(segment.start) };
			return { q: wanted, kind: "none" };
		}
	}
	const lowered = wanted.toLowerCase();
	const named = model.functions.find((entry) => entry.name.toLowerCase() === lowered);
	if (named) {
		return {
			q: wanted,
			kind: "function",
			function: `/function/${hex(named.address)}:Code_x86_64`,
			address: hex(named.address),
			name: named.name,
		};
	}
	return { q: wanted, kind: "none" };
}

/** Références vers une adresse (`xrefs/address`), au format `AddressRef`. */
export function addressRefs(
	raw: Array<Record<string, unknown>>,
	functions: RzFunction[],
	options: { instructionText: (address: number) => string },
): Array<{ kind: "call" | "jump" | "data"; target: string; function: string; address: string; text: string }> {
	const refs: Array<{ kind: "call" | "jump" | "data"; target: string; function: string; address: string; text: string }> = [];
	for (const entry of raw) {
		const from = typeof entry.from === "number" ? entry.from : null;
		const to = typeof entry.to === "number" ? entry.to : null;
		if (from === null || to === null) continue;
		const declared = typeof entry.type === "string" ? entry.type.toUpperCase() : "";
		const kind = declared === "CALL" ? "call" : declared === "CODE" || declared === "JMP" ? "jump" : "data";
		const owner = containingFunction(functions, from);
		refs.push({
			kind,
			target: hex(to),
			function: owner ? `/function/${hex(owner.address)}:Code_x86_64` : hex(from),
			address: hex(from),
			text: options.instructionText(from),
		});
	}
	return refs;
}
