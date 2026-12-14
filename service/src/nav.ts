/**
 * Navigation (docs/CONTRACT-nav.md) : xrefs sortants, arbre d'appels, noms,
 * exports et segments. Toutes les fonctions de ce module sont pures et
 * prennent pour entrée les données déjà indexées — rien n'est inventé.
 */
import type { AddressRef, StringEntry } from "./read-index";

export interface CalleeEntry {
	target: string;
	name: string;
	kind: "function" | "import";
	/**
	 * `call` / `jump` : vu dans le désassemblage (appel direct ou appel terminal).
	 * `c` : vu seulement dans le C, aucun site d'appel retrouvé (voir PR/smoke).
	 */
	via?: "call" | "jump" | "c";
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

export interface CallNode {
	target: string;
	name: string;
	kind: "function" | "import";
	children?: CallNode[];
	cycle?: true;
	truncated?: true;
}

export interface NameEntry {
	name: string;
	address: string;
	kind: "function" | "import" | "string" | "global" | "label";
	target: string;
	renamed: boolean;
	/**
	 * Relais PLT : import que ce stub saute. Le nom reste celui de la fonction
	 * (renommage de Thomas compris) ; c'est l'interface qui décide de l'affichage.
	 */
	relayOf?: string;
}

export interface ExportEntry {
	name: string;
	address: string;
	target?: string;
}

export interface SegmentEntry {
	name: string;
	start: string;
	end: string;
	fileOffset?: number;
	fileSize: number;
	virtualSize: number;
	perms: string;
	functions: number;
}

export interface NavFunction {
	id: string;
	address: string;
	name: string;
}

const hex = (value: number): string => `0x${value.toString(16)}`;
const isHex = (value: string): boolean => /^0x[0-9a-f]+$/i.test(value);

/**
 * Relais PLT connus, par adresse : `0x404670` → `/dynamic-function/free`.
 *
 * Construit à partir de `relays.json` (index de lecture). Les deux sens
 * (`xrefs/from` et `xrefs`) passent par la même fonction de canonicalisation,
 * donc un relais et l'import qu'il saute donnent une seule et même cible.
 */
export type RelayMap = Map<string, { address: string; importTarget: string; site?: string }>;

/** Index `relays.json` (`adresse → relais`) → `RelayMap` (clés en minuscules). */
export function relayMapFrom(
	relays: Record<string, { address: string; importTarget: string; site?: string }> | null | undefined,
): RelayMap {
	const map: RelayMap = new Map();
	for (const [key, relay] of Object.entries(relays ?? {})) {
		if (!relay?.importTarget) continue;
		map.set(key.toLowerCase(), { address: key.toLowerCase(), importTarget: relay.importTarget, site: relay.site });
	}
	return map;
}

/** `/function/0x404870` et `0x404870` désignent la même fonction. */
export function normalizeFunctionId(value: string): string {
	// Un import garde son nom : `/dynamic-function/getenv` → `getenv`.
	if (value.startsWith("/dynamic-function/")) return value.slice("/dynamic-function/".length);
	const bare = value.replace(/^\/function\//, "").split(":")[0] ?? value;
	return bare.startsWith("0x") ? bare.toLowerCase() : `0x${bare.replace(/^0x/i, "")}`.toLowerCase();
}

/**
 * Clé canonique d'une cible d'appel, identique à celle de `xrefs.json` : c'est
 * ce qui garantit qu'un callee de `xrefs/from` a bien un appelant réciproque.
 */
export function canonicalTarget(target: string, functions: NavFunction[], relays?: RelayMap): string {
	if (!isHex(target)) return `/dynamic-function/${target}`;
	// Relais PLT : la cible affichée est l'import sauté, pas le stub.
	const relay = relays?.get(target.toLowerCase());
	if (relay) return relay.importTarget;
	const entry = functions.find((candidate) => candidate.address.toLowerCase() === target.toLowerCase());
	// `functions.json` porte déjà `/function/…` : sans ce retrait, la clé sortait
	// en `/function//function/0x…` (repéré au smoke, corrigé ici).
	// Cible hors liste (fonction non encore connue) : le suffixe d'espace d'adresses est celui des
	// fonctions connues du moteur (`ram`, `Code_x86_64`…), jamais un nom d'architecture écrit ici.
	const id = (entry?.id ?? `${target}${spaceSuffix(functions)}`).replace(/^\/function\//, "");
	return `/function/${id}`;
}

/** `:<espace>` des identifiants de la liste (le premier qui en a un), `""` si aucun n'en porte. */
function spaceSuffix(functions: NavFunction[]): string {
	for (const candidate of functions) {
		const match = /:[^/:\s]+$/.exec(candidate.id);
		if (match) return match[0];
	}
	return "";
}

/** Nom courant d'une cible de référence (fonction, import, ou adresse nue). */
export function targetName(
	target: string,
	functions: NavFunction[],
	relays?: RelayMap,
): { name: string; kind: "function" | "import" } {
	if (!isHex(target)) return { name: target, kind: "import" };
	const relay = relays?.get(target.toLowerCase());
	if (relay) return { name: relay.importTarget.replace(/^\/dynamic-function\//, ""), kind: "import" };
	const functionEntry = functions.find((entry) => entry.address.toLowerCase() === target.toLowerCase());
	return functionEntry ? { name: functionEntry.name, kind: "function" } : { name: target, kind: "function" };
}

/**
 * Ce que la fonction appelle (`kind: "call"`) et les données qu'elle référence
 * (`kind: "data"`). Les sauts (`kind: "jump"`) ne sont ni l'un ni l'autre : ils
 * sont omis et documentés dans READ-NOTES.
 */
export function xrefsFrom(
	references: Record<string, AddressRef[]>,
	functionId: string,
	functions: NavFunction[],
	strings: StringEntry[],
	callers?: CallerMap,
	relays?: RelayMap,
	importSlots?: Map<string, string>,
): { callees: CalleeEntry[]; data: DataRefEntry[] } {
	const wanted = normalizeFunctionId(functionId);
	const callees = new Map<string, CalleeEntry>();
	const data = new Map<string, DataRefEntry>();
	// Références de données de CETTE fonction : un `call qword ptr [rip + GOT]`
	// y apparaît comme une donnée, et c'est le site d'un appel indirect.
	const callerDataRefs: AddressRef[] = [];
	for (const refs of Object.values(references)) {
		for (const reference of refs) {
			if (reference.kind === "data" && normalizeFunctionId(reference.function) === wanted) callerDataRefs.push(reference);
		}
	}
	for (const [key, refs] of Object.entries(references)) {
		for (const reference of refs) {
			if (normalizeFunctionId(reference.function) !== wanted) continue;
			// La cible fait foi sur la clé (elles coïncident dans l'index réel).
			const target = reference.target ?? key;
			const isFunctionEntry = functions.some(
				(candidate) => candidate.address.toLowerCase() === target.toLowerCase(),
			);
			// Appel direct, ou saut terminal vers l'entrée d'une autre fonction.
			if (reference.kind === "call" || (reference.kind === "jump" && isFunctionEntry)) {
				// Un relais PLT et l'import qu'il saute sont la même cible : la clé
				// canonique les fusionne, les sites d'appel restent ceux du
				// désassemblage.
				const key = canonicalTarget(target, functions, relays);
				const entry = callees.get(key) ?? {
					...targetName(target, functions, relays),
					target: key,
					count: 0,
					sites: [],
					via: reference.kind === "jump" ? "jump" : "call",
				};
				entry.count += 1;
				if (!entry.sites.includes(reference.address)) entry.sites.push(reference.address);
				callees.set(key, entry);
				continue;
			}
			if (reference.kind !== "data") continue;
			const string = strings.find((candidate) => candidate.address.toLowerCase() === target.toLowerCase());
			const entry = data.get(target) ?? {
				address: target,
				...(string ? { name: string.value } : {}),
				kind: string ? "string" : "data",
				sites: [],
			};
			if (!entry.sites.includes(reference.address)) entry.sites.push(reference.address);
			data.set(target, entry);
		}
	}
	// Le sens inverse doit concorder : tout appel que le C attribue à cette
	// fonction (donc présent dans `xrefs.json`) devient un callee, même si le
	// désassemblage ne le montre pas (appel indirect, code attribué ailleurs).
	if (callers) {
		for (const [key, perTarget] of callers) {
			const entry = [...perTarget.entries()].find(
				([caller]) => normalizeFunctionId(caller) === wanted,
			)?.[1];
			if (!entry) continue;
			const existing = callees.get(key);
			if (existing) {
				existing.count = Math.max(existing.count, entry.count);
				continue;
			}
			const resolved = key.startsWith("/dynamic-function/")
				? { name: key.slice("/dynamic-function/".length), kind: "import" as const }
				: targetName(`0x${key.split("0x").pop()!.split(":")[0]}`, functions, relays);
			// Le C voit l'appel à l'import DANS le relais PLT lui-même : le site est
			// alors l'instruction du `jmp [rip + GOT]` du relais (prouvée par
			// `relays.json`), pas un site inventé.
			const callerRelay = relays?.get(wanted.toLowerCase());
			if (callerRelay && callerRelay.importTarget === key && callerRelay.site) {
				callees.set(key, {
					...resolved,
					target: key,
					count: entry.count,
					sites: [callerRelay.site],
					via: "jump",
				});
				continue;
			}
			// Appel indirect : `call qword ptr [rip + GOT]`, où GOT est la cellule
			// d'import du même nom. Le site existe donc, il est seulement indirect.
			const importName = key.replace(/^\/dynamic-function\//, "");
			const indirectSite = [...callerDataRefs].find(
				(reference) =>
					importSlots?.get(reference.target.toLowerCase()) === importName &&
					/^call\b/i.test(reference.text.trim()),
			);
			if (indirectSite) {
				callees.set(key, {
					...resolved,
					target: key,
					count: Math.max(entry.count, 1),
					sites: [indirectSite.address],
					indirect: true,
					via: "call",
				});
				continue;
			}
			// Aucun site retrouvé dans le désassemblage : l'entrée reste, marquée
			// pour que l'interface et le smoke puissent la distinguer.
			callees.set(key, { ...resolved, target: key, count: entry.count, sites: [], via: "c" });
		}
	}

	const sortSites = (entry: { sites: string[] }): void => {
		entry.sites.sort((left, right) => Number.parseInt(left, 16) - Number.parseInt(right, 16));
	};
	const calleeList = [...callees.values()];
	for (const entry of calleeList) sortSites(entry);
	const dataList = [...data.values()];
	for (const entry of dataList) sortSites(entry);
	calleeList.sort((left, right) => right.count - left.count || left.name.localeCompare(right.name));
	dataList.sort((left, right) => Number.parseInt(left.address, 16) - Number.parseInt(right.address, 16));
	return { callees: calleeList, data: dataList };
}

/** Appelants indexés par clé canonique de cible (forme de `xrefs.json`). */
export type CallerMap = Map<string, Map<string, { function: string; name: string; count: number; lines?: number[] }>>;

/**
 * Fusionne dans `xrefs` (appelants, index de lecture) les appels vus dans le
 * désassemblage : une seule source pour les appels, le C n'apportant que ses
 * lignes. Les clés produites sont celles de `canonicalTarget`, donc un callee de
 * `xrefs/from` a toujours son appelant réciproque.
 */
export function mergeCallersFromDisassembly(
	xrefs: CallerMap,
	references: Record<string, AddressRef[]>,
	functions: NavFunction[],
	relays?: RelayMap,
): void {
	const sitesByCall = new Map<string, Map<string, Set<string>>>();
	for (const [target, refs] of Object.entries(references)) {
		for (const reference of refs) {
			const isEntry = functions.some((candidate) => candidate.address.toLowerCase() === target.toLowerCase());
			// Appel, ou saut terminal vers l'entrée d'une autre fonction.
			if (reference.kind !== "call" && !(reference.kind === "jump" && isEntry)) continue;
			const key = canonicalTarget(target, functions, relays);
			const perTarget = sitesByCall.get(key) ?? new Map<string, Set<string>>();
			const sites = perTarget.get(reference.function) ?? new Set<string>();
			sites.add(reference.address);
			perTarget.set(reference.function, sites);
			sitesByCall.set(key, perTarget);
		}
	}
	for (const [key, perTarget] of sitesByCall) {
		for (const [functionLocation, sites] of perTarget) {
			const callers = xrefs.get(key) ?? new Map();
			const name = functionLocation.replace(/^\/function\//, "").split(":")[0] ?? functionLocation;
			const entry = callers.get(functionLocation) ?? { function: functionLocation, name, count: 0, lines: [] };
			// `max` et non une somme : le C a pu compter le même site.
			entry.count = Math.max(entry.count, sites.size);
			callers.set(functionLocation, entry);
			xrefs.set(key, callers);
		}
	}
}

/** Fonctions qui appellent `target` (même source que `xrefs/from`). */
export function callersOf(references: Record<string, AddressRef[]>, target: string): Array<{ function: string; site: string }> {
	const wanted = target.toLowerCase();
	const callers: Array<{ function: string; site: string }> = [];
	for (const [address, refs] of Object.entries(references)) {
		if (address.toLowerCase() !== wanted) continue;
		for (const reference of refs) {
			if (reference.kind !== "call") continue;
			callers.push({ function: reference.function, site: reference.address });
		}
	}
	return callers;
}

export const CALLGRAPH_MAX_DEPTH = 3;
/** Au-delà, un nœud est marqué `truncated` plutôt que de produire un arbre énorme. */
export const CALLGRAPH_MAX_CHILDREN = 40;

/**
 * Arbre d'appels depuis `root`, profondeur 1 à 3. Un nœud déjà présent sur le
 * chemin courant est marqué `cycle` et n'est pas déplié.
 */
export function callgraph(
	root: string,
	references: Record<string, AddressRef[]>,
	functions: NavFunction[],
	direction: "callers" | "callees",
	depth: number,
	relays?: RelayMap,
): CallNode {
	const limit = Math.min(Math.max(depth, 1), CALLGRAPH_MAX_DEPTH);
	const named = (target: string): CallNode => {
		// `target` peut être une clé canonique (`/function/…`, `/dynamic-function/…`).
		if (target.startsWith("/dynamic-function/")) {
			return { target, name: normalizeFunctionId(target), kind: "import" };
		}
		const bare = normalizeFunctionId(target);
		const entry = functions.find((candidate) => candidate.address.toLowerCase() === bare);
		return {
			target: canonicalTarget(bare, functions, relays),
			name: entry?.name ?? bare,
			kind: "function",
		};
	};
	const expand = (node: CallNode, remaining: number, path: Set<string>): CallNode => {
		if (remaining <= 0) return node;
		const bare = normalizeFunctionId(node.target);
		const next = direction === "callees"
			? [...new Set(xrefsFrom(references, bare, functions, [], undefined, relays).callees.map((entry) => entry.target))]
			: [...new Set(callersOf(references, bare).map((entry) => normalizeFunctionId(entry.function)))];
		if (next.length === 0) return node;
		const children: CallNode[] = [];
		for (const target of next.slice(0, CALLGRAPH_MAX_CHILDREN)) {
			const child = named(target);
			if (path.has(normalizeFunctionId(child.target))) {
				children.push({ ...child, cycle: true });
				continue;
			}
			const childPath = new Set([...path, normalizeFunctionId(child.target)]);
			children.push(expand(child, remaining - 1, childPath));
		}
		const result: CallNode = { ...node, children };
		if (next.length > CALLGRAPH_MAX_CHILDREN) result.truncated = true;
		return result;
	};
	const start = named(root);
	const bare = normalizeFunctionId(start.target);
	const startNode: CallNode = { ...start, target: isHex(start.target) ? bare : start.target };
	return expand(startNode, limit, new Set([bare]));
}

/**
 * Marque les fonctions qui sont des relais PLT (`relayOf`), sans toucher au nom.
 *
 * Même règle prouvée que la fusion relais ↔ import (`relays.json`). Le champ est
 * facultatif : une fonction ordinaire est rendue telle quelle.
 */
export function annotateRelays<T extends { address: string }>(
	functions: T[],
	relays?: RelayMap,
): Array<T & { relayOf?: string }> {
	return functions.map((entry) => {
		const relay = relays?.get(entry.address.toLowerCase());
		return relay ? { ...entry, relayOf: relay.importTarget } : entry;
	});
}

/**
 * Tout ce qui porte un nom : fonctions (renommages compris), imports, chaînes.
 * `renamed` vient de l'historique d'édition du projet — la seule trace fiable
 * d'un nom donné par Thomas.
 */
export function buildNames(
	functions: NavFunction[],
	imports: Array<{ id: string; name: string }>,
	strings: StringEntry[],
	renamed: Set<string>,
	relays?: RelayMap,
): NameEntry[] {
	const names: NameEntry[] = [];
	// Relais PLT : même règle prouvée que la fusion relais ↔ import. Le nom
	// affiché reste celui de la fonction (renommage de Thomas compris).
	for (const entry of annotateRelays(functions, relays)) {
		names.push({
			name: entry.name,
			address: entry.address,
			kind: "function",
			target: `/function/${entry.id.replace(/^\/function\//, "")}`,
			renamed: renamed.has(normalizeFunctionId(entry.id)),
			...(entry.relayOf ? { relayOf: entry.relayOf } : {}),
		});
	}
	for (const entry of imports) {
		names.push({ name: entry.name, address: "", kind: "import", target: entry.id, renamed: false });
	}
	for (const entry of strings) {
		names.push({ name: entry.value, address: entry.address, kind: "string", target: entry.address, renamed: false });
	}
	return names;
}

/** Segments du modèle enrichis : nom de section, permissions réelles, fonctions. */
export function buildSegments(
	segments: Array<{ startAddress: number; startOffset: number; fileSize: number; virtualSize: number }>,
	sections: Array<{ name: string; fileOffset: number; fileSize: number; flags: string }>,
	functions: NavFunction[],
): SegmentEntry[] {
	const entries: SegmentEntry[] = [];
	for (const [index, segment] of segments.entries()) {
		const size = segment.virtualSize || segment.fileSize;
		// Permissions : celles de la section qui recouvre le segment dans le
		// fichier (lues dans les en-têtes ELF/PE). Les drapeaux se cumulent.
		let read = false;
		let write = false;
		let execute = false;
		// Nom : la section qui couvre le plus d'octets du segment (`.interp` en
		// couvre 28 sur 13 400 : ce n'est pas un nom représentatif).
		let name: string | null = null;
		let covered = 0;
		for (const section of sections) {
			const start = Math.max(section.fileOffset, segment.startOffset);
			const end = Math.min(section.fileOffset + section.fileSize, segment.startOffset + segment.fileSize);
			if (section.fileSize === 0 || end <= start) continue;
			if (end - start > covered) {
				covered = end - start;
				name = section.name;
			}
			read = read || section.flags[0] === "r";
			write = write || section.flags[1] === "w";
			execute = execute || section.flags[2] === "x";
		}
		entries.push({
			name: name ?? `seg_${index}`,
			start: hex(segment.startAddress),
			end: hex(segment.startAddress + size),
			...(segment.fileSize > 0 ? { fileOffset: segment.startOffset } : {}),
			fileSize: segment.fileSize,
			virtualSize: size,
			perms: `${read ? "r" : "-"}${write ? "w" : "-"}${execute ? "x" : "-"}`,
			functions: functions.filter((entry) => {
				const address = Number.parseInt(entry.address, 16);
				return address >= segment.startAddress && address < segment.startAddress + size;
			}).length,
		});
	}
	return entries;
}
