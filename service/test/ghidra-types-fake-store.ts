/**
 * Magasin de types simulé pour `fake-ghidra-session.ts` (opérations `types.*`, bloc G6).
 *
 * Ce n'est pas un parseur C : il reconnaît `struct|union|enum <nom> { … };` et `typedef <type> <nom>;`
 * et suffit à tester le protocole. Règles simulées (documentées pour les tests) :
 * - une déclaration illisible → `invalid-declaration` avec `line`/`column` (1-based) du premier jeton fautif ;
 *   `#include` → erreur en colonne 1 (les en-têtes système ne sont pas résolus) ;
 * - un type est « utilisé » par les cibles où il a été appliqué (`types.apply`) et par les champs d'autres structs ;
 * - `types.apply` : type inconnu → `unknown-type`, caractères hors `[\w\s*\[\]]` → `invalid-type`, tableau de plus
 *   de 4096 octets → `type-conflict`, cible hors grammaire → `unsupported-target` ;
 * - `types.autoStruct` : fonction `0x106e80` seule connue ; variable `empty` → `auto-struct-empty` ; `param_1`
 *   (ou toute autre) → struct `/auto/astruct` à 2 champs ;
 * - archives : `generic_clib` (3 typedefs), `windows_vs12_64` (2 typedefs).
 * L'état est persisté dans `<état>/types.json` (la session est rouverte par chaque ré-export).
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

type Kind = "struct" | "union" | "enum" | "typedef" | "pointer" | "array" | "function" | "primitive";
interface Member {
	name: string;
	type: string;
}
interface StoredType {
	path: string;
	kind: Kind;
	archive: string;
	members?: Member[];
	enumValues?: Array<{ name: string; value: number }>;
	base?: string;
}
interface State {
	types: Record<string, StoredType>;
	applied: Record<string, string>;
	autoCount: number;
}

const BUILTINS: Array<[string, number]> = [["int", 4], ["char", 1], ["long", 8], ["void", 0], ["uint8_t", 1], ["uint32_t", 4], ["undefined", 1], ["undefined4", 4], ["undefined8", 8]];
const ARCHIVES: Record<string, Array<[string, string]>> = {
	generic_clib: [["size_t", "unsigned long"], ["ssize_t", "long"], ["wchar_t", "int"]],
	windows_vs12_64: [["DWORD", "unsigned int"], ["HANDLE", "void *"]],
};
const FUNCTION = "0x106e80";

export class TypeError_ extends Error {
	constructor(readonly code: string, message: string, readonly extra: Record<string, unknown> = {}) {
		super(message);
	}
}

const nameOf = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const categoryOf = (path: string) => (path.lastIndexOf("/") <= 0 ? "/" : path.slice(0, path.lastIndexOf("/")));

function freshState(): State {
	const types: Record<string, StoredType> = {};
	for (const [name] of BUILTINS) types[`/${name}`] = { path: `/${name}`, kind: "primitive", archive: "BuiltInTypes" };
	return { types, applied: {}, autoCount: 0 };
}

export class FakeTypeStore {
	#state: State;
	constructor(private readonly file: string) {
		this.#state = existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as State) : freshState();
	}
	#save() {
		writeFileSync(this.file, JSON.stringify(this.#state));
	}

	// ------------------------------------------------------------ tailles et rendu

	#sizeOf(type: string): number {
		const text = type.trim();
		if (text.endsWith("*")) return 8;
		const array = /^(.+)\[(\d+)\]$/.exec(text);
		if (array) return this.#sizeOf(array[1]!) * Number(array[2]);
		const found = this.#state.types[`/${text}`] ?? Object.values(this.#state.types).find((item) => nameOf(item.path) === text);
		if (found) return this.#size(found);
		return BUILTINS.find(([name]) => name === text)?.[1] ?? 4;
	}
	#size(item: StoredType): number {
		if (item.kind === "primitive") return BUILTINS.find(([name]) => name === nameOf(item.path))?.[1] ?? 4;
		if (item.kind === "enum") return 4;
		if (item.kind === "typedef") return this.#sizeOf(item.base ?? "int");
		const sizes = (item.members ?? []).map((member) => this.#sizeOf(member.type));
		return item.kind === "union" ? Math.max(0, ...sizes) : sizes.reduce((sum, value) => sum + value, 0);
	}
	#declaration(item: StoredType): string {
		const name = nameOf(item.path);
		if (item.kind === "typedef") return `typedef ${item.base} ${name};`;
		if (item.kind === "enum") return `enum ${name} { ${(item.enumValues ?? []).map((value) => `${value.name} = ${value.value}`).join(", ")} };`;
		if (item.kind === "struct" || item.kind === "union") {
			return `${item.kind} ${name} {\n${(item.members ?? []).map((member) => `  ${member.type} ${member.name};`).join("\n")}\n};`;
		}
		return name;
	}
	#members(item: StoredType) {
		let offset = 0;
		return (item.members ?? []).map((member, index) => {
			const size = this.#sizeOf(member.type);
			const out = { index, offset: item.kind === "union" ? 0 : offset, name: member.name, type: member.type, size, comment: "", padding: false };
			offset += size;
			return out;
		});
	}
	#entry(item: StoredType) {
		const size = item.kind === "function" ? undefined : this.#size(item);
		return {
			name: nameOf(item.path),
			kind: item.kind,
			...(size === undefined ? {} : { size }),
			path: item.path,
			category: categoryOf(item.path),
			archive: item.archive,
		};
	}
	#usages(path: string) {
		const name = nameOf(path);
		const usages: Array<Record<string, unknown>> = [];
		for (const [target, type] of Object.entries(this.#state.applied)) {
			if (type.replace(/\s*\*+$/, "").replace(/^(struct|union|enum)\s+/, "").trim() !== name) continue;
			const global = /^\/global\/(0x[0-9a-f]+)$/.exec(target);
			const owner = /^\/function\/(0x[0-9a-f]+)\//.exec(target);
			usages.push({ address: global ? global[1] : owner ? owner[1] : null, function: owner ? "FUN_00106e80" : null, kind: global ? "global" : "local" });
		}
		for (const other of Object.values(this.#state.types)) {
			if (other.path !== path && (other.members ?? []).some((member) => member.type.replace(/\s*\*+$/, "") === name)) {
				usages.push({ address: null, function: null, kind: "field", owner: other.path });
			}
		}
		return usages;
	}
	#detail(item: StoredType) {
		return {
			...this.#entry(item),
			cDeclaration: this.#declaration(item),
			members: this.#members(item),
			...(item.enumValues ? { enumValues: item.enumValues } : {}),
			...(item.base ? { base: item.base } : {}),
			usageCount: this.#usages(item.path).length,
		};
	}
	/** Déclaration C d'un type, ou `null` s'il n'existe pas (côté du delta). */
	#declOf(path: string): string | null {
		const item = this.#state.types[path];
		return item ? this.#declaration(item) : null;
	}

	// ------------------------------------------------------------ analyse

	/** Analyse `source` ; lève `invalid-declaration` localisée. Rend les types (non encore écrits). */
	#parse(source: string, category: string): StoredType[] {
		const text = source.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, " "));
		const where = (index: number) => {
			const before = text.slice(0, index);
			return { line: before.split("\n").length, column: index - before.lastIndexOf("\n") };
		};
		const fail = (index: number, message: string): never => {
			throw new TypeError_("invalid-declaration", message, where(index));
		};
		const out: StoredType[] = [];
		const body = /^(struct|union|enum)\s+(\w+)\s*\{([^}]*)\}\s*;/;
		const typedef = /^typedef\s+([\w\s*]+?)\s+(\w+)\s*;/;
		let at = 0;
		while (at < text.length) {
			const rest = text.slice(at);
			const skipped = rest.length - rest.trimStart().length;
			if (skipped === rest.length) break;
			at += skipped;
			const current = text.slice(at);
			if (current.startsWith("#include")) fail(at, "Cannot resolve #include: system headers are not available");
			const match = body.exec(current);
			if (match) {
				const kind = match[1] as "struct" | "union" | "enum";
				const path = `${category === "/" ? "" : category}/${match[2]}`;
				if (kind === "enum") {
					let next = 0;
					const enumValues = match[3]!.split(",").map((part) => part.trim()).filter(Boolean).map((part) => {
						const [name, value] = part.split("=").map((piece) => piece.trim());
						next = value === undefined ? next : Number(value);
						return { name: name!, value: next++ };
					});
					out.push({ path, kind, archive: "program", enumValues });
				} else {
					const members: Member[] = [];
					let offset = at + current.indexOf("{") + 1;
					for (const field of match[3]!.split(";")) {
						const trimmed = field.trim();
						if (trimmed) {
							const parsed = /^([\w\s*]+?[\s*])(\w+)(\[\d+\])?$/.exec(trimmed);
							if (!parsed) fail(offset + field.indexOf(trimmed), `Syntax error near "${trimmed}"`);
							members.push({ type: `${parsed![1]!.trim().replace(/\s*\*$/, " *")}${parsed![3] ?? ""}`, name: parsed![2]! });
						}
						offset += field.length + 1;
					}
					out.push({ path, kind, archive: "program", members });
				}
				at += match[0].length;
				continue;
			}
			const alias = typedef.exec(current);
			if (alias) {
				out.push({ path: `${category === "/" ? "" : category}/${alias[2]}`, kind: "typedef", archive: "program", base: alias[1]!.trim().replace(/\s*\*$/, " *") });
				at += alias[0].length;
				continue;
			}
			return fail(at, `Syntax error near "${current.split(/\s/)[0]}"`);
		}
		if (out.length === 0) fail(0, "No declaration found");
		return out;
	}

	// ------------------------------------------------------------ opérations

	list(request: { category?: string; q?: string; kind?: string }) {
		const category = request.category;
		const categories = new Set<string>(["/"]);
		const types = Object.values(this.#state.types);
		for (const item of types) {
			let current = categoryOf(item.path);
			while (current !== "/") {
				categories.add(current);
				current = categoryOf(current);
			}
		}
		const kept = types
			.filter((item) => !category || category === "/" || categoryOf(item.path) === category || categoryOf(item.path).startsWith(`${category}/`))
			.filter((item) => !request.q || nameOf(item.path).toLowerCase().includes(request.q.toLowerCase()))
			.filter((item) => !request.kind || item.kind === request.kind)
			.sort((left, right) => (left.path < right.path ? -1 : 1));
		return { types: kept.map((item) => this.#entry(item)), categories: [...categories].sort() };
	}

	get(request: { path: string }) {
		const item = this.#state.types[request.path];
		if (!item) throw new TypeError_("type-not-found", `No type at ${request.path}`);
		return this.#detail(item);
	}

	/** `define` et `parseHeader` : `write:false` = gestionnaire temporaire (dryRun). */
	define(request: { declaration?: string; source?: string; replace?: boolean; category?: string; dryRun?: boolean }, tool: "define" | "parseHeader") {
		const source = request.declaration ?? request.source ?? "";
		const parsed = this.#parse(source, request.category ?? "/");
		const replace = tool === "parseHeader" ? true : request.replace !== false;
		const replaced: string[] = [];
		const delta = { types: [] as Array<{ path: string; before: string | null; after: string | null }>, applies: [] };
		// Travail sur une copie : rien n'est écrit si une déclaration échoue ou en dryRun.
		const saved = this.#state;
		this.#state = JSON.parse(JSON.stringify(saved)) as State;
		try {
			for (const item of parsed) {
				const before = this.#declOf(item.path);
				if (before !== null) {
					if (!replace) throw new TypeError_("type-exists", `Type ${item.path} already exists`);
					replaced.push(item.path);
				}
				this.#state.types[item.path] = item;
				delta.types.push({ path: item.path, before, after: this.#declOf(item.path) });
			}
			const types = parsed.map((item) => this.#detail(item));
			if (request.dryRun) return { types, replaced };
			saved.types = this.#state.types;
			return { types, replaced, delta };
		} finally {
			this.#state = saved;
			if (!request.dryRun) this.#save();
		}
	}

	delete(request: { paths: string[]; force?: boolean }) {
		for (const path of request.paths) if (!this.#state.types[path]) throw new TypeError_("type-not-found", `No type at ${path}`);
		if (!request.force) {
			const usages = request.paths.flatMap((path) => this.#usages(path));
			if (usages.length > 0) return { deleted: [], inUse: { usageCount: usages.length, usages } };
		}
		const delta = { types: [] as Array<{ path: string; before: string | null; after: string | null }>, applies: [] };
		for (const path of request.paths) {
			delta.types.push({ path, before: this.#declOf(path), after: null });
			const name = nameOf(path);
			for (const [target, type] of Object.entries(this.#state.applied)) if (type.replace(/\s*\*+$/, "") === name) delete this.#state.applied[target];
			delete this.#state.types[path];
		}
		this.#save();
		return { deleted: request.paths, delta };
	}

	apply(request: { target: string; type: string }) {
		const grammar = /^\/(function\/0x[0-9a-f]+\/(local\/\w+|param\/\d+|return)|global\/0x[0-9a-f]+|address\/0x[0-9a-f]+)$/;
		const field = /^\/type\/(.+)\/field\/(\d+)$/.exec(request.target);
		if (!field && !grammar.test(request.target)) throw new TypeError_("unsupported-target", `Cannot apply a type to ${request.target}`);
		if (!/^[\w\s*[\]]+$/.test(request.type)) throw new TypeError_("invalid-type", `Not a type expression: ${request.type}`);
		const base = request.type.replace(/\[\d+\]$/, "").replace(/\s*\*+$/, "").replace(/^(struct|union|enum)\s+/, "").trim();
		const known = Object.values(this.#state.types).some((item) => nameOf(item.path) === base);
		if (!known) throw new TypeError_("unknown-type", `Unknown type ${base}`);
		const count = /\[(\d+)\]$/.exec(request.type);
		if (count && this.#sizeOf(request.type) > 4096) throw new TypeError_("type-conflict", `${request.type} overlaps defined data`);
		if (field) {
			const item = this.#state.types[`/${field[1]!.replace(/^\/+/, "")}`];
			const member = item?.members?.[Number(field[2])];
			if (!item || !member) throw new TypeError_("unsupported-target", `No field ${field[2]} in ${field[1]}`);
			const beforeDecl = this.#declaration(item);
			const before = member.type;
			member.type = request.type;
			this.#save();
			return { before, after: request.type, changedFunctions: [], delta: { types: [{ path: item.path, before: beforeDecl, after: this.#declaration(item) }], applies: [] } };
		}
		const before = this.#state.applied[request.target] ?? "undefined";
		this.#state.applied[request.target] = request.type;
		this.#save();
		return {
			before,
			after: request.type,
			changedFunctions: request.target.startsWith("/function/") ? [/^\/function\/(0x[0-9a-f]+)\//.exec(request.target)![1]] : [FUNCTION],
			delta: { types: [], applies: [{ target: request.target, before, after: request.type }] },
		};
	}

	autoStruct(request: { function: string; variable: string }) {
		if (request.function.replace(/^0x0*/, "0x") !== FUNCTION) throw new TypeError_("unknown-function", `No function at ${request.function}`);
		if (request.variable === "empty") throw new TypeError_("auto-struct-empty", "No access recorded for empty");
		if (!/^\w+$/.test(request.variable) || request.variable === "nothing") throw new TypeError_("unsupported-target", `No variable ${request.variable}`);
		const name = this.#state.autoCount === 0 ? "astruct" : `astruct_${this.#state.autoCount}`;
		this.#state.autoCount++;
		const item: StoredType = {
			path: `/auto/${name}`,
			kind: "struct",
			archive: "program",
			members: [
				{ name: "field0_0x0", type: "int" },
				{ name: "field4_0x4", type: "int" },
			],
		};
		this.#state.types[item.path] = item;
		const target = `/function/${FUNCTION}/local/${request.variable}`;
		const before = this.#state.applied[target] ?? "undefined8";
		const after = `${name} *`;
		this.#state.applied[target] = after;
		this.#save();
		return {
			type: this.#detail(item),
			variable: request.variable,
			before,
			after,
			snapshot: {
				name: "FUN_00106e80",
				params: [],
				locals: [{ name: request.variable, type: after }],
				highvars: [{ name: request.variable, type: after, size: 8 }],
				tokens: [],
				warnings: [],
				signature: "void FUN_00106e80(void)",
				returnType: "void",
				comment: "",
				c: `void FUN_00106e80(void)\n{\n  ${after} ${request.variable};\n}`,
				decompiled: true,
			},
			delta: { types: [{ path: item.path, before: null, after: this.#declaration(item) }], applies: [{ target, before, after }] },
		};
	}

	archive(request: { action: string; name?: string }) {
		const present = (archive: string) => ARCHIVES[archive]!.filter(([name]) => this.#state.types[`/${archive}/${name}`]).length;
		if (request.action === "list") {
			return { archives: Object.keys(ARCHIVES).map((name) => ({ name, applied: present(name) === ARCHIVES[name]!.length, typeCount: ARCHIVES[name]!.length })) };
		}
		const name = request.name ?? "";
		if (!ARCHIVES[name]) throw new TypeError_("archive-not-found", `No archive ${name}`);
		const added: string[] = [];
		const delta = { types: [] as Array<{ path: string; before: string | null; after: string | null }>, applies: [], archive: { name, added } };
		for (const [type, base] of ARCHIVES[name]!) {
			const path = `/${name}/${type}`;
			if (this.#state.types[path]) continue;
			this.#state.types[path] = { path, kind: "typedef", archive: name, base };
			added.push(path);
			delta.types.push({ path, before: null, after: this.#declaration(this.#state.types[path]!) });
		}
		this.#save();
		return { name, imported: added.length, delta };
	}

	/** Point d'entrée de la session : `op` = `types.<outil>`. */
	handle(op: string, request: Record<string, unknown>): unknown {
		switch (op) {
			case "types.list": return this.list(request);
			case "types.get": return this.get(request as { path: string });
			case "types.define": return this.define(request, "define");
			case "types.delete": return this.delete(request as { paths: string[] });
			case "types.apply": return this.apply(request as { target: string; type: string });
			case "types.autoStruct": return this.autoStruct(request as { function: string; variable: string });
			case "types.parseHeader": return this.define(request, "parseHeader");
			case "types.archive": return this.archive(request as { action: string });
			default: throw new TypeError_("unknown-op", op);
		}
	}
}

export const typesFile = (stateDir: string) => join(stateDir, "types.json");
