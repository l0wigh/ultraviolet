/**
 * Symboles, signets et références simulés pour `fake-ghidra-session.ts` (opérations `symbols.*`, bloc G9).
 * Il rend ce que dit `docs/CONTRACT-symbols.md`, section 1, sans Ghidra. Règles simulées :
 * - adresses mappées : `0x101000` à `0x10ffff` (sinon `address-not-mapped`) ;
 * - `0x106e80` est l'entrée de la fonction `FUN_00106e80` : `labelDelete` → `cannot-delete`, `labelRename` renomme la fonction ;
 * - `0x108000` porte le label `gTable` ; `0x108010` porte `gOther` ;
 * - signet `Analysis` `b1` en `0x106e80` (lecture seule) ; référence `auto` `0x106e90 → 0x108000` (data, opérande 0) ;
 * - `before` / `after` : JSON de la forme du contrat (`{"labels":[…]}`, texte du commentaire, signet, référence ; `""` = rien) ;
 * - `symbols.bookmarkDelete` reçoit `bookmarkId` (et non `id`, pris par l'enveloppe du protocole) ;
 * - tout est persisté dans `<état>/symbols.json` (la session est rouverte par chaque ré-export, comme le programme Ghidra).
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export class SymbolsError extends Error {
	constructor(readonly code: string, message: string) {
		super(message);
	}
}

interface Label {
	name: string;
	primary: boolean;
	source: string;
}
interface Mark {
	id: string;
	type: string;
	category: string;
	address: string;
	comment: string;
	readOnly: boolean;
}
interface Ref {
	from: string;
	to: string;
	type: string;
	operandIndex: number;
	source: "auto" | "manual";
}
interface State {
	labels: Record<string, Label[]>;
	functions: Record<string, string>;
	comments: Record<string, Record<string, string>>;
	bookmarks: Mark[];
	refs: Ref[];
	nextId: number;
}

const KINDS = ["eol", "pre", "post", "plate", "repeatable"];
const fresh = (): State => ({
	labels: {
		"0x108000": [{ name: "gTable", primary: true, source: "USER_DEFINED" }],
		"0x108010": [{ name: "gOther", primary: true, source: "USER_DEFINED" }],
	},
	functions: { "0x106e80": "FUN_00106e80" },
	comments: {},
	bookmarks: [{ id: "b1", type: "Analysis", category: "Analysis", address: "0x106e80", comment: "entry", readOnly: true }],
	refs: [{ from: "0x106e90", to: "0x108000", type: "data", operandIndex: 0, source: "auto" }],
	nextId: 2,
});

export const symbolsFile = (stateDir: string): string => join(stateDir, "symbols.json");
const norm = (address: unknown): string => `0x${Number.parseInt(String(address).replace(/^0x/, ""), 16).toString(16)}`;
const num = (address: string): number => Number.parseInt(address.replace(/^0x/, ""), 16);
const NAME = /^[A-Za-z_.$][\w.$@?]*$/;

export class FakeSymbolsStore {
	#state: State;
	constructor(private readonly file: string) {
		this.#state = existsSync(file) ? { ...fresh(), ...(JSON.parse(readFileSync(file, "utf8")) as State) } : fresh();
	}

	#save(): void {
		writeFileSync(this.file, JSON.stringify(this.#state));
	}

	#mapped(address: unknown): string {
		if (typeof address !== "string" || !/^0x[0-9a-fA-F]+$/.test(address)) throw new SymbolsError("invalid-address", `Invalid address ${String(address)}`);
		const value = num(address);
		if (value < 0x101000 || value >= 0x110000) throw new SymbolsError("address-not-mapped", `Address ${address} is not mapped`);
		return norm(address);
	}

	#labelsJson(address: string): string {
		const labels = this.#state.labels[address] ?? [];
		return JSON.stringify({ labels });
	}
	#setLabels(address: string, labels: Label[]): void {
		if (labels.length === 0) delete this.#state.labels[address];
		else this.#state.labels[address] = labels;
	}
	#nameTaken(name: string, except: string): boolean {
		return Object.entries(this.#state.labels).some(([address, labels]) => address !== except && labels.some((label) => label.name === name));
	}
	#name(value: unknown): string {
		if (typeof value !== "string" || !NAME.test(value)) throw new SymbolsError("invalid-name", `Invalid name ${String(value)}`);
		return value;
	}

	#label(op: string, request: Record<string, unknown>): Record<string, unknown> {
		const address = this.#mapped(request.address);
		const before = this.#labelsJson(address);
		const labels = [...(this.#state.labels[address] ?? [])];
		const fn = this.#state.functions[address];
		let name = "";
		if (op === "symbols.labelCreate") {
			name = this.#name(request.name);
			if (labels.some((label) => label.name === name)) throw new SymbolsError("label-exists", `Label ${name} already exists at ${address}`);
			if (this.#nameTaken(name, address)) throw new SymbolsError("name-conflict", `Name ${name} is already used`);
			this.#setLabels(address, [...labels.map((label) => ({ ...label, primary: false })), { name, primary: true, source: "USER_DEFINED" }]);
		} else if (op === "symbols.labelRename") {
			name = this.#name(request.name);
			if (fn !== undefined) {
				this.#state.functions[address] = name;
				return { before: JSON.stringify({ labels: [] }), after: JSON.stringify({ labels: [] }), name };
			}
			const from = typeof request.from === "string" ? request.from : (labels.find((label) => label.primary) ?? labels[0])?.name;
			const index = labels.findIndex((label) => label.name === from);
			if (index < 0) throw new SymbolsError("label-not-found", `No label at ${address}`);
			if (labels.some((label, at) => at !== index && label.name === name)) throw new SymbolsError("label-exists", `Label ${name} already exists at ${address}`);
			if (this.#nameTaken(name, address)) throw new SymbolsError("name-conflict", `Name ${name} is already used`);
			labels[index] = { ...labels[index]!, name };
			this.#setLabels(address, labels);
		} else {
			if (fn !== undefined) throw new SymbolsError("cannot-delete", `${address} is a function entry`);
			const wanted = typeof request.name === "string" ? request.name : (labels.find((label) => label.primary) ?? labels[0])?.name;
			const index = labels.findIndex((label) => label.name === wanted);
			if (index < 0) throw new SymbolsError("label-not-found", `No label at ${address}`);
			name = labels[index]!.name;
			labels.splice(index, 1);
			if (labels.length > 0 && !labels.some((label) => label.primary)) labels[0] = { ...labels[0]!, primary: true };
			this.#setLabels(address, labels);
		}
		this.#save();
		return { before, after: this.#labelsJson(address), name };
	}

	#comment(request: Record<string, unknown>): Record<string, unknown> {
		const address = this.#mapped(request.address);
		const kind = String(request.kind);
		if (!KINDS.includes(kind)) throw new SymbolsError("invalid-kind", `Invalid comment kind ${kind}`);
		const text = typeof request.text === "string" ? request.text : "";
		const before = this.#state.comments[address]?.[kind] ?? "";
		const entry = { ...(this.#state.comments[address] ?? {}) };
		if (text === "") delete entry[kind];
		else entry[kind] = text;
		if (Object.keys(entry).length === 0) delete this.#state.comments[address];
		else this.#state.comments[address] = entry;
		this.#save();
		return { before, after: text };
	}

	#mark(entry: Mark | undefined): string {
		return entry ? JSON.stringify({ address: entry.address, type: entry.type, category: entry.category, comment: entry.comment }) : "";
	}
	#ref(entry: Ref | undefined): string {
		return entry ? JSON.stringify({ from: entry.from, to: entry.to, type: entry.type, operandIndex: entry.operandIndex }) : "";
	}

	#bookmarkAdd(request: Record<string, unknown>): Record<string, unknown> {
		const address = this.#mapped(request.address);
		const type = String(request.type);
		if (!["Note", "Warning", "Error"].includes(type)) throw new SymbolsError("invalid-type", `Invalid bookmark type ${type}`);
		const category = typeof request.category === "string" ? request.category : type;
		const comment = typeof request.comment === "string" ? request.comment : "";
		const index = this.#state.bookmarks.findIndex((mark) => mark.address === address && mark.type === type && mark.category === category);
		const before = this.#mark(this.#state.bookmarks[index]);
		const id = index >= 0 ? this.#state.bookmarks[index]!.id : `b${this.#state.nextId++}`;
		const mark: Mark = { id, type, category, address, comment, readOnly: false };
		if (index >= 0) this.#state.bookmarks[index] = mark;
		else this.#state.bookmarks.push(mark);
		this.#save();
		return { bookmark: mark, before, after: this.#mark(mark) };
	}

	#bookmarkDelete(request: Record<string, unknown>): Record<string, unknown> {
		const index = this.#state.bookmarks.findIndex((mark) => mark.id === request.bookmarkId);
		if (index < 0) throw new SymbolsError("bookmark-not-found", `No bookmark ${String(request.bookmarkId)}`);
		const mark = this.#state.bookmarks[index]!;
		if (mark.readOnly) throw new SymbolsError("bookmark-read-only", `Bookmark ${mark.id} is read-only`);
		this.#state.bookmarks.splice(index, 1);
		this.#save();
		return { bookmark: mark, before: this.#mark(mark), after: "" };
	}

	#refKey(request: Record<string, unknown>): { from: string; to: string; operandIndex: number } {
		const operandIndex = Number(request.operandIndex);
		if (!Number.isInteger(operandIndex) || operandIndex < -1) throw new SymbolsError("invalid-reference", "Invalid operandIndex");
		return { from: this.#mapped(request.from), to: norm(request.to), operandIndex };
	}

	#refAdd(request: Record<string, unknown>): Record<string, unknown> {
		const key = this.#refKey(request);
		const type = String(request.type);
		if (!["data", "call", "jump"].includes(type)) throw new SymbolsError("invalid-type", `Invalid reference type ${type}`);
		if (this.#state.refs.some((ref) => ref.from === key.from && ref.to === key.to && ref.operandIndex === key.operandIndex)) {
			throw new SymbolsError("reference-exists", "Reference already exists");
		}
		const reference: Ref = { ...key, type, source: "manual" };
		this.#state.refs.push(reference);
		this.#save();
		return { reference, before: "", after: this.#ref(reference) };
	}

	#refDelete(request: Record<string, unknown>): Record<string, unknown> {
		const key = this.#refKey(request);
		const index = this.#state.refs.findIndex((ref) => ref.from === key.from && ref.to === key.to && ref.operandIndex === key.operandIndex);
		if (index < 0) throw new SymbolsError("reference-not-found", "No such reference");
		const reference = this.#state.refs[index]!;
		if (reference.source !== "manual") throw new SymbolsError("not-manual", "Only manual references can be deleted");
		this.#state.refs.splice(index, 1);
		this.#save();
		return { reference, before: this.#ref(reference), after: "" };
	}

	#restore(request: Record<string, unknown>): Record<string, unknown> {
		const address = this.#mapped(request.address);
		const state = typeof request.state === "string" ? request.state : "";
		const kind = String(request.kind);
		let before = "";
		if (kind === "label") {
			before = this.#labelsJson(address);
			const labels = (JSON.parse(state || '{"labels":[]}') as { labels: Label[] }).labels;
			this.#setLabels(address, labels);
		} else if (kind === "comment") {
			before = this.#state.comments[address]?.[String(request.commentKind)] ?? "";
			this.#comment({ address, kind: request.commentKind, text: state });
		} else if (kind === "bookmark") {
			const index = this.#state.bookmarks.findIndex((mark) => mark.address === address && mark.type === request.type && mark.category === request.category);
			before = this.#mark(this.#state.bookmarks[index]);
			if (state === "") {
				if (index >= 0) this.#state.bookmarks.splice(index, 1);
			} else {
				const wanted = JSON.parse(state) as { type: string; category: string; comment: string };
				const mark: Mark = { id: index >= 0 ? this.#state.bookmarks[index]!.id : `b${this.#state.nextId++}`, address, readOnly: false, ...wanted };
				if (index >= 0) this.#state.bookmarks[index] = mark;
				else this.#state.bookmarks.push(mark);
			}
		} else if (kind === "reference") {
			const key = this.#refKey({ from: address, to: request.to, operandIndex: request.operandIndex });
			const index = this.#state.refs.findIndex((ref) => ref.from === key.from && ref.to === key.to && ref.operandIndex === key.operandIndex);
			before = this.#ref(this.#state.refs[index]);
			if (state === "") {
				if (index >= 0) this.#state.refs.splice(index, 1);
			} else {
				const wanted = JSON.parse(state) as Ref;
				const reference: Ref = { ...wanted, source: "manual" };
				if (index >= 0) this.#state.refs[index] = reference;
				else this.#state.refs.push(reference);
			}
		} else throw new SymbolsError("invalid-request", `Unknown restore kind ${kind}`);
		this.#save();
		return { before, after: state };
	}

	#tree(): Record<string, unknown> {
		const functions = Object.entries(this.#state.functions).map(([address, name]) => ({ kind: "function", name, address }));
		const labels = Object.entries(this.#state.labels).flatMap(([address, list]) => list.map((label) => ({ kind: "label", name: label.name, address })));
		labels.sort((a, b) => a.name.localeCompare(b.name));
		const children = [...functions, ...labels];
		return { root: { kind: "global", name: "Global", count: children.length, children }, truncated: false };
	}

	handle(op: string, request: Record<string, unknown>): Record<string, unknown> {
		switch (op) {
			case "symbols.tree":
				return this.#tree();
			case "symbols.labelCreate":
			case "symbols.labelRename":
			case "symbols.labelDelete":
				return this.#label(op, request);
			case "symbols.comment":
				return this.#comment(request);
			case "symbols.comments": {
				const from = num(String(request.from));
				const to = num(String(request.to));
				return {
					comments: Object.entries(this.#state.comments)
						.filter(([address]) => num(address) >= from && num(address) <= to)
						.sort((a, b) => num(a[0]) - num(b[0]))
						.map(([address, entry]) => ({ address, ...entry })),
				};
			}
			case "symbols.bookmarks":
				return {
					bookmarks: this.#state.bookmarks.filter(
						(mark) => (request.type === undefined || mark.type === request.type) && (request.category === undefined || mark.category === request.category),
					),
				};
			case "symbols.bookmarkAdd":
				return this.#bookmarkAdd(request);
			case "symbols.bookmarkDelete":
				return this.#bookmarkDelete(request);
			case "symbols.refAdd":
				return this.#refAdd(request);
			case "symbols.refDelete":
				return this.#refDelete(request);
			case "symbols.restore":
				return this.#restore(request);
			default:
				throw new SymbolsError("unknown-op", op);
		}
	}
}
