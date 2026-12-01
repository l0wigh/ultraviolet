/**
 * Faux daemon rev.ng pour les tests d'édition.
 *
 * Il ne simule pas rev.ng en général : il ne sait faire que ce que le service
 * utilise (lire le modèle, lire l'epoch, appliquer un diff `apply-diff`), et il
 * applique réellement les diffs à son propre modèle. C'est ce qui permet de
 * tester la chaîne complète — sérialisation du diff, relecture, conflits —
 * sans le vrai moteur.
 *
 * Les règles de refus reproduites sont celles observées sur le vrai daemon
 * (docs/EDIT-NOTES.md §3) :
 *  - `Remove` obligatoire sur un scalaire, et il doit correspondre ;
 *  - `Add` et `Remove` simultanés interdits sur une liste.
 */
import { parseYaml } from "../src/edits";
import { buildTar } from "./fake-read-daemon";

export interface FakeFunction {
	prototype?: string;
	name: string | null;
	comment: string | null;
	comments: Array<{ index: number; location: string[]; body: string }>;
}

export interface FakeTypeDefinition {
	kind: string;
	name: string | null;
	returnValueComment: string | null;
	arguments: Array<{ index: number; name: string | null; comment: string | null; ctype?: string }>;
}

export interface FakeModelState {
	epoch: number;
	functions: Map<string, FakeFunction>;
	typeDefinitions: Map<string, FakeTypeDefinition>;
}

const quote = (value: string): string => JSON.stringify(value);

/** Modèle initial minimal : une fonction, une définition de type avec un argument. */
export function initialState(): FakeModelState {
	return {
		epoch: 8,
		functions: new Map([
			["0x404870:Code_x86_64", { name: "strlen_2", comment: null, comments: [], prototype: "69-CABIFunctionDefinition" }],
			["0x404950:Code_x86_64", { name: "free_2", comment: null, comments: [] }],
			["0x404a00:Code_x86_64", { name: null, comment: null, comments: [] }],
		]),
		typeDefinitions: new Map([
			[
				"69-CABIFunctionDefinition",
				{
					kind: "CABIFunctionDefinition",
					name: null,
					returnValueComment: null,
					arguments: [
						{ index: 0, name: null, comment: null, ctype: "generic64_t" },
						{ index: 1, name: null, comment: null, ctype: "generic64_t *" },
					],
				},
			],
			["431-TypedefDefinition", { kind: "TypedefDefinition", name: "size_t", returnValueComment: null, arguments: [] }],
		]),
	};
}

/** Sérialise le modèle au format rev.ng v15 (mêmes chemins que le vrai). */
export function renderModel(state: FakeModelState): string {
	const lines: string[] = ["Functions:"];
	for (const [id, fn] of state.functions) {
		lines.push(`  - Entry: ${quote(id)}`);
		if (fn.name !== null) lines.push(`    Name: ${quote(fn.name)}`);
		if (fn.comment !== null) lines.push(`    Comment: ${quote(fn.comment)}`);
		if (fn.prototype) {
			lines.push("    Prototype:");
			lines.push("      Kind: DefinedType");
			lines.push(`      Definition: ${quote(`/TypeDefinitions/${fn.prototype}`)}`);
		}
		if (fn.comments.length > 0) {
			lines.push("    Comments:");
			for (const comment of fn.comments) {
				lines.push(`      - Index: ${comment.index}`);
				lines.push("        Location:");
				for (const address of comment.location) lines.push(`          - ${quote(address)}`);
				lines.push(`        Body: ${quote(comment.body)}`);
			}
		}
	}
	lines.push("TypeDefinitions:");
	for (const [id, definition] of state.typeDefinitions) {
		const dash = id.indexOf("-");
		const numeric = id.slice(0, dash);
		lines.push(`  - ID: ${numeric}`);
		lines.push(`    Kind: ${definition.kind}`);
		if (definition.name !== null) lines.push(`    Name: ${quote(definition.name)}`);
		if (definition.returnValueComment !== null) lines.push(`    ReturnValueComment: ${quote(definition.returnValueComment)}`);
		if (definition.arguments.length > 0) {
			lines.push("    Arguments:");
			for (const argument of definition.arguments) {
				lines.push(`      - Index: ${argument.index}`);
				if (argument.name !== null) lines.push(`        Name: ${quote(argument.name)}`);
				if (argument.comment !== null) lines.push(`        Comment: ${quote(argument.comment)}`);
				lines.push("        Type:");
				for (const line of renderCType(argument.ctype ?? "generic64_t", 5)) lines.push(line);
			}
		}
	}
	return `${lines.join("\n")}\n`;
}

/** Type du modèle correspondant à un type C minimal (`generic64_t`, `uint8_t`, …). */
function renderCType(ctype: string, depth: number): string[] {
	const indent = "  ".repeat(depth);
	const stars = (ctype.match(/\*/g) ?? []).length;
	const lines: string[] = [];
	if (stars > 0) {
		lines.push(`${indent}Kind: PointerType`);
		lines.push(`${indent}PointeeType:`);
		lines.push(...renderCType(ctype.replace(/\s*\*\s*$/, "").trim(), depth + 1));
		return lines;
	}
	// `Size` est en octets dans le modèle rev.ng : `generic64_t` → 8.
	const base = ctype.replace(/\bconst\b/g, "").trim();
	const size = base === "uint8_t" || base === "int8_t" ? 1 : 8;
	const kind = base.startsWith("generic") ? "Generic" : "Unsigned";
	lines.push(`${indent}Kind: PrimitiveType`);
	lines.push(`${indent}PrimitiveKind: ${kind}`);
	lines.push(`${indent}Size: ${size}`);
	return lines;
}

/** Signature C d'une définition de type, telle que `emit-single-type-definition`. */
export function renderTypedef(id: string, definition: FakeTypeDefinition): string {
	const numeric = id.slice(0, id.indexOf("-"));
	const parameters = definition.arguments.map((argument) => argument.ctype ?? "generic64_t");
	return `typedef _ABI(SystemV_x86_64) void cabifunction_${numeric}(${parameters.join(", ")});\n`;
}

/** Page `emit-c` minimale : de quoi lire les types d'arguments. */
export function renderFunctionC(entry: string, definition: FakeTypeDefinition): string {
	const parameters = definition.arguments
		.map((argument) => `${argument.ctype ?? "generic64_t"} argument_${argument.index}`)
		.join(", ");
	return `<span data-token="c.type">void</span> function_${entry.replace(/[^0-9a-zA-Z]+/g, "_").replace(/^_/, "")}_Code_x86_64(${parameters}) {\n`;
}

const stripPointers = (ctype: string): string => ctype.replace(/\s*\*+\s*$/, "").trim();

type Change = { Path: string; Remove?: unknown; Add?: unknown };

const mismatch = (path: string): string =>
	`\`Remove\` does not match the contents of the Tuple Tree on Path ${path}`;
const missingRemove = (path: string): string => `Missing \`Remove\` key on Path ${path}`;
const bothKeys = (path: string): string => `Both 'Remove' and 'Add' are not present on Path ${path}`;

function splitPath(path: string): string[] {
	return path.split("/").filter(Boolean);
}

/** Applique un diff au modèle ; renvoie un message d'erreur façon rev.ng, ou null. */
export function applyDiffToState(state: FakeModelState, diff: string): string | null {
	let parsed: unknown;
	try {
		parsed = parseYaml(diff);
	} catch {
		return "YAML: invalid diff";
	}
	const changes = (parsed as { Changes?: Change[] }).Changes;
	if (!Array.isArray(changes)) return "YAML: unknown key 'Changes'";

	for (const change of changes) {
		const parts = splitPath(change.Path);
		const error = applyChange(state, parts, change);
		if (error) return error;
	}
	state.epoch += 1;
	return null;
}

function applyChange(state: FakeModelState, parts: string[], change: Change): string | null {
	const hadRemove = change.Remove !== undefined;
	const hadAdd = change.Add !== undefined;
	if (!hadRemove && !hadAdd) return bothKeys(change.Path);

	// `/Functions` en liste : ajout (`Add: {Entry, Prototype}`) et retrait par
	// nom (`Remove: {Name}`) — exactement ce que rev.ng accepte (prouvé en R0.4).
	if (parts[0] === "Functions" && parts.length === 1) {
		const add = change.Add as { Entry?: unknown; Prototype?: { Definition?: unknown } } | undefined;
		if (hadAdd && add && typeof add.Entry === "string") {
			const entry = add.Entry;
			if (state.functions.has(entry)) return mismatch(change.Path);
			const definition =
				typeof add.Prototype?.Definition === "string"
					? add.Prototype.Definition.replace(/^\/TypeDefinitions\//, "")
					: undefined;
			state.functions.set(entry, {
				...(definition ? { prototype: definition } : {}),
				name: null,
				comment: null,
				comments: [],
			});
			return null;
		}
		// rev.ng attend `Remove: {Entry: …}` sur `/Functions` (prouvé sur le vrai
		// daemon) ; on accepte aussi `Name` pour ne pas figer un format faux.
		const remove = change.Remove as { Entry?: unknown; Name?: unknown } | undefined;
		const removedKey =
			typeof remove?.Entry === "string" ? remove.Entry : typeof remove?.Name === "string" ? remove.Name : null;
		if (hadRemove && removedKey !== null) {
			if (!state.functions.delete(removedKey)) return mismatch(change.Path);
			return null;
		}
		return mismatch(change.Path);
	}

	// /Functions/<id>/Name|Comment
	if (parts[0] === "Functions" && parts.length === 3 && (parts[2] === "Name" || parts[2] === "Comment")) {
		const fn = state.functions.get(parts[1]!);
		if (!fn) return mismatch(change.Path);
		// Le chemin du modèle porte `Name`/`Comment` (majuscule), l'état du faux
		// daemon utilise les mêmes noms que l'interface TypeScript.
		const field = parts[2] === "Name" ? "name" : parts[2] === "Comment" ? "comment" : null;
		if (field === null) return mismatch(change.Path);
		const current = fn[field] ?? "";
		if (hadRemove && String(change.Remove ?? "") !== current) return mismatch(change.Path);
		if (hadRemove && !hadAdd) return missingRemove(change.Path);
		const next = change.Add === undefined ? "" : String(change.Add);
		fn[field] = next === "" ? null : next;
		return null;
	}

	// /Functions/<id>/Comments
	if (parts[0] === "Functions" && parts[2] === "Comments") {
		const fn = state.functions.get(parts[1]!);
		if (!fn) return mismatch(change.Path);

		if (parts.length === 3) {
			// Sur la LISTE, rev.ng refuse de combiner Remove et Add (mesuré).
			if (hadRemove && hadAdd) return bothKeys(change.Path);
			const element = change.Add ?? change.Remove;
			const parsed = readComment(element);
			if (!parsed) return "YAML: invalid comment element";
			if (hadAdd) {
				if (fn.comments.some((comment) => comment.index === parsed.index)) return mismatch(change.Path);
				fn.comments.push(parsed);
				fn.comments.sort((a, b) => a.index - b.index);
				return null;
			}
			const index = fn.comments.findIndex((comment) => comment.index === parsed.index);
			if (index === -1) return mismatch(change.Path);
			fn.comments.splice(index, 1);
			return null;
		}

		// /Functions/<id>/Comments/<index>/Body
		if (parts.length === 5 && parts[4] === "Body") {
			const comment = fn.comments.find((item) => item.index === Number(parts[3]));
			if (!comment) return mismatch(change.Path);
			if (hadRemove && String(change.Remove ?? "") !== comment.body) return mismatch(change.Path);
			if (!hadAdd) return missingRemove(change.Path);
			comment.body = String(change.Add ?? "");
			return null;
		}
		return mismatch(change.Path);
	}

	// /TypeDefinitions/<id>/<Kind>::<champ>[...]
	if (parts[0] === "TypeDefinitions" && parts.length >= 3) {
		const definition = state.typeDefinitions.get(parts[1]!);
		if (!definition) return mismatch(change.Path);
		const field = parts[2]!.split("::").slice(1).join("::");

		if (field === "Name" || field === "ReturnValueComment") {
			const key = field === "Name" ? "name" : "returnValueComment";
			const current = definition[key] ?? "";
			if (hadRemove && String(change.Remove ?? "") !== current) return mismatch(change.Path);
			if (!hadAdd) return missingRemove(change.Path);
			const next = String(change.Add ?? "");
			definition[key] = next === "" ? null : next;
			return null;
		}

		if (field === "Arguments" && parts[4] === "Type" && parts.at(-1) === "PrimitiveType::PrimitiveKind") {
			const argument = definition.arguments.find((item) => item.index === Number(parts[3]));
			if (!argument) return mismatch(change.Path);
			const stars = (argument.ctype ?? "").match(/\*/g)?.length ?? 0;
			const base = change.Add === "Unsigned" ? "uint64_t" : "generic64_t";
			argument.ctype = `${base}${stars > 0 ? ` ${"*".repeat(stars)}` : ""}`;
			return null;
		}

		if (field === "Arguments" && parts.length >= 5) {
			const argument = definition.arguments.find((item) => item.index === Number(parts[3]));
			if (!argument) return mismatch(change.Path);
			// Type d'argument : on ne modélise que la primitive de base et le
			// nombre d'étoiles, assez pour un retype et son rétablissement.
			if (parts[4] === "Type") {
				const current = argument.ctype ?? "generic64_t";
				if (hadRemove && !hadAdd) return missingRemove(change.Path);
				if (hadAdd && !hadRemove) {
					const added = change.Add as { Kind?: string } | undefined;
					if (added?.Kind === "PointerType") argument.ctype = `${stripPointers(current)} *`;
					return null;
				}
				return null;
			}
			const key = parts[4] === "Name" ? "name" : parts[4] === "Comment" ? "comment" : null;
			if (key === null) return mismatch(change.Path);
			const current = argument[key] ?? "";
			if (hadRemove && String(change.Remove ?? "") !== current) return mismatch(change.Path);
			if (!hadAdd) return missingRemove(change.Path);
			const next = String(change.Add ?? "");
			argument[key] = next === "" ? null : next;
			return null;
		}
		return mismatch(change.Path);
	}

	return mismatch(change.Path);
}

function readComment(value: unknown): { index: number; location: string[]; body: string } | null {
	if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
	const record = value as { Index?: unknown; Location?: unknown; Body?: unknown };
	const index = Number(record.Index);
	if (!Number.isInteger(index)) return null;
	const location = Array.isArray(record.Location) ? record.Location.map((item) => String(item)) : [];
	return { index, location, body: String(record.Body ?? "") };
}

export interface RunningFakeDaemon {
	port: number;
	state: FakeModelState;
	stop: () => void;
	/** Nombre maximum de requêtes traitées simultanément (preuve de sérialisation). */
	maxInFlight: number;
	requests: number;
	/** Nombre d'appels à l'analyse `edit-c-type`. */
	editCTypeCalls: number;
}

/** Démarre le faux daemon sur 127.0.0.1 (port libre). */
export function startFakeDaemon(state: FakeModelState = initialState()): RunningFakeDaemon {
	let inFlight = 0;
	const counters = { maxInFlight: 0, requests: 0, editCTypeCalls: 0 };

	const server = Bun.serve({
		port: 0,
		hostname: "127.0.0.1",
		async fetch(request) {
			inFlight += 1;
			counters.requests += 1;
			counters.maxInFlight = Math.max(counters.maxInFlight, inFlight);
			try {
				const url = new URL(request.url);
				if (url.pathname === "/status") return new Response("OK");
				if (url.pathname === "/api/epoch") return Response.json({ epoch: state.epoch });
				if (url.pathname === "/api/model") {
					// Petite latence : deux requêtes simultanées seraient visibles.
					await Bun.sleep(5);
					return Response.json({ epoch: state.epoch, model: renderModel(state) });
				}
				if (url.pathname === "/api/artifact" && request.method === "POST") {
					const body = (await request.json()) as { artifact?: string; epoch?: number; objects?: string[] };
					if (body.epoch !== state.epoch) {
						return Response.json(
							{ message: `Epoch mismatch: client has epoch ${body.epoch}, server has ${state.epoch}.` },
							{ status: 409 },
						);
					}
					const files: Array<{ name: string; content: string }> = [];
					for (const object of body.objects ?? []) {
						if (body.artifact === "emit-c" && object.startsWith("/function/")) {
							const entry = object.slice("/function/".length);
							const fn = state.functions.get(entry);
							const definition = fn?.prototype ? state.typeDefinitions.get(fn.prototype) : undefined;
							if (!definition) continue;
							files.push({ name: object.slice(1), content: renderFunctionC(entry, definition) });
						}
						if (body.artifact === "emit-single-type-definition" && object.startsWith("/type-definition/")) {
							const id = object.slice("/type-definition/".length);
							const definition = state.typeDefinitions.get(id);
							if (!definition) continue;
							files.push({ name: object.slice(1), content: renderTypedef(id, definition) });
						}
					}
					if (files.length === 0) {
						return Response.json({ message: `Artifact ${body.artifact} has no such object` }, { status: 404 });
					}
					return new Response(buildTar(files), {
						status: 200,
						headers: { "content-type": "application/x-tar" },
					});
				}
				if (url.pathname === "/api/analysis" && request.method === "POST") {
					const body = (await request.json()) as {
						analysis?: string;
						epoch?: number;
						configuration?: { "apply-diff"?: string };
					};
					if (body.analysis === "edit-c-type") {
						counters.editCTypeCalls += 1;
						if (body.epoch !== state.epoch) {
							return Response.json({ message: `Epoch mismatch: client has epoch ${body.epoch}.` }, { status: 409 });
						}
						const configuration = (body.configuration as { "edit-c-type"?: string })?.["edit-c-type"] ?? "";
						const location = /LocationToEdit:\s*(\S+)/.exec(configuration)?.[1] ?? "";
						const id = location.replace(/^\/type-definition\//, "");
						const definition = state.typeDefinitions.get(id);
						if (!definition) {
							return Response.json({ message: "Analysis edit-c-type failed to run: Invalid location" }, { status: 500 });
						}
						const code = configuration.slice(configuration.indexOf("CCode:"));
						const list = /\(([^)]*)\)\s*;/.exec(code)?.[1] ?? "";
						const parameters = list.split(",").map((parameter) => parameter.trim());
						const changes: string[] = [];
						parameters.forEach((parameter, index) => {
							const argument = definition.arguments.find((item) => item.index === index);
							if (!argument) return;
							// Comme rev.ng : `generic64_t` réimporté devient `uint64_t`.
							// Comme le vrai rev.ng sur certains arguments : `void *`
							// est accepté en entrée mais laissé inchangé (faux succès simulé).
							if (parameter.startsWith("const")) return;
							const imported = parameter.replace(/^generic64_t/, "uint64_t");
							if (imported === (argument.ctype ?? "generic64_t")) return;
							changes.push(
								`  - Path: '/TypeDefinitions/${id}/CABIFunctionDefinition::Arguments/${index}/Type/PrimitiveType::PrimitiveKind'`,
								`    Remove: ${(argument.ctype ?? "").includes("generic64_t") ? "Generic" : "Unsigned"}`,
								`    Add: ${imported.includes("uint64_t") ? "Unsigned" : "Generic"}`,
							);
							argument.ctype = imported;
						});
						if (changes.length === 0) return Response.json({ epoch: state.epoch, diff: "---\n{}\n..." });
						state.epoch += 1;
						return Response.json({ epoch: state.epoch, diff: `---\nChanges:\n${changes.join("\n")}\n` });
					}
					if (body.analysis !== "apply-diff") {
						return Response.json({ type: "MalformedRequestError", message: "unknown analysis" }, { status: 400 });
					}
					if (body.epoch !== state.epoch) {
						return Response.json(
							{ type: "EpochError", expected_epoch: state.epoch, message: `Epoch mismatch: client has epoch ${body.epoch}, server has ${state.epoch}.` },
							{ status: 409 },
						);
					}
					const error = applyDiffToState(state, body.configuration?.["apply-diff"] ?? "");
					if (error) {
						return Response.json(
							{ message: `Analysis apply-diff failed to run: The diff contains the following errors:\n  Error in applying diff: ${error}\n` },
							{ status: 500 },
						);
					}
					return Response.json({ epoch: state.epoch, diff: body.configuration?.["apply-diff"] });
				}
				return Response.json({ error: "unknown route" }, { status: 404 });
			} finally {
				inFlight -= 1;
			}
		},
	});

	return {
		port: server.port ?? 0,
		state,
		stop: () => server.stop(true),
		get maxInFlight() {
			return counters.maxInFlight;
		},
		get editCTypeCalls() {
			return counters.editCTypeCalls;
		},
		get requests() {
			return counters.requests;
		},
	};
}
