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

export interface FakeFunction {
	name: string | null;
	comment: string | null;
	comments: Array<{ index: number; location: string[]; body: string }>;
}

export interface FakeTypeDefinition {
	kind: string;
	name: string | null;
	returnValueComment: string | null;
	arguments: Array<{ index: number; name: string | null; comment: string | null }>;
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
			["0x404870:Code_x86_64", { name: "strlen_2", comment: null, comments: [] }],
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
						{ index: 0, name: null, comment: null },
						{ index: 1, name: null, comment: null },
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
			}
		}
	}
	return `${lines.join("\n")}\n`;
}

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

		if (field === "Arguments" && parts.length >= 5) {
			const argument = definition.arguments.find((item) => item.index === Number(parts[3]));
			if (!argument) return mismatch(change.Path);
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
}

/** Démarre le faux daemon sur 127.0.0.1 (port libre). */
export function startFakeDaemon(state: FakeModelState = initialState()): RunningFakeDaemon {
	let inFlight = 0;
	const counters = { maxInFlight: 0, requests: 0 };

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
				if (url.pathname === "/api/analysis" && request.method === "POST") {
					const body = (await request.json()) as {
						analysis?: string;
						epoch?: number;
						configuration?: { "apply-diff"?: string };
					};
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
		get requests() {
			return counters.requests;
		},
	};
}
