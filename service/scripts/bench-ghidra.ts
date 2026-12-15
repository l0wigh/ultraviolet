#!/usr/bin/env bun
/**
 * Bench de non-régression du moteur Ghidra (plan G0, point 5).
 *
 * Contre une API Ultraviolet qui tourne déjà, sur un binaire (`ls-x64` par
 * défaut), il mesure :
 *   (a) `import_ms`     : de l'envoi du binaire (`POST /api/uv/projects`,
 *                         engine=ghidra) jusqu'au premier statut `ready` ;
 *   (b) `edit_p50_ms`   : médiane de 10 renommages successifs de la même
 *                         fonction (`POST /api/uv/edits`), chacun chronométré
 *                         jusqu'à la réponse 2xx ;
 *   (c) `decompile_ms`  : un `GET /api/uv/code/decompile?function=…` (le C d'une
 *                         fonction ; c'est la route que sert aussi Ghidra).
 *
 * Sortie : stdout = EXACTEMENT une ligne JSON
 *   {"import_ms":…,"edit_p50_ms":…,"decompile_ms":…,"open_undecompiled_ms":…}
 * (entiers, en ms). Tout le reste (progression, erreurs) va sur stderr. Code
 * retour non nul au moindre échec. Le projet `bench-<timestamp>-<binaire>` est
 * supprimé à la fin (`DELETE /api/uv/projects/<id>`), sauf avec `--keep`.
 * Le script n'écrit aucun fichier.
 *
 * Usage :
 *   bun run scripts/bench-ghidra.ts [--url http://127.0.0.1:7778]
 *     [--binary test/fixtures/corpus/ls-x64] [--keep] [--timeout-min 30]
 * Variables d'environnement : UV_URL, UV_BENCH_BINARY.
 */
import { basename, resolve } from "node:path";

export const DEFAULT_URL = "http://127.0.0.1:7778";
/** `service/test/fixtures/corpus/ls-x64`, relatif à ce fichier. */
export const DEFAULT_BINARY = resolve(import.meta.dir, "../test/fixtures/corpus/ls-x64");
export const DEFAULT_TIMEOUT_MIN = 30;
export const RENAME_COUNT = 10;
/** Pas de polling du statut du projet : borne la précision de `import_ms`. */
const POLL_MS = 250;
/** Délai d'une requête isolée (édition, C, liste…), hors attente de `ready`. */
const REQUEST_TIMEOUT_MS = 10 * 60_000;

export interface BenchOptions {
	url: string;
	binary: string;
	keep: boolean;
	timeoutMs: number;
	pollMs?: number;
	log?: (message: string) => void;
}

export interface BenchResult {
	import_ms: number;
	edit_p50_ms: number;
	decompile_ms: number;
	/**
	 * Ouverture (GET du C) de la **plus grosse** fonction, juste après l'ouverture du projet :
	 * le préchauffage décompile par taille croissante, c'est donc la dernière : elle n'est pas
	 * encore décompilée et la requête passe devant (G2). `null` si la liste n'a pas de taille.
	 */
	open_undecompiled_ms: number | null;
}

export class BenchError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "BenchError";
	}
}

/** Entrée de `GET /api/uv/index/functions` (`functions[]`). */
export interface FunctionEntry {
	id: string;
	address: string;
	name: string;
	size?: number;
}

// ------------------------------------------------------------------ pur

/** Médiane (moyenne des deux valeurs centrales si le nombre est pair). */
export function median(values: readonly number[]): number {
	if (values.length === 0) throw new BenchError("median of an empty list");
	const sorted = [...values].sort((a, b) => a - b);
	const middle = Math.floor(sorted.length / 2);
	if (sorted.length % 2 === 1) return sorted[middle]!;
	return (sorted[middle - 1]! + sorted[middle]!) / 2;
}

/**
 * Fonction qu'on renomme : la première `FUN_…` non vide (binaire strippé : les
 * fonctions anonymes de Ghidra), sinon la première fonction non vide qui n'est
 * ni un thunk ni un import.
 */
export function pickEditTarget(functions: readonly FunctionEntry[]): FunctionEntry | null {
	const sized = functions.filter((entry) => (entry.size ?? 0) > 0);
	return (
		sized.find((entry) => /^FUN_[0-9a-fA-F]+$/.test(entry.name)) ??
		sized.find((entry) => !/^thunk_/i.test(entry.name) && entry.id.includes(":Code_")) ??
		null
	);
}

/** Fonction dont on lit le C : la plus grosse des 20 premières (la première en cas d'égalité). */
export function pickDecompileTarget(functions: readonly FunctionEntry[]): FunctionEntry | null {
	let best: FunctionEntry | null = null;
	for (const entry of functions.slice(0, 20)) {
		if (best === null || (entry.size ?? 0) > (best.size ?? 0)) best = entry;
	}
	return best;
}

/** La plus grosse fonction (la dernière que le préchauffage atteint), ou `null` sans tailles. */
export function pickLargestFunction(functions: readonly FunctionEntry[]): FunctionEntry | null {
	let best: FunctionEntry | null = null;
	for (const entry of functions) {
		if ((entry.size ?? 0) > (best?.size ?? 0)) best = entry;
	}
	return best;
}

/**
 * Le renommage a-t-il vraiment été appliqué ? Le moteur Ghidra répond
 * `{action,target,before,after,engine,code}` ou un `EditState`
 * (`undo[]` dont la dernière entrée porte `after`). Toute autre forme est un échec.
 */
export function verifyRename(body: unknown, value: string): void {
	if (typeof body !== "object" || body === null) throw new BenchError("rename: the response is not a JSON object");
	const record = body as Record<string, unknown>;
	if (typeof record.after === "string") {
		if (record.after !== value) {
			throw new BenchError(`rename: the service applied "${record.after}" instead of "${value}"`);
		}
		return;
	}
	if (Array.isArray(record.undo)) {
		const last = record.undo[record.undo.length - 1] as { after?: unknown } | undefined;
		if (last && last.after === value) return;
		throw new BenchError(`rename: the last journal entry is not "${value}"`);
	}
	throw new BenchError("rename: the response carries neither `after` nor `undo[]`: cannot confirm the edit");
}

export function parseArgs(
	argv: readonly string[],
	env: Record<string, string | undefined>,
): BenchOptions | { help: true } {
	let url = env.UV_URL || DEFAULT_URL;
	let binary = env.UV_BENCH_BINARY || DEFAULT_BINARY;
	let keep = false;
	let timeoutMin = DEFAULT_TIMEOUT_MIN;
	const value = (index: number, flag: string): string => {
		const next = argv[index + 1];
		if (next === undefined) throw new BenchError(`${flag} needs a value`);
		return next;
	};
	for (let index = 0; index < argv.length; index++) {
		const arg = argv[index]!;
		const [flag, inline] = arg.startsWith("--") && arg.includes("=") ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)] : [arg, undefined];
		const take = (): string => {
			if (inline !== undefined) return inline;
			index++;
			return value(index - 1, flag);
		};
		if (flag === "--url") url = take();
		else if (flag === "--binary") binary = take();
		else if (flag === "--timeout-min") {
			const parsed = Number(take());
			if (!Number.isFinite(parsed) || parsed <= 0) throw new BenchError("--timeout-min must be a positive number");
			timeoutMin = parsed;
		} else if (flag === "--keep") keep = true;
		else if (flag === "--help" || flag === "-h") return { help: true };
		else throw new BenchError(`unknown option ${arg}`);
	}
	return { url: url.replace(/\/+$/, ""), binary: resolve(binary), keep, timeoutMs: Math.round(timeoutMin * 60_000) };
}

export const USAGE =
	"Usage: bun run scripts/bench-ghidra.ts [--url URL] [--binary PATH] [--keep] [--timeout-min N]\n" +
	`  --url          API Ultraviolet (défaut: $UV_URL ou ${DEFAULT_URL})\n` +
	"  --binary       binaire à importer (défaut: $UV_BENCH_BINARY ou service/test/fixtures/corpus/ls-x64)\n" +
	"  --keep         ne pas supprimer le projet bench à la fin\n" +
	`  --timeout-min  attente maximale de l'état ready (défaut ${DEFAULT_TIMEOUT_MIN})\n`;

// ------------------------------------------------------------------ HTTP

async function call(base: string, method: string, path: string, init: { body?: FormData; json?: unknown } = {}): Promise<Response> {
	const headers: Record<string, string> = {};
	let body: FormData | string | undefined = init.body;
	if (init.json !== undefined) {
		headers["content-type"] = "application/json";
		body = JSON.stringify(init.json);
	}
	let response: Response;
	try {
		response = await fetch(`${base}${path}`, { method, headers, body, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
	} catch (error) {
		throw new BenchError(`${method} ${path}: ${(error as Error).message}`);
	}
	return response;
}

/** Réponse 2xx attendue ; sinon, erreur avec le `{error:{code,message}}` du service. */
async function expectOk(response: Response, label: string): Promise<Response> {
	if (response.ok) return response;
	let detail = "";
	try {
		const text = await response.text();
		try {
			const parsed = JSON.parse(text) as { error?: { code?: string; message?: string } };
			detail = parsed.error ? ` ${parsed.error.code ?? ""}: ${parsed.error.message ?? ""}` : ` ${text.slice(0, 200)}`;
		} catch {
			detail = ` ${text.slice(0, 200)}`;
		}
	} catch {
		// corps illisible : le statut suffit
	}
	throw new BenchError(`${label} → HTTP ${response.status}${detail}`);
}

async function jsonOf<T>(response: Response, label: string): Promise<T> {
	try {
		return (await response.json()) as T;
	} catch {
		throw new BenchError(`${label}: the response is not JSON`);
	}
}

interface ProjectView {
	id: string;
	status: string;
	error?: string;
}

const sleep = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

// ------------------------------------------------------------------ bench

export async function runBench(options: BenchOptions): Promise<BenchResult> {
	const log = options.log ?? ((message: string) => console.error(message));
	const base = options.url.replace(/\/+$/, "");
	const pollMs = options.pollMs ?? POLL_MS;

	const file = Bun.file(options.binary);
	if (!(await file.exists())) throw new BenchError(`binary not found: ${options.binary}`);
	const bytes = new Uint8Array(await file.arrayBuffer());
	if (bytes.byteLength === 0) throw new BenchError(`binary is empty: ${options.binary}`);

	// Nom de projet = nom du fichier importé (le service ne connaît pas d'autre nom).
	const projectName = `bench-${Date.now()}-${basename(options.binary)}`;
	let projectId: string | null = null;
	try {
		// (a) import jusqu'à `ready`
		log(`import: ${projectName} (${bytes.byteLength} bytes) → ${base}`);
		const form = new FormData();
		form.append("file", new Blob([bytes]), projectName);
		form.append("engine", "ghidra");
		const importStart = performance.now();
		const created = await jsonOf<ProjectView>(
			await expectOk(await call(base, "POST", "/api/uv/projects", { body: form }), "POST /api/uv/projects"),
			"POST /api/uv/projects",
		);
		if (typeof created.id !== "string" || created.id.length === 0) throw new BenchError("POST /api/uv/projects: no project id in the response");
		projectId = created.id;
		const idPath = encodeURIComponent(projectId);
		const deadline = importStart + options.timeoutMs;
		let status = created.status;
		let lastLog = importStart;
		let current: ProjectView = created;
		while (status !== "ready") {
			if (status === "failed" || status === "cancelled") {
				throw new BenchError(`import ${status}${current.error ? `: ${current.error}` : ""}`);
			}
			if (performance.now() > deadline) {
				throw new BenchError(`import did not reach "ready" within ${Math.round(options.timeoutMs / 1000)} s (last status: ${status})`);
			}
			await sleep(pollMs);
			current = await jsonOf<ProjectView>(
				await expectOk(await call(base, "GET", `/api/uv/projects/${idPath}`), "GET /api/uv/projects/<id>"),
				"GET /api/uv/projects/<id>",
			);
			status = current.status;
			if (performance.now() - lastLog >= 15_000) {
				lastLog = performance.now();
				log(`import: ${status} (${Math.round((lastLog - importStart) / 1000)} s)`);
			}
		}
		const importMs = Math.round(performance.now() - importStart);
		log(`import: ready after ${importMs} ms`);

		// ouverture du projet (non chronométrée) + choix des fonctions
		await expectOk(await call(base, "POST", `/api/uv/projects/${idPath}/open`), "POST /api/uv/projects/<id>/open");
		const listing = await jsonOf<{ functions?: FunctionEntry[] }>(
			await expectOk(await call(base, "GET", "/api/uv/index/functions"), "GET /api/uv/index/functions"),
			"GET /api/uv/index/functions",
		);
		const functions = listing.functions ?? [];
		const editTarget = pickEditTarget(functions);
		if (!editTarget) throw new BenchError(`no function to rename among ${functions.length} listed`);
		const decompileTarget = pickDecompileTarget(functions);
		if (!decompileTarget) throw new BenchError("no function to decompile");
		log(`edit target: ${editTarget.name} ${editTarget.id}; decompile target: ${decompileTarget.name} ${decompileTarget.id}`);

		// (d) ouverture d'une fonction pas encore décompilée (G2) : avant tout le reste, le préchauffage
		// n'a pas eu le temps d'y arriver ; la requête de l'utilisateur passe devant.
		const largest = pickLargestFunction(functions);
		let openUndecompiledMs: number | null = null;
		if (largest) {
			// La session démarre à l'ouverture du projet (~9 s, hors mesure : l'utilisateur la
			// subit une fois, pas à chaque fonction). `decompiled.done > 0` = session prête.
			const sessionDeadline = Date.now() + 90_000;
			let progress = { done: 0, total: 0 };
			while (Date.now() < sessionDeadline) {
				const status = await jsonOf<{ decompiled?: { done: number; total: number } }>(
					await expectOk(await call(base, "GET", "/api/uv/index/status"), "GET /api/uv/index/status"),
					"GET /api/uv/index/status",
				);
				progress = status.decompiled ?? progress;
				if (!status.decompiled || progress.done > 0) break; // export complet : rien à attendre
				await new Promise((resolve) => setTimeout(resolve, 50));
			}
			log(`session ready: decompiled ${progress.done}/${progress.total} when the largest function is requested`);
			const openStart = performance.now();
			const opened = await expectOk(
				await call(base, "GET", `/api/uv/code/decompile?function=${encodeURIComponent(largest.id)}`),
				"GET /api/uv/code/decompile (largest function)",
			);
			const openedBody = await jsonOf<{ code?: unknown }>(opened, "GET /api/uv/code/decompile (largest function)");
			openUndecompiledMs = Math.round(performance.now() - openStart);
			if (typeof openedBody.code !== "string" || openedBody.code.length === 0) {
				throw new BenchError("GET /api/uv/code/decompile (largest function): empty or missing `code`");
			}
			log(`open undecompiled: ${largest.name} (${largest.size} octets) ${openUndecompiledMs} ms`);
		}

		// (b) 10 renommages successifs de la même fonction
		const samples: number[] = [];
		for (let index = 0; index < RENAME_COUNT; index++) {
			const value = `bench_rename_${index}`;
			const start = performance.now();
			const response = await expectOk(
				await call(base, "POST", "/api/uv/edits", { json: { action: "rename", target: editTarget.id, value } }),
				`POST /api/uv/edits (rename → ${value})`,
			);
			const elapsed = performance.now() - start;
			verifyRename(await jsonOf<unknown>(response, "POST /api/uv/edits"), value);
			samples.push(elapsed);
			log(`edit ${index + 1}/${RENAME_COUNT}: ${Math.round(elapsed)} ms`);
		}
		const editP50 = Math.round(median(samples));

		// (c) C d'une fonction
		const decompileStart = performance.now();
		const decompiled = await expectOk(
			await call(base, "GET", `/api/uv/code/decompile?function=${encodeURIComponent(decompileTarget.id)}`),
			"GET /api/uv/code/decompile",
		);
		const decompiledBody = await jsonOf<{ code?: unknown }>(decompiled, "GET /api/uv/code/decompile");
		const decompileMs = Math.round(performance.now() - decompileStart);
		if (typeof decompiledBody.code !== "string" || decompiledBody.code.length === 0) {
			throw new BenchError("GET /api/uv/code/decompile: empty or missing `code`");
		}
		log(`decompile: ${decompileMs} ms`);

		return { import_ms: importMs, edit_p50_ms: editP50, decompile_ms: decompileMs, open_undecompiled_ms: openUndecompiledMs };
	} finally {
		if (projectId !== null && !options.keep) {
			try {
				const response = await call(base, "DELETE", `/api/uv/projects/${encodeURIComponent(projectId)}`);
				if (response.status !== 204 && response.status !== 404) {
					log(`cleanup: DELETE project ${projectId} → HTTP ${response.status}`);
				} else {
					log(`cleanup: project ${projectId} deleted`);
				}
			} catch (error) {
				log(`cleanup: DELETE project ${projectId} failed: ${(error as Error).message}`);
			}
		} else if (projectId !== null) {
			log(`kept project ${projectId} (${projectName})`);
		}
	}
}

/** Point d'entrée : code retour 0 (une ligne JSON sur stdout), 1 (échec), 2 (usage). */
export async function main(argv: readonly string[], env: Record<string, string | undefined>): Promise<number> {
	let options: BenchOptions | { help: true };
	try {
		options = parseArgs(argv, env);
	} catch (error) {
		console.error(`bench-ghidra: ${(error as Error).message}\n${USAGE}`);
		return 2;
	}
	if ("help" in options) {
		console.error(USAGE);
		return 0;
	}
	try {
		const result = await runBench(options);
		process.stdout.write(`${JSON.stringify({ import_ms: result.import_ms, edit_p50_ms: result.edit_p50_ms, decompile_ms: result.decompile_ms, open_undecompiled_ms: result.open_undecompiled_ms })}\n`);
		return 0;
	} catch (error) {
		console.error(`bench-ghidra: FAILED: ${(error as Error).message}`);
		return 1;
	}
}

if (import.meta.main) {
	process.exit(await main(process.argv.slice(2), process.env));
}
