/**
 * Diff de versions (bloc G14, contrat `docs/CONTRACT-diff.md`) : logique **pure** et orchestration sans HTTP.
 *
 * - validation des corps (`POST /diff`, `POST /diff/apply`) ;
 * - tâche de comparaison (`DiffTask`) : exports `.gzf` par les sessions, processus `analyzeHeadless` lu ligne à ligne
 *   (`UV-DIFF-STEP i/n libellé`), conversion des adresses Ghidra → adresses du service **de chaque projet**, ménage du dossier ;
 * - transfert d'annotations (`runApply`) : `diff.read` sur la source, puis l'enchaînement d'un run de script G12 sur la destination.
 *
 * `service.ts` ne fait que brancher les hôtes (sessions, moteur, journal) sur ces fonctions.
 */
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { killProcessGroup } from "../process";
import { SessionError } from "./ghidra-session";
import { parseAddress } from "./ghidra-types";

// ------------------------------------------------------------------ constantes

export const MAX_DIFF_RUNS = 10;
export const MAX_APPLY_MATCHES = 5000;
/** Le processus de comparaison est tué au-delà (fonctions nombreuses, BSim). */
export const DIFF_TIMEOUT_MS = 30 * 60 * 1000;
export const WHAT_VALUES = ["names", "signatures", "comments", "types"] as const;
export type DiffWhat = (typeof WHAT_VALUES)[number];

export const DIFF_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-request": 400,
	"same-project": 400,
	"invalid-what": 400,
	"project-not-found": 404,
	"function-not-found": 404,
	"diff-not-found": 404,
	"project-not-ready": 409,
	"analysis-running": 409,
	"script-running": 409,
	"diff-running": 409,
	"unsupported-for-engine": 422,
	"apply-failed": 500,
	"session-unavailable": 503,
};

export const NEEDS_GHIDRA_MESSAGE = "Version diff needs the Ghidra engine.";
export const SAME_PROJECT_MESSAGE = "Pick two different projects.";
export const DIFF_RUNNING_MESSAGE = "A comparison is already running.";

export const STEP_PREPARING_SOURCE = "Preparing source";
export const STEP_PREPARING_DESTINATION = "Preparing destination";
export const STEP_COLLECTING = "Collecting results";
/** Pas prévus avant que le script annonce `n` : 2 exports, 4 corrélateurs sans serveur, le recueil. */
export const DEFAULT_STEPS = 7;

export const incompatibleMessage = (source: string, destination: string): string =>
	`Comparison failed: incompatible architectures between ${source} and ${destination}.`;

// ------------------------------------------------------------------ corps de requête

export type Fail = { ok: false; code: string; message: string; status: number };
const fail = (code: string, message: string): Fail => ({ ok: false, code, message, status: DIFF_ERROR_STATUS[code] ?? 400 });

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const isName = (value: unknown): value is string => typeof value === "string" && value.trim() !== "";

/** `POST /api/uv/diff` : `{source, destination}` (identifiants de projet différents). */
export function parseDiffBody(raw: unknown): { ok: true; source: string; destination: string } | Fail {
	if (!isRecord(raw)) return fail("invalid-request", "The request body must be a JSON object.");
	if (!isName(raw.source)) return fail("invalid-request", "source must be a project id.");
	if (!isName(raw.destination)) return fail("invalid-request", "destination must be a project id.");
	if (raw.source === raw.destination) return fail("same-project", SAME_PROJECT_MESSAGE);
	return { ok: true, source: raw.source, destination: raw.destination };
}

export interface ApplyMatch {
	/** Adresses du service (une par projet), normalisées `0x…` minuscules. */
	sourceAddress: string;
	destinationAddress: string;
}

export interface ApplyBody {
	source: string;
	destination: string;
	matches: ApplyMatch[];
	what: DiffWhat[];
}

const normalizeAddress = (value: string): string | null => {
	const parsed = parseAddress(value);
	return parsed === null ? null : `0x${parsed.toString(16)}`;
};

/** `POST /api/uv/diff/apply` : `{source, destination, matches, what}`. */
export function parseApplyBody(raw: unknown): ({ ok: true } & ApplyBody) | Fail {
	if (!isRecord(raw)) return fail("invalid-request", "The request body must be a JSON object.");
	if (!isName(raw.source)) return fail("invalid-request", "source must be a project id.");
	if (!isName(raw.destination)) return fail("invalid-request", "destination must be a project id.");
	if (raw.source === raw.destination) return fail("invalid-request", SAME_PROJECT_MESSAGE);
	if (!Array.isArray(raw.matches) || raw.matches.length === 0) return fail("invalid-request", "matches must be a non-empty array.");
	if (raw.matches.length > MAX_APPLY_MATCHES) return fail("invalid-request", `matches must hold at most ${MAX_APPLY_MATCHES} entries.`);
	const matches: ApplyMatch[] = [];
	for (const entry of raw.matches) {
		if (!isRecord(entry) || typeof entry.sourceAddress !== "string" || typeof entry.destinationAddress !== "string") {
			return fail("invalid-request", "Each match needs a sourceAddress and a destinationAddress.");
		}
		const sourceAddress = normalizeAddress(entry.sourceAddress);
		const destinationAddress = normalizeAddress(entry.destinationAddress);
		if (sourceAddress === null || destinationAddress === null) return fail("invalid-request", "A match address is not a valid address.");
		matches.push({ sourceAddress, destinationAddress });
	}
	if (!Array.isArray(raw.what)) return fail("invalid-request", "what must be an array.");
	if (raw.what.length === 0) return fail("invalid-what", "what must name at least one of names, signatures, comments, types.");
	const what: DiffWhat[] = [];
	for (const value of raw.what) {
		if (typeof value !== "string" || !(WHAT_VALUES as readonly string[]).includes(value)) {
			return fail("invalid-what", "what can only hold names, signatures, comments or types.");
		}
		if (what.includes(value as DiffWhat)) return fail("invalid-what", "what must not repeat a value.");
		what.push(value as DiffWhat);
	}
	return { ok: true, source: raw.source, destination: raw.destination, matches, what };
}

/** Libellé de journal : `Applied names and comments from <source>` (ordre canonique, `, ` et ` and ` avant le dernier). */
export function applyLabel(what: readonly DiffWhat[], source: string): string {
	const ordered = WHAT_VALUES.filter((value) => what.includes(value));
	const list = ordered.length <= 1 ? ordered.join("") : `${ordered.slice(0, -1).join(", ")} and ${ordered[ordered.length - 1]}`;
	return `Applied ${list} from ${source}`;
}

// ------------------------------------------------------------------ progression

export interface StepLine {
	index: number;
	steps: number;
	label: string;
}

/** `UV-DIFF-STEP 2/5 Exact Function Instructions` → `{index: 2, steps: 5, label}` ; autre ligne : `null`. */
export function parseStepLine(line: string): StepLine | null {
	const match = /^UV-DIFF-STEP\s+(\d+)\/(\d+)\s+(.+?)\s*$/.exec(line.trim());
	if (!match) return null;
	const index = Number(match[1]);
	const steps = Number(match[2]);
	if (!Number.isInteger(index) || !Number.isInteger(steps) || index < 1 || steps < index) return null;
	return { index, steps, label: readableStep(match[3]!) };
}

/** Texte lisible du pas : sans nom interne (`Exact Function Bytes Match` → `Exact Function Bytes`, `BSim Function Matching` → `BSim`). */
export function readableStep(label: string): string {
	const text = label.trim();
	if (/^bsim\b/i.test(text)) return "BSim";
	return text.replace(/\s+Match(?:ing)?$/i, "");
}

// ------------------------------------------------------------------ résultat

export interface DiffMatch {
	sourceFunction: string;
	sourceAddress: string;
	destinationFunction: string;
	destinationAddress: string;
	score: number;
	status: "identical" | "changed";
}

export interface DiffUnmatched {
	side: "source" | "destination";
	function: string;
	address: string;
}

export interface DiffCorrelator {
	name: string;
	status: "ran" | "skipped" | "failed";
	matches?: number;
	reason?: string;
}

export interface DiffResult {
	matches: DiffMatch[];
	unmatched: DiffUnmatched[];
	correlators: DiffCorrelator[];
	counts: { identical: number; changed: number; unmatched: number };
}

export interface AddressConverters {
	/** Adresse Ghidra → adresse du service du projet source / destination. */
	source: (ghidraAddress: string) => string;
	destination: (ghidraAddress: string) => string;
}

const addressValue = (address: string): number => parseAddress(address) ?? Number.MAX_SAFE_INTEGER;

/**
 * `result.json` du script (adresses **Ghidra**) → `result` de l'API (adresses du service, une carte par projet).
 * `{error: {code}}` : `incompatible-programs` ou `diff-failed`. `null` : fichier illisible.
 */
export function convertDiffResult(
	raw: unknown,
	convert: AddressConverters,
	names: { source: string; destination: string },
): { ok: true; result: DiffResult } | { ok: false; code: string; message: string } | null {
	if (!isRecord(raw)) return null;
	if (isRecord(raw.error)) {
		if (raw.error.code === "incompatible-programs") {
			return { ok: false, code: "incompatible-programs", message: incompatibleMessage(names.source, names.destination) };
		}
		const message = typeof raw.error.message === "string" && raw.error.message !== "" ? raw.error.message : "The comparison did not complete.";
		return { ok: false, code: "diff-failed", message: `Comparison failed: ${message}` };
	}
	if (!Array.isArray(raw.matches) || !Array.isArray(raw.unmatched)) return null;
	const matches: DiffMatch[] = [];
	for (const entry of raw.matches) {
		if (!isRecord(entry) || typeof entry.sourceAddress !== "string" || typeof entry.destinationAddress !== "string") return null;
		const score = typeof entry.score === "number" && Number.isFinite(entry.score) ? entry.score : 0;
		matches.push({
			sourceFunction: String(entry.sourceFunction ?? ""),
			sourceAddress: convert.source(entry.sourceAddress),
			destinationFunction: String(entry.destinationFunction ?? ""),
			destinationAddress: convert.destination(entry.destinationAddress),
			score,
			status: entry.status === "identical" ? "identical" : "changed",
		});
	}
	const unmatched: DiffUnmatched[] = [];
	for (const entry of raw.unmatched) {
		if (!isRecord(entry) || typeof entry.address !== "string") return null;
		const side = entry.side === "destination" ? "destination" : "source";
		unmatched.push({ side, function: String(entry.function ?? ""), address: convert[side](entry.address) });
	}
	const correlators: DiffCorrelator[] = [];
	for (const entry of Array.isArray(raw.correlators) ? raw.correlators : []) {
		if (!isRecord(entry) || typeof entry.name !== "string") continue;
		const status = entry.status === "skipped" || entry.status === "failed" ? entry.status : "ran";
		correlators.push({
			name: readableStep(entry.name),
			status,
			...(typeof entry.matches === "number" ? { matches: entry.matches } : {}),
			...(typeof entry.reason === "string" ? { reason: entry.reason } : {}),
		});
	}
	// Tableau trié par adresse source ; les fonctions sans correspondance ensuite (source puis destination).
	matches.sort((a, b) => addressValue(a.sourceAddress) - addressValue(b.sourceAddress));
	unmatched.sort((a, b) => (a.side === b.side ? addressValue(a.address) - addressValue(b.address) : a.side === "source" ? -1 : 1));
	const identical = matches.filter((match) => match.status === "identical").length;
	return { ok: true, result: { matches, unmatched, correlators, counts: { identical, changed: matches.length - identical, unmatched: unmatched.length } } };
}

// ------------------------------------------------------------------ processus

export interface HeadlessHandle {
	pid: number;
	kill: () => void;
	/** Code de sortie (`-1` : tué par le délai). */
	exited: Promise<{ code: number; timedOut: boolean }>;
}

/**
 * Lance `analyzeHeadless` en chef de groupe (tué avec ses enfants) et rend ses lignes de sortie une à une.
 * Les derniers octets de stderr sont vidés pour que le processus ne bloque jamais sur un tube plein.
 */
export function spawnHeadless(command: string[], onLine: (line: string) => void, timeoutMs = DIFF_TIMEOUT_MS): HeadlessHandle {
	const proc = Bun.spawn(command, {
		stdout: "pipe",
		stderr: "pipe",
		stdin: "ignore",
		detached: true,
		env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
	});
	let timedOut = false;
	const timer = setTimeout(() => {
		timedOut = true;
		killProcessGroup(proc.pid);
	}, timeoutMs);
	(timer as { unref?: () => void }).unref?.();
	const reading = (async () => {
		const decoder = new TextDecoder();
		let pending = "";
		try {
			for await (const chunk of proc.stdout as ReadableStream<Uint8Array>) {
				pending += decoder.decode(chunk, { stream: true });
				let newline: number;
				while ((newline = pending.indexOf("\n")) >= 0) {
					onLine(pending.slice(0, newline).replace(/\r$/, ""));
					pending = pending.slice(newline + 1);
				}
			}
		} catch {
			// flux interrompu : le processus est mort
		}
		if (pending !== "") onLine(pending);
	})();
	void (async () => {
		try {
			for await (const _ of proc.stderr as ReadableStream<Uint8Array>) void _;
		} catch {
			// idem
		}
	})();
	const exited = (async () => {
		const code = await proc.exited;
		await reading;
		clearTimeout(timer);
		return { code, timedOut };
	})();
	return { pid: proc.pid, kill: () => killProcessGroup(proc.pid), exited };
}

// ------------------------------------------------------------------ tâche de comparaison

export type DiffStatus = "running" | "done" | "failed" | "cancelled";

/** Échec d'une étape de la comparaison : `{code, message}` de l'API. */
export class DiffRunError extends Error {
	readonly code: string;
	constructor(code: string, message: string) {
		super(message);
		this.code = code;
	}
}

export interface DiffRunHost {
	/** Dossier du run : `<volume>/diff/<diffId>`. */
	dir: string;
	/** `analyzeHeadless` et dossier des scripts. */
	analyze: string;
	scripts: string;
	/** `save` puis `interop.exportGzf {path}` ; lève `DiffRunError("export-failed", …)`. */
	exportProject: (side: "source" | "destination", file: string) => Promise<void>;
	/** Cartes d'adresses des deux projets, lues une fois le processus fini. `null` : modèle indisponible. */
	converters: () => Promise<AddressConverters | null>;
	/** Pour les tests : processus remplaçable. */
	spawn?: typeof spawnHeadless;
}

export interface DiffTaskInfo {
	diffId: string;
	source: { id: string; name: string };
	destination: { id: string; name: string };
}

export class DiffTask {
	readonly info: DiffTaskInfo;
	readonly startedAt = new Date().toISOString();
	#status: DiffStatus = "running";
	#step: string = STEP_PREPARING_SOURCE;
	#stepIndex = 1;
	#steps = DEFAULT_STEPS;
	#finishedAt: string | undefined;
	#error: { code: string; message: string } | undefined;
	#result: DiffResult | undefined;
	#handle: HeadlessHandle | null = null;
	#settled = false;
	#dir = "";
	#whenSettled!: () => void;
	readonly settled: Promise<void>;

	constructor(info: DiffTaskInfo) {
		this.info = info;
		this.settled = new Promise((resolve) => {
			this.#whenSettled = resolve;
		});
	}

	/** Tant que le dossier n'est pas supprimé et le processus fini : une autre comparaison est refusée. */
	get active(): boolean {
		return !this.#settled;
	}

	get status(): DiffStatus {
		return this.#status;
	}

	/** Corps de `GET /api/uv/diff/<id>`. */
	body(): Record<string, unknown> {
		return {
			diffId: this.info.diffId,
			source: this.info.source.id,
			destination: this.info.destination.id,
			status: this.#status,
			step: this.#step,
			stepIndex: this.#stepIndex,
			steps: this.#steps,
			startedAt: this.startedAt,
			...(this.#finishedAt ? { finishedAt: this.#finishedAt } : {}),
			...(this.#error ? { error: this.#error } : {}),
			...(this.#result ? { result: this.#result } : {}),
		};
	}

	/** `true` si le run tournait : il passe `cancelled`, le processus est tué ; le dossier part à la fin de `run`. */
	cancel(): boolean {
		if (this.#status !== "running") return false;
		this.#status = "cancelled";
		this.#finishedAt = new Date().toISOString();
		this.#handle?.kill();
		return true;
	}

	/** Arrêt du service : annule et supprime le dossier sans attendre. */
	abandon(): void {
		this.cancel();
		if (this.#dir) rmSync(this.#dir, { recursive: true, force: true });
	}

	#fail(code: string, message: string): void {
		if (this.#status !== "running") return;
		this.#status = "failed";
		this.#error = { code, message };
		this.#finishedAt = new Date().toISOString();
	}

	#setStep(label: string, index: number, steps: number): void {
		if (this.#status !== "running") return;
		this.#step = label;
		this.#steps = Math.max(steps, index);
		this.#stepIndex = Math.min(index, this.#steps);
	}

	/** Une ligne du processus : seul `UV-DIFF-STEP i/n libellé` compte (étapes 1 et 2 = exports). */
	#onLine(line: string): void {
		const step = parseStepLine(line);
		if (!step) return;
		const collecting = step.label === STEP_COLLECTING;
		this.#setStep(step.label, 2 + step.index, 2 + step.steps + (collecting ? 0 : 1));
	}

	/** Déroulé complet (contrat §1) ; ne lève jamais ; le dossier du run est supprimé quoi qu'il arrive. */
	async run(host: DiffRunHost): Promise<void> {
		this.#dir = host.dir;
		try {
			mkdirSync(join(host.dir, "proj"), { recursive: true });
			const source = join(host.dir, "source.gzf");
			const destination = join(host.dir, "destination.gzf");
			this.#setStep(STEP_PREPARING_SOURCE, 1, DEFAULT_STEPS);
			await host.exportProject("source", source);
			if (this.#status !== "running") return;
			this.#setStep(STEP_PREPARING_DESTINATION, 2, DEFAULT_STEPS);
			await host.exportProject("destination", destination);
			if (this.#status !== "running") return;
			if (!existsSync(source) || !existsSync(destination)) throw new DiffRunError("export-failed", "Comparison failed: a project could not be exported.");

			const resultFile = join(host.dir, "result.json");
			const handle = (host.spawn ?? spawnHeadless)(
				[
					host.analyze,
					join(host.dir, "proj"),
					"diff",
					"-import",
					source,
					destination,
					"-noanalysis",
					"-scriptPath",
					host.scripts,
					"-postScript",
					"UvVersionDiff.java",
					resultFile,
				],
				(line) => this.#onLine(line),
			);
			this.#handle = handle;
			// Annulé entre le lancement et l'affectation : on n'attend pas la fin du délai.
			if (this.#status !== "running") handle.kill();
			const exit = await handle.exited;
			this.#handle = null;
			if (this.#status !== "running") return;
			if (exit.timedOut) throw new DiffRunError("diff-failed", "Comparison failed: the comparison took too long.");
			if (exit.code !== 0 || !existsSync(resultFile)) throw new DiffRunError("diff-failed", "Comparison failed: the comparison did not produce a result.");

			this.#setStep(STEP_COLLECTING, this.#steps, this.#steps);
			let raw: unknown;
			try {
				raw = JSON.parse(readFileSync(resultFile, "utf8"));
			} catch {
				throw new DiffRunError("diff-failed", "Comparison failed: the result could not be read.");
			}
			const converters = await host.converters();
			if (!converters) throw new DiffRunError("diff-failed", "Comparison failed: the project models are not available.");
			const converted = convertDiffResult(raw, converters, { source: this.info.source.name, destination: this.info.destination.name });
			if (!converted) throw new DiffRunError("diff-failed", "Comparison failed: the result is not valid.");
			if (!converted.ok) throw new DiffRunError(converted.code, converted.message);
			if (this.#status !== "running") return;
			this.#result = converted.result;
			this.#status = "done";
			this.#finishedAt = new Date().toISOString();
		} catch (error) {
			if (error instanceof DiffRunError) this.#fail(error.code, error.message);
			else this.#fail("diff-failed", `Comparison failed: ${(error as Error).message}`);
		} finally {
			this.#handle?.kill();
			this.#handle = null;
			rmSync(host.dir, { recursive: true, force: true });
			this.#settled = true;
			this.#whenSettled();
		}
	}
}

/** Les 10 derniers runs (en mémoire) ; un run actif n'est jamais évincé. */
export class DiffRuns {
	readonly #runs = new Map<string, DiffTask>();

	add(task: DiffTask): void {
		this.#runs.set(task.info.diffId, task);
		for (const [id, run] of this.#runs) {
			if (this.#runs.size <= MAX_DIFF_RUNS) break;
			if (!run.active) this.#runs.delete(id);
		}
	}

	get(diffId: string): DiffTask | undefined {
		return this.#runs.get(diffId);
	}

	/** La comparaison en cours (une seule à la fois). */
	running(): DiffTask | undefined {
		for (const run of this.#runs.values()) if (run.active) return run;
		return undefined;
	}

	abandon(): void {
		for (const run of this.#runs.values()) run.abandon();
	}

	get size(): number {
		return this.#runs.size;
	}
}

/** Reliquats d'un service arrêté brutalement : tout ce que contient `<volume>/diff` est jeté au démarrage. */
export function cleanDiffDir(root: string): void {
	try {
		rmSync(root, { recursive: true, force: true });
	} catch {
		// volume en lecture seule, etc. : le ménage est au mieux
	}
}

// ------------------------------------------------------------------ transfert d'annotations

export type ApplyOutcome =
	| { ok: true; body: { applied: number; counts: Record<DiffWhat, number>; skipped: Array<{ address: string; reason: string }>; runId: string } }
	| { ok: false; code: string; message: string; status: number; extra?: Record<string, unknown> };

export interface DiffApplyHost {
	sourceName: string;
	/** Adresse du service → adresse Ghidra, par projet (`null` si illisible). */
	sourceToGhidra: (address: string) => string | null;
	destinationToGhidra: (address: string) => string | null;
	/** Adresse Ghidra de la destination → adresse du service. */
	destinationToService: (ghidraAddress: string) => string;
	newRunId: () => string;
	/** `diff.read` sur la source ; `null` : pas de session. */
	read: (payload: Record<string, unknown>) => Promise<Record<string, unknown> | null>;
	/** Copie annulable de la destination (`snapshotScriptState`). */
	snapshot: (runId: string) => Promise<void>;
	lock: () => void;
	unlock: () => void;
	/** `diff.apply` sur la destination (op d'écriture interne : le verrou ne la bloque pas) ; `null` : pas de session. */
	apply: (payload: Record<string, unknown>) => Promise<Record<string, unknown> | null>;
	/** `save` puis ré-export du modèle. */
	exportModel: () => Promise<void>;
	journal: (entry: { runId: string; label: string; at: string }) => void;
	bump: () => void;
	discard: (runId: string) => void;
}

const zeroCounts = (): Record<DiffWhat, number> => ({ names: 0, signatures: 0, comments: 0, types: 0 });
const count = (value: unknown): number => (typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0);

const outcomeOf = (code: string, message: string, extra?: Record<string, unknown>): ApplyOutcome => ({
	ok: false,
	code,
	message,
	status: DIFF_ERROR_STATUS[code] ?? 500,
	...(extra && Object.keys(extra).length > 0 ? { extra } : {}),
});

export function sessionFailure(error: SessionError): ApplyOutcome {
	const { code, message, ...extra } = error.body as Record<string, unknown>;
	return outcomeOf(String(code), String(message), extra);
}

/** Éléments à transférer : ce que `diff.read` a lu, limité à `what`, adressé en Ghidra **destination**. */
export function buildApplyItems(
	body: ApplyBody,
	read: Record<string, unknown>,
	sourceToGhidra: (address: string) => string | null,
	destinationToGhidra: (address: string) => string | null,
): { items: Array<Record<string, unknown>>; skipped: Array<{ address: string; reason: string }> } {
	const bySource = new Map<number, Record<string, unknown>>();
	for (const entry of Array.isArray(read.items) ? read.items : []) {
		if (isRecord(entry) && typeof entry.address === "string") {
			const value = parseAddress(entry.address);
			if (value !== null) bySource.set(value, entry);
		}
	}
	const items: Array<Record<string, unknown>> = [];
	const skipped: Array<{ address: string; reason: string }> = [];
	const seen = new Set<string>();
	for (const match of body.matches) {
		const destination = destinationToGhidra(match.destinationAddress);
		const source = sourceToGhidra(match.sourceAddress);
		if (destination === null || seen.has(destination)) continue;
		seen.add(destination);
		const found = source === null ? undefined : bySource.get(parseAddress(source) ?? -1);
		if (!found || found.found !== true) {
			skipped.push({ address: match.destinationAddress, reason: "Source function not found." });
			continue;
		}
		const item: Record<string, unknown> = { address: destination };
		if (body.what.includes("names") && typeof found.name === "string" && found.name !== "") item.name = found.name;
		if (body.what.includes("signatures") && found.signature !== undefined) {
			item.signature = found.signature;
			if (found.convention !== undefined) item.convention = found.convention;
		}
		if (body.what.includes("comments") && Array.isArray(found.comments) && found.comments.length > 0) item.comments = found.comments;
		if (body.what.includes("types") && Array.isArray(found.types) && found.types.length > 0) item.types = found.types;
		if (Object.keys(item).length > 1) items.push(item);
	}
	return { items, skipped };
}

/**
 * `POST /api/uv/diff/apply`, après les gardes : `diff.read` (source) puis l'enchaînement d'un run de script (destination) —
 * copie, verrou, `diff.apply`, sauvegarde + ré-export, époque, entrée de journal annulable ; copie jetée si rien n'est écrit.
 */
export async function runApply(host: DiffApplyHost, body: ApplyBody): Promise<ApplyOutcome> {
	const runId = host.newRunId();
	const sourceAddresses: string[] = [];
	for (const match of body.matches) {
		const address = host.sourceToGhidra(match.sourceAddress);
		if (address !== null && !sourceAddresses.includes(address)) sourceAddresses.push(address);
	}
	let read: Record<string, unknown> | null;
	try {
		read = await host.read({ addresses: sourceAddresses, what: body.what });
	} catch (error) {
		if (!(error instanceof SessionError)) throw error;
		return sessionFailure(error);
	}
	if (!read) return outcomeOf("session-unavailable", "The ghidra session is not available.");

	const { items, skipped } = buildApplyItems(body, read, host.sourceToGhidra, host.destinationToGhidra);
	const counts = zeroCounts();
	if (items.length === 0) return { ok: true, body: { applied: 0, counts, skipped, runId } };

	try {
		await host.snapshot(runId);
	} catch (error) {
		return outcomeOf("snapshot-failed", `The project could not be prepared for undo: ${(error as Error).message}`);
	}
	host.lock();
	let journaled = false;
	try {
		let written: Record<string, unknown> | null;
		try {
			written = await host.apply({ runId, items });
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			return sessionFailure(error);
		}
		if (!written) return outcomeOf("session-unavailable", "The ghidra session is not available.");
		const applied = isRecord(written.applied) ? written.applied : {};
		for (const key of WHAT_VALUES) counts[key] = count(applied[key]);
		const sentAddresses = new Set(items.map((item) => parseAddress(String(item.address))));
		const skippedAddresses = new Set<number>();
		for (const entry of Array.isArray(written.skipped) ? written.skipped : []) {
			if (!isRecord(entry) || typeof entry.address !== "string" || typeof entry.reason !== "string") continue;
			const value = parseAddress(entry.address);
			if (value !== null && sentAddresses.has(value)) skippedAddresses.add(value);
			skipped.push({ address: host.destinationToService(entry.address), reason: entry.reason });
		}
		const total = WHAT_VALUES.reduce((sum, key) => sum + counts[key], 0);
		// `diff.apply` ne dit pas quelle correspondance a écrit quoi : on retire celles dont l'adresse est signalée.
		const matchesApplied = total === 0 ? 0 : Math.max(1, items.length - skippedAddresses.size);
		if (total > 0) {
			try {
				await host.exportModel();
				host.journal({ runId, label: applyLabel(body.what, host.sourceName), at: new Date().toISOString() });
				journaled = true;
				host.bump();
			} catch (error) {
				return outcomeOf("apply-failed", `The model could not be updated after the transfer: ${(error as Error).message}`);
			}
		}
		return { ok: true, body: { applied: matchesApplied, counts, skipped, runId } };
	} finally {
		if (!journaled) host.discard(runId);
		host.unlock();
	}
}
