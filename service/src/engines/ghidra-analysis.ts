/**
 * Contrôle de l'analyse d'un projet **Ghidra** (bloc G11, `docs/CONTRACT-analysis.md` §1 à §6) : la logique pure et la
 * tâche longue, sans HTTP. Validation des corps de requête, liste d'analyseurs (programme / catalogue), conversion des
 * résultats de la session (adresses Ghidra → adresses du service), `AnalysisTask` (un run : états
 * idle/running/exporting/done/failed/cancelled), détection du type d'un fichier de debug, journal d'analyse (fusion de
 * `analyze.log`, des événements du service et des signets). La session (`analysis.*`, `fid.*`, `debuginfo.*`) est
 * appelée par `service.ts`.
 */
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { ghidraToService, serviceToGhidra } from "./ghidra-types";

// ---------------------------------------------------------------- vocabulaire

/** Statut HTTP des codes d'erreur de la session pour `analysis.*`, `fid.*` et `debuginfo.*` (contrat §6). */
export const ANALYSIS_ERROR_STATUS: Readonly<Record<string, number>> = {
	"analysis-running": 409,
	"script-running": 409,
	"unknown-analyzer": 422,
	"invalid-range": 400,
	"address-not-mapped": 422,
	"debug-info-mismatch": 422,
	"invalid-name": 400,
	"invalid-options": 400,
	"invalid-request": 400,
};

export interface Failure {
	ok: false;
	code: string;
	message: string;
	status: number;
}
const fail = (code: string, message: string, status = ANALYSIS_ERROR_STATUS[code] ?? 400): Failure => ({ ok: false, code, message, status });

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** Plafond d'entrées d'un objet `{nom: bool}` (import et `PUT options`). */
export const MAX_ANALYZER_ENTRIES = 400;
const MAX_NAME_LENGTH = 200;
/** Fonctions renvoyées au plus par `fid` (contrat §3). */
export const FID_FUNCTIONS_CAP = 200;
/** Taille maximale d'un fichier de debug (contrat §4). */
export const MAX_DEBUG_INFO_BYTES = 256 * 1024 * 1024;
/** Délai des opérations longues de la session : `fid.*`, `debuginfo.dwarf` (contrat §6). */
export const LONG_SESSION_TIMEOUT_MS = 10 * 60 * 1000;

// ---------------------------------------------------------------- analyseurs

export interface AnalyzerOption {
	name: string;
	enabled: boolean;
	defaultEnabled: boolean;
	description: string;
}
export interface AnalyzerList {
	engine: "ghidra";
	source: "program" | "catalog";
	analyzers: AnalyzerOption[];
}

/** Objet `{nom: bool}` : `null` s'il n'est pas de cette forme. */
function booleanMap(value: unknown): Record<string, boolean> | null {
	if (!isRecord(value)) return null;
	const entries = Object.entries(value);
	if (entries.length > MAX_ANALYZER_ENTRIES) return null;
	for (const [name, flag] of entries) {
		if (name.length === 0 || name.length > MAX_NAME_LENGTH || typeof flag !== "boolean") return null;
	}
	return Object.fromEntries(entries) as Record<string, boolean>;
}

/** Champ `analyzers` du formulaire d'import : JSON `{nom: bool}`, absent ou vide = aucune surcharge. */
export function parseAnalyzersField(raw: unknown): { ok: true; analyzers: Record<string, boolean> } | Failure {
	if (raw === null || raw === undefined || (typeof raw === "string" && raw.trim().length === 0)) return { ok: true, analyzers: {} };
	const message = `analyzers must be a JSON object of booleans with at most ${MAX_ANALYZER_ENTRIES} entries.`;
	if (typeof raw !== "string") return fail("invalid-analyzers", message, 400);
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return fail("invalid-analyzers", message, 400);
	}
	const analyzers = booleanMap(parsed);
	return analyzers ? { ok: true, analyzers } : fail("invalid-analyzers", message, 400);
}

/** Corps de `PUT /analysis/options` : `{analyzers: {nom: bool}}` (objet vide accepté). */
export function parseOptionsBody(body: unknown): { ok: true; analyzers: Record<string, boolean> } | Failure {
	const analyzers = isRecord(body) ? booleanMap(body.analyzers) : null;
	return analyzers ? { ok: true, analyzers } : fail("invalid-options", "The body must be { analyzers: { \"<name>\": true | false } }.", 400);
}

const byName = (a: AnalyzerOption, b: AnalyzerOption): number => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

/** Liste d'analyseurs de la session, nettoyée et triée par nom ; `null` si la réponse n'est pas une liste. */
export function readAnalyzers(raw: unknown): AnalyzerOption[] | null {
	if (!Array.isArray(raw)) return null;
	const out: AnalyzerOption[] = [];
	for (const entry of raw) {
		if (!isRecord(entry) || typeof entry.name !== "string" || entry.name.length === 0) continue;
		const defaultEnabled = entry.defaultEnabled === true;
		out.push({
			name: entry.name,
			enabled: typeof entry.enabled === "boolean" ? entry.enabled : defaultEnabled,
			defaultEnabled,
			description: typeof entry.description === "string" ? entry.description : "",
		});
	}
	return out.sort(byName);
}

export const CATALOG_FILE = join(import.meta.dir, "ghidra-analyzers-catalog.json");

/** Catalogue sans projet (`scope=catalog`) : `enabled` = `defaultEnabled`. `null` si le fichier manque ou est illisible. */
export function readCatalog(file: string = CATALOG_FILE): AnalyzerList | null {
	try {
		const parsed = JSON.parse(readFileSync(file, "utf8")) as unknown;
		if (!isRecord(parsed) || !Array.isArray(parsed.analyzers)) return null;
		const analyzers = readAnalyzers(parsed.analyzers.map((entry) => (isRecord(entry) ? { ...entry, enabled: entry.defaultEnabled } : entry)));
		return analyzers ? { engine: "ghidra", source: "catalog", analyzers } : null;
	} catch {
		return null;
	}
}

// ---------------------------------------------------------------- relance

export interface RunRequest {
	analyzers?: string[];
	/** Bornes en adresses du service. */
	range?: { start: number; end: number };
}

const HEX = /^0x[0-9a-fA-F]{1,16}$/;

/** Corps de `POST /analysis/run` : `{analyzers?: string[], range?: {start, end}}` (adresses du service, `end` inclus). */
export function parseRunBody(body: unknown): { ok: true; request: RunRequest } | Failure {
	if (!isRecord(body)) return fail("invalid-request", "The body must be a JSON object.", 400);
	const request: RunRequest = {};
	if (body.analyzers !== undefined) {
		const list = body.analyzers;
		if (!Array.isArray(list) || list.length > MAX_ANALYZER_ENTRIES || list.some((name) => typeof name !== "string" || name.length === 0 || name.length > MAX_NAME_LENGTH)) {
			return fail("invalid-request", "analyzers must be an array of analyzer names.", 400);
		}
		request.analyzers = [...new Set(list as string[])];
	}
	if (body.range !== undefined) {
		const range = body.range;
		if (!isRecord(range)) return fail("invalid-range", "range must be { start, end } with hexadecimal addresses.", 400);
		const start = typeof range.start === "string" && HEX.test(range.start.trim()) ? Number.parseInt(range.start.trim().slice(2), 16) : null;
		const end = typeof range.end === "string" && HEX.test(range.end.trim()) ? Number.parseInt(range.end.trim().slice(2), 16) : null;
		if (start === null || end === null) return fail("invalid-range", "range.start and range.end must be hexadecimal addresses such as 0x401000.", 400);
		if (start > end) return fail("invalid-range", "range.start must not be greater than range.end.", 400);
		request.range = { start, end };
	}
	return { ok: true, request };
}

/** Charge utile de `analysis.run` (adresses Ghidra). `null` : une borne ne se convertit pas (hors espace d'adresses). */
export function runPayload(request: RunRequest, imageBase: number, mapBase: number): Record<string, unknown> | null {
	const payload: Record<string, unknown> = {};
	if (request.analyzers) payload.analyzers = request.analyzers;
	if (request.range) {
		const start = serviceToGhidra(`0x${request.range.start.toString(16)}`, imageBase, mapBase);
		const end = serviceToGhidra(`0x${request.range.end.toString(16)}`, imageBase, mapBase);
		if (start === null || end === null || start.startsWith("0x-") || end.startsWith("0x-")) return null;
		payload.start = start;
		payload.end = end;
	}
	return payload;
}

// ---------------------------------------------------------------- progression

export type AnalysisState = "idle" | "running" | "exporting" | "done" | "failed" | "cancelled";
export interface AnalysisStatus {
	state: AnalysisState;
	message: string;
	elapsedMs: number;
	startedAt?: string;
	task?: string;
	error?: string;
	result?: { functionsBefore: number; functionsAfter: number };
}

export const IDLE_STATUS: AnalysisStatus = { state: "idle", message: "No analysis is running", elapsedMs: 0 };

export interface AnalysisJournalEntry {
	source: "analysis" | "fid" | "debug-info";
	level: "info" | "warning" | "error";
	message: string;
	time?: string;
	address?: string;
}

/** Ce que `AnalysisTask` demande à son hôte (le service) : la session, le ré-export, l'époque, la garde d'écriture. */
export interface AnalysisTaskHost {
	/** Une op `analysis.*` de la session ; lève `SessionError` (erreur métier) ou renvoie `null` (pas de session). */
	call(op: string, payload: Record<string, unknown>): Promise<Record<string, unknown> | null>;
	/** Sauvegarde le programme, puis ré-exporte le modèle. */
	exportModel(): Promise<void>;
	/** Époque +1. */
	bump(): void;
	lock(): void;
	unlock(): void;
	/** Messages `MessageLog` de la session, déjà convertis, à conserver dans le journal. */
	collectLog(): Promise<AnalysisJournalEntry[]>;
	/** Entrée du journal d'événements. */
	event(entry: AnalysisJournalEntry): void;
}

/** Interrogations de `analysis.status` consécutives sans réponse avant d'abandonner le run. */
const MAX_POLL_FAILURES = 3;

/**
 * Un run d'analyse relancé (`POST /analysis/run`). `begin` : état `running`, garde d'écriture posée ; la tâche interroge
 * `analysis.status` à intervalle fixe, bascule en `exporting` pendant la sauvegarde et le ré-export (epoch +1), puis
 * `done` / `failed` / `cancelled`. Le dernier état reste lisible jusqu'au run suivant.
 */
export class AnalysisTask {
	#status: AnalysisStatus = { ...IDLE_STATUS };
	#startedMs = 0;
	#finalElapsed: number | null = null;
	#timer: ReturnType<typeof setTimeout> | null = null;
	#failures = 0;
	#stopped = false;
	#functionsBefore = 0;
	#pollMs: number;
	readonly #host: AnalysisTaskHost;

	constructor(host: AnalysisTaskHost, pollMs = 1000) {
		this.#host = host;
		this.#pollMs = pollMs;
	}

	/** Un run est en cours : les écritures sont refusées (`running` ou `exporting`). */
	get active(): boolean {
		return this.#status.state === "running" || this.#status.state === "exporting";
	}

	status(): AnalysisStatus {
		const status = { ...this.#status };
		if (this.#status.state !== "idle") {
			status.elapsedMs = this.#finalElapsed ?? Math.max(0, Date.now() - this.#startedMs);
		}
		return status;
	}

	/** Le run vient d'être accepté par la session. */
	begin(functionsBefore: number): AnalysisStatus {
		this.#startedMs = Date.now();
		this.#finalElapsed = null;
		this.#functionsBefore = functionsBefore;
		this.#failures = 0;
		this.#stopped = false;
		this.#status = { state: "running", message: "Starting the analysis", elapsedMs: 0, startedAt: new Date(this.#startedMs).toISOString() };
		this.#host.lock();
		this.#host.event({ source: "analysis", level: "info", message: "Analysis started", time: this.#status.startedAt as string });
		this.#schedule();
		return this.status();
	}

	/** `true` si la session a accepté l'annulation (seulement pendant `running`). */
	async cancel(): Promise<boolean> {
		if (this.#status.state !== "running") return false;
		const body = await this.#host.call("analysis.cancel", {});
		const cancelled = body?.cancelled === true;
		if (cancelled && this.#status.state === "running") this.#status.message = "Cancelling the analysis";
		return cancelled;
	}

	/** Arrêt du service : plus d'interrogation, la garde est levée. */
	stop(): void {
		this.#stopped = true;
		if (this.#timer) clearTimeout(this.#timer);
		this.#timer = null;
		if (!this.active) return;
		this.#finalElapsed = Math.max(0, Date.now() - this.#startedMs);
		this.#status = { state: "failed", message: "Analysis failed", elapsedMs: this.#finalElapsed, error: "The analysis was interrupted: the project was closed." };
		this.#host.unlock();
	}

	#schedule(): void {
		if (this.#stopped) return;
		this.#timer = setTimeout(() => void this.#tick(), this.#pollMs);
		(this.#timer as { unref?: () => void }).unref?.();
	}

	async #tick(): Promise<void> {
		this.#timer = null;
		if (this.#stopped || this.#status.state !== "running") return;
		let body: Record<string, unknown> | null = null;
		try {
			body = await this.#host.call("analysis.status", {});
		} catch {
			body = null;
		}
		if (this.#stopped) return;
		if (!body) {
			this.#failures += 1;
			if (this.#failures >= MAX_POLL_FAILURES) return this.#conclude("failed", "The analysis session stopped answering.", this.#functionsBefore);
			return this.#schedule();
		}
		this.#failures = 0;
		const state = body.state;
		if (state === "running") {
			if (typeof body.message === "string" && body.message.length > 0 && this.#status.message !== "Cancelling the analysis") this.#status.message = body.message;
			if (typeof body.task === "string" && body.task.length > 0) this.#status.task = body.task;
			else delete this.#status.task;
			return this.#schedule();
		}
		const functions = typeof body.functions === "number" ? body.functions : this.#functionsBefore;
		if (state === "done" || state === "cancelled") return this.#conclude(state, undefined, functions);
		if (state === "failed") return this.#conclude("failed", typeof body.error === "string" && body.error ? body.error : "The analysis failed.", functions);
		// `idle` : la session a été rouverte pendant le run, l'analyse n'existe plus.
		return this.#conclude("failed", "The analysis stopped unexpectedly: the session was restarted.", this.#functionsBefore);
	}

	/** Fin du run côté session : sauvegarde + ré-export (même annulé, les changements sont gardés), puis état final. */
	async #conclude(final: "done" | "failed" | "cancelled", error: string | undefined, functionsAfter: number): Promise<void> {
		this.#status = { ...this.#status, state: "exporting", message: "Updating the model" };
		delete this.#status.task;
		let finalState = final;
		let finalError = error;
		try {
			let entries: AnalysisJournalEntry[] = [];
			try {
				entries = await this.#host.collectLog();
			} catch {
				entries = [];
			}
			for (const entry of entries) this.#host.event(entry);
			await this.#host.exportModel();
			this.#host.bump();
		} catch (failure) {
			finalState = "failed";
			finalError = `The model could not be updated after the analysis: ${(failure as Error).message}`;
		}
		const time = new Date();
		this.#finalElapsed = Math.max(0, time.getTime() - this.#startedMs);
		const result = { functionsBefore: this.#functionsBefore, functionsAfter };
		const startedAt = this.#status.startedAt;
		this.#status = {
			state: finalState,
			message: finalState === "done" ? "Analysis complete" : finalState === "cancelled" ? "Analysis cancelled" : "Analysis failed",
			elapsedMs: this.#finalElapsed,
			...(startedAt ? { startedAt } : {}),
			...(finalState === "failed" ? { error: finalError ?? "The analysis failed." } : { result }),
		};
		this.#host.event({
			source: "analysis",
			level: finalState === "failed" ? "error" : "info",
			message:
				finalState === "done"
					? `Analysis finished: ${functionsAfter} functions (${this.#functionsBefore} before)`
					: finalState === "cancelled"
						? `Analysis cancelled: ${functionsAfter} functions (${this.#functionsBefore} before)`
						: `Analysis failed: ${finalError ?? "unknown error"}`,
			time: time.toISOString(),
		});
		this.#host.unlock();
	}
}

// ---------------------------------------------------------------- FunctionID

export interface FidResult {
	renamed: number;
	scanned: number;
	databases: { name: string; source: "shipped" | "user"; matches: number }[];
	functions: { address: string; before: string; after: string }[];
	message?: string;
}

export const NO_FID_MESSAGE = "No function ID database applies to this program";

/** Corps de `POST /analysis/fid` : `{databases?: string[]}`. */
export function parseFidBody(body: unknown): { ok: true; databases?: string[] } | Failure {
	if (!isRecord(body)) return fail("invalid-request", "The body must be a JSON object.", 400);
	if (body.databases === undefined) return { ok: true };
	const list = body.databases;
	if (!Array.isArray(list) || list.length > 100 || list.some((name) => typeof name !== "string" || name.length === 0 || name.length > 256)) {
		return fail("invalid-request", "databases must be an array of database names.", 400);
	}
	return { ok: true, databases: [...new Set(list as string[])] };
}

const FID_NAME = /^[A-Za-z0-9._-]{1,64}$/;

/** Corps de `POST /analysis/fid/populate` : `{name, library?, version?}`. */
export function parsePopulateBody(body: unknown): { ok: true; payload: { name: string; library?: string; version?: string } } | Failure {
	if (!isRecord(body)) return fail("invalid-request", "The body must be a JSON object.", 400);
	if (typeof body.name !== "string" || !FID_NAME.test(body.name)) {
		return fail("invalid-name", "name must match [A-Za-z0-9._-] and be 1 to 64 characters long.", 400);
	}
	const payload: { name: string; library?: string; version?: string } = { name: body.name };
	for (const key of ["library", "version"] as const) {
		const value = body[key];
		if (value === undefined) continue;
		if (typeof value !== "string" || value.length > 128) return fail("invalid-request", `${key} must be a string of at most 128 characters.`, 400);
		payload[key] = value;
	}
	return { ok: true, payload };
}

/** `FidResult` de la session (adresses Ghidra) → celui du service ; `null` si la réponse est illisible. */
export function convertFidResult(raw: Record<string, unknown>, convert: (address: string) => string): FidResult | null {
	if (typeof raw.renamed !== "number" || !Number.isFinite(raw.renamed)) return null;
	const databases: FidResult["databases"] = [];
	for (const entry of Array.isArray(raw.databases) ? raw.databases : []) {
		if (!isRecord(entry) || typeof entry.name !== "string") continue;
		databases.push({ name: entry.name, source: entry.source === "user" ? "user" : "shipped", matches: typeof entry.matches === "number" ? entry.matches : 0 });
	}
	const functions: FidResult["functions"] = [];
	for (const entry of Array.isArray(raw.functions) ? raw.functions : []) {
		if (!isRecord(entry) || typeof entry.address !== "string") continue;
		if (functions.length >= FID_FUNCTIONS_CAP) break;
		functions.push({ address: convert(entry.address), before: String(entry.before ?? ""), after: String(entry.after ?? "") });
	}
	const message = typeof raw.message === "string" && raw.message.length > 0 ? raw.message : databases.length === 0 ? NO_FID_MESSAGE : undefined;
	return {
		renamed: raw.renamed,
		scanned: typeof raw.scanned === "number" ? raw.scanned : 0,
		databases,
		functions,
		...(message ? { message } : {}),
	};
}

// ---------------------------------------------------------------- informations de debug

export type DebugKind = "dwarf" | "pdb";

/** Lit `length` octets de `file` à `offset` (moins s'il est plus court). */
function readAt(fd: number, offset: number, length: number): Buffer {
	const buffer = Buffer.alloc(length);
	const read = readSync(fd, buffer, 0, length, offset);
	return buffer.subarray(0, read);
}

/** ELF avec au moins une section `.debug_*` ? Lit seulement l'en-tête, la table des sections et `.shstrtab`. */
function elfHasDebugSections(fd: number, size: number): boolean {
	const head = readAt(fd, 0, 64);
	if (head.length < 52 || head.readUInt32BE(0) !== 0x7f454c46) return false;
	const is64 = head[4] === 2;
	const little = head[5] !== 2;
	const u16 = (buffer: Buffer, at: number) => (little ? buffer.readUInt16LE(at) : buffer.readUInt16BE(at));
	const u32 = (buffer: Buffer, at: number) => (little ? buffer.readUInt32LE(at) : buffer.readUInt32BE(at));
	const u64 = (buffer: Buffer, at: number) => Number(little ? buffer.readBigUInt64LE(at) : buffer.readBigUInt64BE(at));
	if (is64 && head.length < 64) return false;
	const shoff = is64 ? u64(head, 0x28) : u32(head, 0x20);
	const shentsize = is64 ? u16(head, 0x3a) : u16(head, 0x2e);
	const shnum = is64 ? u16(head, 0x3c) : u16(head, 0x30);
	const shstrndx = is64 ? u16(head, 0x3e) : u16(head, 0x32);
	const minimum = is64 ? 64 : 40;
	if (shoff === 0 || shnum === 0 || shentsize < minimum || shnum > 4096 || shstrndx >= shnum) return false;
	if (shoff + shnum * shentsize > size) return false;
	const table = readAt(fd, shoff, shnum * shentsize);
	if (table.length < shnum * shentsize) return false;
	const header = (index: number) => table.subarray(index * shentsize, (index + 1) * shentsize);
	const strHeader = header(shstrndx);
	const strOffset = is64 ? u64(strHeader, 0x18) : u32(strHeader, 0x10);
	const strSize = is64 ? u64(strHeader, 0x20) : u32(strHeader, 0x14);
	if (strSize === 0 || strSize > 4 * 1024 * 1024 || strOffset + strSize > size) return false;
	const names = readAt(fd, strOffset, strSize);
	for (let index = 0; index < shnum; index += 1) {
		const at = u32(header(index), 0);
		if (at >= names.length) continue;
		const end = names.indexOf(0, at);
		const name = names.toString("latin1", at, end < 0 ? names.length : end);
		if (name.startsWith(".debug_") || name.startsWith(".zdebug_")) return true;
	}
	return false;
}

/** Type d'un fichier de debug reconnu **par les octets** (contrat §4), `null` sinon. */
export function detectDebugKind(file: string): DebugKind | null {
	let fd: number | null = null;
	try {
		fd = openSync(file, "r");
		const size = statSync(file).size;
		const magic = readAt(fd, 0, 32);
		if (magic.toString("latin1", 0, 4) === "BSJB" || magic.toString("latin1").startsWith("Microsoft C/C++ MSF")) return "pdb";
		return elfHasDebugSections(fd, size) ? "dwarf" : null;
	} catch {
		return null;
	} finally {
		if (fd !== null) closeSync(fd);
	}
}

/** Nom de fichier sûr pour `<dossier projet>/debug/<nom>`. */
export function safeDebugName(name: string): string {
	const cleaned = name.replace(/^.*[\\/]/, "").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
	return cleaned.length > 0 ? cleaned.slice(0, 100) : "debug.bin";
}

/** `{ kind: "dwarf", applied }` ← `{functions, types}` de la session. */
export function readDwarfResult(raw: Record<string, unknown>): { functions: number; types: number } | null {
	return typeof raw.functions === "number" && typeof raw.types === "number" ? { functions: raw.functions, types: raw.types } : null;
}

// ---------------------------------------------------------------- journal

export type LogSource = "analysis" | "fid" | "debug-info" | "bookmark";
export type LogLevel = "info" | "warning" | "error";
export interface AnalysisLogEntry {
	source: LogSource;
	level: LogLevel;
	message: string;
	time?: string;
	address?: string;
	functionId?: string;
}
export interface AnalysisLog {
	entries: AnalysisLogEntry[];
	counts: { total: number; warnings: number; errors: number };
	truncated: boolean;
}

export const LOG_SOURCES: readonly LogSource[] = ["analysis", "fid", "debug-info", "bookmark"];
export const LOG_LEVELS: readonly LogLevel[] = ["info", "warning", "error"];
export const DEFAULT_LOG_LIMIT = 500;
export const MAX_LOG_LIMIT = 2000;

/** Paramètres de `GET /analysis/log`. */
export function parseLogQuery(params: URLSearchParams): { ok: true; source?: LogSource; level?: LogLevel; limit: number } | Failure {
	const source = params.get("source");
	const level = params.get("level");
	const rawLimit = params.get("limit");
	if (source !== null && source !== "" && !LOG_SOURCES.includes(source as LogSource)) {
		return fail("invalid-request", `source must be one of ${LOG_SOURCES.join(", ")}.`, 400);
	}
	if (level !== null && level !== "" && !LOG_LEVELS.includes(level as LogLevel)) {
		return fail("invalid-request", `level must be one of ${LOG_LEVELS.join(", ")}.`, 400);
	}
	let limit = DEFAULT_LOG_LIMIT;
	if (rawLimit !== null && rawLimit !== "") {
		if (!/^\d+$/.test(rawLimit) || Number(rawLimit) < 1 || Number(rawLimit) > MAX_LOG_LIMIT) {
			return fail("invalid-request", `limit must be an integer between 1 and ${MAX_LOG_LIMIT}.`, 400);
		}
		limit = Number(rawLimit);
	}
	return {
		ok: true,
		...(source ? { source: source as LogSource } : {}),
		...(level ? { level: level as LogLevel } : {}),
		limit,
	};
}

/** Journal d'événements du service : `<dossier projet>/analysis-events.jsonl`, une entrée JSON par ligne. */
export class EventsJournal {
	readonly #file: string;

	constructor(projectDir: string) {
		this.#file = join(projectDir, "analysis-events.jsonl");
	}

	append(entry: AnalysisJournalEntry & { functionId?: string }): void {
		try {
			mkdirSync(dirname(this.#file), { recursive: true });
			appendFileSync(this.#file, `${JSON.stringify({ time: new Date().toISOString(), ...entry })}\n`);
		} catch {
			// le journal est un confort : un disque plein ne doit pas casser une analyse
		}
	}

	read(): AnalysisLogEntry[] {
		if (!existsSync(this.#file)) return [];
		const out: AnalysisLogEntry[] = [];
		for (const line of readFileSync(this.#file, "utf8").split("\n")) {
			if (!line.trim()) continue;
			try {
				const value = JSON.parse(line) as unknown;
				if (!isRecord(value) || typeof value.message !== "string") continue;
				if (!LOG_SOURCES.includes(value.source as LogSource) || !LOG_LEVELS.includes(value.level as LogLevel)) continue;
				out.push({
					source: value.source as LogSource,
					level: value.level as LogLevel,
					message: value.message,
					...(typeof value.time === "string" ? { time: value.time } : {}),
					...(typeof value.address === "string" ? { address: value.address } : {}),
					...(typeof value.functionId === "string" ? { functionId: value.functionId } : {}),
				});
			} catch {
				// ligne tronquée (arrêt brutal) : ignorée
			}
		}
		return out;
	}
}

/** Lignes de résumé de l'analyse d'import qui méritent une entrée `info`. */
const SUMMARY_LINE = /(REPORT:|Analysis succeeded|Import succeeded|ANALYZING|Total Time|SetFullAnalysisOptions:|SetAnalyzerOptions:|Analysis (?:completed|finished))/i;
/** Lignes `info` de l'import qui parlent de scripts/chemins internes : écartées du journal affiché. */
const INTERNAL_INFO_LINE = /(Execute script|changes made by post scripts|Post-analysis succeeded|Save succeeded|Import succeeded|Processing input files|ANALYZING all memory)/i;
const LOG_LEVEL_PREFIX = /^\s*(?:\d{4}-\d\d-\d\d[ T][\d:,.]+\s+)?(ERROR|WARN|INFO|DEBUG|TRACE)\b\s*/;
const MESSAGE_ADDRESS = /(?:\bat\b|@)\s*(?:0x)?([0-9a-fA-F]{6,16})\b/;
const MAX_IMPORT_ENTRIES = 2000;
const MAX_LOG_BYTES = 8 * 1024 * 1024;

/**
 * `analyze.log` de l'import → entrées : lignes `WARN` / `ERROR`, lignes de résumé de l'analyse, lignes
 * `SetAnalyzerOptions: ABSENT …` (avertissement). Pas d'heure par ligne : l'ordre du fichier fait foi.
 */
export function parseAnalyzeLog(text: string, convert: (address: string) => string): AnalysisLogEntry[] {
	const out: AnalysisLogEntry[] = [];
	for (const raw of text.slice(0, MAX_LOG_BYTES).split("\n")) {
		const line = raw.replace(/\r$/, "");
		if (!line.trim()) continue;
		const prefix = LOG_LEVEL_PREFIX.exec(line);
		const token = prefix?.[1];
		let level: LogLevel | null = token === "ERROR" ? "error" : token === "WARN" ? "warning" : null;
		const body = (prefix ? line.slice(prefix[0].length) : line.trim()).replace(/\s+\([A-Za-z0-9_.$]+\)\s*$/, "").trim();
		if (!level && /(?:SetAnalyzerOptions|SetFullAnalysisOptions): ABSENT/.test(line)) level = "warning";
		if (!level && SUMMARY_LINE.test(line)) level = "info";
		if (!level || body.length === 0) continue;
		// Lignes d'infrastructure (scripts, chemins) : pas pour l'interface.
		if (level === "info" && INTERNAL_INFO_LINE.test(body)) continue;
		const at = MESSAGE_ADDRESS.exec(body);
		const shown = body.replace(/^REPORT:\s*/, "").replace(/\s+for file:\s*\S+/i, "").replace(/\b(?:file|uv):\/\/\/?\S*/g, "the program");
		out.push({ source: "analysis", level, message: shown.slice(0, 500), ...(at ? { address: convert(`0x${at[1]}`) } : {}) });
		if (out.length >= MAX_IMPORT_ENTRIES) break;
	}
	return out;
}

/** Un log d'import Ghidra (par opposition à celui d'une réouverture sans analyse) : cette trace y figure. */
export const IMPORT_LOG_MARKER = /IMPORTING|Import succeeded|ANALYZING|Analysis succeeded|REPORT: Analysis/i;

/** Lit `analyze.log` (plafonné) ; `""` s'il n'existe pas. */
export function readAnalyzeLog(file: string): string {
	try {
		if (!existsSync(file)) return "";
		const fd = openSync(file, "r");
		try {
			return readAt(fd, 0, Math.min(statSync(file).size, MAX_LOG_BYTES)).toString("utf8");
		} finally {
			closeSync(fd);
		}
	} catch {
		return "";
	}
}

/**
 * Fusion (contrat §5) : l'import d'abord (ordre du fichier), puis les événements par heure croissante, puis les
 * signets par adresse. `counts` porte sur la liste **non filtrée** ; `source` / `level` filtrent ; `limit` garde les
 * premières entrées.
 */
export function mergeLog(
	parts: { imported: AnalysisLogEntry[]; events: AnalysisLogEntry[]; bookmarks: AnalysisLogEntry[] },
	filter: { source?: LogSource; level?: LogLevel; limit: number },
): AnalysisLog {
	const events = parts.events
		.map((entry, index) => ({ entry, index }))
		.sort((a, b) => (a.entry.time ?? "").localeCompare(b.entry.time ?? "") || a.index - b.index)
		.map(({ entry }) => entry);
	const addressOf = (entry: AnalysisLogEntry) => (entry.address ? Number.parseInt(entry.address.replace(/^0x/i, ""), 16) : Number.MAX_SAFE_INTEGER);
	const bookmarks = parts.bookmarks
		.map((entry, index) => ({ entry, index }))
		.sort((a, b) => addressOf(a.entry) - addressOf(b.entry) || a.index - b.index)
		.map(({ entry }) => entry);
	const all = [...parts.imported, ...events, ...bookmarks];
	const counts = {
		total: all.length,
		warnings: all.filter((entry) => entry.level === "warning").length,
		errors: all.filter((entry) => entry.level === "error").length,
	};
	const filtered = all.filter((entry) => (filter.source === undefined || entry.source === filter.source) && (filter.level === undefined || entry.level === filter.level));
	return { entries: filtered.slice(0, filter.limit), counts, truncated: filtered.length > filter.limit };
}

/** Message `MessageLog` de la session (adresse Ghidra) → entrée du service. */
export function sessionLogEntries(raw: unknown, imageBase: number, mapBase: number): AnalysisJournalEntry[] {
	const out: AnalysisJournalEntry[] = [];
	for (const entry of Array.isArray(raw) ? raw : []) {
		if (!isRecord(entry) || typeof entry.message !== "string" || entry.message.length === 0) continue;
		const level: LogLevel = entry.level === "error" ? "error" : entry.level === "warning" ? "warning" : "info";
		out.push({
			source: "analysis",
			level,
			message: entry.message.slice(0, 500),
			...(typeof entry.time === "string" ? { time: entry.time } : {}),
			...(typeof entry.address === "string" ? { address: ghidraToService(entry.address, imageBase, mapBase) } : {}),
		});
	}
	return out;
}
