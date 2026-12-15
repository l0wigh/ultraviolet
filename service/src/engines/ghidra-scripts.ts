/**
 * Scripts Ghidra (bloc G12, `docs/CONTRACT-scripts.md`) : la logique pure et la tâche de suivi d'un run, sans HTTP.
 *
 * - bibliothèque : scan des deux racines (utilisateur `<volume>/scripts`, intégrée `<ghidra>/Ghidra/Features/*\/ghidra_scripts`),
 *   en-têtes `@category` / `@description`, validation des chemins (anti-traversée, liens symboliques hors racine refusés) ;
 * - corps de requête : `path`, `args` (chaîne découpée en mots, ou tableau) ;
 * - `ScriptTask` : un run (sondage de `scripts.output`, fusion des chunks avec la ligne `Started <Nom>.java`, ré-export,
 *   journal, époque) et `ScriptRuns` : les 10 derniers runs gardés en mémoire.
 *
 * La session (`scripts.run|output|stop|undo|redo`, contrat §5) est appelée par `service.ts`.
 */
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, sep } from "node:path";

// ---------------------------------------------------------------- vocabulaire

/** Statut HTTP des codes d'erreur des routes `/scripts*` et des opérations `scripts.*` de la session. */
export const SCRIPT_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-request": 400,
	"invalid-path": 400,
	"invalid-source": 400,
	"invalid-args": 400,
	"read-only-script": 403,
	"script-not-found": 404,
	"run-not-found": 404,
	"script-running": 409,
	"analysis-running": 409,
	"history-conflict": 409,
	"source-too-large": 413,
};

export const SCRIPT_RUNNING_MESSAGE = "A script is running; try again when it has finished.";
export const HISTORY_CONFLICT_MESSAGE = "The program changed since this script ran.";

export interface Failure {
	ok: false;
	code: string;
	message: string;
	status: number;
}
const fail = (code: string, message: string): Failure => ({ ok: false, code, message, status: SCRIPT_ERROR_STATUS[code] ?? 400 });

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** Taille maximale d'un script (lecture et écriture). */
export const MAX_SOURCE_BYTES = 512 * 1024;
/** Arguments d'un run : nombre et taille totale. */
export const MAX_ARGS = 32;
export const MAX_ARGS_CHARS = 4096;
/** Runs gardés en mémoire, et taille de la sortie d'un run. */
export const MAX_RUNS = 10;
export const MAX_OUTPUT_BYTES = 1024 * 1024;
/** Descriptions : une ligne, 400 caractères. */
const MAX_DESCRIPTION = 400;
/** Garde-fou du parcours des scripts intégrés. */
const MAX_BUILTIN_SCRIPTS = 5000;
const MAX_BUILTIN_DEPTH = 8;

export const USER_PREFIX = "scripts/";
export const BUILTIN_PREFIX = "ghidra_scripts/";
/** `Nom` d'un script utilisateur (contrat §1). */
export const SCRIPT_NAME = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

export interface ScriptInfo {
	id: string;
	name: string;
	path: string;
	category: string;
	origin: "user" | "builtin";
	description: string;
	readOnly: boolean;
}

export interface ScriptRoots {
	/** `UV_SCRIPTS_DIR` : dossier des scripts utilisateur (peut ne pas exister). */
	userDir: string;
	/** Installation de Ghidra (`UV_GHIDRA_HOME`). */
	ghidraHome: string;
}

/** Dossier des scripts utilisateur : `UV_SCRIPTS_DIR`, sinon `<volume>/scripts` (`/data/scripts`). */
export function scriptsDirFromEnv(): string {
	return process.env.UV_SCRIPTS_DIR ?? `${process.env.UV_DATA_DIR ?? "/data"}/scripts`;
}

// ---------------------------------------------------------------- en-têtes

/**
 * `@category` et `@description` d'un script : lignes de commentaire de tête (`//@category A.B`, `// @category A.B`). Sans
 * `@description`, les premières lignes `//` de texte libre. S'arrête à la première ligne de code.
 */
export function parseHeader(source: string): { category: string | null; description: string } {
	let category: string | null = null;
	let described: string | null = null;
	const free: string[] = [];
	let inBlock = false;
	let freeDone = false;
	for (const raw of source.split(/\r?\n/).slice(0, 400)) {
		const line = raw.trim();
		if (inBlock) {
			if (line.includes("*/")) inBlock = false;
			continue;
		}
		if (line === "") {
			if (free.length > 0) freeDone = true;
			continue;
		}
		if (line.startsWith("/*")) {
			if (!line.includes("*/")) inBlock = true;
			continue;
		}
		if (!line.startsWith("//")) break;
		const text = line.replace(/^\/\/+\s*/, "");
		const tag = /^@(\w+)\s*(.*)$/.exec(text);
		if (tag) {
			const key = tag[1]!.toLowerCase();
			const value = tag[2]!.trim();
			if (key === "category" && category === null && value !== "") category = value;
			else if (key === "description" && described === null && value !== "") described = value;
			continue;
		}
		if (!freeDone && text !== "") free.push(text);
		else if (text === "" && free.length > 0) freeDone = true;
	}
	const flatten = (text: string): string => {
		const one = text.replace(/\s+/g, " ").trim();
		return one.length > MAX_DESCRIPTION ? one.slice(0, MAX_DESCRIPTION).trimEnd() : one;
	};
	return { category, description: flatten(described ?? free.join(" ")) };
}

// ---------------------------------------------------------------- chemins

export interface ResolvedScript {
	ok: true;
	origin: "user" | "builtin";
	/** Chemin du contrat (`scripts/<Nom>.java`, `ghidra_scripts/<Feature>/…`). */
	path: string;
	/** Nom de fichier (`RenameMain.java`). */
	name: string;
	/** Chemin absolu du fichier (peut ne pas exister). */
	file: string;
	/** Racine dans laquelle le fichier doit rester. */
	root: string;
	exists: boolean;
}

/** `true` si `child` est `parent` ou est dedans (chemins déjà résolus par `realpath`). */
function isInside(parent: string, child: string): boolean {
	return child === parent || child.startsWith(parent.endsWith(sep) ? parent : parent + sep);
}

/** Existe, est un fichier ordinaire, et son vrai chemin reste dans la racine (un lien vers l'extérieur est refusé). */
function containedFile(file: string, root: string): "missing" | "refused" | "ok" {
	let info;
	try {
		info = lstatSync(file);
	} catch {
		return "missing";
	}
	try {
		const real = realpathSync(file);
		if (!isInside(realpathSync(root), real)) return "refused";
		if (!statSync(real).isFile()) return "refused";
	} catch {
		return "refused";
	}
	void info;
	return "ok";
}

/** Un lien symbolique, même dans la racine, n'est pas écrasé par `PUT`. */
const isSymlink = (file: string): boolean => {
	try {
		return lstatSync(file).isSymbolicLink();
	} catch {
		return false;
	}
};

function cleanSegments(path: string): string[] | null {
	if (typeof path !== "string" || path.length === 0 || path.length > 512) return null;
	if (path.includes("\0") || path.includes("\\") || path.startsWith("/")) return null;
	const segments = path.split("/");
	if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) return null;
	return segments;
}

/**
 * `path` du contrat → fichier. Refuse : tout ce qui n'est pas `scripts/<Nom>.java` ou `ghidra_scripts/<Feature>/….java`,
 * les segments `..`, `.`, vides, les chemins absolus, les liens symboliques qui sortent de la racine.
 */
export function resolveScript(path: unknown, roots: ScriptRoots): ResolvedScript | Failure {
	const bad = (): Failure => fail("invalid-path", "The script path is not valid.");
	if (typeof path !== "string") return bad();
	const segments = cleanSegments(path);
	if (!segments || !path.endsWith(".java")) return bad();
	const name = segments.at(-1) as string;
	if (segments[0] === "scripts") {
		if (segments.length !== 2) return bad();
		const stem = name.slice(0, -".java".length);
		if (!SCRIPT_NAME.test(stem)) return bad();
		const file = join(roots.userDir, name);
		const state = containedFile(file, roots.userDir);
		if (state === "refused") return bad();
		return { ok: true, origin: "user", path, name, file, root: roots.userDir, exists: state === "ok" };
	}
	if (segments[0] === "ghidra_scripts") {
		if (segments.length < 3 || name.length <= ".java".length) return bad();
		const feature = segments[1] as string;
		const root = join(roots.ghidraHome, "Ghidra", "Features", feature, "ghidra_scripts");
		const file = join(root, ...segments.slice(2));
		const state = containedFile(file, root);
		if (state === "refused") return bad();
		return { ok: true, origin: "builtin", path, name, file, root, exists: state === "ok" };
	}
	return bad();
}

// ---------------------------------------------------------------- bibliothèque

function readHeader(file: string): { category: string | null; description: string } | null {
	try {
		const info = statSync(file);
		if (info.size > MAX_SOURCE_BYTES * 8) return parseHeader(readFileSync(file, "utf8").slice(0, 64 * 1024));
		return parseHeader(readFileSync(file, "utf8"));
	} catch {
		return null; // illisible : ignoré
	}
}

function infoOf(origin: "user" | "builtin", path: string, name: string, file: string): ScriptInfo | null {
	const header = readHeader(file);
	if (!header) return null;
	return {
		id: path,
		name,
		path,
		category: header.category ?? (origin === "user" ? "User" : "Uncategorized"),
		origin,
		description: header.description,
		readOnly: origin === "builtin",
	};
}

/** `ScriptInfo` d'un fichier résolu (`PUT` répond avec). */
export function scriptInfo(script: ResolvedScript): ScriptInfo | null {
	return infoOf(script.origin, script.path, script.name, script.file);
}

function scanBuiltin(dir: string, root: string, prefix: string, depth: number, out: ScriptInfo[]): void {
	if (depth > MAX_BUILTIN_DEPTH || out.length >= MAX_BUILTIN_SCRIPTS) return;
	let entries;
	try {
		entries = readdirSync(dir, { withFileTypes: true });
	} catch {
		return;
	}
	for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
		if (out.length >= MAX_BUILTIN_SCRIPTS) return;
		const full = join(dir, entry.name);
		let directory = entry.isDirectory();
		if (entry.isSymbolicLink()) {
			// Un lien n'est suivi que s'il reste dans la racine.
			try {
				const real = realpathSync(full);
				if (!isInside(realpathSync(root), real)) continue;
				directory = statSync(real).isDirectory();
			} catch {
				continue;
			}
		}
		if (directory) {
			scanBuiltin(full, root, `${prefix}${entry.name}/`, depth + 1, out);
			continue;
		}
		if (!entry.name.endsWith(".java") || entry.name === ".java") continue;
		if (containedFile(full, root) !== "ok") continue;
		const info = infoOf("builtin", `${prefix}${entry.name}`, entry.name, full);
		if (info) out.push(info);
	}
}

/** Tous les scripts connus, triés par catégorie puis nom (insensible à la casse). */
export function scanLibrary(roots: ScriptRoots): ScriptInfo[] {
	const scripts: ScriptInfo[] = [];
	try {
		for (const entry of readdirSync(roots.userDir, { withFileTypes: true })) {
			if (!entry.name.endsWith(".java")) continue;
			const resolved = resolveScript(`${USER_PREFIX}${entry.name}`, roots);
			if (!resolved.ok || !resolved.exists) continue;
			const info = scriptInfo(resolved);
			if (info) scripts.push(info);
		}
	} catch {
		// dossier absent : bibliothèque utilisateur vide
	}
	const features = join(roots.ghidraHome, "Ghidra", "Features");
	let names: string[] = [];
	try {
		names = readdirSync(features).sort();
	} catch {
		names = [];
	}
	const builtin: ScriptInfo[] = [];
	for (const feature of names) {
		const root = join(features, feature, "ghidra_scripts");
		if (!existsSync(root)) continue;
		scanBuiltin(root, root, `${BUILTIN_PREFIX}${feature}/`, 0, builtin);
	}
	scripts.push(...builtin);
	const lower = (text: string): string => text.toLowerCase();
	return scripts.sort((a, b) => {
		if (a.category !== b.category) return a.category < b.category ? -1 : 1;
		const byName = lower(a.name) < lower(b.name) ? -1 : lower(a.name) > lower(b.name) ? 1 : 0;
		return byName !== 0 ? byName : a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
	});
}

/** Source d'un script (UTF-8, ≤ 512 Ko). */
export function readScriptSource(script: ResolvedScript): { ok: true; source: string } | Failure {
	if (!script.exists) return fail("script-not-found", "The script was not found.");
	try {
		if (statSync(script.file).size > MAX_SOURCE_BYTES) return fail("source-too-large", "The script is larger than 512 KB.");
		return { ok: true, source: readFileSync(script.file, "utf8") };
	} catch {
		return fail("script-not-found", "The script could not be read.");
	}
}

/** Corps de `PUT /scripts` : `{path, source}`. */
export function parseWriteBody(body: unknown): { ok: true; path: string; source: string } | Failure {
	if (!isRecord(body)) return fail("invalid-request", "The body must be a JSON object { path, source }.");
	if (typeof body.path !== "string") return fail("invalid-path", "The script path is not valid.");
	if (typeof body.source !== "string") return fail("invalid-source", "The source must be a string.");
	if (Buffer.byteLength(body.source, "utf8") > MAX_SOURCE_BYTES) return fail("source-too-large", "The script is larger than 512 KB.");
	return { ok: true, path: body.path, source: body.source };
}

/** Écriture atomique d'un script utilisateur (fichier temporaire + rename). Crée le dossier à la première écriture. */
export function writeUserScript(script: ResolvedScript, source: string): void {
	mkdirSync(dirname(script.file), { recursive: true });
	if (isSymlink(script.file)) throw new Error("refusing to write through a symbolic link");
	const temp = `${script.file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
	try {
		writeFileSync(temp, source, "utf8");
		renameSync(temp, script.file);
	} catch (error) {
		rmSync(temp, { force: true });
		throw error;
	}
}

// ---------------------------------------------------------------- arguments

/** Découpe une ligne en mots ; `"…"` et `'…'` groupent, `\` protège le caractère suivant hors des apostrophes. `null` = guillemet non fermé. */
export function splitArgs(text: string): string[] | null {
	const words: string[] = [];
	let current = "";
	let started = false;
	let quote: '"' | "'" | null = null;
	for (let index = 0; index < text.length; index += 1) {
		const char = text[index] as string;
		if (quote) {
			if (char === quote) quote = null;
			else if (char === "\\" && quote === '"' && (text[index + 1] === '"' || text[index + 1] === "\\")) {
				index += 1;
				current += text[index];
			} else current += char;
			continue;
		}
		if (char === '"' || char === "'") {
			quote = char;
			started = true;
		} else if (/\s/.test(char)) {
			if (started) words.push(current);
			current = "";
			started = false;
		} else if (char === "\\" && index + 1 < text.length) {
			index += 1;
			current += text[index];
			started = true;
		} else {
			current += char;
			started = true;
		}
	}
	if (quote) return null;
	if (started) words.push(current);
	return words;
}

/** `args` d'un run : chaîne (découpée) ou tableau de chaînes (tel quel) ; ≤ 32 arguments et ≤ 4096 caractères. */
export function parseArgs(raw: unknown): { ok: true; args: string[] } | Failure {
	const invalid = (message: string): Failure => fail("invalid-args", message);
	let args: string[];
	if (raw === undefined || raw === null) args = [];
	else if (typeof raw === "string") {
		const words = splitArgs(raw);
		if (!words) return invalid("The arguments have an unclosed quote.");
		args = words;
	} else if (Array.isArray(raw) && raw.every((item) => typeof item === "string")) args = raw as string[];
	else return invalid("args must be a string or an array of strings.");
	if (args.length > MAX_ARGS) return invalid(`At most ${MAX_ARGS} arguments are accepted.`);
	if (args.reduce((total, arg) => total + arg.length, 0) > MAX_ARGS_CHARS) return invalid(`The arguments are longer than ${MAX_ARGS_CHARS} characters.`);
	if (args.some((arg) => arg.includes("\0"))) return invalid("An argument contains a null character.");
	return { ok: true, args };
}

/** Corps de `POST /scripts/run` : `{path, args?}`. */
export function parseRunBody(body: unknown): { ok: true; path: string; args: string[] } | Failure {
	if (!isRecord(body) || typeof body.path !== "string") return fail("invalid-request", "The body must be a JSON object { path, args? }.");
	const args = parseArgs(body.args);
	if (!args.ok) return args;
	return { ok: true, path: body.path, args: args.args };
}

// ---------------------------------------------------------------- run

export type ScriptState = "running" | "done" | "failed" | "stopped";

export interface ScriptChunk {
	seq: number;
	fd: 1 | 2;
	b64: string;
}

export interface ScriptOutput {
	chunks: ScriptChunk[];
	state: ScriptState;
	done: boolean;
	exitCode?: number;
	durationMs?: number;
	programModified?: boolean;
	epoch?: number;
	undoable?: boolean;
	error?: string;
}

/** Ce que le run écrit dans le journal (`edits.json`) quand il a modifié le programme. */
export interface ScriptJournalEntry {
	runId: string;
	name: string;
	at: string;
}

export interface ScriptTaskHost {
	/** Une opération `scripts.*` de lecture / contrôle (`output`, `stop`). */
	call(op: string, payload: Record<string, unknown>): Promise<Record<string, unknown> | null>;
	/** Sauvegarde + ré-export du modèle (seulement si le programme a été modifié). */
	exportModel(): Promise<void>;
	/** Entrée de journal `script-run` (une seule par run). */
	journal(entry: ScriptJournalEntry): void;
	/** Époque du projet +1. */
	bump(): void;
	/** Époque courante. */
	epoch(): number;
	/** Run sans modification : la copie du projet prise pour l'annulation est jetée. */
	discard?(): void;
	/** Lève la garde d'écriture (posée par l'appelant avant `scripts.run`). */
	unlock(): void;
}

export interface ScriptRunInfo {
	runId: string;
	name: string;
	path: string;
	projectId: string;
}

const MAX_POLL_FAILURES = 3;

const encode = (text: string): string => Buffer.from(text, "utf8").toString("base64");

/** Nouvel identifiant de run : 12 caractères `[0-9a-f]` (il sert de nom de transaction Ghidra, `uv-script:<runId>`). */
export const newRunId = (): string => randomUUID().replace(/-/g, "").slice(0, 12);

export class ScriptTask {
	readonly info: ScriptRunInfo;
	readonly #host: ScriptTaskHost;
	readonly #pollMs: number;
	#chunks: ScriptChunk[] = [];
	#bytes = 0;
	#truncated = false;
	#sessionAfter: number | null = null;
	#state: ScriptState = "running";
	#concluding = false;
	#startedMs = 0;
	#startedAt = "";
	#timer: ReturnType<typeof setTimeout> | null = null;
	#failures = 0;
	#shutdown = false;
	#final: Pick<ScriptOutput, "exitCode" | "durationMs" | "programModified" | "epoch" | "undoable" | "error"> = {};

	constructor(host: ScriptTaskHost, info: ScriptRunInfo, pollMs = 1000) {
		this.#host = host;
		this.info = info;
		this.#pollMs = pollMs;
	}

	/** Un run est en cours (y compris pendant le ré-export de fin) : les écritures sont refusées. */
	get active(): boolean {
		return this.#state === "running";
	}

	/** Le run a modifié le programme et son entrée de journal est écrite. */
	get journaled(): boolean {
		return this.#final.undoable === true;
	}

	get state(): ScriptState {
		return this.#state;
	}

	get startedAt(): string {
		return this.#startedAt;
	}

	/** Le run vient d'être accepté par la session : première ligne du flux, puis sondage. */
	begin(): { startedAt: string } {
		this.#startedMs = Date.now();
		this.#startedAt = new Date(this.#startedMs).toISOString();
		this.#append(1, Buffer.from(`Started ${this.info.name}\n`, "utf8"));
		this.#schedule();
		return { startedAt: this.#startedAt };
	}

	/** `true` si la session a accepté l'arrêt (seulement pendant `running`). */
	async requestStop(): Promise<boolean> {
		if (this.#state !== "running" || this.#concluding) return false;
		const body = await this.#host.call("scripts.stop", { runId: this.info.runId });
		return body?.stopped === true;
	}

	/** Arrêt du service ou fermeture du projet : plus d'interrogation, la garde est levée. */
	abandon(): void {
		this.#shutdown = true;
		if (this.#timer) clearTimeout(this.#timer);
		this.#timer = null;
		if (this.#state !== "running") return;
		this.#state = "failed";
		this.#final = {
			exitCode: 1,
			durationMs: Math.max(0, Date.now() - this.#startedMs),
			programModified: false,
			epoch: this.#host.epoch(),
			undoable: false,
			error: "The script was interrupted: the project was closed.",
		};
		this.#host.unlock();
	}

	/** Sortie après `after` (dernier `seq` déjà reçu) et état. */
	output(after: number | null): ScriptOutput {
		const chunks = this.#chunks.filter((chunk) => after === null || chunk.seq > after);
		const done = this.#state !== "running";
		return { chunks, state: this.#state, done, ...(done ? this.#final : {}) };
	}

	#append(fd: 1 | 2, bytes: Buffer): void {
		if (this.#truncated) return;
		let data = bytes;
		let cut = false;
		if (this.#bytes + data.length > MAX_OUTPUT_BYTES) {
			data = data.subarray(0, Math.max(0, MAX_OUTPUT_BYTES - this.#bytes));
			cut = true;
		}
		if (data.length > 0) {
			this.#chunks.push({ seq: this.#chunks.length, fd, b64: data.toString("base64") });
			this.#bytes += data.length;
		}
		if (cut) {
			this.#truncated = true;
			this.#chunks.push({ seq: this.#chunks.length, fd: 2, b64: encode("\nOutput truncated.\n") });
		}
	}

	#schedule(): void {
		if (this.#shutdown) return;
		this.#timer = setTimeout(() => void this.#tick(), this.#pollMs);
		(this.#timer as { unref?: () => void }).unref?.();
	}

	async #tick(): Promise<void> {
		this.#timer = null;
		if (this.#shutdown || this.#state !== "running") return;
		let body: Record<string, unknown> | null = null;
		try {
			body = await this.#host.call("scripts.output", { runId: this.info.runId, ...(this.#sessionAfter !== null ? { after: this.#sessionAfter } : {}) });
		} catch {
			body = null;
		}
		if (this.#shutdown) return;
		if (!body) {
			this.#failures += 1;
			if (this.#failures >= MAX_POLL_FAILURES) return this.#conclude("failed", { error: "The script session stopped answering." });
			return this.#schedule();
		}
		this.#failures = 0;
		const received = Array.isArray(body.chunks) ? body.chunks : [];
		for (const raw of received) {
			if (!isRecord(raw) || typeof raw.b64 !== "string" || typeof raw.seq !== "number") continue;
			if (this.#sessionAfter !== null && raw.seq <= this.#sessionAfter) continue;
			this.#sessionAfter = raw.seq;
			this.#append(raw.fd === 2 ? 2 : 1, Buffer.from(raw.b64, "base64"));
		}
		const state = body.state;
		if (state === "done" || state === "failed" || state === "stopped") {
			const error = typeof body.error === "string" && body.error !== "" ? body.error : undefined;
			return this.#conclude(state, {
				...(typeof body.exitCode === "number" ? { exitCode: body.exitCode } : {}),
				...(typeof body.durationMs === "number" ? { durationMs: body.durationMs } : {}),
				programModified: body.programModified === true,
				...(error ? { error } : {}),
			});
		}
		if (state !== "running") return this.#conclude("failed", { error: "The script stopped unexpectedly: the session was restarted." });
		return this.#schedule();
	}

	/**
	 * Fin du run côté session : sauvegarde + ré-export, entrée de journal et époque **avant** de rendre `done`
	 * (contrat §2). Un run `failed` ou `stopped` qui a modifié le programme laisse la même entrée qu'un run `done`.
	 */
	async #conclude(
		final: "done" | "failed" | "stopped",
		result: { exitCode?: number; durationMs?: number; programModified?: boolean; error?: string },
	): Promise<void> {
		this.#concluding = true;
		let state = final;
		let error = result.error;
		let exitCode = result.exitCode ?? (final === "done" ? 0 : final === "stopped" ? 130 : 1);
		const modified = result.programModified === true;
		let journaled = false;
		if (modified) {
			try {
				await this.#host.exportModel();
				this.#host.journal({ runId: this.info.runId, name: this.info.name, at: new Date().toISOString() });
				journaled = true;
				this.#host.bump();
			} catch (failure) {
				state = "failed";
				exitCode = 1;
				error = `The model could not be updated after the script: ${(failure as Error).message}`;
			}
		}
		if (!journaled) this.#host.discard?.();
		if (state === "failed" && !error) error = "The script failed.";
		this.#final = {
			exitCode,
			durationMs: result.durationMs ?? Math.max(0, Date.now() - this.#startedMs),
			programModified: modified,
			epoch: this.#host.epoch(),
			undoable: journaled,
			...(state === "failed" ? { error } : {}),
		};
		this.#state = state;
		this.#host.unlock();
	}
}

/** Les 10 derniers runs (tous projets), du plus ancien au plus récent ; un run actif n'est jamais évincé. */
export class ScriptRuns {
	readonly #runs = new Map<string, ScriptTask>();

	add(task: ScriptTask): void {
		this.#runs.set(task.info.runId, task);
		for (const [id, run] of this.#runs) {
			if (this.#runs.size <= MAX_RUNS) break;
			if (!run.active) this.#runs.delete(id);
		}
	}

	get(runId: string): ScriptTask | undefined {
		return this.#runs.get(runId);
	}

	/** Les runs en cours (tous projets). */
	running(): ScriptTask[] {
		return [...this.#runs.values()].filter((run) => run.active);
	}

	/** Le run actif d'un projet. */
	activeFor(projectId: string): ScriptTask | undefined {
		for (const run of this.#runs.values()) if (run.active && run.info.projectId === projectId) return run;
		return undefined;
	}

	/** Le projet se ferme : ses runs actifs échouent (leur sortie reste lisible). */
	abandon(projectId?: string): void {
		for (const run of this.#runs.values()) if (projectId === undefined || run.info.projectId === projectId) run.abandon();
	}

	/** Le projet est supprimé : ses runs disparaissent. */
	drop(projectId: string): void {
		for (const [id, run] of this.#runs) {
			if (run.info.projectId !== projectId) continue;
			run.abandon();
			this.#runs.delete(id);
		}
	}

	get size(): number {
		return this.#runs.size;
	}
}
