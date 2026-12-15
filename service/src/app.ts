/**
 * Table de routage HTTP du service.
 *
 * Même origine que l'interface : tout ce qui commence par `/api/uv/` est du
 * service, tout le reste est servi depuis `web/dist` avec retombée sur
 * `index.html` (le routeur de l'interface gère ses propres chemins).
 */
import { extname, join, normalize, resolve, sep } from "node:path";
import type { UltravioletService } from "./service";
import { RESERVED_SEGMENTS, typePathFromSegments } from "./engines/ghidra-types";
import { SessionError } from "./engines/ghidra-session";
import { apiError, json } from "./types";

const RESERVED_TYPE_SEGMENTS = new Set(RESERVED_SEGMENTS);

/**
 * Routes couvertes pour un projet Rizin (contrat `rizin-4`) : le reste répond
 * `501 not-implemented-for-engine`. `xrefs` et `index/strings` sont couverts
 * parce que le contrat les demande au **même format** que l'ancien moteur.
 */
/**
 * Moteur ghidra : lecture (`index/*`) et **navigation** (`xrefs`, `xrefs/from`,
 * `callgraph`, `search`) sont couvertes, au même format que rizin. Tout le
 * reste répond `501 not-implemented-for-engine`.
 */
const GH_COVERED = new Set([
	"/api/uv/health",
	"/api/uv/projects",
	"/api/uv/languages",
	"/api/uv/index/functions",
	"/api/uv/index/status",
	"/api/uv/index/imports",
	"/api/uv/index/exports",
	"/api/uv/index/segments",
	"/api/uv/index/names",
	"/api/uv/index/strings",
	"/api/uv/xrefs",
	"/api/uv/xrefs/from",
	"/api/uv/callgraph",
	"/api/uv/search",
	"/api/uv/binary/info",
	"/api/uv/binary/bytes",
	"/api/uv/binary/locate",
	"/api/uv/resolve",
	"/api/uv/edits",
	"/api/uv/edits/current",
	"/api/uv/edits/undo",
	"/api/uv/edits/redo",
	"/api/uv/types",
	"/api/uv/rizin/function",
	"/api/uv/rizin/type",
	"/api/uv/rizin/options",
	// Décompileur avancé (G8) : propre à ghidra, répond 422 `unsupported-for-engine` pour rizin.
	"/api/uv/decompiler/options",
	"/api/uv/decompile/slice",
	// Symboles, signets et références manuelles (G9) : propres à ghidra, 422 `unsupported-for-engine` pour rizin.
	"/api/uv/symbols/tree",
	"/api/uv/bookmarks",
	"/api/uv/references",
	"/api/uv/capabilities",
	"/api/uv/rz/decompile",
	"/api/uv/rz/disasm",
	// S1 : formats de nombres et références vers une adresse. Les deux handlers
	// sont agnostiques du moteur (`display.json`, modèle Ghidra) : seul le
	// garde-fou 501 les bloquait.
	"/api/uv/display",
	"/api/uv/xrefs/address",
	// `DisasmLines` (adresse, section, octets) : servi aussi depuis le modèle
	// Ghidra, sinon la console de l'interface affichait un 501 pendant
	// l'ouverture d'une fonction.
	"/api/uv/disasm/lines",
	// Listing linéaire : valable pour les trois moteurs (rizin sans analyse).
	"/api/uv/disasm/linear",
	"/api/uv/command",
	"/api/uv/command/help",
	"/api/uv/command/complete",
	"/api/uv/patches",
	"/api/uv/patches/export",
	// Émulation : routes agnostiques du moteur (voir le bloc `/api/uv/emu/` plus bas).
	"/api/uv/emu",
]);

const RZ_COVERED = new Set([
	"/api/uv/health",
	"/api/uv/projects",
	"/api/uv/languages",
	"/api/uv/index/functions",
	"/api/uv/index/strings",
	"/api/uv/index/imports",
	"/api/uv/index/names",
	"/api/uv/index/exports",
	"/api/uv/index/segments",
	"/api/uv/xrefs",
	"/api/uv/xrefs/from",
	"/api/uv/xrefs/address",
	"/api/uv/callgraph",
	"/api/uv/binary/info",
	"/api/uv/binary/bytes",
	"/api/uv/binary/locate",
	"/api/uv/resolve",
	"/api/uv/search",
	"/api/uv/edits",
	"/api/uv/edits/current",
	"/api/uv/edits/undo",
	"/api/uv/edits/redo",
	"/api/uv/types",
	"/api/uv/rizin/function",
	"/api/uv/rizin/type",
	"/api/uv/rizin/options",
	// Décompileur avancé (G8) : propre à ghidra, répond 422 `unsupported-for-engine` pour rizin.
	"/api/uv/decompiler/options",
	"/api/uv/decompile/slice",
	// Symboles, signets et références manuelles (G9) : propres à ghidra, 422 `unsupported-for-engine` pour rizin.
	"/api/uv/symbols/tree",
	"/api/uv/bookmarks",
	"/api/uv/references",
	"/api/uv/capabilities",
	"/api/uv/rz/disasm",
	"/api/uv/rz/decompile",
	"/api/uv/rz/rename",
	"/api/uv/rz/comment",
	"/api/uv/disasm/linear",
	"/api/uv/command",
	"/api/uv/command/help",
	"/api/uv/command/complete",
	"/api/uv/patches",
	"/api/uv/patches/export",
]);

const PROJECT_ROUTE = /^\/api\/uv\/projects\/([^/]+)(?:\/(cancel|open|debug-info|export|import-sarif))?$/;

const MIME: Record<string, string> = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".svg": "image/svg+xml",
	".png": "image/png",
	".jpg": "image/jpeg",
	".jpeg": "image/jpeg",
	".gif": "image/gif",
	".webp": "image/webp",
	".ico": "image/x-icon",
	".woff": "font/woff",
	".woff2": "font/woff2",
	".ttf": "font/ttf",
	".txt": "text/plain; charset=utf-8",
	".map": "application/json; charset=utf-8",
	".wasm": "application/wasm",
};

/** Sert un fichier de `webRoot` ; retombe sur `index.html` pour les chemins de l'interface. */
async function serveStatic(webRoot: string, pathname: string): Promise<Response> {
	const root = resolve(webRoot);
	const relative = normalize(decodeURIComponent(pathname)).replace(/^(\.\.[/\\])+/, "");
	const candidate = resolve(join(root, relative));
	// Refus de toute sortie de la racine statique (traversée de chemin).
	if (candidate !== root && !candidate.startsWith(root + sep)) {
		return apiError("not-found", "Not found", 404);
	}

	const file = Bun.file(candidate);
	if (candidate !== root && (await file.exists()) && file.size > 0) {
		return new Response(file, { headers: { "content-type": MIME[extname(candidate)] ?? "application/octet-stream" } });
	}

	const index = Bun.file(join(root, "index.html"));
	if (await index.exists()) {
		return new Response(index, { headers: { "content-type": "text/html; charset=utf-8" } });
	}
	return new Response(
		"<!doctype html><meta charset=utf-8><title>Ultraviolet</title><h1>Ultraviolet</h1><p>The interface is not built yet (web/dist is empty).</p>",
		{ status: 200, headers: { "content-type": "text/html; charset=utf-8" } },
	);
}

/**
 * Routes d'émulation : table dédiée, pour que `app.ts` ne grossisse pas d'une
 * trentaine de `if`. Toutes répondent `405` sur une méthode inattendue.
 */
async function emuRoute(service: UltravioletService, request: Request, url: URL): Promise<Response> {
	const path = url.pathname.slice("/api/uv/emu".length) || "/";
	const method = request.method;
	const allow = (expected: string): Response | null =>
		method === expected ? null : apiError("method-not-allowed", "Method not allowed", 405);

	if (path === "/start") return allow("POST") ?? service.emuStart(request);
	if (path === "/stop") return allow("POST") ?? service.emuStop();
	if (path === "/state") return allow("GET") ?? service.emuState(url);
	if (path === "/step") return allow("POST") ?? service.emuCommand(request, "step");
	if (path === "/step-back") return allow("POST") ?? service.emuCommand(request, "stepBack");
	if (path === "/step-over") return allow("POST") ?? service.emuCommand(request, "stepOver");
	if (path === "/step-out") return allow("POST") ?? service.emuCommand(request, "stepOut");
	if (path === "/pause") return allow("POST") ?? service.emuCommand(request, "pause");
	if (path === "/continue") return allow("POST") ?? service.emuContinue(request);
	if (path === "/run-to") return allow("POST") ?? service.emuRunTo(request);
	if (path === "/registers") return allow("POST") ?? service.emuRegister(request);
	if (path === "/breakpoints") {
		if (method === "GET") return service.emuBreakpoints();
		if (method === "POST") return service.emuCommand(request, "bpSet");
		return apiError("method-not-allowed", "Method not allowed", 405);
	}
	if (path.startsWith("/breakpoints/")) {
		const address = decodeURIComponent(path.slice("/breakpoints/".length));
		return allow("DELETE") ?? service.emuBreakpointDelete(address);
	}
	if (path === "/watchpoints") {
		if (method === "GET") return service.emuWatchpoints();
		if (method === "POST") return service.emuWatchSet(request);
		return apiError("method-not-allowed", "Method not allowed", 405);
	}
	if (path.startsWith("/watchpoints/")) {
		const address = decodeURIComponent(path.slice("/watchpoints/".length));
		return allow("DELETE") ?? service.emuWatchpointDelete(address);
	}
	if (path === "/memory") {
		if (method === "GET") return service.emuMemoryRead(url);
		if (method === "POST") return service.emuCommand(request, "memWrite");
		return apiError("method-not-allowed", "Method not allowed", 405);
	}
	if (path === "/stdin") return allow("POST") ?? service.emuStdin(request);
	if (path === "/output") return allow("GET") ?? service.emuChunks("output", url);
	if (path === "/events") return allow("GET") ?? service.emuChunks("events", url);
	if (path === "/stack") return allow("GET") ?? service.emuStack(url);
	if (path === "/maps") return allow("GET") ?? service.emuSimple("maps");
	if (path === "/coverage") return allow("GET") ?? service.emuSimple("coverage");
	if (path === "/trace") return allow("POST") ?? service.emuTrace(request);
	if (path === "/trace.csv") return allow("GET") ?? service.emuTraceCsv();
	if (path === "/snapshots") return allow("POST") ?? service.emuSnapshot(request);
	if (path.startsWith("/snapshots/") && path.endsWith("/restore")) {
		const name = decodeURIComponent(path.slice("/snapshots/".length, -"/restore".length));
		return allow("POST") ?? service.emuRestore(name);
	}
	if (path === "/to-patch") return allow("POST") ?? service.emuToPatch(request);
	return apiError("not-found", "Unknown emulation route", 404);
}

/**
 * Routes `/api/uv/types/…` du Data Type Manager Ghidra (G6, `docs/CONTRACT-types.md`). Les premiers
 * segments `apply`, `auto-struct`, `parse-header`, `archives` sont réservés ; le reste est le `path`
 * d'un type, chaque segment décodé.
 */
async function typesRoute(service: UltravioletService, request: Request, url: URL): Promise<Response> {
	const method = request.method;
	const notAllowed = () => apiError("method-not-allowed", "Method not allowed", 405);
	let segments: string[];
	try {
		segments = url.pathname
			.slice("/api/uv/types/".length)
			.split("/")
			.map((segment) => decodeURIComponent(segment))
			.filter((segment) => segment.length > 0);
	} catch {
		return apiError("invalid-request", "The type path is not valid.", 400);
	}
	if (segments.length === 0) return apiError("not-found", "Unknown types route", 404);
	const first = segments[0]!;
	if (first === "apply" && segments.length === 1) return method === "POST" ? service.typesApply(request) : notAllowed();
	if (first === "auto-struct" && segments.length === 1) return method === "POST" ? service.typesAutoStruct(request) : notAllowed();
	if (first === "parse-header" && segments.length === 1) {
		return method === "POST" ? service.typesParseHeader(request, url.searchParams.get("dryRun") === "true") : notAllowed();
	}
	if (first === "target" && segments.length === 1) return method === "GET" ? service.typesTarget(url.searchParams.get("target")) : notAllowed();
	if (first === "archives") {
		if (segments.length === 1) return method === "GET" ? service.typesArchives() : notAllowed();
		if (segments.length === 2 && segments[1] === "apply") return method === "POST" ? service.typesArchiveApply(request) : notAllowed();
		return apiError("not-found", "Unknown types route", 404);
	}
	if (RESERVED_TYPE_SEGMENTS.has(first)) return apiError("not-found", "Unknown types route", 404);
	const typePath = typePathFromSegments(segments);
	if (method === "GET") return service.typesGet(typePath);
	if (method === "DELETE") return service.typesDelete(typePath, url.searchParams.get("force") === "true");
	return notAllowed();
}

/**
 * Routes `/api/uv/functions/<id>/attributes` et `/frame` (G7, `docs/CONTRACT-function-attrs.md`). `<id>` est
 * `0x406920` ou `/function/0x406920:ram` (encodé : les barres obliques sont `%2F`, mais un `<id>` non encodé est
 * accepté aussi : le suffixe `/attributes` ou `/frame` est retiré en premier).
 */
async function functionsRoute(service: UltravioletService, request: Request, url: URL): Promise<Response> {
	const method = request.method;
	const notAllowed = () => apiError("method-not-allowed", "Method not allowed", 405);
	const rest = url.pathname.slice("/api/uv/functions/".length);
	const match = /^(.+)\/(attributes|frame)$/.exec(rest);
	if (!match) return apiError("not-found", "Unknown functions route", 404);
	let id: string;
	try {
		id = decodeURIComponent(match[1]!);
	} catch {
		return apiError("invalid-request", "The function id is not valid.", 400);
	}
	if (match[2] === "attributes") return method === "GET" ? service.functionAttributes(id) : notAllowed();
	if (method === "GET") return service.functionFrame(id);
	if (method === "POST") return service.functionFrameEdit(id, request);
	return notAllowed();
}

export function createApp(service: UltravioletService, webRoot: string) {
	// `fetch` est passé tel quel à `Bun.serve` : pas de `this` (d'où `app.dispatch`).
	const app = {
		async fetch(request: Request): Promise<Response> {
			try {
				return await app.dispatch(request);
			} catch (error) {
				// G11 : une écriture refusée par la garde du moteur pendant un run (édition, types, patch…).
				if (error instanceof SessionError && (error.code === "analysis-running" || error.code === "script-running")) {
					return apiError(error.code, error.message.replace(/^(analysis|script)-running: /, ""), 409);
				}
				throw error;
			}
		},
		async dispatch(request: Request): Promise<Response> {
			const url = new URL(request.url);
			const path = url.pathname;
			const method = request.method;

			// --- moteur ghidra : ni daemon, ni index de lecture dans ce bloc
			if (
				service.activeEngine() === "ghidra" &&
				path.startsWith("/api/uv/") &&
				!GH_COVERED.has(path) &&
				!path.startsWith("/api/uv/projects/") &&
				!path.startsWith("/api/uv/patches") &&
				// Data Type Manager (G6) : routes propres à ghidra.
				!path.startsWith("/api/uv/types/") &&
				// Attributs de fonction et frame (G7) : routes propres à ghidra.
				!path.startsWith("/api/uv/functions/") &&
				// Contrôle de l'analyse (G11) : routes propres à ghidra.
				!path.startsWith("/api/uv/analysis/") &&
				// Scripts Ghidra (G12) : routes propres à ghidra (422 pour rizin), servies sans projet.
				!path.startsWith("/api/uv/scripts") &&
				// Diff de versions (G14) : routes propres à ghidra (422 pour rizin), servies sans projet actif.
				!path.startsWith("/api/uv/diff") &&
				// Émulation : agnostique du moteur (démon Qiling).
				!path.startsWith("/api/uv/emu")
			) {
				return apiError(
					"not-implemented-for-engine",
					"Not implemented for the ghidra engine in this block.",
					501,
				);
			}

			// --- API du service
			// --- émulation (contrat `docs/CONTRACT-emu.md`)
			if (path === "/api/uv/emu" || path.startsWith("/api/uv/emu/")) {
				return emuRoute(service, request, url);
			}
			if (path === "/api/uv/health") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.health();
			}

			// --- moteur rizin : seules quelques routes sont couvertes dans ce bloc
			if (
				service.activeEngine() === "rizin" &&
				path.startsWith("/api/uv/") &&
				!RZ_COVERED.has(path) &&
				!path.startsWith("/api/uv/projects/") &&
				!path.startsWith("/api/uv/patches/") &&
				// Data Type Manager (G6) : un projet rizin y répond `422 unsupported-for-engine`.
				!path.startsWith("/api/uv/types/") &&
				// Attributs de fonction et frame (G7) : un projet rizin y répond `422 unsupported-for-engine`.
				!path.startsWith("/api/uv/functions/") &&
				// Contrôle de l'analyse (G11) : un projet rizin y répond `422 unsupported-for-engine`.
				!path.startsWith("/api/uv/analysis/") &&
				// Scripts Ghidra (G12) : routes propres à ghidra (422 pour rizin), servies sans projet.
				!path.startsWith("/api/uv/scripts") &&
				// Diff de versions (G14) : routes propres à ghidra (422 pour rizin), servies sans projet actif.
				!path.startsWith("/api/uv/diff") &&
				// Émulation : agnostique du moteur (démon Qiling).
				!path.startsWith("/api/uv/emu")
			) {
				return apiError(
					"not-implemented-for-engine",
					"Not implemented for the rizin engine in this block.",
					501,
				);
			}

			if (path === "/api/uv/index/status") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexStatus();
			}
			if (path === "/api/uv/index/functions") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexFunctions();
			}
			if (path === "/api/uv/index/imports") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexImports();
			}
			if (path === "/api/uv/index/strings") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexStrings();
			}
			if (path === "/api/uv/xrefs/from") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.xrefsFrom(url.searchParams.get("function"));
			}
			if (path === "/api/uv/callgraph") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.callgraph(url);
			}
			if (path === "/api/uv/rz/disasm") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.rzDisasm(url.searchParams.get("function"));
			}
			if (path === "/api/uv/rz/decompile") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.rzDecompile(url.searchParams.get("function"));
			}
			if (path === "/api/uv/rz/rename") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.rzRename(request);
			}
			if (path === "/api/uv/rz/comment") {
				if (method !== "PUT") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.rzComment(request);
			}
			if (path === "/api/uv/index/names") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexNames();
			}
			if (path === "/api/uv/index/exports") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexExports();
			}
			if (path === "/api/uv/index/segments") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.indexSegments();
			}
			if (path === "/api/uv/patches") {
				if (method === "GET") return service.patches();
				if (method === "POST") return service.patchCreate(request);
				if (method === "DELETE") return service.patchDelete(null);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/patches/export") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.patchExport(url.searchParams.get("format"));
			}
			if (path.startsWith("/api/uv/patches/")) {
				if (method !== "DELETE") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.patchDelete(decodeURIComponent(path.slice("/api/uv/patches/".length)));
			}
			if (path === "/api/uv/command") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.command(request);
			}
			if (path === "/api/uv/command/complete") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.completeCommand(url.searchParams.get("line"), url.searchParams.get("mode"));
			}
			if (path === "/api/uv/command/help") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.commandHelpList();
			}
			if (path === "/api/uv/disasm/linear") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.disasmLinear(url.searchParams);
			}
			if (path === "/api/uv/disasm/lines") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.disasmLines(url.searchParams.get("function"));
			}
			if (path === "/api/uv/resolve") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.resolve(url.searchParams.get("q"));
			}
			if (path === "/api/uv/xrefs/address") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.xrefsAddress(url.searchParams.get("address"));
			}
			if (path === "/api/uv/display") {
				if (method === "GET") return service.displayState();
				if (method === "PUT") return service.setDisplay(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/types") {
				if (method === "POST") return service.typesDefine(request);
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.types(url.searchParams);
			}
			if (path.startsWith("/api/uv/types/")) return typesRoute(service, request, url);
			if (path.startsWith("/api/uv/functions/")) return functionsRoute(service, request, url);
			if (path === "/api/uv/rizin/function") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.rizinFunctionInfo(url.searchParams.get("target"));
			}
			if (path === "/api/uv/rizin/type") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.rizinTypeInfo(url.searchParams.get("name"));
			}
			if (path === "/api/uv/decompiler/options") {
				if (method === "GET") return service.decompilerOptions();
				if (method === "PUT") return service.setDecompilerOptions(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/symbols/tree") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.symbolsTree();
			}
			if (path === "/api/uv/bookmarks") {
				if (method === "GET") return service.bookmarksList(url.searchParams);
				if (method === "POST") return service.bookmarksAdd(request);
				if (method === "DELETE") return service.bookmarksDelete(url.searchParams);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/references") {
				if (method === "POST") return service.referencesAdd(request);
				if (method === "DELETE") return service.referencesDelete(url.searchParams);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/decompile/slice") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.decompileSlice(url.searchParams);
			}
			if (path === "/api/uv/rizin/options") {
				if (method === "GET") return service.rizinOptions();
				if (method === "PUT") return service.setRizinOption(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/languages") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.languages();
			}
			if (path === "/api/uv/capabilities") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.capabilities();
			}
			if (path === "/api/uv/edits/current") {
				return service.editCurrent(url.searchParams.get("target"));
			}
			if (path === "/api/uv/binary/info") {
				return service.binaryInfo();
			}
			if (path === "/api/uv/binary/bytes") {
				return service.binaryBytes(url.searchParams.get("offset"), url.searchParams.get("length"), url.searchParams.get("address"));
			}
			if (path === "/api/uv/binary/locate") {
				return service.binaryLocate(url.searchParams.get("address"), url.searchParams.get("offset"));
			}
			if (path === "/api/uv/xrefs") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.xrefs(url.searchParams.get("target"));
			}
			// --- scripts Ghidra (G12, `docs/CONTRACT-scripts.md`)
			if (path === "/api/uv/scripts") {
				if (method === "GET") return service.scriptsList();
				if (method === "PUT") return service.scriptsWrite(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/scripts/source") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.scriptsSource(url.searchParams.get("path"));
			}
			if (path === "/api/uv/scripts/run") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.scriptsRun(request);
			}
			const scriptRun = /^\/api\/uv\/scripts\/run\/([^/]+)\/(output|stop)$/.exec(path);
			if (scriptRun) {
				const runId = decodeURIComponent(scriptRun[1]!);
				if (scriptRun[2] === "output") {
					if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
					return service.scriptsOutput(runId, url.searchParams.get("after"));
				}
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.scriptsStop(runId);
			}
			// --- diff de versions (G14, `docs/CONTRACT-diff.md`)
			if (path === "/api/uv/diff") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.diffStart(request);
			}
			if (path === "/api/uv/diff/function") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.diffFunction(url.searchParams);
			}
			if (path === "/api/uv/diff/apply") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.diffApply(request);
			}
			const diffRun = /^\/api\/uv\/diff\/([^/]+?)(\/cancel)?$/.exec(path);
			if (diffRun) {
				const diffId = decodeURIComponent(diffRun[1]!);
				if (diffRun[2]) {
					if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
					return service.diffCancel(diffId);
				}
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.diffGet(diffId);
			}
			// --- contrôle de l'analyse (G11, `docs/CONTRACT-analysis.md`)
			if (path === "/api/uv/analysis/options") {
				if (method === "GET") return service.analysisOptions(url.searchParams);
				if (method === "PUT") return service.analysisSetOptions(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			if (path === "/api/uv/analysis/run") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.analysisRun(request);
			}
			if (path === "/api/uv/analysis/cancel") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.analysisCancel();
			}
			if (path === "/api/uv/analysis/fid") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.analysisFid(request);
			}
			if (path === "/api/uv/analysis/fid/populate") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.analysisFidPopulate(request);
			}
			if (path === "/api/uv/analysis/log") {
				if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
				return service.analysisLog(url.searchParams);
			}
			if (path === "/api/uv/search") {
				if (method === "GET") return service.search(url.searchParams.get("q"), url.searchParams.get("limit"));
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				// G10 : avec `mode`, recherche multi-modes ; sans, la recherche historique du `GET` (`{query, limit}`).
				let body: unknown;
				try {
					body = await request.json();
				} catch {
					return apiError("invalid-request", "The body must be a JSON object.", 400);
				}
				if (typeof body !== "object" || body === null || Array.isArray(body)) {
					return apiError("invalid-request", "The body must be a JSON object.", 400);
				}
				const fields = body as Record<string, unknown>;
				if ("mode" in fields) return service.searchModes(fields);
				const limit = fields.limit;
				return service.search(
					typeof fields.query === "string" ? fields.query : null,
					typeof limit === "number" || typeof limit === "string" ? String(limit) : null,
				);
			}

			if (path === "/api/uv/edits") {
				if (method === "GET") return service.editState();
				if (method === "POST") return service.applyEdit(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}

			if (path === "/api/uv/edits/undo" || path === "/api/uv/edits/redo") {
				if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
				return path.endsWith("/undo") ? service.undoEdit() : service.redoEdit();
			}

			if (path === "/api/uv/projects") {
				if (method === "GET") return service.list();
				if (method === "POST") return service.create(request);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}

			const match = PROJECT_ROUTE.exec(path);
			if (match) {
				const id = match[1]!;
				const action = match[2];
				if (action === "cancel") {
					if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
					return await service.cancel(id);
				}
				if (action === "debug-info") {
					if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
					return service.debugInfo(id, request);
				}
				// Interop Ghidra (G13, `docs/CONTRACT-interop.md`) : téléchargement `gzf` / SARIF / C, import d'annotations.
				if (action === "export") {
					if (method !== "GET") return apiError("method-not-allowed", "Method not allowed", 405);
					return service.exportProject(id, url.searchParams);
				}
				if (action === "import-sarif") {
					if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
					return service.importSarif(id, request);
				}
				if (action === "open") {
					if (method !== "POST") return apiError("method-not-allowed", "Method not allowed", 405);
					return service.open(id);
				}
				if (method === "GET") return service.get(id);
				if (method === "DELETE") return service.remove(id);
				return apiError("method-not-allowed", "Method not allowed", 405);
			}

			if (path.startsWith("/api/")) {
				return apiError("not-found", "Unknown API route", 404);
			}

			// --- interface
			if (method !== "GET" && method !== "HEAD") {
				return apiError("method-not-allowed", "Method not allowed", 405);
			}
			return serveStatic(webRoot, path);
		},
	};
	return app;
}

export { json };
