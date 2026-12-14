/**
 * Recherche multi-modes ghidra (G10, `docs/CONTRACT-search.md`) : `POST /api/uv/search` avec `mode`. Aucun Ghidra : la session
 * est un faux `UvServer` (script écrit dans le dossier d'état du test) qui répond aux ops `search.*` d'après `search-script.json`
 * et note chaque requête dans `calls.log` ; tout le reste (export du modèle, ping…) vient de `fake-ghidra-session.ts`.
 *
 * | Sujet                                   | describe                   |
 * |-----------------------------------------|----------------------------|
 * | bytes / instruction / scalar / strings  | modes                      |
 * | text (C service + Java), partial        | text                       |
 * | motifs, paramètres, erreurs 400/409/422 | validation et erreurs      |
 * | curseur, plafond, cache                 | pagination et cache        |
 * | GET inchangé, POST sans mode, rizin     | historique, rizin          |
 * | fonctions pures                         | logique pure               |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { CAPABILITIES } from "../src/capabilities";
import {
	CACHE_SIZE,
	SearchCache,
	cacheKey,
	decodeCursor,
	encodeCursor,
	pageOf,
	parseScalarPattern,
	parseSearchRequest,
	validateBytePattern,
	type SearchRequest,
} from "../src/engines/ghidra-search";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

type Json = Record<string, any>;

const cleanup: string[] = [];
const closers: Array<() => Promise<void>> = [];
const savedEnv = { session: process.env.UV_GHIDRA_SESSION, analyze: process.env.UV_GHIDRA_ANALYZE, prewarm: process.env.UV_GHIDRA_PREWARM };

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1";
	process.env.UV_GHIDRA_PREWARM = "0";
});
afterEach(async () => {
	for (const close of closers.splice(0)) await close();
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	for (const [key, value] of [
		["UV_GHIDRA_SESSION", savedEnv.session],
		["UV_GHIDRA_ANALYZE", savedEnv.analyze],
		["UV_GHIDRA_PREWARM", savedEnv.prewarm],
	] as const) {
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});

/** Fonction décompilée (C présent) et fonction encore à décompiler (`pending`). Adresse du service `0x406e80` = Ghidra `0x106e80`. */
const model = (pending: boolean) => ({
	modelVersion: 11,
	program: "ls",
	imageBase: "0x100000",
	decompileOnDemand: true,
	functions: [
		{
			entry: "00107000",
			name: "second",
			size: 0x20,
			c: pending ? "" : "int second(void)\n{\n  return NEEDLE_two;\n}",
			signature: "int second(void)",
			returnType: "int",
			comment: "",
			params: [],
			locals: [],
			highvars: [],
			tokens: [],
			warnings: [],
			decompiled: !pending,
		},
		{
			entry: "00106e80",
			name: "FUN_00106e80",
			size: 0x40,
			c: "void FUN_00106e80(void)\n{\n  int Needle = 1;\n  call_needle(Needle);\n  call_other(  x  );\n}",
			signature: "void FUN_00106e80(void)",
			returnType: "void",
			comment: "",
			params: [],
			locals: [],
			highvars: [],
			tokens: [],
			warnings: [],
			decompiled: true,
		},
	],
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
	names: [],
	globals: [],
	strings: [],
	xrefs: [],
});

/** Session simulée : `search.*` d'après `search-script.json` (`{ok, body}` ou `{generate:{count, start}, truncated}`), le reste par le faux standard. */
const SESSION_SCRIPT = (fake: string) => `
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
const [stateDir, ...args] = process.argv.slice(2);
if (!args.includes("UvServer.java")) {
	await import(${JSON.stringify(fake)});
} else {
	process.stdout.write('UVRPC {"id":null,"ok":true,"body":{"ready":true}}\\n');
	let buffer = "";
	process.stdin.setEncoding("utf8");
	process.stdin.on("data", (chunk) => {
		buffer += chunk;
		let newline;
		while ((newline = buffer.indexOf("\\n")) >= 0) {
			const line = buffer.slice(0, newline);
			buffer = buffer.slice(newline + 1);
			const request = JSON.parse(line);
			const reply = (ok, body) => process.stdout.write("UVRPC " + JSON.stringify({ id: request.id, ok, body }) + "\\n");
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "save") reply(true, { saved: true });
			else if (request.op === "quit") { reply(true, { bye: true }); process.exit(0); }
			else if (request.op.startsWith("search.")) {
				const { id, ...rest } = request;
				appendFileSync(join(stateDir, "calls.log"), request.op + " " + JSON.stringify(rest) + "\\n");
				const file = join(stateDir, "search-script.json");
				const script = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {};
				const entry = script[request.op] ?? { ok: true, body: { hits: [], truncated: false } };
				if (entry.generate) {
					const { count, start } = entry.generate;
					const hits = Array.from({ length: Math.min(count, request.limit) }, (_, index) => ({
						address: "0x" + (start + index).toString(16),
						function: "",
						preview: "hit " + index,
						kind: "bytes",
					}));
					reply(true, { hits, truncated: count > request.limit });
				} else reply(entry.ok, entry.body);
			} else reply(false, { code: "unknown-op", message: request.op });
		}
	});
	process.stdin.on("end", () => process.exit(0));
}
`;

/** Service + application sur un projet ghidra `p1` servi par la session simulée. */
async function ghidra(options: { open?: boolean; pending?: boolean } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-search-svc-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr", "uv.gpr"), "");
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	const fixture = JSON.stringify(model(options.pending ?? true));
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), fixture);
	writeFileSync(join(dir, "model-fixture.json"), fixture);
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{ id: "p1", name: "ls", size: 151336, sha256: "0".repeat(64), status: "ready", createdAt: new Date().toISOString(), timeoutMs: 1800000, engine: "ghidra", analysis: "default" },
			],
		}),
	);
	const sessionFile = join(dir, "search-session.ts");
	writeFileSync(sessionFile, SESSION_SCRIPT(join(import.meta.dir, "fake-ghidra-session.ts")));
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(sessionFile)} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	closers.push(() => service.shutdown());
	if (options.open !== false) expect((await service.open("p1")).status).toBe(200);
	const app = createApp(service, join(dir, "web"));
	const send = async (method: string, path: string, body?: unknown) => {
		const response = await app.fetch(
			new Request(`http://127.0.0.1:7777${path}`, { method, headers: { "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }),
		);
		return { status: response.status, body: (await response.json()) as Json };
	};
	/** Réponses de la session pour les ops `search.*` (remplace le script précédent). */
	const script_ = (entries: Record<string, unknown>) => writeFileSync(join(dir, "search-script.json"), JSON.stringify(entries));
	/** Requêtes `search.*` reçues par la session, dans l'ordre. */
	const searchCalls = (op?: string): Json[] =>
		(existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n") : [])
			.filter((line) => line.startsWith("search.") && (op === undefined || line.startsWith(`${op} `)))
			.map((line) => ({ op: line.slice(0, line.indexOf(" ")), ...JSON.parse(line.slice(line.indexOf(" ") + 1)) }));
	const search = (body: Json) => send("POST", "/api/uv/search", body);
	return { service, dir, send, script: script_, searchCalls, search, get: (path: string) => send("GET", path) };
}

const ok = (hits: unknown[], truncated = false) => ({ ok: true, body: { hits, truncated } });
const err = (code: string, message: string) => ({ ok: false, body: { code, message } });
const errorOf = (result: { status: number; body: Json }): [number, unknown] => [result.status, result.body.error?.code];

describe("modes", () => {
	test("bytes : hits Java → adresses du service, functionId, tri par adresse, motif normalisé, limite 5001", async () => {
		const h = await ghidra();
		h.script({
			"search.bytes": ok([
				{ address: "0x109000", function: "", preview: "48 8b 00 24", kind: "bytes", matchStart: 0, matchLength: 11 },
				{ address: "0x106e90", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "48 8b 05 24  ; MOV RAX,[RIP+0x24]", kind: "bytes", matchStart: 0, matchLength: 11 },
				{ address: "0x106e80", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "48 8b 10 24", kind: "bytes" },
			]),
		});
		const epochBefore = (await h.get("/api/uv/edits")).body;
		const response = await h.search({ mode: "bytes", query: "  48 8B ??  24 " });
		expect(response.status).toBe(200);
		expect(response.body).toEqual({
			mode: "bytes",
			engine: "ghidra",
			query: "  48 8B ??  24 ",
			results: [
				{ address: "0x406e80", function: "FUN_00106e80", functionId: "/function/0x406e80:ram", preview: "48 8b 10 24", kind: "bytes" },
				{ address: "0x406e90", function: "FUN_00106e80", functionId: "/function/0x406e80:ram", preview: "48 8b 05 24  ; MOV RAX,[RIP+0x24]", kind: "bytes", match: { start: 0, length: 11 } },
				{ address: "0x409000", function: "", preview: "48 8b 00 24", kind: "bytes", match: { start: 0, length: 11 } },
			],
			truncated: false,
			partial: false,
			total: 3,
		});
		expect(h.searchCalls()).toEqual([{ op: "search.bytes", pattern: "48 8b ?? 24", limit: 5001 }]);
		// lecture seule : ni journal ni epoch
		expect((await h.get("/api/uv/edits")).body).toEqual(epochBefore);
	});

	test("functionId : fonction contenante retrouvée par l'adresse quand le hit n'a pas functionEntry ; absent hors fonction", async () => {
		const h = await ghidra();
		h.script({
			"search.bytes": ok([
				{ address: "0x106ea0", function: "", preview: "90", kind: "bytes" },
				{ address: "0x108000", function: "", preview: "90", kind: "bytes" },
			]),
		});
		const { body } = await h.search({ mode: "bytes", query: "90" });
		expect(body.results[0]).toMatchObject({ address: "0x406ea0", function: "FUN_00106e80", functionId: "/function/0x406e80:ram" });
		expect(body.results[1]).toEqual({ address: "0x408000", function: "", preview: "90", kind: "bytes" });
	});

	test("instruction : motif tel quel (rogné), kind instruction, erreurs de session → 400 / 422", async () => {
		const h = await ghidra();
		h.script({
			"search.instruction": ok([{ address: "0x106e84", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "MOV RAX,qword ptr [RSP + 0x8]", kind: "instruction", matchStart: 0, matchLength: 3 }]),
		});
		const response = await h.search({ mode: "instruction", query: " mov ?, [rsp+?] " });
		expect(response.status).toBe(200);
		expect(response.body.results).toEqual([
			{ address: "0x406e84", function: "FUN_00106e80", functionId: "/function/0x406e80:ram", preview: "MOV RAX,qword ptr [RSP + 0x8]", kind: "instruction", match: { start: 0, length: 3 } },
		]);
		expect(h.searchCalls()).toEqual([{ op: "search.instruction", pattern: "mov ?, [rsp+?]", limit: 5001 }]);

		h.script({ "search.instruction": err("invalid-pattern", "Unknown mnemonic \"movv\"") });
		const bad = await h.search({ mode: "instruction", query: "movv ?, ?" });
		expect(errorOf(bad)).toEqual([400, "invalid-pattern"]);
		expect(bad.body.error.message).toBe('Unknown mnemonic "movv"');

		h.script({ "search.instruction": err("assembler-unavailable", "No assembler for language Foo:LE:32:default") });
		const none = await h.search({ mode: "instruction", query: "nop" });
		expect(errorOf(none)).toEqual([422, "assembler-unavailable"]);
		expect(none.body.error.message).toBe("No assembler for language Foo:LE:32:default");
	});

	test("scalar : bornes décimales BigInteger (0x, négatif, A..B, base hex|dec)", async () => {
		const h = await ghidra();
		h.script({ "search.scalar": ok([{ address: "0x106e88", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "CMP EAX,0x1f", kind: "scalar", matchStart: 8, matchLength: 4 }]) });
		const found = await h.search({ mode: "scalar", query: "0x1f" });
		expect(found.body.results).toEqual([
			{ address: "0x406e88", function: "FUN_00106e80", functionId: "/function/0x406e80:ram", preview: "CMP EAX,0x1f", kind: "scalar", match: { start: 8, length: 4 } },
		]);
		for (const [query, base, lo, hi] of [
			["0x1F", undefined, "31", "31"],
			["ff", undefined, "255", "255"],
			["FF", "hex", "255", "255"],
			["255", "dec", "255", "255"],
			["10", "hex", "16", "16"],
			["10", "dec", "10", "10"],
			["-5", "dec", "-5", "-5"],
			["-0x10", "dec", "-16", "-16"],
			["-5 .. 0x1f", "dec", "-5", "31"],
			["0x10..0x20", undefined, "16", "32"],
			["0xffffffffffffffff", undefined, "18446744073709551615", "18446744073709551615"],
			["-9223372036854775808..18446744073709551615", "dec", "-9223372036854775808", "18446744073709551615"],
		] as const) {
			const before = h.searchCalls("search.scalar").length;
			const response = await h.search({ mode: "scalar", query, ...(base ? { base } : {}) });
			expect(response.status, query).toBe(200);
			expect(h.searchCalls("search.scalar").slice(before)).toEqual([{ op: "search.scalar", lo, hi, limit: 5001 }]);
		}
	});

	test("scalar : motifs refusés avec le jeton fautif (400 invalid-pattern, session non appelée)", async () => {
		const h = await ghidra();
		const cases: Array<[string, "hex" | "dec", string]> = [
			["5..1", "hex", 'Invalid scalar pattern "5..1": lower bound is greater than upper bound'],
			["zz", "hex", 'Invalid scalar pattern "zz": unexpected token "zz"'],
			["1a", "dec", 'Invalid scalar pattern "1a": unexpected token "1a"'],
			["1..", "hex", 'Invalid scalar pattern "1..": unexpected token ""'],
			["1..2..3", "hex", 'Invalid scalar pattern "1..2..3": unexpected token "2..3"'],
			["0x1ffffffffffffffff", "hex", 'Invalid scalar pattern "0x1ffffffffffffffff": value "0x1ffffffffffffffff" does not fit in 64 bits'],
			["-9223372036854775809", "dec", 'Invalid scalar pattern "-9223372036854775809": value "-9223372036854775809" does not fit in 64 bits'],
		];
		for (const [query, base, message] of cases) {
			const response = await h.search({ mode: "scalar", query, base });
			expect([response.status, response.body.error.code, response.body.error.message], query).toEqual([400, "invalid-pattern", message]);
		}
		expect(h.searchCalls()).toEqual([]);
	});

	test("strings : requête vide permise, valeurs par défaut transmises, hits kind string", async () => {
		const h = await ghidra();
		h.script({ "search.strings": ok([{ address: "0x108010", function: "", preview: "hello\\nworld", kind: "string", matchStart: 0, matchLength: 5 }]) });
		const all = await h.search({ mode: "strings", query: "" });
		expect(all.status).toBe(200);
		expect(all.body.results).toEqual([{ address: "0x408010", function: "", preview: "hello\\nworld", kind: "string", match: { start: 0, length: 5 } }]);
		expect(all.body.partial).toBe(false);
		expect(all.body.decompiledDone).toBeUndefined();
		const custom = await h.search({ mode: "strings", query: "hel", regex: true, minLength: 6, encoding: "utf16", referencedOnly: true });
		expect(custom.status).toBe(200);
		expect(h.searchCalls("search.strings")).toEqual([
			{ op: "search.strings", query: "", regex: false, minLength: 4, encoding: "ascii", referencedOnly: false, limit: 5001 },
			{ op: "search.strings", query: "hel", regex: true, minLength: 6, encoding: "utf16", referencedOnly: true, limit: 5001 },
		]);
	});

	test("hits illisibles écartés, aperçu borné à 200, kind inconnu remplacé par celui du mode", async () => {
		const h = await ghidra();
		h.script({
			"search.strings": ok([
				{ address: "0x108010", function: "", preview: "x".repeat(300), kind: "nope", matchStart: 250, matchLength: 5 },
				{ function: "", preview: "no address", kind: "string" },
				"garbage",
				{ address: "0x108020", function: "", preview: "ok", kind: "string", matchStart: 0, matchLength: 99 },
			]),
		});
		const { body } = await h.search({ mode: "strings", query: "" });
		expect(body.results.length).toBe(2);
		expect(body.results[0]).toEqual({ address: "0x408010", function: "", preview: "x".repeat(200), kind: "string" });
		expect(body.results[1].match).toEqual({ start: 0, length: 2 });
	});
});

describe("text", () => {
	const hits = [
		{ address: "0x106e84", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "MOV EAX,0x1", kind: "listing", matchStart: 4, matchLength: 3 },
		{ address: "0x106e82", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "[eol] needle here", kind: "comment", matchStart: 6, matchLength: 6 },
		{ address: "0x106e80", function: "FUN_00106e80", functionEntry: "0x106e80", preview: "needle_label", kind: "label", matchStart: 0, matchLength: 6 },
		{ address: "0x101000", function: "", preview: "[plate] Needle", kind: "comment", matchStart: 8, matchLength: 6 },
	];

	test("C du service puis commentaires, labels, listing (chacun par adresse) ; partial + decompiledDone/Total", async () => {
		const h = await ghidra({ pending: true });
		h.script({ "search.text": ok(hits) });
		const response = await h.search({ mode: "text", query: "needle" });
		expect(response.status).toBe(200);
		const { results, ...rest } = response.body;
		expect(rest).toEqual({ mode: "text", engine: "ghidra", query: "needle", truncated: false, partial: true, decompiledDone: 1, decompiledTotal: 2, total: 6 });
		expect(results.map((r: Json) => [r.kind, r.address])).toEqual([
			["c", "0x406e80"],
			["c", "0x406e80"],
			["comment", "0x401000"],
			["comment", "0x406e82"],
			["label", "0x406e80"],
			["listing", "0x406e84"],
		]);
		// C : ligne 1-based, extrait rogné, surlignage dans l'extrait, insensible à la casse
		expect(results[0]).toEqual({
			address: "0x406e80",
			function: "FUN_00106e80",
			functionId: "/function/0x406e80:ram",
			preview: "int Needle = 1;",
			kind: "c",
			match: { start: 4, length: 6 },
			line: 3,
		});
		expect(results[1]).toMatchObject({ preview: "call_needle(Needle);", line: 4, match: { start: 5, length: 6 } });
		expect(results[2]).toEqual({ address: "0x401000", function: "", preview: "[plate] Needle", kind: "comment", match: { start: 8, length: 6 } });
		expect(h.searchCalls()).toEqual([{ op: "search.text", query: "needle", regex: false, scopes: ["comments", "labels", "listing"], limit: 5001 }]);
	});

	test("seules les fonctions décompilées sont cherchées dans le C ; tout décompilé → partial false", async () => {
		const pending = await ghidra({ pending: true });
		expect((await pending.search({ mode: "text", query: "NEEDLE_two" })).body.results).toEqual([]);
		const done = await ghidra({ pending: false });
		const { body } = await done.search({ mode: "text", query: "NEEDLE_two" });
		expect(body).toMatchObject({ partial: false, decompiledDone: 2, decompiledTotal: 2, total: 1 });
		expect(body.results).toEqual([
			{ address: "0x407000", function: "second", functionId: "/function/0x407000:ram", preview: "return NEEDLE_two;", kind: "c", match: { start: 7, length: 10 }, line: 3 },
		]);
	});

	test("regex : JS, côté service pour le C, motif passé à la session ; regex invalide → 400 invalid-regex", async () => {
		const h = await ghidra();
		const found = await h.search({ mode: "text", query: "call_\\w+\\(\\s+x", regex: true });
		expect(found.status).toBe(200);
		expect(found.body.results).toEqual([
			{ address: "0x406e80", function: "FUN_00106e80", functionId: "/function/0x406e80:ram", preview: "call_other(  x  );", kind: "c", match: { start: 0, length: 14 }, line: 5 },
		]);
		expect(h.searchCalls()[0]).toMatchObject({ query: "call_\\w+\\(\\s+x", regex: true });
		// une regex qui accepte le vide ne fait pas de toutes les lignes un résultat
		expect((await h.search({ mode: "text", query: "zzz*", regex: true })).body.results).toEqual([]);

		const before = h.searchCalls().length;
		const bad = await h.search({ mode: "text", query: "(", regex: true });
		expect(errorOf(bad)).toEqual([400, "invalid-regex"]);
		expect(bad.body.error.message).toStartWith('Invalid regular expression "(": ');
		expect(h.searchCalls().length).toBe(before);

		h.script({ "search.text": err("invalid-regex", "Unclosed group near index 3") });
		const javaSide = await h.search({ mode: "text", query: "\\p{Foo}", regex: true });
		expect(errorOf(javaSide)).toEqual([400, "invalid-regex"]);
		expect(javaSide.body.error.message).toBe("Unclosed group near index 3");
	});

	test("l'erreur de session sur text n'est pas mise en cache", async () => {
		const h = await ghidra();
		h.script({ "search.text": err("invalid-regex", "boom") });
		expect((await h.search({ mode: "text", query: "x", regex: true })).status).toBe(400);
		h.script({ "search.text": ok([]) });
		expect((await h.search({ mode: "text", query: "x", regex: true })).status).toBe(200);
		expect(h.searchCalls().length).toBe(2);
	});
});

describe("validation et erreurs", () => {
	test("validateBytePattern : messages exacts", () => {
		expect(validateBytePattern("48 8b ?? 24")).toBeNull();
		expect(validateBytePattern("48 8B ?? 24")).toBeNull();
		expect(validateBytePattern("48 8b 5")).toBe('Invalid byte pattern "48 8b 5": odd number of hex nibbles at token 3');
		expect(validateBytePattern("?")).toBe('Invalid byte pattern "?": odd number of hex nibbles at token 1');
		expect(validateBytePattern("48 ?5 24")).toBe('Invalid byte pattern "48 ?5 24": unexpected token "?5" at token 2');
		expect(validateBytePattern("48 zz")).toBe('Invalid byte pattern "48 zz": unexpected token "zz" at token 2');
		expect(validateBytePattern("0x48")).toBe('Invalid byte pattern "0x48": unexpected token "0x48" at token 1');
		expect(validateBytePattern("48 123")).toBe('Invalid byte pattern "48 123": odd number of hex nibbles at token 2');
		expect(validateBytePattern("?? ??")).toBe('Invalid byte pattern "?? ??": all wildcards');
		expect(validateBytePattern(Array(257).fill("90").join(" "))).toContain("longer than 256 bytes");
		expect(validateBytePattern(Array(256).fill("90").join(" "))).toBeNull();
	});

	test("bytes : 400 invalid-pattern avec le message du contrat, session non appelée", async () => {
		const h = await ghidra();
		for (const [query, message] of [
			["48 8b 5", 'Invalid byte pattern "48 8b 5": odd number of hex nibbles at token 3'],
			["48 zz", 'Invalid byte pattern "48 zz": unexpected token "zz" at token 2'],
			["?", 'Invalid byte pattern "?": odd number of hex nibbles at token 1'],
			["?? ??", 'Invalid byte pattern "?? ??": all wildcards'],
		] as const) {
			const response = await h.search({ mode: "bytes", query });
			expect([response.status, response.body.error.code, response.body.error.message]).toEqual([400, "invalid-pattern", message]);
		}
		expect(h.searchCalls()).toEqual([]);
	});

	test("400 : mode, requête vide, paramètres, curseur", async () => {
		const h = await ghidra();
		const cases: Array<[Json, string]> = [
			[{ mode: "nope", query: "x" }, "invalid-mode"],
			[{ mode: 3, query: "x" }, "invalid-mode"],
			[{ mode: null, query: "x" }, "invalid-mode"],
			[{ mode: "text" }, "invalid-query"],
			[{ mode: "text", query: 5 }, "invalid-query"],
			[{ mode: "text", query: "" }, "invalid-query"],
			[{ mode: "bytes", query: "   " }, "invalid-query"],
			[{ mode: "instruction", query: "" }, "invalid-query"],
			[{ mode: "scalar", query: "" }, "invalid-query"],
			[{ mode: "strings", query: "", minLength: 0 }, "invalid-parameter"],
			[{ mode: "strings", query: "", minLength: 4097 }, "invalid-parameter"],
			[{ mode: "strings", query: "", minLength: 2.5 }, "invalid-parameter"],
			[{ mode: "strings", query: "", encoding: "latin1" }, "invalid-parameter"],
			[{ mode: "strings", query: "", referencedOnly: "yes" }, "invalid-parameter"],
			[{ mode: "text", query: "x", regex: 1 }, "invalid-parameter"],
			[{ mode: "scalar", query: "1", base: "oct" }, "invalid-parameter"],
			[{ mode: "text", query: "x", limit: 0 }, "invalid-parameter"],
			[{ mode: "text", query: "x", limit: 501 }, "invalid-parameter"],
			[{ mode: "text", query: "x", limit: 1.5 }, "invalid-parameter"],
			[{ mode: "text", query: "x", limit: "10" }, "invalid-parameter"],
			[{ mode: "text", query: "x", cursor: "not a cursor!" }, "invalid-cursor"],
			[{ mode: "text", query: "x", cursor: 12 }, "invalid-cursor"],
			[{ mode: "text", query: "x", cursor: Buffer.from("abc").toString("base64url") }, "invalid-cursor"],
			[{ mode: "text", query: "x", cursor: Buffer.from("-1").toString("base64url") }, "invalid-cursor"],
			[{ mode: "text", query: "x", cursor: Buffer.from("5001").toString("base64url") }, "invalid-cursor"],
			[{ mode: "text", query: "x", cursor: Buffer.from("007").toString("base64url") }, "invalid-cursor"],
		];
		for (const [body, code] of cases) expect(errorOf(await h.search(body)), JSON.stringify(body)).toEqual([400, code]);
		expect(h.searchCalls()).toEqual([]);
		const bad = await h.send("POST", "/api/uv/search", undefined);
		expect(errorOf(bad)).toEqual([400, "invalid-request"]);
		expect((await h.send("POST", "/api/uv/search", [1])).status).toBe(400);
	});

	test("409 no-active-project sans projet ouvert", async () => {
		const h = await ghidra({ open: false });
		const response = await h.search({ mode: "text", query: "x" });
		expect(errorOf(response)).toEqual([409, "no-active-project"]);
		expect(response.body.error.message).toBe("No project is open. Open a project first.");
	});

	test("session indisponible : l'erreur d'une op inconnue est remontée avec son code", async () => {
		const h = await ghidra();
		h.script({ "search.bytes": err("something-else", "weird") });
		const response = await h.search({ mode: "bytes", query: "90" });
		expect(errorOf(response)).toEqual([500, "something-else"]);
	});
});

describe("pagination et cache", () => {
	test("curseur : pages de `limit`, nextCursor opaque, total, une seule exécution de la session", async () => {
		const h = await ghidra();
		h.script({ "search.bytes": { generate: { count: 250, start: 0x101000 } } });
		const first = await h.search({ mode: "bytes", query: "90" });
		expect(first.body.results.length).toBe(100);
		expect(first.body.truncated).toBe(true);
		expect(first.body.total).toBe(250);
		expect(first.body.results[0].address).toBe("0x401000");
		expect(first.body.nextCursor).toBe(encodeCursor(100));
		expect(first.body.nextCursor).toMatch(/^[A-Za-z0-9_-]+$/);

		const second = await h.search({ mode: "bytes", query: "90", cursor: first.body.nextCursor });
		expect(second.body.results[0].address).toBe(`0x${(0x401000 + 100).toString(16)}`);
		expect(second.body.results.length).toBe(100);
		expect(second.body.truncated).toBe(true);

		const third = await h.search({ mode: "bytes", query: "90", cursor: second.body.nextCursor });
		expect(third.body.results.length).toBe(50);
		expect(third.body.truncated).toBe(false);
		expect(third.body.nextCursor).toBeUndefined();
		expect(third.body.total).toBe(250);
		expect(h.searchCalls().length).toBe(1);

		// limit : taille de page (défaut 100, 1..500)
		const small = await h.search({ mode: "bytes", query: "90", limit: 7 });
		expect(small.body.results.length).toBe(7);
		expect(small.body.nextCursor).toBe(encodeCursor(7));
		const large = await h.search({ mode: "bytes", query: "90", limit: 500 });
		expect(large.body.results.length).toBe(250);
		expect(large.body.truncated).toBe(false);
		expect(h.searchCalls().length).toBe(1);

		// curseur au-delà de la liste : 400 ; à la fin exacte : page vide
		expect(errorOf(await h.search({ mode: "bytes", query: "90", cursor: encodeCursor(251) }))).toEqual([400, "invalid-cursor"]);
		const end = await h.search({ mode: "bytes", query: "90", cursor: encodeCursor(250) });
		expect(end.body).toMatchObject({ results: [], truncated: false });
	});

	test("plafond global : 5 001 hits Java → 5 000 résultats, truncated sans nextCursor sur la dernière page", async () => {
		const h = await ghidra();
		h.script({ "search.bytes": { generate: { count: 6000, start: 0x101000 } } });
		const first = await h.search({ mode: "bytes", query: "90", limit: 500 });
		expect(h.searchCalls()[0]).toMatchObject({ limit: 5001 });
		expect(first.body.total).toBe(5000);
		expect(first.body.results.length).toBe(500);
		expect(first.body.nextCursor).toBe(encodeCursor(500));
		const last = await h.search({ mode: "bytes", query: "90", limit: 500, cursor: encodeCursor(4500) });
		expect(last.body.results.length).toBe(500);
		expect(last.body.truncated).toBe(true);
		expect(last.body.nextCursor).toBeUndefined();
		expect(last.body.total).toBe(5000);
		expect(last.body.results.at(-1).address).toBe(`0x${(0x401000 + 4999).toString(16)}`);
		expect(h.searchCalls().length).toBe(1);
	});

	test("la session dit truncated avec peu de hits : truncated:true, pas de nextCursor", async () => {
		const h = await ghidra();
		h.script({ "search.bytes": ok([{ address: "0x106e80", function: "", preview: "90", kind: "bytes" }], true) });
		const { body } = await h.search({ mode: "bytes", query: "90" });
		expect(body).toMatchObject({ truncated: true, total: 1 });
		expect(body.nextCursor).toBeUndefined();
	});

	test("cache : même requête = une exécution ; requête, option ou mode différent = nouvelle ; 8 entrées", async () => {
		const h = await ghidra();
		h.script({ "search.bytes": ok([]), "search.strings": ok([]) });
		await h.search({ mode: "bytes", query: "90" });
		await h.search({ mode: "bytes", query: "90", limit: 5 });
		await h.search({ mode: "bytes", query: "  90  " }); // autre texte de requête : autre clé
		expect(h.searchCalls().length).toBe(2);
		await h.search({ mode: "strings", query: "" });
		await h.search({ mode: "strings", query: "", minLength: 5 });
		await h.search({ mode: "strings", query: "", encoding: "utf8" });
		await h.search({ mode: "strings", query: "", referencedOnly: true });
		await h.search({ mode: "strings", query: "", regex: true });
		expect(h.searchCalls().length).toBe(7);
		// 7 entrées en cache : `bytes 90` y est encore
		await h.search({ mode: "bytes", query: "90" });
		expect(h.searchCalls().length).toBe(7);
		// on dépasse 8 : la plus ancienne (`bytes "  90  "`) est évincée
		await h.search({ mode: "bytes", query: "91" });
		await h.search({ mode: "bytes", query: "92" });
		expect(h.searchCalls().length).toBe(9);
		await h.search({ mode: "bytes", query: "  90  " });
		expect(h.searchCalls().length).toBe(10);
	});

	test("cache : text — la clé suit l'avancement de la décompilation (unitaire), epoch et projet", () => {
		const request = (query: string): SearchRequest => ({ mode: "text", query, regex: false, base: "hex", minLength: 4, encoding: "ascii", referencedOnly: false, limit: 100, offset: 0 });
		const key = cacheKey("p1", 0, request("x"), 3);
		expect(cacheKey("p1", 0, { ...request("x"), limit: 7, offset: 200 }, 3)).toBe(key);
		expect(cacheKey("p1", 0, request("x"), 4)).not.toBe(key);
		expect(cacheKey("p1", 1, request("x"), 3)).not.toBe(key);
		expect(cacheKey("p2", 0, request("x"), 3)).not.toBe(key);
		expect(cacheKey("p1", 0, request("y"), 3)).not.toBe(key);
		const bytes = { ...request("x"), mode: "bytes" as const };
		expect(cacheKey("p1", 0, bytes, 3)).toBe(cacheKey("p1", 0, bytes, 9)); // seul `text` dépend du C décompilé
	});

	test("SearchCache : LRU de 8", () => {
		const cache = new SearchCache();
		for (let index = 0; index < CACHE_SIZE; index += 1) cache.set(`k${index}`, { results: [], capped: false });
		expect(cache.size).toBe(8);
		cache.get("k0"); // k0 redevient le plus récent
		cache.set("k8", { results: [], capped: false });
		expect(cache.size).toBe(8);
		expect(cache.get("k1")).toBeUndefined();
		expect(cache.get("k0")).toBeDefined();
	});
});

describe("historique, rizin, capacités", () => {
	test("GET /api/uv/search inchangé ; POST sans mode = même réponse", async () => {
		const h = await ghidra({ pending: false });
		const viaGet = await h.get("/api/uv/search?q=needle&limit=2");
		expect(viaGet.status).toBe(200);
		expect(viaGet.body).toEqual({
			epoch: 0,
			engine: "ghidra",
			query: "needle",
			results: [
				{ function: "/function/0x407000:ram", name: "second", line: 3, text: "return NEEDLE_two;" },
				{ function: "/function/0x406e80:ram", name: "FUN_00106e80", line: 3, text: "int Needle = 1;" },
			],
			truncated: true,
			partial: false,
		});
		const viaPost = await h.send("POST", "/api/uv/search", { query: "needle", limit: 2 });
		expect(viaPost).toEqual(viaGet);
		expect((await h.send("POST", "/api/uv/search", { query: "needle", limit: "2" })).body).toEqual(viaGet.body);
		expect(errorOf(await h.send("POST", "/api/uv/search", { query: "n" }))).toEqual([400, "query-too-short"]);
		expect(errorOf(await h.send("PUT", "/api/uv/search", { query: "needle" }))).toEqual([405, "method-not-allowed"]);
		expect(h.searchCalls()).toEqual([]);
	});

	test("CAPABILITIES : famille search, ghidra = les 5 modes, rizin vide ; la route la publie", async () => {
		expect(CAPABILITIES.ghidra.search).toEqual(["bytes", "instruction", "scalar", "text", "strings"]);
		expect(CAPABILITIES.rizin.search).toEqual([]);
		const h = await ghidra();
		const response = await h.get("/api/uv/capabilities");
		expect(response.body.actions.search).toEqual(["bytes", "instruction", "scalar", "text", "strings"]);
	});

	test("projet rizin → 422 unsupported-for-engine sur tout POST avec mode ; sans mode = recherche historique", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-search-rizin-")), [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
			analysisTimeoutMs: 5_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
		});
		closers.push(async () => {
			await service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
		});
		const app = createApp(service, `${harness.dir}/web`);
		const { id } = (await (await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "srch", "rizin"))).json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		await service.open(id);
		const post = async (body: unknown) => {
			const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/search", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }));
			return { status: response.status, body: (await response.json()) as Json };
		};
		for (const mode of ["bytes", "instruction", "scalar", "text", "strings"]) {
			expect(errorOf(await post({ mode, query: "90" })), mode).toEqual([422, "unsupported-for-engine"]);
		}
		expect(errorOf(await post({ mode: "bogus", query: "" }))).toEqual([422, "unsupported-for-engine"]);
		const historic = await post({ query: "strlen" });
		expect(historic.status).toBe(200);
		expect(historic.body.engine).toBe("rizin");
	});
});

describe("logique pure", () => {
	test("parseScalarPattern", () => {
		expect(parseScalarPattern("0x1F", "dec")).toEqual({ ok: true, lo: "31", hi: "31" });
		expect(parseScalarPattern("  -0x10 .. 0x10 ", "hex")).toEqual({ ok: true, lo: "-16", hi: "16" });
		expect(parseScalarPattern("a", "hex")).toEqual({ ok: true, lo: "10", hi: "10" });
		expect(parseScalarPattern("a", "dec")).toMatchObject({ ok: false, code: "invalid-pattern", message: 'Invalid scalar pattern "a": unexpected token "a"' });
		expect(parseScalarPattern("3..2", "dec")).toMatchObject({ ok: false, status: 400 });
	});

	test("curseur : aller-retour, rejets", () => {
		for (const offset of [0, 1, 100, 4999, 5000]) expect(decodeCursor(encodeCursor(offset))).toBe(offset);
		expect(decodeCursor("")).toBeNull();
		expect(decodeCursor("!!")).toBeNull();
		expect(decodeCursor(encodeCursor(5001))).toBeNull();
		expect(decodeCursor(`${encodeCursor(5)}=`)).toBeNull();
	});

	test("pageOf", () => {
		const results = Array.from({ length: 5 }, (_, index) => ({ address: `0x${index}`, function: "", preview: "", kind: "bytes" as const }));
		expect(pageOf({ results, capped: false }, 0, 5)).toMatchObject({ truncated: false, total: 5 });
		expect(pageOf({ results, capped: false }, 0, 2)).toMatchObject({ truncated: true, nextCursor: encodeCursor(2) });
		expect(pageOf({ results, capped: true }, 3, 2)?.truncated).toBe(true);
		expect(pageOf({ results, capped: true }, 3, 2)?.nextCursor).toBeUndefined();
		expect(pageOf({ results, capped: false }, 6, 2)).toBeNull();
	});

	test("parseSearchRequest : valeurs par défaut", () => {
		expect(parseSearchRequest({ mode: "strings", query: "" })).toEqual({
			ok: true,
			request: { mode: "strings", query: "", regex: false, base: "hex", minLength: 4, encoding: "ascii", referencedOnly: false, limit: 100, offset: 0 },
		});
	});
});
