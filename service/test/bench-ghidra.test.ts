/**
 * Bench Ghidra (`scripts/bench-ghidra.ts`) contre un **faux serveur** HTTP qui
 * imite les vraies routes d'Ultraviolet (voir les références `service.ts:…`
 * dans le script et dans le compte rendu). Aucun Ghidra n'est lancé.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	BenchError,
	main,
	median,
	parseArgs,
	pickDecompileTarget,
	pickLargestFunction,
	pickEditTarget,
	runBench,
	verifyRename,
	type FunctionEntry,
} from "../scripts/bench-ghidra";

// ---------------------------------------------------------------- faux serveur

interface FakeOptions {
	/** Nombre de GET de statut avant `ready`. */
	pollsBeforeReady?: number;
	/** Le projet finit en `failed` au lieu de `ready`. */
	failAnalysis?: boolean;
	/** Le projet reste `analyzing` pour toujours. */
	neverReady?: boolean;
	/** Délai (ms) de chaque POST /edits, par index. */
	editDelays?: number[];
	/** Délai (ms) du GET décompilation. */
	decompileDelay?: number;
	/** Index (0-based) de l'édition qui répond 409. */
	failEditAt?: number;
	/** Réponse d'édition qui ne confirme pas le nouveau nom. */
	wrongAfter?: boolean;
}

const FUNCTIONS: FunctionEntry[] = [
	{ id: "/function/0x101000:Code_x86_64", address: "0x101000", name: "_init", size: 27 },
	{ id: "/function/0x101040:Code_x86_64", address: "0x101040", name: "thunk_FUN_00101040", size: 6 },
	{ id: "/function/0x104070:Code_x86_64", address: "0x104070", name: "FUN_00104070", size: 120 },
	{ id: "/function/0x104100:Code_x86_64", address: "0x104100", name: "FUN_00104100", size: 900 },
	{ id: "/function/0x104500:Code_x86_64", address: "0x104500", name: "FUN_00104500", size: 300 },
];

interface Call {
	method: string;
	path: string;
	search: string;
	body?: unknown;
}

function startFake(options: FakeOptions = {}) {
	const calls: Call[] = [];
	const projects = new Map<string, { name: string; status: string; polls: number }>();
	let statusCalls = 0;
	let active: string | null = null;
	let editIndex = 0;
	let currentName = FUNCTIONS[2]!.name;
	const err = (code: string, message: string, status: number): Response =>
		Response.json({ error: { code, message } }, { status });

	const server = Bun.serve({
		port: 0,
		async fetch(request) {
			const url = new URL(request.url);
			const path = url.pathname;
			const record: Call = { method: request.method, path, search: url.search };
			calls.push(record);

			// service.ts create(): multipart `file` + `engine`
			if (path === "/api/uv/projects" && request.method === "POST") {
				const form = await request.formData();
				const file = form.get("file") as File | null;
				const engine = form.get("engine");
				record.body = { engine, name: file?.name, size: file?.size };
				if (!file || file.size === 0) return err("missing-file", "Missing `file` field", 400);
				if (engine !== "ghidra") return err("invalid-engine", 'engine must be "ghidra" here', 400);
				const id = `p${projects.size + 1}`;
				projects.set(id, { name: file.name, status: "queued", polls: 0 });
				return Response.json({ id, name: file.name, status: "queued", engine: "ghidra" }, { status: 201 });
			}
			const match = /^\/api\/uv\/projects\/([^/]+)(?:\/(open))?$/.exec(path);
			if (match) {
				const project = projects.get(match[1]!);
				if (!project) return err("project-not-found", "Project not found", 404);
				if (match[2] === "open") {
					if (request.method !== "POST") return err("method-not-allowed", "Method not allowed", 405);
					if (project.status !== "ready") return err("project-not-ready", "not ready", 409);
					active = match[1]!;
					return Response.json({ engine: "ghidra" });
				}
				if (request.method === "GET") {
					project.polls++;
					if (options.failAnalysis && project.polls >= 2) {
						project.status = "failed";
						return Response.json({ id: match[1], status: "failed", error: "ghidra crashed" });
					}
					project.status = options.neverReady
						? "analyzing"
						: project.polls > (options.pollsBeforeReady ?? 2)
							? "ready"
							: "analyzing";
					return Response.json({ id: match[1], status: project.status });
				}
				if (request.method === "DELETE") {
					projects.delete(match[1]!);
					if (active === match[1]) active = null;
					return new Response(null, { status: 204 });
				}
				return err("method-not-allowed", "Method not allowed", 405);
			}

			// Les routes suivantes exigent un projet ouvert (409 no-active-project).
			if (path.startsWith("/api/uv/") && active === null) {
				return err("no-active-project", "No project is open. Open a project first.", 409);
			}
			if (path === "/api/uv/index/status" && request.method === "GET") {
				// la session démarre : `decompiled.done` reste à 0 une fois, puis le préchauffage avance
				statusCalls += 1;
				return Response.json({ epoch: 0, state: "ready", done: 3, total: 3, decompiled: { done: statusCalls > 1 ? 1 : 0, total: 3 } });
			}
			if (path === "/api/uv/index/functions" && request.method === "GET") {
				return Response.json({
					epoch: 0,
					engine: "ghidra",
					functions: FUNCTIONS.map((entry) => (entry.id === FUNCTIONS[2]!.id ? { ...entry, name: currentName } : entry)),
				});
			}
			if (path === "/api/uv/edits" && request.method === "POST") {
				const body = (await request.json()) as { action?: string; target?: string; value?: string };
				record.body = body;
				const index = editIndex++;
				await Bun.sleep(options.editDelays?.[index] ?? 0);
				if (body.action !== "rename") return err("unsupported-target", "only rename here", 422);
				if (!FUNCTIONS.some((entry) => entry.id === body.target)) return err("unsupported-target", "unknown target", 422);
				if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(body.value ?? "")) return err("invalid-name", "bad name", 400);
				if (options.failEditAt === index) return err("type-ignored", "Ghidra did not apply the edit", 409);
				const before = currentName;
				currentName = body.value!;
				return Response.json({
					action: "rename",
					target: body.target,
					before,
					after: options.wrongAfter ? before : currentName,
					engine: "ghidra",
					code: null,
				});
			}
			if (path === "/api/uv/code/decompile" && request.method === "GET") {
				await Bun.sleep(options.decompileDelay ?? 0);
				const wanted = url.searchParams.get("function");
				const found = FUNCTIONS.find((entry) => entry.id === wanted);
				if (!found) return err("unknown-function", `Unknown function "${wanted}".`, 404);
				return Response.json({ function: found.id, name: found.name, code: "void f(void) {\n  return;\n}\n", lines: [], spans: [], warnings: [] });
			}
			return err("not-found", "Unknown API route", 404);
		},
	});
	return {
		url: `http://127.0.0.1:${server.port}`,
		calls,
		projects,
		stop: () => server.stop(true),
	};
}

// ---------------------------------------------------------------- fixtures

let dir = "";
let binary = "";
let fake: ReturnType<typeof startFake> | null = null;
const SCRIPT = join(import.meta.dir, "../scripts/bench-ghidra.ts");

beforeEach(() => {
	dir = mkdtempSync(join(tmpdir(), "uv-bench-"));
	binary = join(dir, "ls-x64");
	writeFileSync(binary, new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 1, 2, 3, 4]));
});
afterEach(() => {
	fake?.stop();
	fake = null;
	rmSync(dir, { recursive: true, force: true });
});

const quiet = (): void => {};
const deletes = (calls: Call[]): Call[] => calls.filter((call) => call.method === "DELETE");

async function runScript(args: string[]) {
	const child = Bun.spawn(["bun", "run", SCRIPT, ...args], { stdout: "pipe", stderr: "pipe", env: { ...process.env, UV_URL: "", UV_BENCH_BINARY: "" } });
	const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
	return { stdout, stderr, code };
}

// ---------------------------------------------------------------- tests purs

describe("médiane", () => {
	test("nombre impair : la valeur centrale, quel que soit l'ordre", () => {
		expect(median([5, 1, 3])).toBe(3);
		expect(median([9, 1, 100, 2, 7])).toBe(7);
		expect(median([42])).toBe(42);
	});
	test("nombre pair : moyenne des deux valeurs centrales", () => {
		expect(median([4, 1, 3, 2])).toBe(2.5);
		expect(median([10, 20])).toBe(15);
		expect(median([1, 1, 1, 1, 1, 100, 100, 100, 100, 1])).toBe(1);
		expect(median([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])).toBe(5.5);
	});
	test("n'altère pas le tableau d'entrée ; liste vide = erreur", () => {
		const input = [3, 1, 2];
		median(input);
		expect(input).toEqual([3, 1, 2]);
		expect(() => median([])).toThrow(BenchError);
	});
});

describe("choix des fonctions", () => {
	test("édition : première FUN_ non vide, jamais un thunk ni un import", () => {
		expect(pickEditTarget(FUNCTIONS)?.name).toBe("FUN_00104070");
		const noFun: FunctionEntry[] = [
			{ id: "/function/0x1:Code_x86_64", address: "0x1", name: "thunk_x", size: 6 },
			{ id: "/function/0x2:Code_x86_64", address: "0x2", name: "main", size: 50 },
		];
		expect(pickEditTarget(noFun)?.name).toBe("main");
		expect(pickEditTarget([{ id: "/function/0x3", address: "0x3", name: "FUN_3", size: 0 }])).toBeNull();
	});
	test("ouverture non décompilée : la plus grosse fonction de toute la liste", () => {
		const list = [
			{ id: "a", address: "0x1", name: "a", size: 10 },
			{ id: "b", address: "0x2", name: "b", size: 900 },
			{ id: "c", address: "0x3", name: "c", size: 900 },
		];
		expect(pickLargestFunction(list)?.id).toBe("b");
		expect(pickLargestFunction([{ id: "a", address: "0x1", name: "a" }])).toBeNull();
		expect(pickLargestFunction([])).toBeNull();
	});

	test("C : la plus grosse des 20 premières", () => {
		expect(pickDecompileTarget(FUNCTIONS)?.name).toBe("FUN_00104100");
		const many: FunctionEntry[] = Array.from({ length: 25 }, (_, i) => ({
			id: `/function/0x${i}:Code_x86_64`,
			address: `0x${i}`,
			name: `f${i}`,
			size: i === 22 ? 99999 : i + 1,
		}));
		expect(pickDecompileTarget(many)?.name).toBe("f19");
		expect(pickDecompileTarget([])).toBeNull();
	});
});

describe("verifyRename", () => {
	test("réponse ghidra {after}", () => {
		verifyRename({ action: "rename", before: "a", after: "x" }, "x");
		expect(() => verifyRename({ after: "a" }, "x")).toThrow(/instead of/);
	});
	test("réponse EditState {undo[]}", () => {
		verifyRename({ undo: [{ after: "old" }, { after: "x" }], redo: [] }, "x");
		expect(() => verifyRename({ undo: [] }, "x")).toThrow(BenchError);
	});
	test("tout le reste est un échec explicite", () => {
		expect(() => verifyRename({}, "x")).toThrow(/cannot confirm/);
		expect(() => verifyRename(null, "x")).toThrow(BenchError);
		expect(() => verifyRename("ok", "x")).toThrow(BenchError);
	});
});

describe("options", () => {
	test("défauts, variables d'environnement et drapeaux", () => {
		const defaults = parseArgs([], {}) as Exclude<ReturnType<typeof parseArgs>, { help: true }>;
		expect(defaults.url).toBe("http://127.0.0.1:7778");
		expect(defaults.binary.endsWith("service/test/fixtures/corpus/ls-x64")).toBe(true);
		expect(defaults.keep).toBe(false);
		expect(defaults.timeoutMs).toBe(30 * 60_000);
		const env = parseArgs([], { UV_URL: "http://h:1/", UV_BENCH_BINARY: "/tmp/b" }) as { url: string; binary: string };
		expect(env.url).toBe("http://h:1");
		expect(env.binary).toBe("/tmp/b");
		const flags = parseArgs(["--url", "http://x:2", "--binary=/tmp/c", "--keep", "--timeout-min", "1.5"], {}) as {
			url: string; binary: string; keep: boolean; timeoutMs: number;
		};
		expect(flags).toMatchObject({ url: "http://x:2", binary: "/tmp/c", keep: true, timeoutMs: 90_000 });
		expect(parseArgs(["--help"], {})).toEqual({ help: true });
	});
	test("option inconnue ou valeur invalide", () => {
		expect(() => parseArgs(["--nope"], {})).toThrow(/unknown option/);
		expect(() => parseArgs(["--timeout-min", "0"], {})).toThrow(/positive/);
		expect(() => parseArgs(["--url"], {})).toThrow(/needs a value/);
	});
});

// ---------------------------------------------------------------- bout en bout

describe("bench contre le faux serveur", () => {
	test("une seule ligne JSON sur stdout, progression sur stderr, projet supprimé", async () => {
		fake = startFake({ pollsBeforeReady: 1 });
		const { stdout, stderr, code } = await runScript(["--url", fake.url, "--binary", binary]);
		expect(code).toBe(0);

		// stdout : exactement une ligne, au format du plan
		expect(stdout.endsWith("\n")).toBe(true);
		const lines = stdout.split("\n").filter((line) => line.length > 0);
		expect(lines).toHaveLength(1);
		const parsed = JSON.parse(lines[0]!) as Record<string, number>;
		expect(Object.keys(parsed)).toEqual(["import_ms", "edit_p50_ms", "decompile_ms", "open_undecompiled_ms"]);
		for (const value of Object.values(parsed)) {
			expect(Number.isInteger(value)).toBe(true);
			expect(value).toBeGreaterThanOrEqual(0);
		}
		// l'import attend au moins un cycle de polling (250 ms)
		expect(parsed.import_ms).toBeGreaterThanOrEqual(240);
		expect(stderr).toContain("import: ready");
		expect(stderr).not.toContain("FAILED");

		// routes appelées, dans l'ordre
		const calls = fake.calls;
		const created = calls.find((call) => call.method === "POST" && call.path === "/api/uv/projects")!;
		expect(created.body).toMatchObject({ engine: "ghidra", size: 8 });
		expect((created.body as { name: string }).name).toMatch(/^bench-\d+-ls-x64$/);
		const order = calls.map((call) => `${call.method} ${call.path}`);
		const opened = order.indexOf("POST /api/uv/projects/p1/open");
		expect(opened).toBeGreaterThan(order.indexOf("GET /api/uv/projects/p1"));
		expect(order.indexOf("GET /api/uv/index/functions")).toBeGreaterThan(opened);

		// 10 renommages de la MÊME fonction, noms distincts
		const edits = calls.filter((call) => call.path === "/api/uv/edits");
		expect(edits).toHaveLength(10);
		expect(edits.map((call) => (call.body as { value: string }).value)).toEqual(
			Array.from({ length: 10 }, (_, i) => `bench_rename_${i}`),
		);
		expect(new Set(edits.map((call) => (call.body as { target: string }).target))).toEqual(new Set(["/function/0x104070:Code_x86_64"]));
		expect(edits.every((call) => (call.body as { action: string }).action === "rename")).toBe(true);

		// C : d'abord l'ouverture de la plus grosse fonction (pas encore décompilée, avant les éditions),
		// puis le C de la plus grosse des 20 premières, après les éditions
		const decompile = calls.filter((call) => call.path === "/api/uv/code/decompile");
		expect(decompile).toHaveLength(2);
		expect(decodeURIComponent(decompile[0]!.search)).toBe("?function=/function/0x104100:Code_x86_64");
		expect(decodeURIComponent(decompile[1]!.search)).toBe("?function=/function/0x104100:Code_x86_64");
		expect(calls.indexOf(decompile[0]!)).toBeLessThan(calls.indexOf(edits[0]!));
		expect(calls.indexOf(decompile[1]!)).toBeGreaterThan(calls.indexOf(edits[9]!));
		expect(parsed.open_undecompiled_ms).toBeGreaterThanOrEqual(0);

		// nettoyage : DELETE du projet, plus rien côté serveur
		expect(deletes(calls).map((call) => call.path)).toEqual(["/api/uv/projects/p1"]);
		expect(fake.projects.size).toBe(0);
	});

	test("edit_p50_ms est la médiane des 10 chronométrages (pas la moyenne ni le max)", async () => {
		// 4 éditions lentes (250 ms) et 6 rapides : médiane ≈ rapide, moyenne ≈ 100 ms
		const editDelays = [250, 0, 0, 250, 0, 250, 0, 0, 0, 250];
		fake = startFake({ pollsBeforeReady: 0, editDelays, decompileDelay: 60 });
		const result = await runBench({ url: fake.url, binary, keep: false, timeoutMs: 30_000, pollMs: 5, log: quiet });
		expect(result.edit_p50_ms).toBeLessThan(60);
		expect(result.decompile_ms).toBeGreaterThanOrEqual(55);
		expect(Number.isInteger(result.import_ms)).toBe(true);

		// 10 éditions toutes à ~80 ms : la médiane les reflète
		fake.stop();
		fake = startFake({ pollsBeforeReady: 0, editDelays: Array(10).fill(80) });
		const slow = await runBench({ url: fake.url, binary, keep: false, timeoutMs: 30_000, pollMs: 5, log: quiet });
		expect(slow.edit_p50_ms).toBeGreaterThanOrEqual(75);
		expect(slow.edit_p50_ms).toBeLessThan(250);
	});

	test("--keep : le projet n'est pas supprimé", async () => {
		fake = startFake({ pollsBeforeReady: 0 });
		const { stdout, code } = await runScript(["--url", fake.url, "--binary", binary, "--keep"]);
		expect(code).toBe(0);
		expect(stdout.split("\n").filter(Boolean)).toHaveLength(1);
		expect(deletes(fake.calls)).toHaveLength(0);
		expect(fake.projects.size).toBe(1);
	});

	test("une édition refusée (409) → code non nul, stdout vide, projet tout de même supprimé", async () => {
		fake = startFake({ pollsBeforeReady: 0, failEditAt: 3 });
		const { stdout, stderr, code } = await runScript(["--url", fake.url, "--binary", binary]);
		expect(code).not.toBe(0);
		expect(stdout).toBe("");
		expect(stderr).toContain("FAILED");
		expect(stderr).toContain("409");
		expect(stderr).toContain("type-ignored");
		expect(fake.calls.filter((call) => call.path === "/api/uv/edits")).toHaveLength(4);
		// seule l'ouverture de la plus grosse fonction (avant les éditions) a eu lieu : pas le C final
		expect(fake.calls.filter((call) => call.path === "/api/uv/code/decompile")).toHaveLength(1);
		expect(deletes(fake.calls)).toHaveLength(1);
		expect(fake.projects.size).toBe(0);
	});

	test("un renommage 200 qui n'applique pas le nom demandé est un échec", async () => {
		fake = startFake({ pollsBeforeReady: 0, wrongAfter: true });
		const { stdout, stderr, code } = await runScript(["--url", fake.url, "--binary", binary]);
		expect(code).toBe(1);
		expect(stdout).toBe("");
		expect(stderr).toContain("instead of");
		expect(deletes(fake.calls)).toHaveLength(1);
	});

	test("analyse en échec → code non nul, projet supprimé", async () => {
		fake = startFake({ failAnalysis: true });
		const { stdout, stderr, code } = await runScript(["--url", fake.url, "--binary", binary]);
		expect(code).toBe(1);
		expect(stdout).toBe("");
		expect(stderr).toContain("ghidra crashed");
		expect(fake.calls.some((call) => call.path === "/api/uv/edits")).toBe(false);
		expect(deletes(fake.calls)).toHaveLength(1);
		expect(fake.projects.size).toBe(0);
	});

	test("timeout d'attente de ready → code non nul, projet supprimé", async () => {
		fake = startFake({ neverReady: true });
		const { stdout, stderr, code } = await runScript(["--url", fake.url, "--binary", binary, "--timeout-min", "0.01"]);
		expect(code).toBe(1);
		expect(stdout).toBe("");
		expect(stderr).toContain('did not reach "ready"');
		expect(deletes(fake.calls)).toHaveLength(1);
	});

	test("binaire absent : échec sans aucun appel HTTP", async () => {
		fake = startFake();
		const { stdout, stderr, code } = await runScript(["--url", fake.url, "--binary", join(dir, "absent")]);
		expect(code).toBe(1);
		expect(stdout).toBe("");
		expect(stderr).toContain("binary not found");
		expect(fake.calls).toHaveLength(0);
	});

	test("serveur injoignable et option inconnue : codes non nuls", async () => {
		const original = console.error;
		console.error = quiet;
		try {
			expect(await main(["--url", "http://127.0.0.1:1", "--binary", binary], {})).toBe(1);
			expect(await main(["--bogus"], {})).toBe(2);
		} finally {
			console.error = original;
		}
	});
});
