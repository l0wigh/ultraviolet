/**
 * E4/E5 côté service : commandes `uv emu`, trace, couverture, repli de `pcSymbol`.
 *
 * Démon **faux** (Bun) pour les routes ; les noms viennent d'un index injecté.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { parseCommand } from "../src/command/parse";
import { completeUv } from "../src/command/complete";
import { pcSymbolFor, PC_SYMBOL_FALLBACK, symbolsFromRevng } from "../src/emu/names";
import { parseValue } from "../src/emu/values";
import type { DaemonHandle } from "../src/engine";
import { initialState, startFakeDaemon } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

const FAKE = join(import.meta.dir, "fake-emu-daemon.ts");
const BUN = process.execPath;
const BINARY = new Uint8Array(readFileSync("/bin/ls"));

interface Ctx {
	harness: Harness;
	app: ReturnType<typeof createApp>;
	projectId: string;
}

const cleanups: Array<() => void> = [];
afterEach(() => {
	for (const cleanup of cleanups.splice(0)) cleanup();
});

async function context(env: Record<string, string> = {}): Promise<Ctx> {
	Object.assign(process.env, env);
	const dir = mkdtempSync(join(tmpdir(), "uv-emu-e45-"));
	const daemon = startFakeDaemon(initialState());
	cleanups.push(() => daemon.stop());
	const handle: DaemonHandle = {
		pid: 4242,
		exited: new Promise<number>(() => undefined),
		logPath: join(dir, "daemon.log"),
		stop: async () => undefined,
	};
	const harness = makeHarness({
		fake: "succeeding",
		engineBase: `http://127.0.0.1:${daemon.port}`,
		daemonStarter: (): DaemonHandle => handle,
		daemonWaiter: async () => true,
		emuDir: dir,
		emu: {
			python: BUN,
			daemon: FAKE,
			rootfs: join(dir, "rootfs"),
			commandTimeoutMs: 5_000,
			stateTimeoutMs: 150,
		},
		emuSymbols: async () => symbolsFromRevng([{ address: "0x10017c0", name: "main", size: 0x200 }]),
	});
	const service = harness.service;
	const app = createApp(service, join(harness.dir, "web"));
	const created = await service.create(uploadRequest(BINARY, "sample", "revng"));
	const body = (await created.json()) as { id: string };
	await waitFor(async () => {
		const project = (await (await service.get(body.id)).json()) as { status: string };
		return project.status === "ready";
	});
	await service.open(body.id);
	return { harness, app, projectId: body.id };
}

const post = (ctx: Ctx, path: string, body: unknown): Promise<Response> =>
	ctx.app.fetch(
		new Request(`http://127.0.0.1${path}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

const command = async (ctx: Ctx, line: string): Promise<{ status: number; body: Record<string, unknown> }> => {
	const response = await post(ctx, "/api/uv/command", { line, mode: "uv" });
	return { status: response.status, body: (await response.json()) as Record<string, unknown> };
};

// ------------------------------------------------------------------- parsing
describe("parsing de `emu …`", () => {
	const cases: Array<[string, Record<string, unknown>]> = [
		["emu start", { action: "start" }],
		["emu start AAAA", { action: "start", stdin: "AAAA" }],
		["emu step", { action: "step", count: 1 }],
		["emu step 5", { action: "step", count: 5 }],
		["emu cont", { action: "cont" }],
		["emu bp 0x1001846", { action: "bp", target: "0x1001846" }],
		["emu bp 0x1001846 ZF==1", { action: "bp", target: "0x1001846", condition: "ZF==1" }],
		["emu bc 0x1001846", { action: "bc", target: "0x1001846" }],
		["emu regs", { action: "regs" }],
		["emu set rcx 0x10", { action: "set", register: "rcx", value: "0x10" }],
		["emu x 0x1001846", { action: "x", target: "0x1001846", count: 8 }],
		["emu x 0x1001846 4", { action: "x", target: "0x1001846", count: 4 }],
		["emu stop", { action: "stop" }],
	];
	for (const [line, expected] of cases) {
		test(`"${line}"`, () => {
			const parsed = parseCommand(line, "uv");
			expect(parsed.ok).toBe(true);
			if (!parsed.ok) return;
			expect(parsed.command.kind).toBe("emu");
			expect(parsed.command as unknown as Record<string, unknown>).toMatchObject(expected);
		});
	}

	test("un verbe inconnu est refusé avec l'usage", () => {
		const parsed = parseCommand("emu danse", "uv");
		expect(parsed.ok).toBe(false);
		if (!parsed.ok) expect(parsed.message).toContain("emu");
	});

	test("`emu bp` sans adresse est refusé", () => {
		expect(parseCommand("emu bp", "uv").ok).toBe(false);
	});
});

describe("complétion de `emu`", () => {
	test("propose la commande avec son usage et son exemple", () => {
		const items = completeUv("emu");
		expect(items.length).toBeGreaterThan(0);
		expect(items[0]!.insert).toStartWith("emu");
		expect(items[0]!.usage).toContain("emu start");
		expect(items[0]!.allowed).toBe(true);
	});
});

// -------------------------------------------------------------- barre de commandes
describe("`uv emu …` par /api/uv/command", () => {
	test("start, step, regs, set, x, bp, bc, cont, stop", async () => {
		const ctx = await context();
		const started = await command(ctx, "emu start AAAA");
		expect(started.status).toBe(200);
		expect(String(started.body.output)).toContain("paused at 0x1001780");

		const stepped = await command(ctx, "emu step 2");
		expect(String(stepped.body.output)).toContain("0x1001784");

		const regs = await command(ctx, "emu regs");
		expect(String(regs.body.output)).toContain("rip");
		expect(String(regs.body.output)).toContain("ZF=");

		expect((await command(ctx, "emu set rcx 0x10")).status).toBe(200);
		const read = await command(ctx, "emu x 0x1001846 2");
		expect(String(read.body.output)).toMatch(/0x1001846\s+0x/);

		const bp = await command(ctx, "emu bp 0x1001846");
		expect((bp.body.breakpoints as string[]) ?? []).toContain("0x1001846");
		const removed = await command(ctx, "emu bc 0x1001846");
		expect((removed.body.breakpoints as string[]) ?? []).not.toContain("0x1001846");

		const cont = await command(ctx, "emu cont");
		expect(String(cont.body.output)).toContain("running");
		expect((await command(ctx, "emu stop")).status).toBe(200);
	});

	test("une commande d'émulation sans session renvoie 409", async () => {
		const ctx = await context();
		const response = await command(ctx, "emu step");
		expect(response.status).toBe(409);
		expect((response.body.error as { code: string }).code).toBe("emu_not_running");
	});
});

// ------------------------------------------- valeurs de registre et de drapeau
describe("valeurs : `parseValue`", () => {
	test("un drapeau accepte 0/1 sous toutes leurs écritures", () => {
		for (const value of [1, "1", "0x1", true, "true", "TRUE"]) {
			expect(parseValue("ZF", value)).toEqual({ ok: true, value: 1 });
		}
		for (const value of [0, "0", "0x0", false, "false"]) {
			expect(parseValue("ZF", value)).toEqual({ ok: true, value: 0 });
		}
	});

	test("un drapeau refuse tout le reste", () => {
		for (const value of ["0x2", 2, "oui", "", [], {}, null]) {
			const result = parseValue("ZF", value);
			expect(result.ok).toBe(false);
		}
	});

	test("un registre accepte décimal et hexadécimal, refuse le non-numérique", () => {
		expect(parseValue("rcx", "0x10")).toEqual({ ok: true, value: 16 });
		expect(parseValue("rcx", "16")).toEqual({ ok: true, value: 16 });
		expect(parseValue("rcx", 16)).toEqual({ ok: true, value: 16 });
		expect(parseValue("rcx", "abc").ok).toBe(false);
		expect(parseValue("rcx", "").ok).toBe(false);
	});
});

describe("route `/registers` : aucune valeur n'est ignorée en silence", () => {
	test("`0x1` sur ZF change le drapeau", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const response = await post(ctx, "/api/uv/emu/registers", { name: "ZF", value: "0x1" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { state: { flags: Record<string, number> } };
		expect(body.state.flags.ZF).toBe(1);
	});

	test("`0`, `0x0`, `false` remettent le drapeau à zéro", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		await post(ctx, "/api/uv/emu/registers", { name: "ZF", value: "0x1" });
		for (const value of [0, "0x0", false]) {
			const response = await post(ctx, "/api/uv/emu/registers", { name: "ZF", value });
			const body = (await response.json()) as { state: { flags: Record<string, number> } };
			expect(body.state.flags.ZF).toBe(0);
		}
	});

	test("une valeur hors 0/1 renvoie 400 emu_bad_value", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		for (const value of ["0x2", 2, "oui"]) {
			const response = await post(ctx, "/api/uv/emu/registers", { name: "ZF", value });
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { code: string } };
			expect(body.error.code).toBe("emu_bad_value");
		}
	});

	test("un registre non numérique renvoie 400 emu_bad_value", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const bad = await post(ctx, "/api/uv/emu/registers", { name: "rcx", value: "abc" });
		expect(bad.status).toBe(400);
		expect(((await bad.json()) as { error: { code: string } }).error.code).toBe("emu_bad_value");
		const good = await post(ctx, "/api/uv/emu/registers", { name: "rcx", value: "0x10" });
		expect(good.status).toBe(200);
	});
});

// ------------------------------------------------------- stdinMode (tty/pipe)
describe("stdinMode", () => {
	test("`tty` par défaut, `pipe` transmis tel quel au démon", async () => {
		const ctx = await context();
		const response = await post(ctx, "/api/uv/emu/start", { stdin: "hello\n" });
		expect(response.status).toBe(200);
		const loadFile = JSON.parse(
			readFileSync(join(ctx.harness.service.emu().session(ctx.projectId!)!.dir, "fake-load.json"), "utf8"),
		) as { stdinMode?: string };
		expect(loadFile.stdinMode).toBe("tty");
	});

	test("`pipe` est accepté", async () => {
		const ctx = await context();
		const response = await post(ctx, "/api/uv/emu/start", { stdin: "hello\n", stdinMode: "pipe" });
		expect(response.status).toBe(200);
		const session = ctx.harness.service.emu().session(ctx.projectId!)!;
		const loadFile = JSON.parse(readFileSync(join(session.dir, "fake-load.json"), "utf8")) as { stdinMode?: string };
		expect(loadFile.stdinMode).toBe("pipe");
	});

	test("une valeur inconnue renvoie 400 emu_bad_value", async () => {
		const ctx = await context();
		for (const value of ["cooked", "", 42, "TTY?"]) {
			const response = await post(ctx, "/api/uv/emu/start", { stdinMode: value });
			expect(response.status).toBe(400);
			expect(((await response.json()) as { error: { code: string } }).error.code).toBe("emu_bad_value");
		}
	});
});

// ------------------------------------------------------------- watchpoints
describe("watchpoints : objets, GET, DELETE", () => {
	test("POST renvoie des objets {address, size, access}", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const response = await post(ctx, "/api/uv/emu/watchpoints", {
			address: "0x1001846",
			size: 1,
			access: "w",
		});
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			watchpoints: Array<{ address: string; size: number; access: string }>;
		};
		expect(body.watchpoints).toEqual([{ address: "0x1001846", size: 1, access: "w" }]);
		expect(typeof body.watchpoints[0]!.address).toBe("string");
		expect(body.watchpoints[0]!.size).toBe(1);
	});

	test("GET /watchpoints liste ce que POST a posé", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		await post(ctx, "/api/uv/emu/watchpoints", { address: "0x1001846", size: 4, access: "rw" });
		const response = await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/watchpoints"));
		expect(response.status).toBe(200);
		const body = (await response.json()) as { watchpoints: Array<{ address: string; size: number; access: string }> };
		expect(body.watchpoints).toEqual([{ address: "0x1001846", size: 4, access: "rw" }]);
	});

	test("GET sans watchpoint renvoie une liste vide, pas 405", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const response = await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/watchpoints"));
		expect(response.status).toBe(200);
		expect(((await response.json()) as { watchpoints: unknown[] }).watchpoints).toEqual([]);
	});

	test("DELETE retire le watchpoint et rend la liste à jour", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		await post(ctx, "/api/uv/emu/watchpoints", { address: "0x1001846", size: 1, access: "w" });
		const response = await ctx.app.fetch(
			new Request("http://127.0.0.1/api/uv/emu/watchpoints/0x1001846", { method: "DELETE" }),
		);
		expect(response.status).toBe(200);
		expect(((await response.json()) as { watchpoints: unknown[] }).watchpoints).toEqual([]);
	});

	test("un accès inconnu est refusé", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const response = await post(ctx, "/api/uv/emu/watchpoints", { address: "0x1001846", size: 1, access: "x" });
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("emu_bad_value");
	});
});

// --------------------------------------------------- forme des réponses (contrat)
describe("forme de réponse : l'état est toujours imbriqué sous `state`", () => {
	test("/start renvoie {state} et pas un état à la racine", async () => {
		const ctx = await context();
		const response = await post(ctx, "/api/uv/emu/start", { stdin: "AAAA\n" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as Record<string, unknown>;
		// La clé existe et porte l'état…
		expect(typeof body.state).toBe("object");
		const state = body.state as Record<string, unknown>;
		expect(typeof state.status).toBe("string");
		expect(typeof state.pc).toBe("string");
		expect(typeof state.seq).toBe("number");
		// …et rien de l'état n'est remonté à la racine.
		expect(body.status).toBeUndefined();
		expect(body.pc).toBeUndefined();
		expect(body.regs).toBeUndefined();
	});

	test("/state (long-poll) renvoie la même forme", async () => {
		const ctx = await context();
		const started = (await (await post(ctx, "/api/uv/emu/start", {})).json()) as {
			state: { seq: number };
		};
		const response = await ctx.app.fetch(
			new Request(`http://127.0.0.1/api/uv/emu/state?after=${started.state.seq}`),
		);
		const body = (await response.json()) as Record<string, unknown>;
		expect(typeof body.state).toBe("object");
		expect((body.state as Record<string, unknown>).seq).toBeGreaterThanOrEqual(started.state.seq);
		expect(body.status).toBeUndefined();
		expect(body.pc).toBeUndefined();
	});

	test("les routes E4/E5 gardent la convention", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const coverage = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/coverage"))).json()) as
			Record<string, unknown>;
		expect(Array.isArray(coverage.addresses)).toBe(true);
		expect(coverage.state).toBeUndefined();
		const trace = (await (await post(ctx, "/api/uv/emu/trace", { on: true })).json()) as Record<string, unknown>;
		expect(trace.on).toBe(true);
		expect(trace.state).toBeUndefined();
	});
});

// ------------------------------------------------------------ trace et couverture
describe("trace et couverture", () => {
	test("trace activable, CSV servi avec en-tête", async () => {
		const ctx = await context();
		await command(ctx, "emu start");
		const on = await post(ctx, "/api/uv/emu/trace", { on: true });
		expect(on.status).toBe(200);
		expect(((await on.json()) as { on: boolean }).on).toBe(true);
		await command(ctx, "emu step 3");
		const csv = await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/trace.csv"));
		expect(csv.status).toBe(200);
		const text = await csv.text();
		expect(text.split("\n")[0]).toBe("address,instruction,changed");
		const rows = text.trim().split("\n").slice(1);
		expect(rows.length).toBeGreaterThan(1);
		// La colonne `instruction` n'est pas vide : elle vient du démon.
		expect(rows[0]).toContain('"nop"');
		expect(rows[0]!.split(",")[1]).not.toBe('""');
	});

	test("couverture expose addresses, limit et truncated", async () => {
		const ctx = await context();
		await command(ctx, "emu start");
		const response = await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/coverage"));
		const body = (await response.json()) as { addresses: string[]; limit: number; truncated: boolean };
		expect(Array.isArray(body.addresses)).toBe(true);
		expect(body.limit).toBe(200000);
		expect(body.truncated).toBe(false);
	});
});

// ------------------------------------------------------------- pcSymbol de repli
describe("pcSymbol de repli", () => {
	const symbols = symbolsFromRevng([{ address: "0x10017c0", name: "main", size: 0x40 }]);

	test("dans la fonction : nom + décalage", () => {
		expect(pcSymbolFor(symbols, 0x10017d0)).toBe("main+0x10");
	});

	test("juste après la fonction connue : repli sous 4 Kio", () => {
		// 0x1001900 est après `main` (0x10017c0 + 0x40 = 0x1001800), à 0x140.
		expect(pcSymbolFor(symbols, 0x1001900)).toBe("main+0x140");
	});

	test("au-delà de 4 Kio : null (on n'invente pas)", () => {
		expect(pcSymbolFor(symbols, 0x10017c0 + PC_SYMBOL_FALLBACK + 1)).toBeNull();
	});

	test("avant la première fonction : null", () => {
		expect(pcSymbolFor(symbols, 0x1001000)).toBeNull();
	});
});
