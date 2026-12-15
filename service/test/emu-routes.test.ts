/**
 * Routes `/api/uv/emu/*` (E2.4) — avec le faux démon, sans Python.
 *
 * Le service est réel (projet, file, patchs) ; seul le démon est faux. Les noms
 * (`pcSymbol`, `symbol` de pile) viennent d'un **index factice**, injecté par
 * `ServiceOptions.emuSymbols` et construit par l'adaptateur ghidra.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import type { EmuSymbol } from "../src/emu/names";
import { symbolsFromGhidra } from "../src/emu/names";
import type { UltravioletService } from "../src/service";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

const FAKE = join(import.meta.dir, "fake-emu-daemon.ts");
const BUN = process.execPath;

/** `/bin/ls` : vrai ELF, donc `AddressMap` sait traduire adresse ↔ offset. */
const BINARY = new Uint8Array(readFileSync("/bin/ls"));
/** Adresse mappée du segment de code de `/bin/ls`. */
const ADDRESS = "0x404870";

/** Index factice, dans la forme native de l'index ghidra (`model.json`). */
const symbols = (): EmuSymbol[] =>
	symbolsFromGhidra(
		[
			{ entry: "00404870", name: "main", size: 0x200 },
			{ entry: "00404a80", name: "helper", size: 0x40 },
		],
		(address) => address,
	);

/** Modèle minimal : le segment de code de `/bin/ls` (imageBase Ghidra 0x100000, adresses du service +0x300000). */
const MODEL = {
	modelVersion: 12,
	program: "ls",
	imageBase: "0x100000",
	functions: [],
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
	names: [],
	globals: [],
	strings: [],
};

/**
 * Faux `analyzeHeadless` : l'export recopie le modèle ci-dessus, et le script d'édition (`ApplyEdit.java`, utilisé par
 * les patchs) répond par la ligne de succès du patch. Aucun octet n'est écrit : les patchs vivent dans `patches.json`.
 */
function fakeAnalyze(dir: string): string {
	const model = join(dir, "model-fixture.json");
	writeFileSync(model, JSON.stringify(MODEL));
	const path = join(dir, "fake-analyze.sh");
	writeFileSync(
		path,
		[
			"#!/bin/sh",
			'for arg in "$@"; do if [ "$p" = ExportModel.java ]; then out="$arg"; fi; p="$arg"; done',
			'case "$*" in *ApplyEdit.java*) echo "ApplyEdit: UV-PATCH 00104870 1" ;; esac',
			`case "$*" in *ExportModel.java*) cp ${JSON.stringify(model)} "$out" ;; esac`,
			"exit 0",
			"",
		].join("\n"),
	);
	chmodSync(path, 0o755);
	return path;
}

interface Ctx {
	harness: Harness;
	app: ReturnType<typeof createApp>;
	service: UltravioletService;
	projectId: string;
	emuDir: string;
}

const dirs: string[] = [];
const cleanups: Array<() => void> = [];

async function context(env: Record<string, string> = {}): Promise<Ctx> {
	Object.assign(process.env, env);
	const emuDir = mkdtempSync(join(tmpdir(), "uv-emu-routes-"));
	dirs.push(emuDir);
	const harness = makeHarness({
		fake: "succeeding",
		emuDir,
		emu: {
			python: BUN,
			daemon: FAKE,
			rootfs: join(emuDir, "rootfs"),
			commandTimeoutMs: 5_000,
			stateTimeoutMs: 150,
		},
		emuSymbols: async () => symbols(),
	});
	process.env.UV_GHIDRA_ANALYZE = fakeAnalyze(harness.dir);
	const service = harness.service;
	const app = createApp(service, join(harness.dir, "web"));
	// Projet ghidra ; sa table de noms est injectée, sans session Ghidra derrière.
	const created = await service.create(uploadRequest(BINARY, "sample"));
	const body = (await created.json()) as { id: string };
	await waitFor(async () => {
		const project = (await (await service.get(body.id)).json()) as { status: string };
		return project.status === "ready";
	});
	await service.open(body.id);
	return { harness, app, service, projectId: body.id, emuDir };
}

const post = (ctx: Ctx, path: string, body: unknown): Promise<Response> =>
	ctx.app.fetch(new Request(`http://127.0.0.1${path}`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify(body),
	}));

afterEach(() => {
	delete process.env.FAKE_EMU_FLAG;
	delete process.env.FAKE_EMU_ENTRY;
});

describe("cycle de vie par les routes", () => {
	test("start, state, stop", async () => {
		const ctx = await context();
		const started = await post(ctx, "/api/uv/emu/start", { stdin: "AAAA\n" });
		expect(started.status).toBe(200);
		const body = (await started.json()) as { state: { status: string; pc: string; seq: number } };
		expect(body.state.status).toBe("paused");
		expect(body.state.pc).toBe("0x1001780");

		const state = await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/state?after=0"));
		expect(state.status).toBe(200);
		const current = (await state.json()) as { state: { seq: number } };
		expect(current.state.seq).toBeGreaterThan(0);

		const stopped = await post(ctx, "/api/uv/emu/stop", {});
		expect(stopped.status).toBe(200);
		// Plus de session : l'état répond 409 emu_not_running.
		const after = await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/state?after=0"));
		expect(after.status).toBe(409);
		expect(((await after.json()) as { error: { code: string } }).error.code).toBe("emu_not_running");
	});

	test("sans projet ouvert : 409 no-active-project", async () => {
		const emuDir = mkdtempSync(join(tmpdir(), "uv-emu-routes-"));
		dirs.push(emuDir);
		const harness = makeHarness({ emuDir });
		const app = createApp(harness.service, join(harness.dir, "web"));
		const response = await app.fetch(new Request("http://127.0.0.1/api/uv/emu/start", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: "{}",
		}));
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("no-active-project");
	});
});

describe("pas à pas et points d'arrêt", () => {
	test("step, regSet, bpSet, cont asynchrone puis long-poll", async () => {
		const ctx = await context({ FAKE_EMU_CONT_MS: "60" });
		await post(ctx, "/api/uv/emu/start", {});

		const stepped = (await (await post(ctx, "/api/uv/emu/step", {})).json()) as { state: { pc: string } };
		expect(stepped.state.pc).toBe("0x1001782");

		await post(ctx, "/api/uv/emu/registers", { name: "ZF", value: 1 });
		const bp = await post(ctx, "/api/uv/emu/breakpoints", { address: "0x1001846" });
		expect(bp.status).toBe(200);

		const cont = await post(ctx, "/api/uv/emu/continue", {});
		expect(cont.status).toBe(200);
		const running = (await cont.json()) as { state: { status: string; seq: number } };
		expect(running.state.status).toBe("running");

		const polled = await ctx.app.fetch(
			new Request(`http://127.0.0.1/api/uv/emu/state?after=${running.state.seq}`),
		);
		const stopped = (await polled.json()) as { state: { status: string; pc: string; reason: string; seq: number } };
		expect(stopped.state.status).toBe("paused");
		expect(stopped.state.pc).toBe("0x1001846");
		expect(stopped.state.reason).toBe("breakpoint");
		expect(stopped.state.seq).toBeGreaterThan(running.state.seq);
	});

	test("le long-poll rend la main au bout du délai", async () => {
		const ctx = await context();
		const started = (await (await post(ctx, "/api/uv/emu/start", {})).json()) as { state: { seq: number } };
		const begin = Date.now();
		const response = await ctx.app.fetch(
			new Request(`http://127.0.0.1/api/uv/emu/state?after=${started.state.seq}`),
		);
		const elapsed = Date.now() - begin;
		expect(response.status).toBe(200);
		expect(elapsed).toBeGreaterThanOrEqual(120);
		expect(elapsed).toBeLessThan(2_000);
	});

	test("bpList et suppression", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		await post(ctx, "/api/uv/emu/breakpoints", { address: "0x1001846" });
		const listed = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/breakpoints"))).json()) as {
			breakpoints: string[];
		};
		expect(listed.breakpoints).toContain("0x1001846");
		const removed = await ctx.app.fetch(
			new Request("http://127.0.0.1/api/uv/emu/breakpoints/0x1001846", { method: "DELETE" }),
		);
		expect(removed.status).toBe(200);
	});
});

describe("mémoire, pile, sortie, cartes", () => {
	test("memRead, memWrite, stack, maps, output, events", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});

		const memory = (await (await ctx.app.fetch(
			new Request("http://127.0.0.1/api/uv/emu/memory?address=0x404870&size=6"),
		)).json()) as { bytes: string; hex: string };
		expect(memory.hex).toBe("0f8523010000");

		const written = await post(ctx, "/api/uv/emu/memory", { address: "0x404870", hex: "9090" });
		expect(written.status).toBe(200);

		const stack = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/stack?count=4"))).json()) as {
			sp: string;
			entries: Array<{ value: string; symbol?: string | null }>;
		};
		expect(stack.sp).toBe("0x80000000de30");
		// `0x10017c0` ne tombe dans aucune fonction de l'index factice (main=0x404870).
		expect(stack.entries[0]!.symbol).toBeNull();

		const maps = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/maps"))).json()) as {
			regions: Array<{ start: string }>;
		};
		expect(maps.regions.length).toBeGreaterThan(0);

		const output = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/output?after=0"))).json()) as {
			chunks: unknown[];
		};
		expect(Array.isArray(output.chunks)).toBe(true);

		const events = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/events?after=0"))).json()) as {
			events: unknown[];
		};
		expect(Array.isArray(events.events)).toBe(true);
	});

	test("une adresse non mappée donne 400 emu_bad_address", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		// Le faux démon refuse `emu_bad_address` sur une taille absurde.
		const response = await ctx.app.fetch(
			new Request("http://127.0.0.1/api/uv/emu/memory?address=0xdeadbeef&size=999999"),
		);
		expect(response.status).toBe(400);
	});
});

describe("pcSymbol", () => {
	test("la route nomme depuis l'adaptateur ghidra", async () => {
		const ctx = await context({ FAKE_EMU_ENTRY: "0x40487a" });
		const started = (await (await post(ctx, "/api/uv/emu/start", {})).json()) as {
			state: { pcSymbol?: string | null };
		};
		expect(started.state.pcSymbol).toBe("main+0xa");
	});
});

describe("to-patch", () => {
	test("crée un patch par la couche existante, source emu", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		const response = await post(ctx, "/api/uv/emu/to-patch", { address: "0x404870", size: 4 });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { patch: { source: string; kind: string; patched: string } };
		expect(body.patch.source).toBe("emu");
		expect(body.patch.kind).toBe("manual");
		expect(body.patch.patched).toBe("0f852301");

		// Le patch est bien dans `patches.json`, donc visible par /api/uv/patches.
		const patches = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/patches"))).json()) as {
			patches: Array<{ source: string; patched: string }>;
		};
		expect(patches.patches.some((entry) => entry.source === "emu")).toBe(true);
	});

	test("une session absente donne 409 emu_not_running", async () => {
		const ctx = await context();
		const response = await post(ctx, "/api/uv/emu/to-patch", { address: "0x404870", size: 4 });
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("emu_not_running");
	});
});

// `readFileSync` garde l'import utile si un cas lit un fichier plus tard.
void readFileSync;

/** Octets qui diffèrent entre le binaire de la session émulée et l'original. */
function sessionDiff(ctx: Ctx): Array<{ offset: number; value: number }> {
	const root = join(ctx.emuDir, ctx.projectId);
	const dirs = readdirSync(root);
	const bytes = readFileSync(join(root, dirs[dirs.length - 1]!, "sample"));
	const out: Array<{ offset: number; value: number }> = [];
	for (let index = 0; index < BINARY.length; index += 1) {
		if (bytes[index] !== BINARY[index]) out.push({ offset: index, value: bytes[index]! });
	}
	return out;
}

describe("session started after patch → session binary has patched bytes (each patch path)", () => {
	const paths: Array<[string, Record<string, unknown>, (diff: Array<{ value: number }>) => void]> = [
		["bytes", { kind: "bytes", address: ADDRESS, bytes: "90" }, (d) => expect(d.map((x) => x.value)).toEqual([0x90])],
		// Forme à deux octets : même route.
		["deux octets", { kind: "bytes", address: ADDRESS, bytes: "9090" }, (d) => expect(d.map((x) => x.value)).toEqual([0x90, 0x90])],
	];
	for (const [name, body, check] of paths) {
		test(`patch ${name} avant le démarrage`, async () => {
			const ctx = await context();
			const patched = await post(ctx, "/api/uv/patches", body);
			expect(patched.status).toBe(200);
			const started = await post(ctx, "/api/uv/emu/start", {});
			expect(started.status).toBe(200);
			check(sessionDiff(ctx));
		});
	}

	test("emu/to-patch puis nouvelle session", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", {});
		expect(sessionDiff(ctx)).toEqual([]);
		await post(ctx, "/api/uv/emu/to-patch", { address: "0x404870", size: 4 });
		await post(ctx, "/api/uv/emu/stop", {});
		await post(ctx, "/api/uv/emu/start", {});
		// to-patch écrit les octets courants : même contenu, donc aucun écart, mais le patch existe.
		const list = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/patches"))).json()) as { patches: unknown[] };
		expect(list.patches.length).toBe(1);
	});

	test("patch during session → stale signal exposed by API", async () => {
		const ctx = await context();
		const started = (await (await post(ctx, "/api/uv/emu/start", {})).json()) as { state: { patchesStale?: boolean } };
		expect(started.state.patchesStale).toBe(false);
		await post(ctx, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "90" });
		const state = (await (await ctx.app.fetch(new Request("http://127.0.0.1/api/uv/emu/state?after=0"))).json()) as {
			state: { patchesStale?: boolean };
		};
		expect(state.state.patchesStale).toBe(true);
		// Le binaire de la session n'a pas bougé : c'est bien un redémarrage qu'il faut.
		expect(sessionDiff(ctx)).toEqual([]);
		await post(ctx, "/api/uv/emu/stop", {});
		const restarted = (await (await post(ctx, "/api/uv/emu/start", {})).json()) as { state: { patchesStale?: boolean } };
		expect(restarted.state.patchesStale).toBe(false);
		expect(sessionDiff(ctx).map((x) => x.value)).toEqual([0x90]);
	});
});
