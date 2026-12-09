/**
 * Publication du `seq` (bogue bloquant remonté par Thomas).
 *
 * Le démon peut rendre des `seq` **plus petits** que ceux déjà servis par le
 * service (il renumérote). Deux défauts en découlaient :
 *  - les waiters étaient filtrés et résolus avec le `state` **brut** du démon :
 *    un long-poll `after=3` n'était jamais réveillé par un état renuméroté 4 ;
 *  - la réponse d'une commande portait le `seq` brut, inférieur à celui déjà
 *    appliqué par l'interface, qui rejetait alors l'état et restait sur
 *    `running`.
 *
 * Ces tests utilisent un faux démon dont le `seq` **stagne** (`FAKE_EMU_SEQ_LAG`).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import type { DaemonHandle } from "../src/engine";
import { initialState, startFakeDaemon } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

const FAKE = join(import.meta.dir, "fake-emu-daemon.ts");
const BUN = process.execPath;
const BINARY = new Uint8Array(readFileSync("/bin/ls"));

interface Ctx {
	harness: Harness;
	app: ReturnType<typeof createApp>;
}

const cleanups: Array<() => void> = [];
afterEach(() => {
	for (const cleanup of cleanups.splice(0)) cleanup();
	delete process.env.FAKE_EMU_CONT_MS;
});

async function context(env: Record<string, string> = {}): Promise<Ctx> {
	Object.assign(process.env, env);
	// Le démon factice « retarde » toujours sur le service.
	Object.assign(process.env, { FAKE_EMU_SEQ_LAG: "1" });
	const dir = mkdtempSync(join(tmpdir(), "uv-emu-seq-"));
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
			stateTimeoutMs: 2_000,
		},
		emuSymbols: async () => [],
	});
	const service = harness.service;
	const app = createApp(service, join(harness.dir, "web"));
	const created = await service.create(uploadRequest(BINARY, "sample", "rizin"));
	const body = (await created.json()) as { id: string };
	await waitFor(async () => {
		const project = (await (await service.get(body.id)).json()) as { status: string };
		return project.status === "ready";
	});
	await service.open(body.id);
	return { harness, app };
}

const post = async (ctx: Ctx, path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> => {
	const response = await ctx.app.fetch(
		new Request(`http://127.0.0.1${path}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);
	return { status: response.status, body: (await response.json()) as Record<string, unknown> };
};

const stateOf = (body: Record<string, unknown>): { seq: number; status: string; pc: string; reason: string | null } =>
	body.state as { seq: number; status: string; pc: string; reason: string | null };

const poll = async (ctx: Ctx, after: number): Promise<{ status: number; body: Record<string, unknown> }> => {
	const response = await ctx.app.fetch(new Request(`http://127.0.0.1/api/uv/emu/state?after=${after}`));
	return { status: response.status, body: (await response.json()) as Record<string, unknown> };
};

describe("le long-poll publie le seq renuméroté", () => {
	test("un long-poll après=N est réveillé par l'état suivant, avec seq > N", async () => {
		const ctx = await context();
		const started = await post(ctx, "/api/uv/emu/start", { stdin: "AAAA\n" });
		const first = stateOf(started.body);
		expect(first.seq).toBeGreaterThan(0);

		// Le démon rend toujours `seq: 1` : sans renumérotation, le waiter
		// `after=first.seq` ne serait jamais réveillé.
		const pending = poll(ctx, first.seq);
		await Bun.sleep(20);
		await post(ctx, "/api/uv/emu/breakpoints", { address: "0x1001846" });
		const woken = await pending;
		const state = stateOf(woken.body);
		expect(state.seq).toBeGreaterThan(first.seq);
	});

	test("continue puis arrêt sur point d'arrêt : le long-poll voit l'arrêt en moins d'une seconde", async () => {
		const ctx = await context({ FAKE_EMU_CONT_MS: "60" });
		await post(ctx, "/api/uv/emu/start", { stdin: "AAAA\n" });
		await post(ctx, "/api/uv/emu/breakpoints", { address: "0x1001846" });

		const cont = await post(ctx, "/api/uv/emu/continue", {});
		const running = stateOf(cont.body);
		expect(running.status).toBe("running");

		const begin = Date.now();
		const stopped = stateOf((await poll(ctx, running.seq)).body);
		const elapsed = Date.now() - begin;
		expect(stopped.status).toBe("paused");
		expect(stopped.reason).toBe("breakpoint");
		expect(stopped.pc).toBe("0x1001846");
		expect(stopped.seq).toBeGreaterThan(running.seq);
		expect(elapsed).toBeLessThan(1_000);
	});

	test("les seq vus par un client, réponses et long-polls entrelacés, sont strictement croissants", async () => {
		const ctx = await context({ FAKE_EMU_CONT_MS: "40" });
		const seen: number[] = [];
		const note = (value: unknown): void => {
			const state = value as { seq?: unknown } | undefined;
			if (state && typeof state.seq === "number") seen.push(state.seq);
		};

		const first = await post(ctx, "/api/uv/emu/start", { stdin: "AAAA\n" });
		console.log("start:", JSON.stringify(first.body).slice(0, 200));
		note(stateOf(first.body));
		const step = await post(ctx, "/api/uv/emu/step", {});
		console.log("step:", JSON.stringify(step.body).slice(0, 200));
		note(stateOf(step.body));
		note(stateOf((await post(ctx, "/api/uv/emu/registers", { name: "ZF", value: 1 })).body));
		note(stateOf((await post(ctx, "/api/uv/emu/breakpoints", { address: "0x1001846" })).body));
		note(stateOf((await post(ctx, "/api/uv/emu/memory", { address: "0x1001846", hex: "9090" })).body));
		note(stateOf((await post(ctx, "/api/uv/emu/watchpoints", { address: "0x1001846", size: 1, access: "w" })).body));
		note(stateOf((await post(ctx, "/api/uv/emu/stdin", { text: "AAAA\n" })).body));
		const cont = stateOf((await post(ctx, "/api/uv/emu/continue", {})).body);
		note(cont);
		note(stateOf((await poll(ctx, cont.seq)).body));

		expect(seen.length).toBeGreaterThanOrEqual(8);
		for (let index = 1; index < seen.length; index += 1) {
			expect(seen[index]!).toBeGreaterThan(seen[index - 1]!);
		}

		// Un long-poll sans changement rend l'état courant au bout du délai : son
		// `seq` **égale** celui demandé, il ne recule jamais.
		const last = seen.at(-1)!;
		const unchanged = stateOf((await poll(ctx, last)).body);
		expect(unchanged.seq).toBeGreaterThanOrEqual(last);
	});

	test("`POST /stdin {text}` écrit vraiment sur l'entrée", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", { stdin: "hello\n" });
		const answer = await post(ctx, "/api/uv/emu/stdin", { text: "monde\n" });
		expect(answer.status).toBe(200);
		// Le démon écrit un base64 : `written` ne doit pas être 0.
		expect(Number(answer.body.written)).toBe(6);
	});

	test("aucune réponse de commande ne porte un seq inférieur à l'état courant", async () => {
		const ctx = await context();
		await post(ctx, "/api/uv/emu/start", { stdin: "AAAA\n" });
		await post(ctx, "/api/uv/emu/step", {});
		const current = stateOf((await poll(ctx, -1)).body).seq;
		for (const [path, body] of [
			["/api/uv/emu/stdin", { text: "A\n" }],
			["/api/uv/emu/registers", { name: "rcx", value: 1 }],
			["/api/uv/emu/memory", { address: "0x1001846", hex: "90" }],
			["/api/uv/emu/breakpoints", { address: "0x1001846" }],
			["/api/uv/emu/watchpoints", { address: "0x1001846", size: 1, access: "w" }],
		] as Array<[string, unknown]>) {
			const answer = await post(ctx, path, body);
			expect(stateOf(answer.body).seq).toBeGreaterThanOrEqual(current);
		}
	});
});
