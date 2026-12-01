/**
 * Structure sur **rev.ng** (B2) : `create-function` et `delete-function` par
 * diff de modèle sur `/Functions`, avec l'annulation.
 *
 * Le faux daemon applique réellement le diff (`applyDiffToState`) : les
 * assertions portent donc sur l'**effet** du diff, pas seulement sur le code
 * HTTP. Les formes exactes (`Add: {Entry, Prototype}`, `Remove: {Name}`) sont
 * celles prouvées sur le vrai daemon en R0.4.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import type { DaemonHandle } from "../src/engine";
import { initialState, renderModel, startFakeDaemon, type FakeModelState } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

interface Context {
	harness: Harness;
	state: FakeModelState;
	app: ReturnType<typeof import("../src/app").createApp>;
	projectId: string;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(): Promise<Context> {
	const state = initialState();
	const daemon = startFakeDaemon(state);
	const handle: DaemonHandle = {
		pid: 4242,
		exited: new Promise<number>(() => undefined),
		logPath: "/tmp/uv-structure-revng.log",
		stop: async () => undefined,
	};
	const harness = makeHarness({
		fake: "succeeding",
		engineBase: `http://127.0.0.1:${daemon.port}`,
		daemonStarter: (): DaemonHandle => handle,
		daemonWaiter: async () => true,
	});
	const { createApp } = await import("../src/app");
	const app = createApp(harness.service, `${harness.dir}/web`);
	const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	await harness.service.open(id);

	cleanups.push(async () => {
		await harness.service.shutdown();
		daemon.stop();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return { harness, state, app, projectId: id };
}

const post = (context: Context, body: unknown) =>
	context.app.fetch(
		new Request("http://127.0.0.1:7777/api/uv/edits", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

const undo = (context: Context) =>
	context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits/undo", { method: "POST" }));

/** Adresse libre du modèle de test (aucune fonction ne la couvre). */
const FREE = "/address/0x401000";
const ENTRY = "0x401000:Code_x86_64";

describe("create-function (diff de modèle)", () => {
	test("ajoute la fonction dans /Functions et la rend dans l'index", async () => {
		const context = await setup();
		expect(context.state.functions.has(ENTRY)).toBe(false);

		const response = await post(context, { action: "create-function", target: FREE, value: "" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			epoch: number;
			undo: Array<{ action: string; target: string; before: string | null; after: string | null }>;
			canUndo: boolean;
		};
		expect(body.epoch).toBe(9);
		expect(body.canUndo).toBe(true);
		// Contrat : `code` avant (l'adresse était du code sans fonction), et
		// `function:<nom affiché>` après — le nom vient du modèle.
		expect(body.undo.at(-1)).toMatchObject({
			action: "create-function",
			before: "code",
			after: "function:0x401000",
		});
		// Effet réel dans le modèle du daemon…
		expect(context.state.functions.has(ENTRY)).toBe(true);
		// …et le prototype vient d'une fonction existante (rev.ng en exige un).
		expect(context.state.functions.get(ENTRY)?.prototype).toBe("69-CABIFunctionDefinition");
		// Le modèle rendu contient bien la nouvelle entrée.
		expect(renderModel(context.state)).toContain(ENTRY);
	});

	test("une adresse déjà fonction répond 409 already-function", async () => {
		const context = await setup();
		const first = await post(context, { action: "create-function", target: FREE, value: "" });
		expect(first.status).toBe(200);
		const second = await post(context, { action: "create-function", target: FREE, value: "" });
		expect(second.status).toBe(409);
		const body = (await second.json()) as { error: { code: string; message: string } };
		expect(body.error.code).toBe("already-function");
		expect(body.error.message).not.toContain("(GhidraScript)");
	});
});

describe("delete-function (diff de modèle)", () => {
	test("retire la fonction de /Functions", async () => {
		const context = await setup();
		await post(context, { action: "create-function", target: FREE, value: "" });
		expect(context.state.functions.has(ENTRY)).toBe(true);

		const response = await post(context, { action: "delete-function", target: FREE, value: "" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { undo: Array<{ before: string | null; after: string | null }> };
		expect(body.undo.at(-1)).toMatchObject({ before: "function:0x401000", after: "code" });
		expect(context.state.functions.has(ENTRY)).toBe(false);
	});

	test("une adresse sans fonction répond 409 not-a-function", async () => {
		const context = await setup();
		const response = await post(context, { action: "delete-function", target: FREE, value: "" });
		expect(response.status).toBe(409);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("not-a-function");
		expect(context.state.functions.has(ENTRY)).toBe(false);
	});
});

describe("annulation", () => {
	test("undo d'une création la retire, redo la remet", async () => {
		const context = await setup();
		await post(context, { action: "create-function", target: FREE, value: "" });
		expect(context.state.functions.has(ENTRY)).toBe(true);

		const back = await undo(context);
		expect(back.status).toBe(200);
		expect(context.state.functions.has(ENTRY)).toBe(false);

		const forward = await context.app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/edits/redo", { method: "POST" }),
		);
		expect(forward.status).toBe(200);
		expect(context.state.functions.has(ENTRY)).toBe(true);
	});

	test("undo d'une suppression la remet", async () => {
		const context = await setup();
		await post(context, { action: "create-function", target: FREE, value: "" });
		await post(context, { action: "delete-function", target: FREE, value: "" });
		expect(context.state.functions.has(ENTRY)).toBe(false);

		const back = await undo(context);
		expect(back.status).toBe(200);
		expect(context.state.functions.has(ENTRY)).toBe(true);
	});
});

describe("refus attendus", () => {
	test("les autres actions structurelles répondent 422 sur rev.ng", async () => {
		const context = await setup();
		for (const action of ["undefine", "define-data", "define-string", "disassemble"]) {
			const response = await post(context, { action, target: FREE, value: "uint32_t" });
			expect(response.status).toBe(422);
		}
	});

	test("une cible qui n'est pas une adresse répond 422", async () => {
		const context = await setup();
		const response = await post(context, { action: "create-function", target: "/function/0x404870", value: "" });
		expect(response.status).toBe(422);
	});
});
