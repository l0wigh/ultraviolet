/**
 * `POST /api/uv/command` — langage `uv` (tous moteurs) et refus du mode `rizin`
 * sur un projet non-rizin. Le faux daemon applique réellement les diffs : les
 * assertions portent sur l'effet, pas seulement sur le code HTTP.
 *
 * Le mode `rizin` **exécuté** (200, sortie, journal, undo) est prouvé sur le
 * conteneur (7779) : le service n'expose pas d'injection de moteur rizin, un faux
 * `rizin` complet serait un second moteur à maintenir.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import type { DaemonHandle } from "../src/engine";
import { initialState, startFakeDaemon, type FakeModelState } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

interface Context {
	harness: Harness;
	state: FakeModelState;
	app: ReturnType<typeof import("../src/app").createApp>;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(): Promise<Context> {
	const state = initialState();
	const daemon = startFakeDaemon(state);
	const handle: DaemonHandle = {
		pid: 4243,
		exited: new Promise<number>(() => undefined),
		logPath: "/tmp/uv-command-route.log",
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
	const response = await harness.service.create(uploadRequest(new Uint8Array([4, 5, 6]), "cmd"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	await harness.service.open(id);
	// `goto` s'appuie sur l'index (résolution) : on attend qu'il soit prêt, comme
	// le fait l'interface avant la première commande.
	await waitFor(async () => {
		const status = await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/status"))).json() as { state?: string };
		return status.state === "ready";
	});

	cleanups.push(async () => {
		await harness.service.shutdown();
		daemon.stop();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return { harness, state, app };
}

interface CommandBody {
	ok?: boolean;
	command?: string;
	output?: string;
	effects?: { reload: boolean; functionsChanged: boolean; navigate: string | null; navigateAddress: string | null };
	error?: { code: string; message: string };
}

const run = async (context: Context, line: string, mode?: "uv" | "rizin"): Promise<{ status: number; body: CommandBody }> => {
	const response = await context.app.fetch(
		new Request("http://127.0.0.1:7777/api/uv/command", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(mode ? { line, mode } : { line }),
		}),
	);
	return { status: response.status, body: (await response.json()) as CommandBody };
};

describe("langage uv", () => {
	test("g 0x404870 (dans une fonction) → navigate vers la fonction", async () => {
		const context = await setup();
		const { status, body } = await run(context, "g 0x404870");
		expect(status).toBe(200);
		expect(body.command).toBe("goto");
		expect(body.effects?.navigate).toBe("/function/0x404870:Code_x86_64");
		expect(body.effects?.reload).toBe(false);
	});

	// `navigate` désigne la **vue** à ouvrir ; `navigateAddress` porte l'adresse
	// visée, pour que l'UI sélectionne l'instruction (`g 0x1001846` tombe dans
	// `main` et sans ce champ l'adresse était perdue).
	test("g 0x404870 donne l'adresse visée dans navigateAddress", async () => {
		const context = await setup();
		const { body } = await run(context, "g 0x404870");
		expect(body.effects?.navigate).toBe("/function/0x404870:Code_x86_64");
		expect(body.effects?.navigateAddress).toBe("0x404870");
	});

	test("g <nom de fonction> donne l'adresse d'entrée", async () => {
		const context = await setup();
		const { status, body } = await run(context, "g strlen_2");
		expect(status).toBe(200);
		expect(body.effects?.navigate).toBe("/function/0x404870:Code_x86_64");
		expect(body.effects?.navigateAddress).toBe("0x404870");
		// Une adresse écrite en majuscules et sans `0x` est normalisée.
		const upper = await run(context, "g 404870");
		expect(upper.body.effects?.navigateAddress).toBe("0x404870");
	});

	test("une commande sans navigation porte navigateAddress: null", async () => {
		const context = await setup();
		for (const line of ["help", "reload", "patches", "export"]) {
			const { status, body } = await run(context, line);
			expect(status).toBe(200);
			// `??` traiterait `null` comme absent : on teste la valeur, pas la présence.
			expect(body.effects?.navigateAddress).toBeNull();
		}
	});

	test("g 0x1000 (hors fonction) → navigate vers /address/", async () => {
		const context = await setup();
		const { status, body } = await run(context, "g 0x1000");
		expect(status).toBe(200);
		expect(body.effects?.navigate).toBe("/address/0x1000");
	});

	test("p crée une fonction et se positionne dessus", async () => {
		const context = await setup();
		expect(context.state.functions.has("0x401000:Code_x86_64")).toBe(false);
		const { status, body } = await run(context, "p 0x401000 free_fn");
		expect(status).toBe(200);
		expect(body.command).toBe("create-function");
		expect(body.effects?.functionsChanged).toBe(true);
		expect(body.effects?.reload).toBe(true);
		expect(context.state.functions.has("0x401000:Code_x86_64")).toBe(true);
	});

	test("delfunc retire la fonction", async () => {
		const context = await setup();
		await run(context, "p 0x401000");
		const { status, body } = await run(context, "delfunc 0x401000");
		expect(status).toBe(200);
		expect(body.command).toBe("delete-function");
		expect(context.state.functions.has("0x401000:Code_x86_64")).toBe(false);
	});

	test("undo défait la création faite par la barre", async () => {
		const context = await setup();
		await run(context, "p 0x401000");
		expect(context.state.functions.has("0x401000:Code_x86_64")).toBe(true);
		const { status, body } = await run(context, "undo");
		expect(status).toBe(200);
		expect(body.command).toBe("undo");
		expect(body.effects?.reload).toBe(true);
		expect(context.state.functions.has("0x401000:Code_x86_64")).toBe(false);
	});

	test("help liste les commandes, help p donne son usage", async () => {
		const context = await setup();
		const all = await run(context, "help");
		expect(all.status).toBe(200);
		expect(all.body.output).toContain("goto (g)");
		expect(all.body.output).toContain("delfunc");
		const one = await run(context, "? p");
		expect(one.status).toBe(200);
		expect(one.body.output).toBe("func (p): p <address> [name]");
	});

	test("commandes invalides : 400 avec usage", async () => {
		const context = await setup();
		const unknown = await run(context, "frobnicate");
		expect(unknown.status).toBe(400);
		expect(unknown.body.error?.code).toBe("invalid-command");
		expect(unknown.body.error?.message).toContain("Unknown command");
		const usage = await run(context, "n main");
		expect(usage.status).toBe(400);
		expect(usage.body.error?.message).toBe("Usage: n <address|name> <new name>");
		const empty = await run(context, "   ");
		expect(empty.status).toBe(400);
	});
});

describe("mode rizin sur un projet non-rizin", () => {
	test("répond 422 unsupported-for-engine", async () => {
		const context = await setup();
		const { status, body } = await run(context, "pdg @ 0x404870", "rizin");
		expect(status).toBe(422);
		expect(body.error?.code).toBe("unsupported-for-engine");
	});

	test("le préfixe rz suit la même règle", async () => {
		const context = await setup();
		const { status, body } = await run(context, "rz af @ 0x401000");
		expect(status).toBe(422);
		expect(body.error?.code).toBe("unsupported-for-engine");
	});
});

describe("aide machine", () => {
	test("GET /api/uv/command/help expose les alias et les moteurs", async () => {
		const context = await setup();
		const response = await context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/command/help"));
		expect(response.status).toBe(200);
		const body = (await response.json()) as { commands: Array<{ name: string; aliases: string[]; usage: string; engines: string[] }> };
		const goto = body.commands.find((entry) => entry.name === "goto");
		expect(goto?.aliases).toEqual(["g"]);
		const rz = body.commands.find((entry) => entry.name === "rz");
		expect(rz?.engines).toEqual(["rizin"]);
	});
});
