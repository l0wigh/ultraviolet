/**
 * `POST /api/uv/command` — langage `uv` (tous moteurs), refus du mode `rizin`
 * et du préfixe `rz` sur un projet non-rizin.
 *
 * Le moteur est un **faux rizin avec état** : les fonctions créées, renommées
 * et supprimées par les commandes se voient ensuite dans `afij`/`aflj`, comme
 * avec un vrai moteur. Les assertions portent donc sur l'effet observable
 * (la navigation qui suit), pas seulement sur le code HTTP.
 *
 * Le mode `rizin` **exécuté** (200, sortie, journal, undo) est prouvé sur le
 * conteneur (7779).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

interface Context {
	app: ReturnType<typeof import("../src/app").createApp>;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

/** Fonction que le faux moteur connaît : `strlen_2`, à l'adresse de `/bin/ls`. */
const STRLEN = { offset: 0x404870, name: "strlen_2", size: 0x1d0 };

async function setup(): Promise<Context> {
	// Faux rizin **avec état**, dans un service monté pour ce fichier.
	const harness = makeHarness({ fake: "succeeding" });
	await harness.service.shutdown();
	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({
		rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-command-state-")), [STRLEN]),
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
	});
	const { createApp } = await import("../src/app");
	const app = createApp(service, `${harness.dir}/web`);
	const response = await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "cmd", "rizin"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
	await service.open(id);

	cleanups.push(async () => {
		await service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return { app };
}

/**
 * Projet **ghidra** semé sur disque (seul moteur non-rizin qui reste), pour les
 * refus « pas rizin ». Aucun Ghidra n'est lancé : le modèle suffit.
 */
async function setupGhidra(): Promise<Context> {
	const dir = mkdtempSync(join(tmpdir(), "uv-command-ghidra-"));
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	writeFileSync(
		join(projectsDir, "p1", "ghidra", "model.json"),
		JSON.stringify({
			modelVersion: 10,
			program: "ls",
			imageBase: "0x100000",
			functions: [],
			imports: [],
			exports: [],
			segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
			names: [],
			globals: [],
			strings: [],
		}),
	);
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{
					id: "p1",
					name: "ls",
					size: 151336,
					sha256: "0".repeat(64),
					status: "ready",
					createdAt: new Date().toISOString(),
					timeoutMs: 1800000,
					engine: "ghidra",
					analysis: "full",
				},
			],
		}),
	);
	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({
		projectsDir,
		cacheDir: join(dir, "cache"),
		stateFile: join(dir, "state.json"),
	});
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(dir, { recursive: true, force: true });
	});
	expect((await service.open("p1")).status).toBe(200);
	const { createApp } = await import("../src/app");
	return { app: createApp(service, join(dir, "web")) };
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

	// Les trois tests qui suivent modifient l'analyse : l'effet est vérifié par la
	// commande suivante (`g`), qui interroge le moteur — pas par un état interne.
	test("p crée une fonction et se positionne dessus", async () => {
		const context = await setup();
		expect((await run(context, "g 0x401000")).body.effects?.navigate).toBe("/address/0x401000");
		const { status, body } = await run(context, "p 0x401000 free_fn");
		expect(status).toBe(200);
		expect(body.command).toBe("create-function");
		expect(body.effects?.functionsChanged).toBe(true);
		expect(body.effects?.reload).toBe(true);
		// La fonction existe désormais : `g` la trouve.
		expect((await run(context, "g 0x401000")).body.effects?.navigate).toBe("/function/0x401000:Code_x86_64");
	});

	test("delfunc retire la fonction", async () => {
		const context = await setup();
		await run(context, "p 0x401000");
		expect((await run(context, "g 0x401000")).body.effects?.navigate).toBe("/function/0x401000:Code_x86_64");
		const { status, body } = await run(context, "delfunc 0x401000");
		expect(status).toBe(200);
		expect(body.command).toBe("delete-function");
		expect((await run(context, "g 0x401000")).body.effects?.navigate).toBe("/address/0x401000");
	});

	test("undo défait la création faite par la barre", async () => {
		const context = await setup();
		await run(context, "p 0x401000");
		expect((await run(context, "g 0x401000")).body.effects?.navigate).toBe("/function/0x401000:Code_x86_64");
		const { status, body } = await run(context, "undo");
		expect(status).toBe(200);
		expect(body.command).toBe("undo");
		expect(body.effects?.reload).toBe(true);
		expect((await run(context, "g 0x401000")).body.effects?.navigate).toBe("/address/0x401000");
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
	// Depuis le retrait du moteur, le seul moteur non-rizin est ghidra.
	test("répond 422 unsupported-for-engine", async () => {
		const context = await setupGhidra();
		const { status, body } = await run(context, "pdg @ 0x404870", "rizin");
		expect(status).toBe(422);
		expect(body.error?.code).toBe("unsupported-for-engine");
	});

	test("le préfixe rz suit la même règle", async () => {
		const context = await setupGhidra();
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
