/**
 * `POST /api/uv/command` — langage `uv` sur un projet ghidra (modèle semé sur disque, aucun Ghidra lancé), et refus
 * de tout `mode` autre que `uv`. Les commandes d'édition structurelle (`p`, `delfunc`, undo) sont prouvées contre la
 * session simulée dans `structure-ghidra.test.ts` et `ghidra-session-service.test.ts`.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

interface Context {
	app: ReturnType<typeof import("../src/app").createApp>;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

/** Projet **ghidra** semé sur disque, ouvert. Aucun Ghidra n'est lancé : le modèle suffit. */
async function setup(): Promise<Context> {
	const dir = mkdtempSync(join(tmpdir(), "uv-command-ghidra-"));
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	writeFileSync(
		join(projectsDir, "p1", "ghidra", "model.json"),
		JSON.stringify({
			modelVersion: 11,
			program: "ls",
			imageBase: "0x100000",
			functions: [
				{ entry: "00104870", name: "strlen_2", size: 0x1d0, c: "", signature: "void strlen_2(void)", returnType: "void", comment: "", params: [], locals: [], highvars: [], tokens: [], warnings: [] },
			],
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

const run = async (context: Context, line: string, mode?: string): Promise<{ status: number; body: CommandBody }> => {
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
		expect(body.effects?.navigate).toBe("/function/0x404870:ram");
		expect(body.effects?.reload).toBe(false);
	});

	// `navigate` désigne la **vue** à ouvrir ; `navigateAddress` porte l'adresse
	// visée, pour que l'UI sélectionne l'instruction (`g 0x1001846` tombe dans
	// `main` et sans ce champ l'adresse était perdue).
	test("g 0x404870 donne l'adresse visée dans navigateAddress", async () => {
		const context = await setup();
		const { body } = await run(context, "g 0x404870");
		expect(body.effects?.navigate).toBe("/function/0x404870:ram");
		expect(body.effects?.navigateAddress).toBe("0x404870");
	});

	test("g <nom de fonction> donne l'adresse d'entrée", async () => {
		const context = await setup();
		const { status, body } = await run(context, "g strlen_2");
		expect(status).toBe(200);
		expect(body.effects?.navigate).toBe("/function/0x404870:ram");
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

describe("mode de la barre", () => {
	test("tout mode autre que uv est refusé (400 invalid-request)", async () => {
		const context = await setup();
		for (const mode of ["native", "ghidra"]) {
			const { status, body } = await run(context, "pdg @ 0x404870", mode);
			expect(status).toBe(400);
			expect(body.error?.code).toBe("invalid-request");
		}
	});

	test("mode uv explicite : accepté", async () => {
		const context = await setup();
		expect((await run(context, "help", "uv")).status).toBe(200);
	});

	test("un préfixe inconnu n'est plus une commande native : 400 invalid-command", async () => {
		const context = await setup();
		const { status, body } = await run(context, "xx af @ 0x401000");
		expect(status).toBe(400);
		expect(body.error?.code).toBe("invalid-command");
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
		expect(goto?.engines).toEqual(["ghidra"]);
		expect(body.commands.every((entry) => entry.engines.length === 1 && entry.engines[0] === "ghidra")).toBe(true);
		expect(body.commands.some((entry) => entry.name === "script")).toBe(true);
	});
});
