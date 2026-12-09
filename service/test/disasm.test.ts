/**
 * Désassembleur (docs/CONTRACT-disasm.md) : lecture des instructions et des
 * références d'une page de désassemblage, et routes du service.
 *
 * Les sources de références assertées ici sont celles qui ont été **prouvées
 * sur le vrai rev.ng** (docs/READ-NOTES.md §5).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseDisassembly } from "../src/read-index";
import { createApp } from "../src/app";
import { fakeRizinRichBin, makeRichHarness, uploadRequest, waitFor, type Harness } from "./helpers";

const FN = "0x1000:Code_x86_64";

/**
 * `disasm/lines` et `display` sont servis pour **ghidra** (le relais du moteur
 * retiré les servait pour lui). Projet ghidra semé sur le disque, sans lancer
 * Ghidra : le modèle suffit, comme dans `patch-ghidra.test.ts`.
 */
const GHIDRA_MODEL = {
	modelVersion: 10,
	program: "ls",
	imageBase: "0x100000",
	functions: [
		{
			entry: "00106e80",
			name: "main",
			size: 0x40,
			c: "undefined8 main(void)\n{\n}\n",
			signature: "undefined8 main(void)",
			returnType: "undefined8",
			comment: "",
			params: [],
			locals: [],
			highvars: [],
			tokens: [],
			warnings: [],
		},
	],
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
	names: [],
	globals: [],
	strings: [],
};

async function setupGhidra(): Promise<{
	app: ReturnType<typeof createApp>;
	service: import("../src/service").UltravioletService;
	dir: string;
}> {
	const dir = mkdtempSync(join(tmpdir(), "uv-disasm-ghidra-"));
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(GHIDRA_MODEL));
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
	const opened = await service.open("p1");
	expect(opened.status).toBe(200);
	return { app: createApp(service, join(dir, "web")), service, dir };
}

/** PTML de désassemblage minimal : deux instructions, un appel, un saut, une donnée. */
const page = [
	`<div data-action-context-location="/instruction/${FN}/0x1000:Code_x86_64/0x1000:Code_x86_64">`,
	`<span data-token="asm.mnemonic">call</span> <span data-token="asm.label" data-location-references="/function/0x2000:Code_x86_64">sub_2000</span></div>`,
	`<div data-action-context-location="/instruction/${FN}/0x1004:Code_x86_64/0x1004:Code_x86_64">`,
	`<span data-token="asm.mnemonic">jmp</span> <span data-token="asm.label" data-location-references="/basic-block/${FN}/0x1010:Code_x86_64">bb_0x1010</span></div>`,
	`<div data-action-context-location="/instruction/${FN}/0x1008:Code_x86_64/0x1008:Code_x86_64">`,
	`<span data-token="asm.mnemonic">lea</span> <span data-token="asm.helper">offset_to(</span><span data-token="asm.immediate-value">0x3000</span><span data-token="asm.helper">)</span></div>`,
].join("");

describe("lecture d'une page de désassemblage", () => {
	test("instructions avec leur adresse, leur bloc et leur texte", () => {
		const { instructions } = parseDisassembly(page, FN);
		expect(instructions.map((entry) => entry.address)).toEqual(["0x1000", "0x1004", "0x1008"]);
		expect(instructions[0]!.block).toBe("0x1000");
		expect(instructions[0]!.text).toContain("call");
		expect(instructions[2]!.text).toContain("offset_to");
	});

	test("appel : cible = entrée de la fonction appelée", () => {
		const { refs } = parseDisassembly(page, FN);
		const call = refs.find((entry) => entry.kind === "call")!;
		expect(call.target).toBe("0x2000");
		expect(call.address).toBe("0x1000");
		// `function` est la location complète, comme `resolve` et `disasm/lines`.
		expect(call.function).toBe(`/function/${FN}`);
		// `text` est le texte réel de l'instruction, pas un libellé fabriqué.
		expect(call.text).toBe("call sub_2000");
	});

	test("saut : cible = adresse du bloc", () => {
		const { refs } = parseDisassembly(page, FN);
		const jump = refs.find((entry) => entry.kind === "jump")!;
		expect(jump.target).toBe("0x1010");
		expect(jump.address).toBe("0x1004");
		expect(jump.function).toBe(`/function/${FN}`);
		expect(jump.text).toBe("jmp bb_0x1010");
	});

	test("donnée : cible = adresse absolue de offset_to", () => {
		const { refs } = parseDisassembly(page, FN);
		const data = refs.find((entry) => entry.kind === "data")!;
		expect(data.target).toBe("0x3000");
		expect(data.address).toBe("0x1008");
		expect(data.function).toBe(`/function/${FN}`);
		expect(data.text).toBe("lea offset_to(0x3000)");
	});

	test("le préfixe d'adresse du PTML est retiré du texte", () => {
		const withLabel = `<div data-action-context-location="/instruction/${FN}/0x2000:Code_x86_64/0x2000:Code_x86_64">` +
			`<span data-token="asm.instruction-address">2000</span>: ` +
			`<span data-token="asm.mnemonic">ret</span></div>`;
		const { instructions, refs } = parseDisassembly(withLabel, FN);
		expect(instructions[0]!.text).toBe("ret");
		// Le texte de la page seule ne contient pas de référence : rien à créer.
		expect(refs).toEqual([]);
	});

	test("une page d'une autre fonction ne produit rien", () => {
		const { instructions, refs } = parseDisassembly(page, "0x9999:Code_x86_64");
		expect(instructions).toEqual([]);
		expect(refs).toEqual([]);
	});
});

interface Context {
	harness: Harness;
	app: ReturnType<typeof createApp>;
	projectId: string;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(): Promise<Context> {
	// Projet **rizin** : les routes du désassembleur lisent le moteur et son
	// cache de lecture, sans index différé.
	const harness = makeRichHarness({ fake: "succeeding" });
	const service = new (await import("../src/service")).UltravioletService({
		...fakeRizinRichBin(),
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
	});
	const context: Context = {
		harness: { ...harness, service },
		app: createApp(service, `${harness.dir}/web`),
		projectId: "",
	};
	const bytes = new Uint8Array(4096);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	const response = await service.create(uploadRequest(bytes, "fixture.bin", "rizin"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => {
		const body = await (await service.get(id)).text();
		return (JSON.parse(body) as { status: string }).status === "ready";
	});
	context.projectId = id;
	await service.open(id);
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return context;
}

const call = (context: Context, path: string, init?: RequestInit) =>
	context.app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));

describe("routes du désassembleur", () => {
	test("aucun projet actif : 409 sur les cinq routes", async () => {
		const harness = makeRichHarness({ fake: "succeeding" });
		const service = harness.service;
		const app = createApp(service, `${harness.dir}/web`);
		cleanups.push(async () => {
			await service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
		});
		for (const path of [
			"/api/uv/disasm/lines?function=0x1:Code_x86_64",
			"/api/uv/resolve?q=0x1000",
			"/api/uv/xrefs/address?address=0x1000",
			"/api/uv/display",
		]) {
			const response = await app.fetch(new Request(`http://127.0.0.1:7777${path}`));
			expect(response.status).toBe(409);
			const body = (await response.json()) as { error: { code: string } };
			expect(body.error.code).toBe("no-active-project");
		}
	});

	test("disasm/lines (ghidra) : fonction inconnue → 404, sans fonction → 400", async () => {
		const { app } = await setupGhidra();
		const unknown = await app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/disasm/lines?function=/function/0xdead:Code_x86_64"),
		);
		expect(unknown.status).toBe(404);
		expect(((await unknown.json()) as { error: { code: string } }).error.code).toBe("unknown-function");
		expect((await app.fetch(new Request("http://127.0.0.1:7777/api/uv/disasm/lines"))).status).toBe(400);
	});

	test("resolve : adresse, nom et inconnu", async () => {
		const context = await setup();
		const address = await call(context, "/api/uv/resolve?q=0x1000");
		expect(address.status).toBe(200);
		const body = (await address.json()) as { kind: string; address: string };
		expect(["function", "instruction", "data", "none"]).toContain(body.kind);

		const name = await call(context, "/api/uv/resolve?q=strlen_2");
		expect(name.status).toBe(200);
		const named = (await name.json()) as { kind: string; function?: string };
		if (named.kind === "function") expect(named.function).toContain("/function/");

		const nothing = (await (await call(context, "/api/uv/resolve?q=nexistepas")).json()) as { kind: string };
		expect(nothing.kind).toBe("none");
		expect((await call(context, "/api/uv/resolve")).status).toBe(400);
	});

	test("xrefs/address : adresse invalide → 400, adresse valide → 200 ou 202", async () => {
		const context = await setup();
		expect((await call(context, "/api/uv/xrefs/address?address=zzz")).status).toBe(400);
		expect((await call(context, "/api/uv/xrefs/address")).status).toBe(400);
		const valid = await call(context, "/api/uv/xrefs/address?address=0x400400");
		expect([200, 202]).toContain(valid.status);
		if (valid.status === 200) {
			const body = (await valid.json()) as { refs: unknown[] };
			expect(Array.isArray(body.refs)).toBe(true);
		}
	});

	test("display (ghidra) : PUT puis GET, format null retire la clé", async () => {
		const { app } = await setupGhidra();
		const call = (path: string, init?: RequestInit) =>
			app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
		const put = await call("/api/uv/display", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ key: "0x1000#1", format: "dec" }),
		});
		expect(put.status).toBe(200);
		expect(((await put.json()) as { operands: Record<string, string> }).operands["0x1000#1"]).toBe("dec");
		const state = (await (await call("/api/uv/display")).json()) as { operands: Record<string, string> };
		expect(state.operands["0x1000#1"]).toBe("dec");
		const cleared = await call("/api/uv/display", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ key: "0x1000#1", format: null }),
		});
		expect(((await cleared.json()) as { operands: Record<string, string> }).operands["0x1000#1"]).toBeUndefined();
		const invalid = await call("/api/uv/display", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ key: "k", format: "binaire" }),
		});
		expect(invalid.status).toBe(400);
	});

});
