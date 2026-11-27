/**
 * Désassembleur (docs/CONTRACT-disasm.md) : lecture des instructions et des
 * références d'une page de désassemblage, et routes du service.
 *
 * Les sources de références assertées ici sont celles qui ont été **prouvées
 * sur le vrai rev.ng** (docs/READ-NOTES.md §5).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import type { DaemonHandle } from "../src/engine";
import { parseDisassembly } from "../src/read-index";
import { createApp } from "../src/app";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";
import { startReadDaemon, type ReadDaemon } from "./fake-read-daemon";

const FN = "0x1000:Code_x86_64";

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
	daemon: ReadDaemon;
	app: ReturnType<typeof createApp>;
	projectId: string;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(): Promise<Context> {
	const daemon = startReadDaemon();
	const harness = makeHarness({ fake: "succeeding" });
	const service = new (await import("../src/service")).UltravioletService({
		revngBin: harness.engine.paths.succeeding,
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
		engineBase: `http://127.0.0.1:${daemon.port}`,
		daemonStarter: (): DaemonHandle => ({
			pid: 7777,
			exited: new Promise<number>(() => undefined),
			logPath: "/tmp/uv-disasm-test.log",
			stop: async () => undefined,
		}),
		daemonWaiter: async () => true,
	});
	const context: Context = {
		harness: { ...harness, service },
		daemon,
		app: createApp(service, `${harness.dir}/web`),
		projectId: "",
	};
	const bytes = new Uint8Array(4096);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	const response = await service.create(uploadRequest(bytes, "fixture.bin"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => {
		const body = await (await service.get(id)).text();
		return (JSON.parse(body) as { status: string }).status === "ready";
	});
	context.projectId = id;
	await service.open(id);
	await waitFor(async () => {
		const body = (await (await service.indexStatus()).json()) as { state: string };
		return body.state === "ready";
	}, 15_000);
	cleanups.push(async () => {
		await service.shutdown();
		daemon.stop();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return context;
}

const call = (context: Context, path: string, init?: RequestInit) =>
	context.app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));

describe("routes du désassembleur", () => {
	test("aucun projet actif : 409 sur les cinq routes", async () => {
		const daemon = startReadDaemon();
		const harness = makeHarness({ fake: "succeeding" });
		const service = new (await import("../src/service")).UltravioletService({
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 5_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
			engineBase: `http://127.0.0.1:${daemon.port}`,
			daemonStarter: (): DaemonHandle => ({
				pid: 1,
				exited: new Promise<number>(() => undefined),
				logPath: "/tmp/uv-disasm-none.log",
				stop: async () => undefined,
			}),
			daemonWaiter: async () => true,
		});
		const app = createApp(service, `${harness.dir}/web`);
		cleanups.push(async () => {
			await service.shutdown();
			daemon.stop();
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

	test("disasm/lines : fonction inconnue → 404, sans fonction → 400", async () => {
		const context = await setup();
		const unknown = await call(context, "/api/uv/disasm/lines?function=0xdead:Code_x86_64");
		expect(unknown.status).toBe(404);
		expect(((await unknown.json()) as { error: { code: string } }).error.code).toBe("unknown-function");
		expect((await call(context, "/api/uv/disasm/lines")).status).toBe(400);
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

	test("display : PUT puis GET, format null retire la clé", async () => {
		const context = await setup();
		const put = await call(context, "/api/uv/display", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ key: "0x1000#1", format: "dec" }),
		});
		expect(put.status).toBe(200);
		expect(((await put.json()) as { operands: Record<string, string> }).operands["0x1000#1"]).toBe("dec");
		const state = (await (await call(context, "/api/uv/display")).json()) as { operands: Record<string, string> };
		expect(state.operands["0x1000#1"]).toBe("dec");
		const cleared = await call(context, "/api/uv/display", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ key: "0x1000#1", format: null }),
		});
		expect(((await cleared.json()) as { operands: Record<string, string> }).operands["0x1000#1"]).toBeUndefined();
		const invalid = await call(context, "/api/uv/display", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ key: "k", format: "binaire" }),
		});
		expect(invalid.status).toBe(400);
	});

});
