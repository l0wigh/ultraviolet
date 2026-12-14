/**
 * `GET /api/uv/capabilities` (G3, `docs/CONTRACT-capabilities.md`) et refus par moteur :
 * chaque branche de `service.ts` qui lisait `engine !== "rizin"` lit maintenant `supports()`,
 * et **répond exactement comme avant** (code HTTP, code d'erreur, message).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CAPABILITIES } from "../src/capabilities";
import { makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

type App = ReturnType<typeof import("../src/app").createApp>;

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

const STRLEN = { offset: 0x404870, name: "strlen_2", size: 0x1d0 };

async function rizinApp(): Promise<App> {
	const harness = makeHarness({ fake: "succeeding" });
	await harness.service.shutdown();
	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({
		rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-caps-rizin-")), [STRLEN]),
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
	});
	const { createApp } = await import("../src/app");
	const app = createApp(service, `${harness.dir}/web`);
	const response = await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "caps", "rizin"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
	await service.open(id);
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return app;
}

/** Projet ghidra semé sur disque : aucun Ghidra n'est lancé, le modèle suffit. */
async function ghidraApp(): Promise<App> {
	const dir = mkdtempSync(join(tmpdir(), "uv-caps-ghidra-"));
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	writeFileSync(
		join(projectsDir, "p1", "ghidra", "model.json"),
		JSON.stringify({
			modelVersion: 11,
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
				{ id: "p1", name: "ls", size: 151336, sha256: "0".repeat(64), status: "ready", createdAt: new Date().toISOString(), timeoutMs: 1800000, engine: "ghidra", analysis: "full" },
			],
		}),
	);
	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({ projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(dir, { recursive: true, force: true });
	});
	expect((await service.open("p1")).status).toBe(200);
	const { createApp } = await import("../src/app");
	return createApp(service, join(dir, "web"));
}

const call = async (app: App, method: string, path: string, body?: unknown) => {
	const response = await app.fetch(
		new Request(`http://127.0.0.1:7777${path}`, {
			method,
			headers: { "content-type": "application/json" },
			...(body === undefined ? {} : { body: JSON.stringify(body) }),
		}),
	);
	return { status: response.status, body: (await response.json()) as { error?: { code: string; message: string } } & Record<string, unknown> };
};

const refused = (result: Awaited<ReturnType<typeof call>>, status: number, code: string, message: string) => {
	expect(result.status).toBe(status);
	expect(result.body.error?.code).toBe(code);
	expect(result.body.error?.message).toBe(message);
};

describe("GET /api/uv/capabilities", () => {
	test("projet ghidra : la table ghidra, telle quelle", async () => {
		const result = await call(await ghidraApp(), "GET", "/api/uv/capabilities");
		expect(result.status).toBe(200);
		expect(result.body).toEqual({ engine: "ghidra", actions: CAPABILITIES.ghidra });
	});

	test("projet rizin : la table rizin, telle quelle", async () => {
		const result = await call(await rizinApp(), "GET", "/api/uv/capabilities");
		expect(result.status).toBe(200);
		expect(result.body).toEqual({ engine: "rizin", actions: CAPABILITIES.rizin });
	});

	test("aucun projet actif : 409 no-active-project, comme les autres routes de projet", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		cleanups.push(async () => {
			await harness.service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
		});
		const { createApp } = await import("../src/app");
		const app = createApp(harness.service, `${harness.dir}/web`);
		refused(await call(app, "GET", "/api/uv/capabilities"), 409, "no-active-project", "No project is open. Open a project first.");
	});

	test("seulement GET : POST répond 405", async () => {
		const result = await call(await ghidraApp(), "POST", "/api/uv/capabilities", {});
		expect(result.status).toBe(405);
		expect(result.body.error?.code).toBe("method-not-allowed");
	});

	test("la réponse n'est pas partagée : deux appels, deux objets égaux", async () => {
		const app = await ghidraApp();
		const first = await call(app, "GET", "/api/uv/capabilities");
		const second = await call(app, "GET", "/api/uv/capabilities");
		expect(second.body).toEqual(first.body);
	});
});

describe("refus sur un projet ghidra : codes et messages inchangés", () => {
	const only = (what: string) => `${what} are only available for rizin projects.`;

	test("GET /rizin/function (famille function, action info)", async () => {
		const app = await ghidraApp();
		refused(await call(app, "GET", "/api/uv/rizin/function?target=/address/0x404870"), 422, "unsupported-for-engine", only("Function attributes"));
	});

	test("GET /rizin/type (famille type, action info)", async () => {
		const app = await ghidraApp();
		refused(await call(app, "GET", "/api/uv/rizin/type?name=Foo"), 422, "unsupported-for-engine", only("Type definitions"));
	});

	for (const action of ["set-cc", "noreturn", "clear-noreturn"]) {
		test(`POST /edits ${action} (famille function)`, async () => {
			const app = await ghidraApp();
			refused(
				await call(app, "POST", "/api/uv/edits", { action, target: "/function/0x404870", value: "" }),
				422,
				"unsupported-for-engine",
				'"set-cc", "noreturn" and "clear-noreturn" are only available for rizin projects.',
			);
		});
	}

	for (const action of ["create-global", "convert-global", "rename-global", "retype-global", "delete-global", "rename-flag"]) {
		test(`POST /edits ${action} (famille global)`, async () => {
			const app = await ghidraApp();
			refused(
				await call(app, "POST", "/api/uv/edits", { action, target: "/address/0x404870", value: "x" }),
				422,
				"unsupported-for-engine",
				"Global/data edits are only available for rizin projects.",
			);
		});
	}

	// Depuis G6 (`docs/CONTRACT-types.md`) la table de ghidra accorde les actions de type :
	// le refus `unsupported-for-engine` a disparu (la logique est testée dans ghidra-types-routes.test.ts).
	for (const action of ["create-type", "edit-type", "delete-type"]) {
		test(`POST /edits ${action} (famille type) n'est plus refusé sur ghidra`, async () => {
			const app = await ghidraApp();
			const result = await call(app, "POST", "/api/uv/edits", { action, target: "/type/Foo", value: "struct Foo { int a; };" });
			expect(result.body.error?.code).not.toBe("unsupported-for-engine");
		});
	}

	test("POST /command mode rz (famille command, action rz)", async () => {
		const app = await ghidraApp();
		refused(await call(app, "POST", "/api/uv/command", { line: "afl", mode: "rz" }), 422, "unsupported-for-engine", "The rz> mode is only available for rizin projects.");
	});

	test("POST /command commande native (famille command, action native)", async () => {
		const app = await ghidraApp();
		refused(await call(app, "POST", "/api/uv/command", { line: "rz af @ 0x401000" }), 422, "unsupported-for-engine", "Native commands are only available for rizin projects.");
	});

	test("GET et PUT /rizin/options (famille decompiler, action options)", async () => {
		const app = await ghidraApp();
		refused(await call(app, "GET", "/api/uv/rizin/options"), 422, "unsupported-for-engine", only("Decompiler options"));
		refused(await call(app, "PUT", "/api/uv/rizin/options", { key: "x", value: 1 }), 422, "unsupported-for-engine", only("Decompiler options"));
	});

	test("ce que la table accorde à ghidra n'est pas refusé par le moteur : disassemble passe le garde", async () => {
		const app = await ghidraApp();
		// cible invalide exprès : le garde du moteur est passé, le refus suivant est celui de la cible (400),
		// et aucun Ghidra n'est lancé
		const result = await call(app, "POST", "/api/uv/edits", { action: "disassemble", target: "/function/0x101000", value: "" });
		expect(result.status).toBe(400);
		expect(result.body.error?.code).toBe("invalid-address");
	});
});

describe("refus sur un projet rizin : codes et messages inchangés", () => {
	test("POST /edits disassemble (famille address)", async () => {
		const app = await rizinApp();
		refused(
			await call(app, "POST", "/api/uv/edits", { action: "disassemble", target: "/address/0x404870", value: "" }),
			422,
			"unsupported-for-engine",
			'"disassemble" is not available for the rizin engine.',
		);
	});

	// (rizin/function et rename-global attendent des réponses que le faux rizin ne fournit pas :
	// la table les accorde, `capabilities.test.ts` le prouve)
	for (const request of [
		{ name: "GET /rizin/options", method: "GET", path: "/api/uv/rizin/options", body: undefined },
		{ name: "GET /rizin/type", method: "GET", path: "/api/uv/rizin/type?name=Foo", body: undefined },
		{ name: "POST /edits set-cc", method: "POST", path: "/api/uv/edits", body: { action: "set-cc", target: "/function/0x404870", value: "cdecl" } },
		{ name: "POST /edits create-type", method: "POST", path: "/api/uv/edits", body: { action: "create-type", target: "/type/Foo", value: "struct Foo { int a; };" } },
		{ name: "POST /command mode rz", method: "POST", path: "/api/uv/command", body: { line: "afl", mode: "rz" } },
	]) {
		test(`ce que la table accorde à rizin n'est pas refusé : ${request.name}`, async () => {
			const app = await rizinApp();
			const result = await call(app, request.method, request.path, request.body);
			expect(result.body.error?.code).not.toBe("unsupported-for-engine");
		});
	}
});
