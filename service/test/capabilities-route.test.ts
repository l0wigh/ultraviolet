/**
 * `GET /api/uv/capabilities` (G3, `docs/CONTRACT-capabilities.md`) et refus par moteur :
 * chaque branche de `service.ts` qui refuse selon le moteur passe par `supports()`.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CAPABILITIES } from "../src/capabilities";
import { makeHarness } from "./helpers";

type App = ReturnType<typeof import("../src/app").createApp>;

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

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

describe("refus sur un projet ghidra : codes et messages", () => {
	// `set-cc`, `noreturn` et `clear-noreturn` ne sont plus refusés pour ghidra depuis G7 (session `function.set`) :
	// voir `ghidra-function-routes.test.ts`.

	// `rename-global` et `rename-flag` passent par la session Ghidra depuis G9 (voir ghidra-symbols-routes.test.ts).
	for (const action of ["create-global", "convert-global", "retype-global", "delete-global"]) {
		test(`POST /edits ${action} (famille global)`, async () => {
			const app = await ghidraApp();
			refused(
				await call(app, "POST", "/api/uv/edits", { action, target: "/address/0x404870", value: "x" }),
				422,
				"unsupported-for-engine",
				"Global/data edits are not available for this engine.",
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

	test("ce que la table accorde à ghidra n'est pas refusé par le moteur : disassemble passe le garde", async () => {
		const app = await ghidraApp();
		// cible invalide exprès : le garde du moteur est passé, le refus suivant est celui de la cible (400),
		// et aucun Ghidra n'est lancé
		const result = await call(app, "POST", "/api/uv/edits", { action: "disassemble", target: "/function/0x101000", value: "" });
		expect(result.status).toBe(400);
		expect(result.body.error?.code).toBe("invalid-address");
	});
});
