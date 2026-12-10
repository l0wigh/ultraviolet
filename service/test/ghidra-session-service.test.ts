import { fakeRizinWiring } from "./helpers";
/**
 * Session Ghidra persistante au niveau du **service** : cycle de vie (ouverture,
 * changement de projet, suppression, arrêt) et édition par la session. Aucun
 * Ghidra : `UV_GHIDRA_ANALYZE` est un faux `analyzeHeadless` qui parle le protocole
 * (`test/fake-ghidra-session.ts`).
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UltravioletService } from "../src/service";

const cleanup: string[] = [];
const savedEnv = { session: process.env.UV_GHIDRA_SESSION, analyze: process.env.UV_GHIDRA_ANALYZE };

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1"; // le préchargement de test le désactive : ici on le veut
});
afterEach(() => {
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	if (savedEnv.session === undefined) delete process.env.UV_GHIDRA_SESSION;
	else process.env.UV_GHIDRA_SESSION = savedEnv.session;
	if (savedEnv.analyze === undefined) delete process.env.UV_GHIDRA_ANALYZE;
	else process.env.UV_GHIDRA_ANALYZE = savedEnv.analyze;
});

const MODEL = {
	modelVersion: 10,
	program: "ls",
	imageBase: "0x100000",
	functions: [
		{
			entry: "00106e80",
			name: "FUN_00106e80",
			size: 0x40,
			c: "void FUN_00106e80(void)\n{\n}",
			signature: "void FUN_00106e80(void)",
			returnType: "void",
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

function harness(projectIds = ["p1"]) {
	const dir = mkdtempSync(join(tmpdir(), "uv-session-svc-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	for (const id of projectIds) {
		mkdirSync(join(projectsDir, id, "ghidra", "ghidra-gpr"), { recursive: true });
		writeFileSync(join(projectsDir, id, "ghidra", "ghidra-gpr", "uv.gpr"), "");
		writeFileSync(join(projectsDir, id, "ls"), readFileSync("/bin/ls"));
		writeFileSync(join(projectsDir, id, "ghidra", "model.json"), JSON.stringify(MODEL));
	}
	writeFileSync(join(dir, "model-fixture.json"), JSON.stringify(MODEL));
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: projectIds.map((id) => ({
				id,
				name: "ls",
				size: 151336,
				sha256: "0".repeat(64),
				status: "ready",
				createdAt: new Date().toISOString(),
				timeoutMs: 1800000,
				engine: "ghidra",
				analysis: "default",
			})),
		}),
	);
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(join(import.meta.dir, "fake-ghidra-session.ts"))} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	const calls = () => (existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n").filter(Boolean) : []);
	const applies = () => (existsSync(join(dir, "applies.log")) ? readFileSync(join(dir, "applies.log"), "utf8").split("\n").filter(Boolean) : []);
	return { service, dir, calls, applies };
}

const rename = (value: string): Request =>
	new Request("http://127.0.0.1:7777/api/uv/edits", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ action: "rename", target: "/function/0x406e80:Code_x86_64", value }),
	});

const until = async (check: () => boolean, ms = 4000): Promise<void> => {
	const end = Date.now() + ms;
	while (!check() && Date.now() < end) await Bun.sleep(10);
	expect(check()).toBe(true);
};

describe("session Ghidra — service", () => {
	test("l'ouverture du projet démarre la session ; les éditions passent par elle, sans nouveau processus", async () => {
		const h = harness();
		expect((await h.service.open("p1")).status).toBe(200);
		await until(() => h.calls().some((l) => l.startsWith("session-start")));
		const first = await h.service.applyEdit(rename("renamed_a"));
		expect(first.status).toBe(200);
		const second = await h.service.applyEdit(rename("renamed_b"));
		expect(second.status).toBe(200);
		expect(((await second.json()) as { after: string }).after).toBe("renamed_b");
		// un seul lancement (la session) ; aucun processus `ApplyEdit.java` par édition
		expect(h.calls().filter((l) => l.startsWith("session-start"))).toHaveLength(1);
		expect(h.calls().filter((l) => l.startsWith("spawn"))).toHaveLength(0);
		expect(h.applies().map((l) => (JSON.parse(l) as { value: string }).value)).toEqual(["renamed_a", "renamed_b"]);
		await h.service.shutdown();
	});

	test("la session part avec le dossier ghidra/ du projet comme répertoire courant (aucun .java)", async () => {
		const h = harness();
		await h.service.open("p1");
		await until(() => h.calls().some((l) => l.startsWith("session-start")));
		const start = h.calls().find((l) => l.startsWith("session-start"))!;
		expect(start).toContain(`cwd=${join(h.dir, "projects", "p1", "ghidra")}`);
		await h.service.shutdown();
	});

	test("l'arrêt du service ferme la session (quit)", async () => {
		const h = harness();
		await h.service.open("p1");
		await until(() => h.calls().some((l) => l.startsWith("session-start")));
		await h.service.shutdown();
		await until(() => h.calls().includes("session-quit"));
	});

	test("changer de projet actif ferme la session du précédent et en ouvre une autre", async () => {
		const h = harness(["p1", "p2"]);
		await h.service.open("p1");
		await until(() => h.calls().filter((l) => l.startsWith("session-start")).length === 1);
		await h.service.open("p2");
		await until(() => h.calls().includes("session-quit"));
		await until(() => h.calls().filter((l) => l.startsWith("session-start")).length === 2);
		// jamais deux sessions vivantes : le quit du premier précède le démarrage du second
		const order = h.calls().filter((l) => l.startsWith("session"));
		expect(order[0]).toContain("session-start");
		expect(order[1]).toBe("session-quit");
		expect(order[2]).toContain("session-start");
		await h.service.shutdown();
	});

	test("supprimer le projet actif ferme sa session avant d'effacer son dossier", async () => {
		const h = harness();
		await h.service.open("p1");
		await until(() => h.calls().some((l) => l.startsWith("session-start")));
		const response = await h.service.remove("p1");
		expect(response.status).toBe(204);
		expect(h.calls()).toContain("session-quit");
		await h.service.shutdown();
	});

	test("UV_GHIDRA_SESSION=0 : aucune session, un processus par édition (ancien chemin)", async () => {
		const h = harness();
		process.env.UV_GHIDRA_SESSION = "0";
		await h.service.open("p1");
		const response = await h.service.applyEdit(rename("renamed_a"));
		expect(response.status).toBe(200);
		expect(h.calls().some((l) => l.startsWith("session"))).toBe(false);
		expect(h.calls().filter((l) => l.startsWith("spawn") && l.includes("ApplyEdit.java"))).toHaveLength(1);
		await h.service.shutdown();
	});

	test("une opération structurelle (réexport) ferme la session, puis la rouvre pour l'édition suivante", async () => {
		const h = harness();
		await h.service.open("p1");
		await until(() => h.calls().some((l) => l.startsWith("session-start")));
		const created = await h.service.applyEdit(
			new Request("http://127.0.0.1:7777/api/uv/edits", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ action: "create-function", target: "/address/0x406e80", value: "main" }),
			}),
		);
		expect(created.status).toBe(200);
		const calls = h.calls();
		const quit = calls.indexOf("session-quit");
		const exportRun = calls.findIndex((l) => l.startsWith("spawn") && l.includes("ExportModel.java"));
		expect(quit).toBeGreaterThanOrEqual(0);
		expect(exportRun).toBeGreaterThan(quit); // le .gpr est libre avant le ré-export
		await until(() => h.calls().filter((l) => l.startsWith("session-start")).length === 2);
		await h.service.shutdown();
	});
});
