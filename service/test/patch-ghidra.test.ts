import { fakeRizinRichWiring } from "./helpers";
/**
 * Patching sur **ghidra** (P2) — contrat `docs/CONTRACT-patch.md`.
 *
 * Aucun Ghidra n'est lancé : `UV_GHIDRA_ANALYZE` pointe sur un faux binaire qui
 * recopie l'intent écrit par le service et imite les lignes du script. C'est ce
 * qui rend déterministe le test de **l'intent exact** (`action: patch-bytes`,
 * `value` en hexadécimal) et du comportement en cas d'échec du script.
 *
 * Les preuves de bout en bout (Listing patché, export qui répond `Correct!`,
 * C qui change puis redevient identique) sont sur le conteneur, dans la PR.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UltravioletService } from "../src/service";

const cleanup: string[] = [];
afterEach(() => {
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	delete process.env.UV_GHIDRA_ANALYZE;
});

/** Faux `analyzeHeadless` : recopie l'intent, imite le log (succès ou erreur). */
function fakeAnalyze(dir: string, failure: string | null = null): string {
	const path = join(dir, "fake-analyze.sh");
	const structureLine =
		failure === null ? "ApplyEdit: UV-PATCH 01001922 2" : `ApplyEdit: ERROR ${failure}`;
	writeFileSync(
		path,
		[
			"#!/bin/sh",
			`echo "$@" >> ${JSON.stringify(join(dir, "calls.log"))}`,
			'last=""; prev=""',
			'for arg in "$@"; do if [ "$p" = ExportModel.java ]; then model="$arg"; fi; p="$arg"; prev="$last"; last="$arg"; done',
			`case "$*" in *ApplyEdit.java*) cp "$prev" ${JSON.stringify(join(dir, "intent.json"))}; echo ${JSON.stringify(structureLine)} ;; esac`,
			`case "$*" in *ExportModel.java*) cp ${JSON.stringify(join(dir, "model-fixture.json"))} "$model" ;; esac`,
			"exit 0",
			"",
		].join("\n"),
	);
	chmodSync(path, 0o755);
	return path;
}

const MODEL = {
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

function ghidraHarness(failure: string | null = null): { service: UltravioletService; dir: string } {
	const dir = mkdtempSync(join(tmpdir(), "uv-patch-ghidra-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(MODEL));
	writeFileSync(join(dir, "model-fixture.json"), JSON.stringify(MODEL));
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
	process.env.UV_GHIDRA_ANALYZE = fakeAnalyze(dir, failure);
	const service = new UltravioletService({
		// Faux rizin complet : le listing linéaire (`pdj`) répond, sinon `overwritten`
		// attend 20 s par commande.
		...fakeRizinRichWiring(),
		projectsDir,
		cacheDir: join(dir, "cache"),
		stateFile: join(dir, "state.json"),
	});
	return { service, dir };
}

const post = (service: UltravioletService, body: unknown) =>
	service.patchCreate(
		new Request("http://127.0.0.1/api/uv/patches", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

describe("patch-bytes sur ghidra", () => {
	test("écrit l'intent exact et répond reload", async () => {
		const { service, dir } = ghidraHarness();
		const opened = await service.open("p1");
		expect(opened.status).toBe(200);

		const response = await post(service, { kind: "bytes", address: "0x404870", bytes: "744b" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			patch: { patched: string; original: string };
			effects: { reload: boolean; functionsChanged: boolean };
		};
		expect(body.patch.patched).toBe("744b");
		expect(body.effects.reload).toBe(true);
		// Un patch ne change pas l'analyse : le champ doit rester faux.
		expect(body.effects.functionsChanged).toBe(false);

		// L'intent reçu par le script est celui du contrat, adresse convertie.
		const intent = JSON.parse(readFileSync(join(dir, "intent.json"), "utf8")) as {
			action: string;
			target: string;
			value: string;
		};
		expect(intent.action).toBe("patch-bytes");
		expect(intent.value).toBe("744b");
		expect(intent.target).toBe("/address/0x104870");
		await service.shutdown();
	});

	test("un échec du script donne 409 edit-not-applied et ne touche pas au store", async () => {
		const { service } = ghidraHarness("edit-not-applied: cannot set bytes");
		const opened = await service.open("p1");
		expect(opened.status).toBe(200);

		const response = await post(service, { kind: "bytes", address: "0x404870", bytes: "744b" });
		expect(response.status).toBe(409);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("edit-not-applied");
		// Le store n'a pas bougé : aucune liste de patchs n'a été écrite.
		const list = (await (await service.patches()).json()) as { patches: unknown[] };
		expect(list.patches).toHaveLength(0);
		await service.shutdown();
	});
});
