import { fakeRizinWiring } from "./helpers";
/**
 * Opérations structurelles — contrat `docs/CONTRACT-structure.md`.
 *
 * Aucun Ghidra n'est lancé : `UV_GHIDRA_ANALYZE` pointe sur un faux binaire qui
 * recopie l'intent reçu et imite les lignes du script. C'est le seul moyen de
 * tester **l'intent exact** écrit par le service et le **parsing du log**
 * (`STRUCTURE OK before=… after=…`) de façon déterministe.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { UltravioletService } from "../src/service";
import { GhidraEngine } from "../src/engines/ghidra-engine";
import { invertEdit, isStructureAction, replayEdit } from "../src/engines/ghidra-edits";
import { parseAddressTarget } from "../src/engines/engine";
import type { Edit } from "../src/edits";

const cleanup: string[] = [];
afterEach(() => {
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Faux `analyzeHeadless` : recopie l'intent, imite le log du script. */
function fakeAnalyze(dir: string, structureLine = "ApplyEdit: STRUCTURE OK before=undefined after=function:main"): string {
	const path = join(dir, "fake-analyze.sh");
	writeFileSync(
		path,
		[
			"#!/bin/sh",
			`echo "$@" >> ${JSON.stringify(join(dir, "calls.log"))}`,
			'last=""; prev=""',
			'for arg in "$@"; do if [ "$p" = ExportModel.java ]; then model="$arg"; fi; p="$arg"; prev="$last"; last="$arg"; done',
			// Deux blocs indépendants : la commande d'édition contient **aussi**
			// `ExportModel.java` (réouverture), un `case` unique ne verrait que le
			// premier motif.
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
	modelVersion: 11,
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

/** Service avec un projet ghidra **prêt** (modèle déjà exporté). */
function ghidraHarness(): { service: UltravioletService; dir: string; analyze: string } {
	const dir = mkdtempSync(join(tmpdir(), "uv-structure-"));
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
	const analyze = fakeAnalyze(dir);
	process.env.UV_GHIDRA_ANALYZE = analyze;
	const service = new UltravioletService({
		...fakeRizinWiring(),
		projectsDir,
		cacheDir: join(dir, "cache"),
		stateFile: join(dir, "state.json"),
	});
	return { service, dir, analyze };
}

const editRequest = (body: unknown): Request =>
	new Request("http://127.0.0.1:7777/api/uv/edits", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify(body),
	});

describe("cibles et actions structurelles (pur)", () => {
	test("parseAddressTarget n'accepte que /address/0x…", () => {
		expect(parseAddressTarget("/address/0x10017c0")).toBe(0x10017c0);
		expect(parseAddressTarget("/address/0x10017c0:Code_x86_64")).toBeNull();
		expect(parseAddressTarget("/function/0x10017c0")).toBeNull();
	});

	test("les six actions du contrat sont reconnues", () => {
		for (const action of ["create-function", "delete-function", "disassemble", "undefine", "define-data", "define-string"]) {
			expect(isStructureAction(action)).toBe(true);
		}
		expect(isStructureAction("rename")).toBe(false);
	});

	test("undo/redo d'une opération structurelle passent par `restore`", () => {
		const entry: Edit = {
			id: "create-function:/address/0x10017c0:x",
			action: "create-function",
			target: "/address/0x10017c0",
			label: "/address/0x10017c0",
			before: "undefined",
			after: "function:main",
			at: "2026-01-01T00:00:00.000Z",
		};
		expect(invertEdit(entry)).toEqual({ action: "restore", target: "/address/0x10017c0", value: "undefined" });
		expect(replayEdit(entry)).toEqual({ action: "restore", target: "/address/0x10017c0", value: "function:main" });
	});
});

describe("intent écrit pour ApplyEdit et log du script", () => {
	test("create-function écrit /address/<adresse Ghidra> et lit STRUCTURE OK", async () => {
		const dir = mkdtempSync(join(tmpdir(), "uv-structure-engine-"));
		cleanup.push(dir);
		const analyze = fakeAnalyze(dir);
		const engine = new GhidraEngine({ analyze, scripts: join(dir, "scripts") });
		mkdirSync(join(dir, "scripts"));
		const binary = join(dir, "ls");
		writeFileSync(binary, readFileSync("/bin/ls"));
		const result = await engine.applyEdit("p1", binary, {
			action: "create-function",
			target: "/address/0x106e80",
			value: "main",
		});
		expect(result.ok).toBe(true);
		expect(result.before).toBe("undefined");
		expect(result.after).toBe("function:main");
		const intent = JSON.parse(readFileSync(join(dir, "intent.json"), "utf8")) as Record<string, string>;
		expect(intent).toEqual({ action: "create-function", target: "/address/0x106e80", value: "main" });
	});
});

describe("route /edits — opérations structurelles", () => {
	test("create-function sur /address/0x406e80 répond 200 avec les états du moteur", async () => {
		const harness = ghidraHarness();
		await harness.service.open("p1");
		const response = await harness.service.applyEdit(
			editRequest({ action: "create-function", target: "/address/0x406e80", value: "main" }),
		);
		expect(response.status).toBe(200);
		const body = (await response.json()) as { before: string; after: string; action: string };
		expect(body.action).toBe("create-function");
		expect(body.before).toBe("undefined");
		expect(body.after).toBe("function:main");
		// Adresse **convertie** dans l'espace Ghidra (delta +0x300000 sur /bin/ls).
		const intent = JSON.parse(readFileSync(join(harness.dir, "intent.json"), "utf8")) as Record<string, string>;
		expect(intent.target).toBe("/address/0x106e80");
	});

	test("l'historique porte une entrée et l'undo rejoue `restore undefined`", async () => {
		const harness = ghidraHarness();
		await harness.service.open("p1");
		await harness.service.applyEdit(
			editRequest({ action: "create-function", target: "/address/0x406e80", value: "main" }),
		);
		const history = JSON.parse(readFileSync(join(harness.dir, "projects", "p1", "edits.json"), "utf8")) as {
			undo: Array<{ action: string; before: string; after: string }>;
		};
		expect(history.undo.length).toBe(1);
		expect(history.undo[0]).toMatchObject({ action: "create-function", before: "undefined", after: "function:main" });

		rmSync(join(harness.dir, "intent.json"), { force: true });
		const undo = await harness.service.undoEdit();
		expect(undo.status).toBe(200);
		const intent = JSON.parse(readFileSync(join(harness.dir, "intent.json"), "utf8")) as Record<string, string>;
		expect(intent.action).toBe("restore");
		expect(intent.value).toBe("undefined");
	});

	test("define-data avec un type invalide répond 400 sans lancer analyzeHeadless", async () => {
		const harness = ghidraHarness();
		await harness.service.open("p1");
		const response = await harness.service.applyEdit(
			editRequest({ action: "define-data", target: "/address/0x406e80", value: "not a type!!" }),
		);
		expect(response.status).toBe(400);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("invalid-type");
		expect(existsSync(join(harness.dir, "calls.log"))).toBe(false);
	});

	// Le refus `422 unsupported-for-engine` (rizin) est vérifié en
	// **preuve réelle** : ouvrir un projet rizin dans ce harness demanderait un
	// processus rizin persistant, hors du périmètre de ces tests unitaires.
});
