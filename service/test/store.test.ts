/**
 * Persistance de l'état sous /data.
 *
 * Le contrat exige deux choses : les projets survivent au redémarrage du
 * conteneur, et une analyse interrompue par ce redémarrage devient `failed`
 * (« Interrupted by restart ») — sinon elle resterait `analyzing` pour toujours.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProjectStore } from "../src/store";
import { makeHarness, projectJson, uploadRequest, waitFor, type Harness } from "./helpers";
import { UltravioletService } from "../src/service";

const dirs: string[] = [];
afterEach(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const harnesses: Harness[] = [];
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

describe("ProjectStore", () => {
	test("relit l'état écrit par une instance précédente", () => {
		const harness = makeHarness();
		dirs.push(harness.dir);
		const store = new ProjectStore(harness.stateFile);
		store.load();
		store.put({
			id: "abc123",
			name: "ls",
			size: 3,
			sha256: "deadbeef",
			status: "ready",
			createdAt: "2026-11-25T10:00:00.000Z",
			timeoutMs: 1_800_000,
		});

		const reloaded = new ProjectStore(harness.stateFile);
		const projects = reloaded.load();
		expect(projects).toHaveLength(1);
		expect(projects[0]).toMatchObject({ id: "abc123", status: "ready", name: "ls" });
	});

	test("une analyse interrompue devient failed 'Interrupted by restart'", () => {
		const harness = makeHarness();
		dirs.push(harness.dir);
		const store = new ProjectStore(harness.stateFile);
		store.load();
		for (const status of ["queued", "analyzing"] as const) {
			store.put({
				id: `id-${status}`,
				name: "x",
				size: 1,
				sha256: "00",
				status,
				createdAt: "2026-11-25T10:00:00.000Z",
				startedAt: status === "analyzing" ? "2026-11-25T10:00:01.000Z" : undefined,
				timeoutMs: 1_800_000,
			});
		}

		const reloaded = new ProjectStore(harness.stateFile);
		const projects = reloaded.load();
		for (const project of projects) {
			expect(project.status).toBe("failed");
			expect(project.error).toBe("Interrupted by restart");
			expect(project.finishedAt).toBeString();
		}
	});

	test("fichier corrompu : démarrage à vide plutôt que refus", () => {
		const harness = makeHarness();
		dirs.push(harness.dir);
		const store = new ProjectStore(harness.stateFile);
		store.load();
		store.put({
			id: "a",
			name: "a",
			size: 1,
			sha256: "00",
			status: "ready",
			createdAt: "2026-11-25T10:00:00.000Z",
			timeoutMs: 1_800_000,
		});
		// Simule une écriture tronquée.
		require("node:fs").writeFileSync(harness.stateFile, "{ not json");
		const reloaded = new ProjectStore(harness.stateFile);
		expect(reloaded.load()).toEqual([]);
	});
});

describe("redémarrage du service", () => {
	test("les projets survivent ; l'analyse en cours devient failed", async () => {
		const harness = makeHarness({ fake: "succeeding", analysisTimeoutMs: 5_000 });
		const stateFile = join(harness.dir, "state-restart.json");
		// Faux `analyzeHeadless` : écrit un modèle vide (dernier argument) puis sort.
		const scratch = mkdtempSync(join(tmpdir(), "uv-store-"));
		dirs.push(scratch);
		const fake = join(scratch, "analyze.sh");
		writeFileSync(join(scratch, "model.json"), JSON.stringify({ program: "ok", modelVersion: 12, imageBase: "0x100000", functions: [], imports: [], exports: [], segments: [], strings: [], names: [], literals: [], calls: [], xrefs: [], disasm: [] }));
		writeFileSync(
			fake,
			`#!/bin/sh\nfor a; do case "$p" in ExportModel.java) last=$a;; esac; p=$a; done\nmkdir -p "$(dirname "$last")"\ncat "${join(scratch, "model.json")}" > "$last"\n`,
		);
		chmodSync(fake, 0o755);
		const previous = process.env.UV_GHIDRA_ANALYZE;
		process.env.UV_GHIDRA_ANALYZE = fake;

		// 1. Un projet analysé jusqu'au bout.
		const first = new UltravioletService({
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile,
			analysisTimeoutMs: 5_000,
		});
		const ok = await first.create(uploadRequest(new Uint8Array([2]), "ok"));
		const okId = ((await ok.json()) as { id: string }).id;
		await waitFor(async () => (await projectJson(first, okId)).status === "ready");
		const before = await projectJson(first, okId);
		await first.shutdown();

		// 2. Un projet resté « analyzing » : c'est l'état laissé sur disque quand le
		// conteneur est tué en pleine analyse (le processus, lui, n'existe plus).
		const store = new ProjectStore(stateFile);
		store.load();
		store.put({
			id: "interrupted",
			name: "slow",
			size: 1,
			sha256: "00",
			status: "analyzing",
			createdAt: "2026-11-25T10:00:00.000Z",
			startedAt: "2026-11-25T10:00:01.000Z",
			timeoutMs: 60_000,
			// Projet ghidra : sans `engine`, il passerait pour un projet d'un
			// moteur retiré et l'erreur testée serait celle du refus.
			engine: "ghidra",
		});

		// 3. « Redémarrage » : nouvelle instance sur le même état.
		const restarted = new UltravioletService({
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile,
			analysisTimeoutMs: 5_000,
		});
		const after = await projectJson(restarted, okId);
		expect(after.id).toBe(before.id);
		expect(after.status).toBe("ready");
		expect((await projectJson(restarted, "interrupted")).status).toBe("failed");
		expect((await projectJson(restarted, "interrupted")).error).toBe("Interrupted by restart");
		await restarted.shutdown();
		if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
		else process.env.UV_GHIDRA_ANALYZE = previous;
	});
});
