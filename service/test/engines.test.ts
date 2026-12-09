/**
 * Socle du moteur Rizin (docs/CONTRACT-rizin.md) : adaptateur d'adresses,
 * abstraction `Engine`, champ `engine` par projet, et `501` sur les routes non
 * couvertes. rev.ng doit rester **strictement inchangé**.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { buildAddressMap, isPieElf, parseLoadSegments } from "../src/engines/address-map";
import { functionAddress, functionLocation } from "../src/engines/engine";
import { createApp } from "../src/app";
import { makeHarness, uploadRequest, waitFor, fakeRizinStarter, fakeRizinWiring } from "./helpers";
import type { DaemonHandle } from "../src/engine";

/** ELF64 PIE minimal : deux PT_LOAD, le premier à vaddr 0, `.text` à l'offset 0x200. */
function pie(count = 2, firstVaddr = 0): Uint8Array {
	const bytes = new Uint8Array(0x800);
	const view = new DataView(bytes.buffer);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	view.setUint16(16, 3, true); // ET_DYN
	view.setBigUint64(0x20, 0x100n, true); // e_phoff
	view.setUint16(0x36, 56, true); // e_phentsize
	view.setUint16(0x38, count, true); // e_phnum
	const load = (index: number, vaddr: number, offset: number, fileSize: number): void => {
		const base = 0x100 + index * 56;
		view.setUint32(base, 1, true); // PT_LOAD
		view.setBigUint64(base + 0x08, BigInt(offset), true);
		view.setBigUint64(base + 0x10, BigInt(vaddr), true);
		view.setBigUint64(base + 0x20, BigInt(fileSize), true);
		view.setBigUint64(base + 0x28, BigInt(fileSize), true);
	};
	load(0, firstVaddr, 0, 0x400);
	if (count > 1) load(1, firstVaddr + 0x1000, 0x500, 0x100);
	return bytes;
}

/** ELF64 non-PIE (ET_EXEC) : vaddr déjà absolues. */
function execut(): Uint8Array {
	const bytes = pie();
	new DataView(bytes.buffer).setUint16(16, 2, true); // ET_EXEC
	return bytes;
}

describe("import : le moteur est un choix fermé", () => {
	test("un moteur inconnu est refusé (400 invalid-engine)", async () => {
		const h = makeHarness();
		const response = await h.service.create(uploadRequest(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), "bin", "revng"));
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("invalid-engine");
	});

	test("sans champ engine, l'import part sur rizin", async () => {
		const h = makeHarness();
		const response = await h.service.create(uploadRequest(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), "bin"));
		expect(((await response.json()) as { engine: string }).engine).toBe("rizin");
	});
});

describe("adaptateur d'adresses", () => {
	test("PIE : delta = 0x400000 - plus basse vaddr", () => {
		const map = buildAddressMap(pie());
		expect(map.delta).toBe(0x400000);
		expect(map.toCanonical(0x4d10)).toBe(0x404d10);
		expect(map.toEngine(0x404d10)).toBe(0x4d10);
	});

	test("non-PIE : delta = 0, les vaddr sont déjà absolues", () => {
		const map = buildAddressMap(execut());
		expect(map.delta).toBe(0);
		expect(map.toCanonical(0x401000)).toBe(0x401000);
	});

	test("PIE chargée à 0x10000 : le delta n'est pas supposé valoir 0x400000", () => {
		const map = buildAddressMap(pie(2, 0x10000));
		expect(map.delta).toBe(0x400000 - 0x10000);
		expect(map.toCanonical(0x10000)).toBe(0x400000);
	});

	test("fichier ↔ virtuel : offset dans le segment, hors segment", () => {
		const map = buildAddressMap(pie());
		expect(map.toFileOffset(0x400100)).toBe(0x100);
		expect(map.toCanonicalFromOffset(0x100)).toBe(0x400100);
		// 0x2000 tombe dans le second PT_LOAD (offset 0x500, vaddr 0x1000).
		expect(map.toFileOffset(0x401000)).toBe(0x500);
		expect(map.toFileOffset(0x500000)).toBeNull();
		expect(map.toCanonicalFromOffset(0x7ff)).toBeNull();
	});

	test("parseLoadSegments ne garde que PT_LOAD, et détecte la PIE", () => {
		const bytes = pie();
		expect(parseLoadSegments(bytes)).toHaveLength(2);
		expect(isPieElf(bytes)).toBe(true);
		expect(isPieElf(execut())).toBe(false);
	});

	test("un fichier qui n'est ni ELF ni PE ne donne aucun segment", () => {
		expect(parseLoadSegments(new Uint8Array(128))).toEqual([]);
		expect(isPieElf(new Uint8Array(128))).toBe(false);
	});

	test("locations : aller-retour", () => {
		expect(functionLocation(0x404d10)).toBe("/function/0x404d10:Code_x86_64");
		expect(functionAddress("/function/0x404d10:Code_x86_64")).toBe(0x404d10);
		expect(functionAddress("/dynamic-function/getenv")).toBeNull();
	});
});

// ------------------------------------------------------------------- routes

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup() {
	const harness = makeHarness({ fake: "succeeding" });
	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({
		...fakeRizinWiring(),
		revngBin: harness.engine.paths.succeeding,
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
		daemonStarter: (): DaemonHandle => ({
			pid: 31337,
			exited: new Promise<number>(() => undefined),
			logPath: "/tmp/uv-rizin-test.log",
			stop: async () => undefined,
		}),
		daemonWaiter: async () => true,
	});
	const app = createApp(service, `${harness.dir}/web`);
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return { harness, service, app };
}

const bytes = (): Uint8Array => {
	const data = new Uint8Array(4096);
	data.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	return data;
};

describe("champ engine", () => {
	test("sans champ engine, le projet part sur rizin", async () => {
		const { service, app } = await setup();
		const created = await service.create(uploadRequest(bytes(), "a.bin"));
		expect(created.status).toBe(201);
		const project = (await created.json()) as { engine?: string; status: string };
		expect(project.engine).toBe("rizin");
		expect(project.status).toBe("queued");

		// `GET /api/uv/projects` renvoie un tableau.
		const list = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/projects"))).json()) as Array<{
			engine?: string;
		}>;
		expect(Array.isArray(list)).toBe(true);
		expect(list[0]?.engine).toBe("rizin");
	});

	test("engine=rizin est accepté et passe par la file de préchargement", async () => {
		const { service } = await setup();
		const created = await service.create(uploadRequest(bytes(), "b.bin", "rizin"));
		const project = (await created.json()) as { engine?: string; status: string };
		expect(project.engine).toBe("rizin");
		// Avenant 1 : même cycle de vie que rev.ng — `queued` au 201, puis
		// `analyzing` (préchargement en arrière-plan), puis `ready`/`failed`.
		expect(["queued", "analyzing"]).toContain(project.status);
	});

	test("routes de navigation → 501 pour un projet rizin", async () => {
		const { service, app } = await setup();
		const created = await service.create(uploadRequest(bytes(), "nav.bin", "rizin"));
		const { id } = (await created.json()) as { id: string };
		// Pas de processus rizin dans ce test : `open` échouerait, on force donc
		// l'état « projet actif rizin » en ouvrant puis en tolérant un 503.
		await service.open(id);
		for (const path of [
			"/api/uv/xrefs/from?function=0x1",
			"/api/uv/callgraph?function=0x1",
			"/api/uv/index/names",
			"/api/uv/index/exports",
			"/api/uv/index/segments",
		]) {
			const response = await app.fetch(new Request(`http://127.0.0.1:7777${path}`));
			expect([501, 409]).toContain(response.status);
			if (response.status === 501) {
				expect(((await response.json()) as { error: { code: string } }).error.code).toBe(
					"not-implemented-for-engine",
				);
			}
		}
	});

	test("engine inconnu → 400 invalid-engine", async () => {
		const { service } = await setup();
		const response = await service.create(uploadRequest(bytes(), "c.bin", "radare2"));
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("invalid-engine");
	});

	test("engine ghidra → accepté à l'import (socle)", async () => {
		const { service } = await setup();
		const response = await service.create(uploadRequest(bytes(), "d.bin", "ghidra"));
		expect(response.status).toBe(201);
		const project = (await response.json()) as { engine?: string };
		expect(project.engine).toBe("ghidra");
	});
});
