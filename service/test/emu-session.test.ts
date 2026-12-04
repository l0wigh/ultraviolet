/**
 * Sessions d'émulation côté service (E2.3).
 *
 * Le démon est **faux** (Bun, scénario fixe) : ces tests vérifient ce que le
 * service envoie et comment il gère les sessions — surcouche de patchs, base,
 * remplacement, limite de 2 sessions, démon mort — sans Python.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAddressMap } from "../src/engines/address-map";
import { EmuError, EmuManager } from "../src/emu/session";
import { applyOverlay, type Patch } from "../src/patches";

const FAKE = join(import.meta.dir, "fake-emu-daemon.ts");
const BUN = process.execPath;

/** ELF minimal de test : un en-tête + des octets à patcher. */
const BINARY = (() => {
	// ELF64 x86-64, ET_EXEC, un seul PT_LOAD à 0x400000 → base 0x400000.
	const bytes = new Uint8Array(0x200);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0); // \x7fELF64 little-endian
	bytes[16] = 2; // ET_EXEC
	bytes[18] = 0x3e; // x86-64
	// e_phoff = 0x40, e_phentsize = 56, e_phnum = 1
	bytes.set([0x40, 0, 0, 0, 0, 0, 0, 0], 0x20);
	bytes.set([56, 0], 0x36);
	bytes.set([1, 0], 0x38);
	// PT_LOAD : p_type=1, p_offset=0, p_vaddr=0x400000, p_filesz=0x200, p_memsz=0x200
	const ph = 0x40;
	bytes.set([1, 0, 0, 0], ph);
	bytes.set([0, 0, 0, 0, 0, 0, 0, 0], ph + 8);
	bytes.set([0, 0, 0x40, 0, 0, 0, 0, 0], ph + 16);
	bytes.set([0x00, 0x02, 0, 0, 0, 0, 0, 0], ph + 32);
	bytes.set([0x00, 0x02, 0, 0, 0, 0, 0, 0], ph + 40);
	bytes.set([0x0f, 0x85, 0x23, 0x01, 0x00, 0x00], 0x100);
	bytes[0x104] = 0x23;
	return bytes;
})();

const PATCH: Patch = {
	id: "p1",
	address: "0x400104",
	offset: 0x104,
	original: "230100",
	patched: "240100",
	kind: "invert",
	source: "test",
	at: new Date(0).toISOString(),
};

interface Harness {
	manager: EmuManager;
	dir: string;
}

const harnesses: Harness[] = [];

function makeManager(env: Record<string, string> = {}): Harness {
	const dir = mkdtempSync(join(tmpdir(), "uv-emu-test-"));
	Object.assign(process.env, env);
	const manager = new EmuManager({
		emuDir: join(dir, "emu"),
		python: BUN,
		daemon: FAKE,
		rootfs: join(dir, "rootfs"),
		commandTimeoutMs: 5_000,
		stateTimeoutMs: 200,
	});
	const harness = { manager, dir };
	harnesses.push(harness);
	return harness;
}

afterEach(async () => {
	while (harnesses.length > 0) {
		const harness = harnesses.pop()!;
		await harness.manager.stopAll();
	}
	delete process.env.FAKE_EMU_DIE_ON;
});

describe("démarrage d'une session", () => {
	test("le binaire envoyé contient les octets patchés", async () => {
		const { manager } = makeManager();
		const session = await manager.start({
			projectId: "p1",
			projectName: "revchall",
			binary: BINARY,
			patches: [PATCH],
			stdin: "AAAA\n",
		});
		const written = new Uint8Array(readFileSync(join(session.dir, "revchall")));
		const expected = applyOverlay(BINARY, 0, [PATCH]);
		expect(Buffer.from(written).toString("hex")).toBe(Buffer.from(expected).toString("hex"));
		// L'octet patché est bien modifié, l'original ne l'était pas.
		expect(written[0x104]).toBe(0x24);
		expect(BINARY[0x104]).toBe(0x23);
	});

	test("la base envoyée est AddressMap.base", async () => {
		const { manager } = makeManager();
		const session = await manager.start({
			projectId: "p1",
			projectName: "revchall",
			binary: BINARY,
			patches: [],
		});
		const map = buildAddressMap(BINARY);
		expect(session.base).toBe(map.base);
		const load = JSON.parse(readFileSync(join(session.dir, "fake-load.json"), "utf8")) as Record<string, unknown>;
		expect(load.base).toBe(`0x${map.base.toString(16)}`);
		// ET_EXEC : `pie` est faux, et le stdin part bien au démon.
		expect(load.pie).toBe(false);
		expect(Buffer.from(String(load.stdin_b64), "base64").toString("utf8")).toBe("");
	});

	test("le stdin est transmis encodé", async () => {
		const { manager } = makeManager();
		const session = await manager.start({
			projectId: "p1",
			projectName: "revchall",
			binary: BINARY,
			patches: [],
			stdin: "AAAA\n",
		});
		const load = JSON.parse(readFileSync(join(session.dir, "fake-load.json"), "utf8")) as Record<string, unknown>;
		expect(Buffer.from(String(load.stdin_b64), "base64").toString("utf8")).toBe("AAAA\n");
	});

	test("l'état initial est celui du démon (paused à l'entrée)", async () => {
		const { manager } = makeManager();
		const session = await manager.start({
			projectId: "p1",
			projectName: "revchall",
			binary: BINARY,
			patches: [],
		});
		expect(session.state.status).toBe("paused");
		expect(session.state.pc).toBe("0x1001780");
	});
});

describe("cycle de vie des sessions", () => {
	test("une deuxième session sur le même projet remplace la première", async () => {
		const { manager } = makeManager();
		const first = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		const firstDir = first.dir;
		const second = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		expect(second.dir).not.toBe(firstDir);
		expect(manager.session("p1")).toBe(second);
		// L'ancien dossier est supprimé, le dossier de la nouvelle vit encore.
		expect(existsSync(firstDir)).toBe(false);
		expect(existsSync(second.dir)).toBe(true);
	});

	test("une troisième session globale renvoie emu_busy", async () => {
		const { manager } = makeManager();
		await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		await manager.start({ projectId: "p2", projectName: "revchall", binary: BINARY, patches: [] });
		let caught: unknown;
		try {
			await manager.start({ projectId: "p3", projectName: "revchall", binary: BINARY, patches: [] });
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(EmuError);
		expect((caught as EmuError).code).toBe("emu_busy");
	});

	test("stop ferme le processus et supprime le dossier", async () => {
		const { manager } = makeManager();
		const session = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		const pid = session.pid;
		const dir = session.dir;
		expect(await manager.stop("p1")).toBe(true);
		expect(existsSync(dir)).toBe(false);
		expect(manager.session("p1")).toBeUndefined();
		// Le processus démon n'existe plus.
		expect(() => process.kill(pid, 0)).toThrow();
	});
});

describe("démon mort", () => {
	test("une commande sur un démon tué donne emu_daemon_died et l'état faulted", async () => {
		const { manager } = makeManager({ FAKE_EMU_DIE_ON: "step" });
		const session = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		let caught: unknown;
		try {
			await session.command({ cmd: "step" });
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(EmuError);
		expect((caught as EmuError).code).toBe("emu_daemon_died");
		expect(session.state.status).toBe("faulted");
		// Le service reste utilisable : une nouvelle session démarre.
		const again = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		expect(again.state.status).toBe("paused");
	});
});

describe("cont asynchrone et long-poll", () => {
	test("cont rend running tout de suite, puis l'arrêt se lit au long-poll", async () => {
		const { manager } = makeManager({ FAKE_EMU_CONT_MS: "60" });
		const session = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		await session.command({ cmd: "bpSet", address: "0x1001846" });
		const before = session.state.seq;
		const started = await session.continueAsync();
		expect(started.status).toBe("running");
		expect(started.seq).toBeGreaterThan(before);
		const stopped = await session.waitForState(started.seq, 2_000);
		expect(stopped.status).toBe("paused");
		expect(stopped.pc).toBe("0x1001846");
		expect(stopped.reason).toBe("breakpoint");
	});

	test("le long-poll rend l'état courant au bout du délai", async () => {
		const { manager } = makeManager();
		const session = await manager.start({ projectId: "p1", projectName: "revchall", binary: BINARY, patches: [] });
		const seq = session.state.seq;
		const begin = Date.now();
		const state = await session.waitForState(seq, 100);
		const elapsed = Date.now() - begin;
		expect(state.seq).toBe(seq);
		expect(elapsed).toBeGreaterThanOrEqual(90);
		expect(elapsed).toBeLessThan(1_000);
	});
});
