/**
 * G4 — listing linéaire, assembleur, octets et patch d'un projet **Ghidra** par la session
 * persistante, sans aucun processus rizin (docs/CONTRACT-disasm.md § « moteur ghidra »).
 *
 * Aucun Ghidra : `UV_GHIDRA_ANALYZE` est un faux `analyzeHeadless` qui parle le protocole de session
 * (`test/fake-ghidra-session.ts`, avec un petit programme en mémoire). Le binaire `rizin` du service
 * est un **piège** : s'il est lancé une seule fois, il écrit `rizin-trap.log`, et chaque test le vérifie.
 * Les preuves avec un vrai Ghidra sont dans `ghidra-listing.it.test.ts`.
 *
 * Adresses : le modèle a `imageBase 0x100000` et `/bin/ls` est PIE (`map.base 0x400000`), donc
 * service = ghidra + 0x300000 : `0x401000` côté service est `0x101000` côté session.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GhidraLinear, formatHexdump } from "../src/engines/ghidra-linear";
import { upperAsmInstruction } from "../src/engines/ghidra-model";
import { UltravioletService } from "../src/service";
import { fakeRizinStarter } from "./helpers";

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
			entry: "00101000",
			name: "FUN_00101000",
			size: 0x10,
			c: "void FUN_00101000(void)\n{\n}",
			signature: "void FUN_00101000(void)",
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

function harness() {
	const dir = mkdtempSync(join(tmpdir(), "uv-g4-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr", "uv.gpr"), "");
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
					analysis: "default",
				},
			],
		}),
	);
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(join(import.meta.dir, "fake-ghidra-session.ts"))} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	// Piège : tout lancement de rizin (`rizin -q0`, `rz-asm`, …) laisse une trace.
	const trap = join(dir, "rizin-trap.sh");
	writeFileSync(trap, `#!/bin/sh\necho "$@" >> ${JSON.stringify(join(dir, "rizin-trap.log"))}\nexit 1\n`);
	chmodSync(trap, 0o755);
	const service = new UltravioletService({
		rizinBin: trap,
		rizinStarter: fakeRizinStarter(),
		projectsDir,
		cacheDir: join(dir, "cache"),
		stateFile: join(dir, "state.json"),
	});
	const log = (name: string) => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8").split("\n").filter(Boolean) : []);
	return { service, dir, calls: () => log("calls.log"), applies: () => log("applies.log"), rizinLaunches: () => log("rizin-trap.log") };
}

const linear = (service: UltravioletService, query: Record<string, string>) => service.disasmLinear(new URLSearchParams(query));
const post = (service: UltravioletService, body: unknown) =>
	service.patchCreate(
		new Request("http://127.0.0.1/api/uv/patches", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

interface Line {
	address: string;
	section: string;
	bytes: string;
	disasm: string;
	function: string | null;
	kind: string;
}

describe("listing linéaire — projet ghidra", () => {
	test("les lignes viennent de la session : adresses du service, minuscules, unités code / undefined / data", async () => {
		const h = harness();
		expect((await h.service.open("p1")).status).toBe(200);
		const response = await linear(h.service, { address: "0x401000", before: "0", after: "8" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { engine: string; lines: Line[] };
		expect(body.engine).toBe("ghidra");
		// `function` suit le modèle : 0x101000 (ghidra) = 0x401000 (service), `FUN_00101000`
		const fn = "/function/0x401000:Code_x86_64";
		expect(body.lines).toEqual([
			{ address: "0x401000", section: ".text", bytes: "55", disasm: "push rbp", function: fn, kind: "code" },
			{ address: "0x401001", section: ".text", bytes: "4889e5", disasm: "mov rbp,rsp", function: fn, kind: "code" },
			{ address: "0x401004", section: ".text", bytes: "31c0", disasm: "xor eax,eax", function: fn, kind: "code" },
			// l'opérande d'un `call` est rebasé dans l'espace du service : 0x00101100 → 0x401100
			{ address: "0x401006", section: ".text", bytes: "e8f5000000", disasm: "call 0x401100", function: fn, kind: "code" },
			{ address: "0x40100b", section: ".text", bytes: "c3", disasm: "ret", function: fn, kind: "code" },
			{ address: "0x40100c", section: ".text", bytes: "ff", disasm: "db 0xff", function: fn, kind: "undefined" },
			// une donnée garde sa casse : seul le code passe en minuscules
			{ address: "0x40100d", section: ".text", bytes: "686900", disasm: 'ds "hi"', function: fn, kind: "data" },
		]);
		expect(h.rizinLaunches()).toEqual([]);
		await h.service.shutdown();
	});

	test("before remonte avant l'adresse ; le listing commence à l'unité qui la contient", async () => {
		const h = harness();
		await h.service.open("p1");
		// 0x401005 est au milieu de `xor eax,eax` : l'unité est rendue entière, dès 0x401004
		const response = await linear(h.service, { address: "0x401005", before: "2", after: "2" });
		const lines = ((await response.json()) as { lines: Line[] }).lines;
		expect(lines.map((line) => line.address)).toEqual(["0x401000", "0x401001", "0x401004", "0x401006"]);
		expect(h.calls().filter((entry) => entry.startsWith("listing"))).toEqual(["listing 0x101005 2 2"]);
		expect(h.rizinLaunches()).toEqual([]);
		await h.service.shutdown();
	});

	test("une adresse hors segment répond 404 address-not-mapped, sans rizin", async () => {
		const h = harness();
		await h.service.open("p1");
		const response = await linear(h.service, { address: "0x700000", before: "0", after: "2" });
		expect(response.status).toBe(404);
		expect(((await response.json()) as { code?: string; error?: { code: string } }).error?.code ?? "").toBe("address-not-mapped");
		expect(h.calls()).toContain("mapped 00400000");
		expect(h.rizinLaunches()).toEqual([]);
		await h.service.shutdown();
	});

	test("hexdump (commande `x`) : octets lus dans la session, mise en page `px`", async () => {
		const linearEngine = new GhidraLinear({
			host: {
				sessionOp: async (_id, _path, op, payload) => {
					expect(op).toBe("read-bytes");
					expect(payload).toEqual({ address: "0x101000", length: 16 });
					return { bytes: "554889e531c0e8f5000000c3ff686900" };
				},
				model: async () => MODEL as never,
			},
		});
		const dir = mkdtempSync(join(tmpdir(), "uv-g4-hex-"));
		cleanup.push(dir);
		writeFileSync(join(dir, "ls"), readFileSync("/bin/ls"));
		const text = await linearEngine.hexdump("p1", join(dir, "ls"), 0x401000, 16);
		expect(text).toBe(
			[
				"- offset -   0 1  2 3  4 5  6 7  8 9  A B  C D  E F  0123456789ABCDEF",
				"0x00401000  5548 89e5 31c0 e8f5 0000 00c3 ff68 6900  UH..1........hi.",
			].join("\n"),
		);
	});
});

describe("commande x — projet ghidra", () => {
	test("`x 0x401000 16` lit les octets dans la session (patchs compris), jamais par rizin", async () => {
		const h = harness();
		await h.service.open("p1");
		const run = async (line: string) =>
			(await h.service.command(
				new Request("http://127.0.0.1/api/uv/command", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ line }) }),
			)) as Response;
		const response = await run("x 0x401000 16");
		expect(response.status).toBe(200);
		const body = (await response.json()) as { command: string; output: string };
		expect(body.command).toBe("hexdump");
		expect(body.output.split("\n")).toEqual([
			"- offset -   0 1  2 3  4 5  6 7  8 9  A B  C D  E F  0123456789ABCDEF",
			"0x00401000  5548 89e5 31c0 e8f5 0000 00c3 ff68 6900  UH..1........hi.",
		]);
		expect(h.calls()).toContain("read-bytes 0x101000 16");
		// un patch s'y voit : l'octet 0x401004 passe de 31 à 90
		expect((await post(h.service, { kind: "bytes", address: "0x401004", bytes: "90" })).status).toBe(200);
		const after = (await (await run("x 0x401000 16")).json()) as { output: string };
		expect(after.output).toContain("5548 89e5 90c0 e8f5");
		expect(h.rizinLaunches()).toEqual([]);
		await h.service.shutdown();
	});
});

describe("upperAsmInstruction — écriture que l'assembleur de Ghidra accepte", () => {
	test("mnémonique et registres en majuscules, tailles en minuscules, symboles et littéraux intacts", () => {
		expect(upperAsmInstruction("xor eax, eax")).toBe("XOR EAX, EAX");
		expect(upperAsmInstruction("mov rax, qword ptr [rbp - 8]")).toBe("MOV RAX, qword ptr [RBP - 8]");
		expect(upperAsmInstruction("rep movsb")).toBe("REP MOVSB");
		expect(upperAsmInstruction("mov eax, 0xab")).toBe("MOV EAX, 0xab");
		expect(upperAsmInstruction("call FUN_00101000")).toBe("CALL FUN_00101000");
		expect(upperAsmInstruction("nop")).toBe("NOP");
	});
});

describe("formatHexdump — même mise en page que `px` de rizin", () => {
	test("ligne pleine, ligne courte à nombre impair d'octets, caractères non imprimables", () => {
		const bytes = Uint8Array.from([0x00, 0x41, 0x7f, 0x20, 0x7e, 0x80, 0xff, 0x10, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x61, 0x62, 0x63]);
		expect(formatHexdump(0x401003, bytes)).toBe(
			[
				"- offset -   0 1  2 3  4 5  6 7  8 9  A B  C D  E F  0123456789ABCDEF",
				"0x00401003  0041 7f20 7e80 ff10 3031 3233 3435 3637  .A. ~...01234567",
				"0x00401013  6162 63                                  abc",
			].join("\n"),
		);
	});
});

describe("patch d'un projet ghidra — assembleur, relecture, annulation", () => {
	test("`xor eax, eax` s'assemble par la session en 31c0, s'écrit, se relit et s'annule", async () => {
		const h = harness();
		await h.service.open("p1");
		// 0x401004 est `xor eax,eax` : on le remplace par deux `nop`, puis on rétablit par asm
		const nop = await post(h.service, { kind: "nop", address: "0x401004", length: 2 });
		expect(nop.status).toBe(200);
		let lines = ((await (await linear(h.service, { address: "0x401004", before: "0", after: "2" })).json()) as { lines: Line[] }).lines;
		expect(lines.slice(0, 2).map((line) => [line.address, line.bytes, line.disasm])).toEqual([
			["0x401004", "90", "nop"],
			["0x401005", "90", "nop"],
		]);

		const asm = await post(h.service, { kind: "asm", address: "0x401004", asm: "xor eax, eax" });
		expect(asm.status).toBe(200);
		const patched = (await asm.json()) as { patch: { patched: string; id: string } };
		expect(patched.patch.patched).toBe("31c0");
		expect(h.calls()).toContain("assemble 0x101004 XOR EAX, EAX");
		lines = ((await (await linear(h.service, { address: "0x401004", before: "0", after: "1" })).json()) as { lines: Line[] }).lines;
		expect(lines[0]).toMatchObject({ address: "0x401004", bytes: "31c0", disasm: "xor eax,eax", kind: "code" });

		// l'édition de patch-bytes est celle des éditions de la session : une seule écriture, pas deux
		const writes = h.calls().filter((entry) => entry.startsWith("write-bytes"));
		expect(writes.every((entry) => entry.endsWith("changed=false"))).toBe(true);
		expect(h.applies().filter((entry) => JSON.parse(entry).action === "patch-bytes")).toHaveLength(2);

		// annulation : les octets d'origine reviennent
		const undone = await h.service.patchDelete(patched.patch.id);
		expect(undone.status).toBe(200);
		expect(h.applies().filter((entry) => JSON.parse(entry).action === "patch-bytes")).toHaveLength(3);
		expect(h.rizinLaunches()).toEqual([]);
		await h.service.shutdown();
	});

	test("une instruction que l'assembleur refuse répond 400 sans rien écrire", async () => {
		const h = harness();
		await h.service.open("p1");
		const response = await post(h.service, { kind: "asm", address: "0x401004", asm: "frobnicate eax" });
		expect(response.status).toBe(400);
		expect(h.applies().filter((entry) => JSON.parse(entry).action === "patch-bytes")).toHaveLength(0);
		expect(h.calls().filter((entry) => entry.startsWith("write-bytes"))).toEqual([]);
		expect(h.rizinLaunches()).toEqual([]);
		await h.service.shutdown();
	});
});

describe("choix du listing par moteur", () => {
	test("un projet rizin garde RizinLinear : le piège est lancé, la session ghidra jamais", async () => {
		const dir = mkdtempSync(join(tmpdir(), "uv-g4-rz-"));
		cleanup.push(dir);
		const projectsDir = join(dir, "projects");
		mkdirSync(join(projectsDir, "p2"), { recursive: true });
		writeFileSync(join(projectsDir, "p2", "ls"), readFileSync("/bin/ls"));
		writeFileSync(
			join(dir, "state.json"),
			JSON.stringify({
				version: 1,
				projects: [{ id: "p2", name: "ls", size: 151336, sha256: "0".repeat(64), status: "ready", createdAt: new Date().toISOString(), timeoutMs: 1800000, engine: "rizin" }],
			}),
		);
		const trap = join(dir, "rizin-trap.sh");
		writeFileSync(trap, `#!/bin/sh\necho "$@" >> ${JSON.stringify(join(dir, "rizin-trap.log"))}\nexit 1\n`);
		chmodSync(trap, 0o755);
		const service = new UltravioletService({
			rizinBin: trap,
			rizinStarter: fakeRizinStarter(),
			projectsDir,
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
		});
		await service.open("p2");
		await linear(service, { address: "0x401000", before: "0", after: "2" });
		expect(existsSync(join(dir, "rizin-trap.log"))).toBe(true);
		expect(existsSync(join(dir, "calls.log"))).toBe(false);
		await service.shutdown();
	});
});
