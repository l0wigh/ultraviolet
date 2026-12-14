/**
 * G5 — multi-architecture, **vrai Ghidra**, zéro rizin : x86 32 bits, x86-64 (ELF et PE), ARM 32 bits
 * (Thumb), AArch64 et firmware brut Cortex-M (loader `raw`).
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-multiarch.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume. Pour chaque binaire :
 * import, `main` (ou le gestionnaire de reset d'un firmware) trouvé, C non vide, renommage qui tient, patch
 * `asm` (assembleur G4), listing avec les registres de l'architecture en minuscules. Un échantillonneur `ps`
 * échoue au moindre processus `rizin` / `rz-*`.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");

interface Line {
	address: string;
	bytes: string;
	disasm: string;
	kind: string;
}

interface Case {
	name: string;
	file: string;
	options: Record<string, string>;
	language: RegExp;
	/** Nom de la fonction cherchée : `main`, ou le gestionnaire de reset d'un firmware. */
	entry: string;
	/** Un registre de l'architecture, en minuscules, qui doit apparaître dans le listing. */
	register: RegExp;
	/** Registres qui ne doivent JAMAIS apparaître en majuscules (casse Ghidra x86 = majuscules dans le modèle). */
	upperRegister: RegExp;
	asm: string;
	/** Octets attendus du patch ; `undefined` : on vérifie seulement la relecture. */
	asmBytes?: string;
}

const CASES: Case[] = [
	{ name: "hello-x86 (x86 32 bits, ELF)", file: "hello-x86", options: {}, language: /^x86:LE:32:/, entry: "main", register: /\b(e[a-d]x|e[sd]i|e[bs]p)\b/, upperRegister: /\b(EAX|EBP|ESP|EBX)\b/, asm: "xor eax, eax", asmBytes: "31c0" },
	{ name: "hello.exe (x86-64, PE)", file: "hello.exe", options: {}, language: /^x86:LE:64:/, entry: "entry", register: /\b(r[a-d]x|r[sd]i|r[bs]p|r\d+d?)\b/, upperRegister: /\b(RAX|RBP|RSP|RBX)\b/, asm: "xor eax, eax", asmBytes: "31c0" },
	{ name: "hello-arm (ARM 32 bits, Thumb)", file: "hello-arm", options: {}, language: /^ARM:LE:32:/, entry: "main", register: /\b(r\d+|sp|lr|pc)\b/, upperRegister: /\b(R\d+|SP|LR)\b/, asm: "nop", asmBytes: "00bf" },
	{ name: "hello-a64 (AArch64)", file: "hello-a64", options: {}, language: /^AARCH64:LE:64:/, entry: "main", register: /\b(x\d+|w\d+|sp)\b/, upperRegister: /\b(X\d+|W\d+|SP)\b/, asm: "nop", asmBytes: "1f2003d5" },
	{
		name: "raw-arm.bin (firmware Cortex-M, loader raw)",
		file: "raw-arm.bin",
		options: { loader: "raw", language: "ARM:LE:32:Cortex", baseAddress: "0x08000000" },
		language: /^ARM:LE:32:Cortex/,
		entry: "Reset_Handler",
		register: /\b(r\d+|sp|lr|pc)\b/,
		upperRegister: /\b(R\d+|SP|LR)\b/,
		asm: "nop",
		asmBytes: "00bf",
	},
];

/** Processus `rizin` / `rz-*` vivants (hors `ps` et `grep`). */
function rizinProcesses(): string[] {
	return Bun.spawnSync(["ps", "-eo", "pid=,comm=,args="])
		.stdout.toString()
		.split("\n")
		.filter((line) => /^\s*\d+\s+(rizin|rz-\S+)\s/.test(line));
}

describe.skipIf(!IT)("multi-architecture Ghidra sans rizin (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-g5-it-"));
	const seen: string[] = [];
	const sampler = setInterval(() => seen.push(...rizinProcesses()), 150);
	process.env.UV_GHIDRA_SESSION = "1";

	afterAll(() => {
		clearInterval(sampler);
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
	});

	for (const item of CASES) {
		test(
			item.name,
			async () => {
				const base = mkdtempSync(join(dir, "case-"));
				mkdirSync(join(base, "projects"), { recursive: true });
				const service = new UltravioletService({
					projectsDir: join(base, "projects"),
					cacheDir: join(base, "cache"),
					stateFile: join(base, "state.json"),
					analysisTimeoutMs: 20 * 60_000,
				});
				try {
					const app = createApp(service, join(base, "web"));
					const call = (path: string, init?: RequestInit) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
					const json = async <T>(path: string, init?: RequestInit): Promise<{ status: number; body: T }> => {
						const response = await call(path, init);
						return { status: response.status, body: (await response.json()) as T };
					};
					const post = (path: string, body: unknown) =>
						json<Record<string, any>>(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

					// ---- import
					const form = new FormData();
					form.set("file", new File([readFileSync(join(CORPUS, item.file))], item.file));
					form.set("engine", "ghidra");
					for (const [key, value] of Object.entries(item.options)) form.set(key, value);
					const created = await call("/api/uv/projects", { method: "POST", body: form });
					expect(created.status).toBe(201);
					const { id } = (await created.json()) as { id: string };
					const started = Date.now();
					let project: Record<string, any> = {};
					for (;;) {
						project = (await (await call(`/api/uv/projects/${id}`)).json()) as Record<string, any>;
						if (project.status === "ready") break;
						if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
						if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
						await Bun.sleep(500);
					}
					// langage détecté : lu dans le modèle exporté (la vue projet ne garde que ce qui a été demandé)
					const modelPath = join(base, "projects", id, "ghidra", "model.json");
					const detected = (JSON.parse(readFileSync(modelPath, "utf8")) as { language: string; addressSpace: string; registers: Array<{ name: string }> });
					expect(detected.language).toMatch(item.language);
					expect(detected.addressSpace).toBe("ram");
					expect(detected.registers.length).toBeGreaterThan(10);
					expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
					const caps = (await (await call("/api/uv/capabilities")).json()) as { actions?: { emulator?: string[] } };
					expect(caps.actions?.emulator).toEqual(item.language.source.includes("x86") ? ["debug"] : []);

					// ---- `main` (ou Reset_Handler) trouvé
					const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string; name: string; size: number }> }).functions;
					const target = functions.find((entry) => entry.name === item.entry);
					if (!target) console.error(`[it] ${item.name} : fonctions = ${functions.slice(0, 15).map((f) => f.name).join(", ")}`);
					expect(target).toBeDefined();
					expect(target!.id).toMatch(/^\/function\/0x[0-9a-f]+:ram$/);
					const address = /\/function\/(0x[0-9a-f]+)/.exec(target!.id)![1]!;
					console.error(`[it] ${item.name} : ${target!.name} ${target!.id} (${target!.size} octets) language=${detected.language}`);

					// ---- C non vide
					const decompiled = await json<{ name: string; code: string }>(`/api/uv/rz/decompile?function=${encodeURIComponent(target!.id)}`);
					expect(decompiled.status).toBe(200);
					expect(decompiled.body.code.trim().length).toBeGreaterThan(20);
					console.error(`[it] C (${decompiled.body.code.split("\n").length} lignes) : ${decompiled.body.code.split("\n").find((l) => l.trim() !== "")}`);

					// ---- listing : registres de l'architecture en minuscules
					const listing = await json<{ engine: string; lines: Line[] }>(`/api/uv/disasm/linear?address=${address}&before=0&after=20`);
					expect(listing.status).toBe(200);
					expect(listing.body.engine).toBe("ghidra");
					const code = listing.body.lines.filter((line) => line.kind === "code");
					expect(code.length).toBeGreaterThanOrEqual(5);
					expect(code.some((line) => item.register.test(line.disasm))).toBe(true);
					for (const line of code) expect(line.disasm).not.toMatch(item.upperRegister);
					expect(code.map((l) => l.disasm.split(" ")[0]).join(" ")).toBe(code.map((l) => l.disasm.split(" ")[0]!.toLowerCase()).join(" "));
					console.error(`[it] listing : ${code.slice(0, 4).map((l) => `${l.address} ${l.bytes} ${l.disasm}`).join(" | ")}`);

					// ---- renommage qui tient
					const renamed = `g5_${item.file.replace(/[^a-z0-9]/gi, "_")}`;
					const rename = await post("/api/uv/edits", { action: "rename", target: target!.id, value: renamed });
					expect(rename.status).toBe(200);
					const after = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string; name: string }> }).functions;
					expect(after.find((entry) => entry.id === target!.id)?.name).toBe(renamed);

					// ---- patch asm (assembleur G4) puis relecture, puis annulation
					const victim = code[0]!;
					const asm = await post("/api/uv/patches", { kind: "asm", address: victim.address, asm: item.asm });
					if (asm.status !== 200) console.error(`[it] asm refusé : ${JSON.stringify(asm.body)}`);
					expect(asm.status).toBe(200);
					const patched = (asm.body.patch as { patched: string }).patched;
					if (item.asmBytes) expect(patched.startsWith(item.asmBytes)).toBe(true);
					const reread = (await json<{ lines: Line[] }>(`/api/uv/disasm/linear?address=${victim.address}&before=0&after=1`)).body.lines;
					expect(reread[0]!.address).toBe(victim.address);
					expect(reread[0]!.bytes.startsWith(patched.slice(0, 4))).toBe(true);
					// relu = ce qu'on a assemblé (même mode d'instruction : pas de nop ARM à une adresse Thumb)
					expect(reread[0]!.disasm.replace(/\s/g, "")).toBe(item.asm.replace(/\s/g, ""));
					console.error(`[it] patch « ${item.asm} » → ${patched} ; relu « ${reread[0]!.disasm} » (avant : ${victim.bytes} « ${victim.disasm} »)`);
					const patches = (await json<{ patches: Array<{ id: string }> }>("/api/uv/patches")).body.patches;
					for (const patch of [...patches].reverse()) expect((await call(`/api/uv/patches/${patch.id}`, { method: "DELETE" })).status).toBe(200);
					const restored = (await json<{ lines: Line[] }>(`/api/uv/disasm/linear?address=${victim.address}&before=0&after=1`)).body.lines;
					expect(restored[0]).toMatchObject({ address: victim.address, bytes: victim.bytes });
				} finally {
					await service.shutdown().catch(() => undefined);
				}
				expect(seen).toEqual([]); // jamais un processus rizin, de l'import à l'annulation
			},
			15 * 60_000,
		);
	}

	test("format inconnu en loader auto : unknown-format ; la même entrée en raw réussit", async () => {
		const base = mkdtempSync(join(dir, "unknown-"));
		mkdirSync(join(base, "projects"), { recursive: true });
		const service = new UltravioletService({
			projectsDir: join(base, "projects"),
			cacheDir: join(base, "cache"),
			stateFile: join(base, "state.json"),
			analysisTimeoutMs: 20 * 60_000,
		});
		try {
			const app = createApp(service, join(base, "web"));
			const call = (path: string, init?: RequestInit) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
			const form = new FormData();
			form.set("file", new File([readFileSync(join(CORPUS, "raw-arm.bin"))], "raw-arm.bin"));
			form.set("engine", "ghidra");
			const created = await call("/api/uv/projects", { method: "POST", body: form });
			expect(created.status).toBe(201);
			const { id } = (await created.json()) as { id: string };
			const started = Date.now();
			for (;;) {
				const project = (await (await call(`/api/uv/projects/${id}`)).json()) as { status: string; code?: string };
				if (project.status === "failed") {
					expect(project.code).toBe("unknown-format");
					break;
				}
				if (project.status === "ready") throw new Error("un binaire brut ne doit pas être reconnu par le loader auto");
				if (Date.now() - started > 5 * 60_000) throw new Error("trop long");
				await Bun.sleep(500);
			}
			expect(seen).toEqual([]);
		} finally {
			await service.shutdown().catch(() => undefined);
		}
	}, 6 * 60_000);
});
