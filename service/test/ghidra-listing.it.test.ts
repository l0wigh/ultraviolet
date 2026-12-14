/**
 * G4 — listing linéaire, assembleur, hexdump et patch d'un projet Ghidra, **vrai Ghidra**, zéro rizin.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-listing.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume ; le projet est
 * importé ici (`ls-x64` du corpus), les patchs ne touchent aucun projet existant.
 * Un échantillonneur `ps` tourne pendant tout le test : le moindre `rizin` / `rz-*` le fait échouer.
 * (La comparaison de format avec rizin, qui lance rizin, est dans `rizin-vs-ghidra-listing.it.test.ts`.)
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus", "ls-x64");

interface Line {
	address: string;
	section: string;
	bytes: string;
	disasm: string;
	function: string | null;
	kind: string;
}

/** Processus `rizin` / `rz-*` vivants (hors `ps` et `grep`). */
function rizinProcesses(): string[] {
	return Bun.spawnSync(["ps", "-eo", "pid=,comm=,args="])
		.stdout.toString()
		.split("\n")
		.filter((line) => /^\s*\d+\s+(rizin|rz-\S+)\s/.test(line));
}

describe.skipIf(!IT)("listing / assembleur / patch Ghidra sans rizin (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-g4-it-"));
	const projectsDir = join(dir, "projects");
	let service: UltravioletService | null = null;
	const seen: string[] = [];
	const sampler = setInterval(() => seen.push(...rizinProcesses()), 150);

	process.env.UV_GHIDRA_SESSION = "1";

	afterAll(async () => {
		clearInterval(sampler);
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
	});

	test(
		"listing, mapped, hexdump, assemble `xor eax, eax` → 31c0, patch, relecture, annulation — 0 processus rizin",
		async () => {
			mkdirSync(projectsDir, { recursive: true });
			expect(rizinProcesses()).toEqual([]); // départ propre
			service = new UltravioletService({
				projectsDir,
				cacheDir: join(dir, "cache"),
				stateFile: join(dir, "state.json"),
				analysisTimeoutMs: 20 * 60_000,
			});
			const app = createApp(service, join(dir, "web"));
			const call = (path: string, init?: RequestInit) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
			const json = async <T>(path: string, init?: RequestInit): Promise<{ status: number; body: T }> => {
				const response = await call(path, init);
				return { status: response.status, body: (await response.json()) as T };
			};
			const post = (path: string, body: unknown) =>
				json<Record<string, any>>(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
			const listing = async (address: string, before: number, after: number) => {
				const started = performance.now();
				const result = await json<{ engine: string; lines: Line[]; error?: { code: string } }>(
					`/api/uv/disasm/linear?address=${address}&before=${before}&after=${after}`,
				);
				return { ...result, ms: performance.now() - started };
			};

			// ---- import + ouverture
			const form = new FormData();
			form.set("file", new File([readFileSync(CORPUS)], "ls-x64"));
			form.set("engine", "ghidra");
			const created = await call("/api/uv/projects", { method: "POST", body: form });
			expect(created.status).toBe(201);
			const { id } = (await created.json()) as { id: string };
			const importStart = Date.now();
			for (;;) {
				const project = (await (await call(`/api/uv/projects/${id}`)).json()) as { status: string; error?: string };
				if (project.status === "ready") break;
				if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
				if (Date.now() - importStart > 10 * 60_000) throw new Error("import trop long");
				await Bun.sleep(500);
			}
			expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);

			const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string; name: string; size: number }> }).functions;
			const target = functions.find((entry) => /^FUN_[0-9a-f]+$/.test(entry.name) && entry.size >= 32)!;
			const entry = /\/function\/(0x[0-9a-f]+)/.exec(target.id)![1]!;
			console.error(`[it] fonction de test ${target.name} ${entry} (${target.size} octets)`);

			// ---- listing : 1er appel (démarre la session) puis appels suivants
			const first = await listing(entry, 2, 12);
			expect(first.status).toBe(200);
			expect(first.body.engine).toBe("ghidra");
			const timings = [first.ms];
			for (let index = 0; index < 5; index++) timings.push((await listing(entry, 2, 12)).ms);
			console.error(`[it] listing (ms) : 1er ${Math.round(timings[0]!)} ; suivants ${timings.slice(1).map((t) => Math.round(t)).join(", ")}`);
			const lines = first.body.lines;
			expect(lines.length).toBeGreaterThanOrEqual(12);
			const at = lines.find((line) => line.address === entry)!;
			expect(at).toBeDefined();
			expect(at.kind).toBe("code");
			expect(at.function).toContain(entry);
			// même format que rizin : octets en hexadécimal minuscule, mnémonique en minuscules, section nommée
			for (const line of lines.filter((l) => l.kind === "code")) {
				expect(line.bytes).toMatch(/^([0-9a-f]{2})+$/);
				expect(line.disasm.split(" ")[0]).toBe(line.disasm.split(" ")[0]!.toLowerCase()); // les étiquettes (LAB_…) gardent leur casse, comme la vue ASM
				expect(line.section).not.toBe("");
			}
			expect(lines.map((line) => Number.parseInt(line.address, 16))).toEqual(
				[...lines.map((line) => Number.parseInt(line.address, 16))].sort((a, b) => a - b),
			);

			// ---- zones non chargées : 404 address-not-mapped (jamais une ligne inventée)
			const unmapped = await listing("0x7ffff0000000", 0, 4);
			expect(unmapped.status).toBe(404);
			expect(unmapped.body.error?.code).toBe("address-not-mapped");

			// ---- hexdump (commande `x`) lu dans la session
			const runCommand = (line: string) => post("/api/uv/command", { line });
			const dump = await runCommand(`x ${entry} 32`);
			expect(dump.status).toBe(200);
			const dumpRows = (dump.body.output as string).split("\n");
			expect(dumpRows[0]).toBe("- offset -   0 1  2 3  4 5  6 7  8 9  A B  C D  E F  0123456789ABCDEF");
			expect(dumpRows).toHaveLength(3);
			const dumpedHex = dumpRows
				.slice(1)
				.map((row) => row.slice(12, 12 + 39).replace(/ /g, ""))
				.join("");
			const listedHex = lines
				.filter((line) => Number.parseInt(line.address, 16) >= Number.parseInt(entry, 16))
				.map((line) => line.bytes)
				.join("");
			expect(listedHex.startsWith(dumpedHex.slice(0, 16))).toBe(true); // mêmes octets que le listing

			// ---- patch : on cible la 1re instruction du listing ≥ 2 octets (xor/mov/sub…), jamais un projet du volume
			const victim = lines.find((line) => line.kind === "code" && line.bytes.length >= 4 && line.address !== undefined)!;
			const victimLength = victim.bytes.length / 2;
			console.error(`[it] cible du patch ${victim.address} ${victim.bytes} « ${victim.disasm} »`);

			const nop = await post("/api/uv/patches", { kind: "nop", address: victim.address, length: victimLength });
			expect(nop.status).toBe(200);
			let reread = (await listing(victim.address, 0, victimLength + 1)).body.lines;
			expect(reread.slice(0, victimLength).map((line) => [line.bytes, line.disasm])).toEqual(Array(victimLength).fill(["90", "nop"]));

			// critère d'arrêt de la tâche : l'assembleur Ghidra sait produire 31c0
			const asm = await post("/api/uv/patches", { kind: "asm", address: victim.address, asm: "xor eax, eax" });
			if (asm.status !== 200) console.error(`[it] asm refusé : ${JSON.stringify(asm.body)}`);
			expect(asm.status).toBe(200);
			// le service complète par des `nop` jusqu'à la fin de l'instruction remplacée (7 octets ici), comme avec rizin
			expect((asm.body.patch as { patched: string }).patched).toBe(`31c0${"90".repeat(victimLength - 2)}`);
			reread = (await listing(victim.address, 0, 2)).body.lines;
			expect(reread[0]).toMatchObject({ address: victim.address, bytes: "31c0", disasm: "xor eax,eax", kind: "code" });
			const dumpAfter = await runCommand(`x ${victim.address} 2`);
			expect((dumpAfter.body.output as string).split("\n")[1]).toContain("31c0");

			// instruction refusée : 400, rien d'écrit
			const refused = await post("/api/uv/patches", { kind: "asm", address: victim.address, asm: "frobnicate eax" });
			expect(refused.status).toBe(400);

			// annulation : les octets d'origine reviennent
			const patches = (await json<{ patches: Array<{ id: string }> }>("/api/uv/patches")).body.patches;
			expect(patches.length).toBe(1); // le 2e patch au même endroit fusionne avec le 1er : l'original reste celui du binaire
			for (const patch of [...patches].reverse()) {
				expect((await call(`/api/uv/patches/${patch.id}`, { method: "DELETE" })).status).toBe(200);
			}
			reread = (await listing(victim.address, 0, 1)).body.lines;
			expect(reread[0]).toMatchObject({ address: victim.address, bytes: victim.bytes, disasm: victim.disasm });

			// ---- la preuve : pas un seul processus rizin pendant tout le test
			clearInterval(sampler);
			expect(rizinProcesses()).toEqual([]);
			expect(seen).toEqual([]);
		},
		15 * 60_000,
	);
});
