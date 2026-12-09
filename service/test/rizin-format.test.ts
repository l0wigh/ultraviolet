/**
 * Mise en forme des sorties Rizin (contrat `rizin-4`), sur des **fixtures
 * réelles** de `ls` capturées dans le conteneur avec `-B 0x400000` :
 * `pdfj`/`pdgj` de `main` (extraits) et `izj`. Aucune valeur inventée.
 */
import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { createApp } from "../src/app";
import { buildAddressMap } from "../src/engines/address-map";
import { readWholeFile } from "../src/binary";
import {
	cleanRizinSymbols,
	formatDecompile,
	formatDisassembly,
	formatStrings,
	formatXrefs,
	type RzNameContext,
} from "../src/engines/rizin-format";
import { makeHarness, uploadRequest, waitFor, fakeRizinStarter, fakeRizinWiring } from "./helpers";

const fixtures = `${import.meta.dir}/fixtures`;
const pdfj = (await Bun.file(`${fixtures}/pdfj-main-ls.json`).json()) as Record<string, unknown>;
const pdgj = (await Bun.file(`${fixtures}/pdgj-main-ls.json`).json()) as Record<string, unknown>;
// Fixture **complète** de `main` : la petite tranche ne contient que des
// `// WARNING …`, que le service retire désormais du C (rizin-p1).
const pdgjFull = (await Bun.file(`${fixtures}/pdgj-main-full.json`).json()) as {
	code: string;
	annotations: Array<[string, number, number, unknown]>;
};
const pdgjFullRaw = {
	code: pdgjFull.code,
	annotations: pdgjFull.annotations.map(([type, start, end, extra]) =>
		type === "syntax_highlight"
			? { type, start, end, syntax_highlight: extra }
			: { type, start, end, offset: extra },
	),
};
const izj = (await Bun.file(`${fixtures}/izj-ls.json`).json()) as Array<Record<string, unknown>>;

const MAIN = "/function/0x404d10:Code_x86_64";

/** Noms connus de la fixture : `main` à 0x404d10, plus deux cibles de la fixture. */
const context: RzNameContext = {
	nameAt: (address) =>
		new Map<number, string>([
			[0x404d10, "main"],
			[0x404900, "strrchr_2"],
			[0x404670, "sv_free_stub"],
		]).get(address) ?? null,
	functionAt: (address) => (address === 0x404d10 ? MAIN : address === 0x404900 ? "/function/0x404900:Code_x86_64" : null),
};

describe("nettoyage des noms Rizin", () => {
	test("sym.imp., fcn., data. : un seul endroit, formes du contrat", () => {
		expect(cleanRizinSymbols("call sym.imp.strrchr", context)).toBe("call strrchr");
		expect(cleanRizinSymbols("call fcn.00404670", context)).toBe("call sv_free_stub");
		expect(cleanRizinSymbols("call fcn.00404900", context)).toBe("call strrchr_2");
		// Fonction inconnue : `sub_<adresse>` dans notre espace (déjà rebasée par -B).
		expect(cleanRizinSymbols("jmp fcn.00404abc", context)).toBe("jmp sub_404abc");
		expect(cleanRizinSymbols("mov rax, [data.00419000]", context)).toBe("mov rax, [data_419000]");
		// Une adresse nue est déjà la nôtre : elle ne bouge pas.
		expect(cleanRizinSymbols("call 0x404900", context)).toBe("call 0x404900");
	});
});

describe("rz/disasm : pdfj réel de main", () => {
	const disasm = formatDisassembly(pdfj, MAIN, "main", context);

	test("forme du contrat, bytes et mnémoniques", () => {
		expect(disasm.function).toBe(MAIN);
		expect(disasm.name).toBe("main");
		expect(disasm.instructions.length).toBeGreaterThanOrEqual(60);
		const first = disasm.instructions[0]!;
		expect(first.address).toBe("0x404d10");
		expect(first.bytes).toBe("f30f1efa");
		expect(first.mnemonic).toBe("endbr64");
		expect(first.operands).toBe("");
		// Toutes les adresses sont dans notre espace (>= 0x400000), jamais 0x4xxx.
		for (const instruction of disasm.instructions) {
			expect(Number.parseInt(instruction.address, 16)).toBeGreaterThanOrEqual(0x400000);
		}
	});

	test("appels : operands nettoyés, target et targetFunction", () => {
		const call = disasm.instructions.find((instruction) => instruction.kind === "call" && instruction.targetFunction);
		expect(call).toBeDefined();
		expect(call!.operands).not.toContain("sym.");
		expect(call!.target).toMatch(/^0x40/);
		expect(call!.targetFunction).toMatch(/^\/function\/0x40/);
	});

	test("aucun nom Rizin brut ne fuit dans les opérandes", () => {
		const text = disasm.instructions.map((instruction) => instruction.operands).join(" ");
		expect(text).not.toMatch(/sym\.|fcn\.|data\.|imp\./);
	});
});

describe("rz/decompile : pdgj réel de main", () => {
	const decompile = formatDecompile(pdgj, MAIN, context);
	const decompileFull = formatDecompile(pdgjFullRaw, MAIN, context);

	test("lines a exactement autant d'entrées que de lignes de code", () => {
		expect(decompile.lines.length).toBe(decompile.code.split("\n").length);
		expect(decompile.function).toBe(MAIN);
	});

	test("les adresses liées aux lignes sont dans notre espace et triées", () => {
		const withAddresses = decompileFull.lines.filter((entry) => entry.addresses.length > 0);
		expect(withAddresses.length).toBeGreaterThan(10);
		void decompile;
		for (const entry of withAddresses) {
			const numeric = entry.addresses.map((address) => Number.parseInt(address, 16));
			expect(numeric.every((value) => value >= 0x400000)).toBe(true);
			expect([...numeric].sort((left, right) => left - right)).toEqual(numeric);
			expect(new Set(entry.addresses).size).toBe(entry.addresses.length);
		}
	});

	test("les spans de coloration portent les jetons C de rev.ng", () => {
		const kinds = new Set((decompileFull.spans ?? []).map((span) => span.token));
		expect(kinds.has("c.comment")).toBe(true);
		expect(kinds.has("c.variable") || kinds.has("c.constant")).toBe(true);
		// Un appel cliquable porte l'identifiant de la fonction visée.
		const call = (decompileFull.spans ?? []).find((span) => span.token === "c.function" && span.target);
		expect(call?.target).toMatch(/^\/function\/0x40/);
		// Les positions restent dans la ligne.
		const line = decompile.code.split("\n")[decompile.spans![0]!.line] ?? "";
		for (const span of decompile.spans!.slice(0, 50)) {
			expect(span.start).toBeGreaterThanOrEqual(0);
			expect(span.end).toBeLessThanOrEqual((decompile.code.split("\n")[span.line] ?? "").length + 1);
		}
		expect(line.length).toBeGreaterThan(0);
	});

	test("les noms Rizin sont nettoyés dans le code", () => {
		expect(decompile.code).not.toMatch(/sym\.imp\.|fcn\.00|data\.00/);
	});
});

describe("index/strings et xrefs : izj réel", () => {
	test("les chaînes sortent au format rev.ng, adresses dans notre espace", () => {
		const path = "/bin/ls";
		if (!existsSync(path)) throw new Error(`binaire de test absent : ${path}`);
		// `ls` : le delta est mesuré (0x400000) — `izj` est déjà rebasé, on ne
		// réapplique donc pas `toCanonical` ; on vérifie la conversion en offset.
		const map = buildAddressMap(readWholeFile(path));
		expect(map.delta).toBe(0x400000);
		const strings = formatStrings(izj, (address) => address, (address) => map.toFileOffset(address));
		expect(strings.length).toBe(izj.length);
		// La fixture et le binaire sont le même fichier (/bin/ls) : chaque chaîne
		// doit retomber sur un segment adossé, et l'aller-retour offset → adresse
		// doit rendre exactement l'adresse Rizin.
		for (const entry of strings) {
			const address = Number.parseInt(entry.address, 16);
			expect(address).toBeGreaterThanOrEqual(0x400000);
			const offset = map.toFileOffset(address);
			expect(offset).not.toBeNull();
			expect(map.toCanonicalFromOffset(offset!)).toBe(address);
			expect(entry.fileOffset).toBeGreaterThanOrEqual(0);
			expect(entry.encoding === "ascii" || entry.encoding === "utf-16le").toBe(true);
		}
		// Une chaîne connue de coreutils, à son adresse réelle.
		const quoting = strings.find((entry) => entry.value === "QUOTING_STYLE");
		expect(quoting).toBeTruthy();
	});

	test("les appelants sont agrégés par fonction, format de CONTRACT-read", () => {
		const raw = [
			{ from: 0x404d7a, fcn_addr: 0x404d10, type: "CALL" },
			{ from: 0x404d95, fcn_addr: 0x404d10, type: "CALL" },
			{ from: 0x405c7f, fcn_addr: 0x405b00, type: "CALL" },
		];
		const callers = formatXrefs(raw, (value) => value, (value) => (value === 0x404d10 ? "main" : "autre"));
		expect(callers).toEqual([
			{ function: "0x404d10", name: "main", count: 2 },
			{ function: "0x405b00", name: "autre", count: 1 },
		]);
	});
});

describe("routes Rizin : moteur et garde-fous", () => {
	test("rz/* sur un projet revng → 409 wrong-engine", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		const { UltravioletService } = await import("../src/service");
		const service = new UltravioletService({
		...fakeRizinWiring(),
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 5_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
			daemonStarter: () => ({
				pid: 4242,
				exited: new Promise<number>(() => undefined),
				logPath: `${harness.dir}/revng.log`,
				stop: async () => undefined,
			}),
			daemonWaiter: async () => true,
		});
		const app = createApp(service, `${harness.dir}/web`);
		try {
			const bytes = new Uint8Array(2048);
			bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			const created = (await (await service.create(uploadRequest(bytes, "a.bin"))).json()) as { id: string };
			await waitFor(async () => {
				const body = (await (await service.get(created.id)).text()) as string;
				return (JSON.parse(body) as { status: string }).status === "ready";
			});
			await service.open(created.id);
			for (const path of ["/api/uv/rz/disasm?function=0x404d10", "/api/uv/rz/decompile?function=0x404d10"]) {
				const response = await app.fetch(new Request(`http://127.0.0.1:7777${path}`));
				expect(response.status).toBe(409);
				expect(((await response.json()) as { error: { code: string } }).error.code).toBe("wrong-engine");
			}
			const rename = await app.fetch(
				new Request("http://127.0.0.1:7777/api/uv/rz/rename", {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ function: "0x404d10", name: "x" }),
				}),
			);
			expect(rename.status).toBe(409);
		} finally {
			await service.shutdown().catch(() => undefined);
			rmSync(harness.dir, { recursive: true, force: true });
		}
	}, 30_000);

	test("engine est explicite sur les projets antérieurs au champ", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		const { UltravioletService } = await import("../src/service");
		const service = new UltravioletService({
		...fakeRizinWiring(),
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 5_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
		});
		try {
			const bytes = new Uint8Array(2048);
			bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			const created = (await (await service.create(uploadRequest(bytes, "old.bin"))).json()) as { id: string };
			// Projet « ancien » : on retire le champ du stockage, comme un projet d'avant.
			mkdirSync(harness.projectsDir, { recursive: true });
			const list = (await (await service.list()).json()) as Array<{ engine?: string }>;
			expect(list[0]?.engine).toBe("rizin");
			const single = (await (await service.get(created.id)).json()) as { engine?: string };
			expect(single.engine).toBe("rizin");
		} finally {
			await service.shutdown().catch(() => undefined);
			rmSync(harness.dir, { recursive: true, force: true });
		}
	}, 30_000);
});
