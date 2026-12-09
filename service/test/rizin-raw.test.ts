/**
 * Mode `rz>` : commande rizin brute, lecture seule, liste blanche stricte.
 * La garde est pure (testée ici à fond) ; l'exécution réelle est prouvée sur
 * le conteneur rizin (voir docs/CONTRACT-command.md, « Smoke »).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	guardRizinRaw,
	RZ_MAX_LENGTH,
	RZ_OUTPUT_LIMIT,
	RZ_READONLY_COMMANDS,
	truncateRzOutput,
} from "../src/command/rizin-raw";
import { makeHarness, uploadRequest, waitFor } from "./helpers";

const ok = (line: string) => {
	const result = guardRizinRaw(line);
	expect(result.ok).toBe(true);
	return result;
};
const refused = (line: string) => {
	const result = guardRizinRaw(line);
	expect(result.ok).toBe(false);
	return result as { ok: false; message: string };
};

describe("commandes autorisées", () => {
	test("les 13 commandes minimales de la demande passent", () => {
		for (const line of [
			"afl",
			"px 32 @ 0x401000",
			"pd 10 @ 0x401000",
			"pdf @ main",
			"pdf @ sym.main",
			"axt 0x401000",
			"axf main",
			"axt sym.imp.puts",
			"iz",
			"ii",
			"ie",
			"is",
			"iS",
			"i",
			"afi @ 0x401000",
			"px 0x40@0x401000",
			"pd -5 @ main+4",
			"  afl  ",
		]) {
			ok(line);
		}
	});

	test("la liste exposée contient chaque tête, sans doublon", () => {
		const names = RZ_READONLY_COMMANDS.map((entry) => entry.name);
		for (const required of ["afl", "px", "pd", "pdf", "axt", "axf", "iz", "ii", "ie", "is", "iS", "i", "afi"]) {
			expect(names).toContain(required);
		}
		expect(new Set(names).size).toBe(names.length);
	});

	test("la commande renvoyée est la ligne nettoyée", () => {
		expect(guardRizinRaw("  px 8 @ 0x10  ")).toEqual({ ok: true, command: "px 8 @ 0x10" });
	});
});

describe("catégories interdites", () => {
	const cases: Array<[string, string]> = [
		["écriture w", "w 90 @ 0x401000"],
		["écriture wx", "wx 90 @ 0x401000"],
		["écriture wa", "wa nop @ 0x401000"],
		["shell !", "!id"],
		["shell !! ", "!!ls"],
		["chaînage ;", "afl; !id"],
		["chaînage ; lecture", "afl; afl"],
		["pipe", "afl | grep x"],
		["redirection >", "afl > /tmp/x"],
		["redirection >>", "afl >> /tmp/x"],
		["redirection <", "afl < /etc/passwd"],
		["backticks", "px `!id`"],
		["substitution $()", "px $(id)"],
		["variable $$", "px 4 @ $$"],
		["itérateur @@", "pd 1 @@ fcn.*"],
		["itérateur @@c", "pd 1 @@c:afl"],
		["grep interne ~", "afl~main"],
		["config e", "e cfg.sandbox=false"],
		["ouvrir o", "o /etc/passwd"],
		["ouvrir oo", "oo+"],
		["charger types to", "to /etc/passwd"],
		["script .", ". /tmp/x.rz"],
		["quitter q", "q"],
		["projet Ps", "Ps /tmp/p"],
		["analyse af", "af @ 0x401000"],
		["suppression af-", "af-*"],
		["commentaire CC", "CC hi @ 0x401000"],
		["renommer afn", "afn x @ 0x401000"],
		["débogage db", "db 0x401000"],
		["tête avec suffixe (pdf? aide)", "pdf?"],
		["famille voisine (pdfs)", "pdfs"],
		["famille voisine (pxa)", "pxa 4"],
		["famille voisine (iz-)", "iz-"],
		["nouvelle ligne", "afl\n!id"],
		["retour chariot", "afl\r!id"],
		["octet nul", "afl\u0000"],
		["unicode", "afl é"],
		["cible @ non valide", "px 4 @ [0x10]"],
		["cible @ vide", "px 4 @"],
		["cible @! (taille)", "px 4 @!0x10"],
		["argument chaîne", 'px "a"'],
		["argument avec =", "px 4 x=1"],
		["trop d'arguments", "px 1 2 3 4"],
		["ligne vide", ""],
		["ligne vide d'espaces", "   "],
		["trop longue", `px ${"a".repeat(300)}`],
	];
	for (const [label, line] of cases) {
		test(`refus : ${label}`, () => {
			const result = refused(line);
			expect(result.message.length).toBeGreaterThan(0);
		});
	}

	test("au moins 12 cas d'injection sont couverts", () => {
		expect(cases.length).toBeGreaterThanOrEqual(12);
	});

	test("longueur démesurée refusée, la borne est acceptée", () => {
		expect(refused("px 99999999 @ 0x401000").message).toContain(String(RZ_MAX_LENGTH));
		expect(refused("pd 0xffffffff").message).toContain(String(RZ_MAX_LENGTH));
		ok(`px ${RZ_MAX_LENGTH} @ 0x401000`);
	});

	test("le refus d'une commande inconnue liste ce qui est permis", () => {
		expect(refused("e asm.bits").message).toContain("afl");
	});
});

describe("troncature à 256 Kio", () => {
	test("sortie courte intacte", () => {
		expect(truncateRzOutput("abc")).toEqual({ output: "abc", truncated: false });
		const edge = "x".repeat(RZ_OUTPUT_LIMIT);
		expect(truncateRzOutput(edge).truncated).toBe(false);
	});

	test("sortie trop longue coupée, avec indicateur", () => {
		const cut = truncateRzOutput("x".repeat(RZ_OUTPUT_LIMIT + 5000));
		expect(cut.truncated).toBe(true);
		expect(cut.output.endsWith("… (output truncated)")).toBe(true);
		expect(cut.output.length).toBeLessThan(RZ_OUTPUT_LIMIT + 50);
	});
});

describe("route POST /api/uv/command mode rz", () => {
	const cleanups: Array<() => Promise<void> | void> = [];
	afterEach(async () => {
		for (const cleanup of cleanups.splice(0)) await cleanup();
	});

	async function setup() {
		const harness = makeHarness({ fake: "succeeding" });
		const { createApp } = await import("../src/app");
		const app = createApp(harness.service, `${harness.dir}/web`);
		const response = await harness.service.create(uploadRequest(new Uint8Array([4, 5, 6]), "rz", "rizin"));
		const { id } = (await response.json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
		await harness.service.open(id);
		cleanups.push(async () => {
			await harness.service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
		});
		return app;
	}

	/**
	 * Projet **ghidra** : depuis le retrait du moteur, c'est le seul moteur qui
	 * n'est pas rizin — donc le seul cas « hors rizin » à couvrir. Modèle semé sur
	 * le disque, sans lancer Ghidra (comme `patch-ghidra.test.ts`).
	 */
	async function setupGhidra() {
		const dir = mkdtempSync(join(tmpdir(), "uv-rz-ghidra-"));
		const projectsDir = join(dir, "projects");
		mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
		writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
		writeFileSync(
			join(projectsDir, "p1", "ghidra", "model.json"),
			JSON.stringify({
				modelVersion: 10,
				program: "ls",
				imageBase: "0x100000",
				functions: [],
				imports: [],
				exports: [],
				segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
				names: [],
				globals: [],
				strings: [],
			}),
		);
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
		const { UltravioletService } = await import("../src/service");
		const service = new UltravioletService({
			projectsDir,
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
		});
		cleanups.push(async () => {
			await service.shutdown();
			rmSync(dir, { recursive: true, force: true });
		});
		expect((await service.open("p1")).status).toBe(200);
		const { createApp } = await import("../src/app");
		return createApp(service, join(dir, "web"));
	}

	const post = (app: Awaited<ReturnType<typeof setup>>, body: unknown) =>
		app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/command", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(body),
			}),
		);

	test("hors rizin (ghidra) : 422 unsupported-for-engine", async () => {
		const app = await setupGhidra();
		const response = await post(app, { line: "afl", mode: "rz" });
		expect(response.status).toBe(422);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("unsupported-for-engine");
	});

	test("mode inconnu : 400", async () => {
		const app = await setup();
		expect((await post(app, { line: "afl", mode: "bogus" })).status).toBe(400);
	});

	test("l'aide expose la liste blanche rz", async () => {
		const app = await setup();
		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/command/help"));
		const body = (await response.json()) as { commands: unknown[]; rizin: Array<{ name: string }> };
		expect(body.rizin.map((entry) => entry.name)).toContain("afl");
		expect(body.commands.length).toBeGreaterThan(5);
	});
});
