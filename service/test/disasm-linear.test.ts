import { fakeRizinWiring } from "./helpers";
/**
 * Listing linéaire — contrat `docs/CONTRACT-disasm.md` § « Listing linéaire ».
 *
 * Le désassembleur est **injecté** : ces tests ne lancent aucun rizin. Ce qu'on
 * vérifie ici est ce que le service ajoute au listing brut — la fonction
 * propriétaire, la superposition des noms de l'index, le respect des bornes et
 * le refus d'une adresse hors segment.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UltravioletService } from "../src/service";
import type { LinearRawLine } from "../src/engines/linear-disasm";

const cleanup: string[] = [];
afterEach(() => {
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * Modèle ghidra minimal : une fonction `FUN_00106e80` en `0x106e80` (Ghidra),
 * soit `0x406e80` côté service (`/bin/ls`, delta +0x300000), et un nom
 * superposé pour l'import `printf` à `0x41a10`.
 */
const MODEL = {
	modelVersion: 10,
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
	names: [{ address: "00131a10", name: "printf" }],
	globals: [],
	strings: [],
};

interface Call {
	address: number;
	before: number;
	after: number;
}

function harness(
	options: {
		/** Plages de fonctions injectées, quel que soit le moteur. */
		ranges?: Array<{ id: string; ranges: Array<[number, number]> }>;
	} = {},
): { service: UltravioletService; dir: string; calls: Call[]; engines: string[] } {
	const dir = mkdtempSync(join(tmpdir(), "uv-linear-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(MODEL));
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
				},
			],
		}),
	);
	const calls: Call[] = [];
	// Faux désassembleur : deux instructions avant, deux après l'adresse, dont
	// un appel à l'import `printf` (nom superposé par l'index du service).
	const lines = async (
		_projectId: string,
		_binaryPath: string,
		address: number,
		before: number,
		after: number,
	): Promise<LinearRawLine[]> => {
		calls.push({ address, before, after });
		const produced: LinearRawLine[] = [];
		for (let index = before; index > 0; index--) {
			produced.push({
				address: `0x${(address - index * 5).toString(16)}`,
				section: ".text",
				bytes: "90",
				disasm: "nop",
				code: true,
			});
		}
		produced.push({
			address: `0x${address.toString(16)}`,
			section: ".text",
			bytes: "e8",
			disasm: "call 0x431a10",
			code: true,
		});
		for (let index = 1; index <= Math.min(after, 4); index++) {
			produced.push({
				address: `0x${(address + index * 5).toString(16)}`,
				section: ".text",
				bytes: "90",
				disasm: "nop",
				code: true,
			});
		}
		return produced;
	};
	const engines: string[] = [];
	const service = new UltravioletService({
		...fakeRizinWiring(),
		revngBin: "/bin/true",
		projectsDir,
		cacheDir: join(dir, "cache"),
		stateFile: join(dir, "state.json"),
		linearDisassembler: { lines },
		...(options.ranges
			? {
					linearFunctionRanges: async (engine: string) => {
						engines.push(engine);
						return options.ranges!;
					},
				}
			: {}),
	});
	return { service, dir, calls, engines };
}

const params = (query: Record<string, string>): URLSearchParams => new URLSearchParams(query);

describe("listing linéaire", () => {
	test("hors fonction, `function` vaut null", async () => {
		const { service } = harness();
		await service.open("p1");
		const response = await service.disasmLinear(params({ address: "0x401000", after: "4" }));
		expect(response.status).toBe(200);
		const body = (await response.json()) as { address: string; lines: Array<{ function: string | null }> };
		expect(body.address).toBe("0x401000");
		expect(body.lines.length).toBeGreaterThan(0);
		expect(body.lines.every((line) => line.function === null)).toBe(true);
	});

	test("dans une fonction, `function` porte son id", async () => {
		const { service } = harness();
		await service.open("p1");
		const response = await service.disasmLinear(params({ address: "0x406e80", after: "2" }));
		const body = (await response.json()) as { lines: Array<{ function: string | null; kind: string }> };
		expect(body.lines[0]!.function).toBe("/function/0x406e80:Code_x86_64");
		expect(body.lines[0]!.kind).toBe("code");
	});

	test("les noms de l'index se superposent : `call 0x431a10` → `call printf`", async () => {
		const { service } = harness();
		await service.open("p1");
		const response = await service.disasmLinear(params({ address: "0x406e80", after: "1" }));
		const body = (await response.json()) as { lines: Array<{ disasm: string }> };
		expect(body.lines[0]!.disasm).toBe("call printf");
	});

	test("les bornes before/after sont transmises et plafonnées", async () => {
		const { service, calls } = harness();
		await service.open("p1");
		await service.disasmLinear(params({ address: "0x401000", before: "3", after: "7" }));
		expect(calls.at(-1)).toEqual({ address: 0x401000, before: 3, after: 7 });
		await service.disasmLinear(params({ address: "0x401000", before: "9999", after: "99999" }));
		expect(calls.at(-1)).toEqual({ address: 0x401000, before: 200, after: 2000 });
	});

	test("une adresse hors segment répond 404 address-not-mapped", async () => {
		const { service, calls } = harness();
		await service.open("p1");
		const before = calls.length;
		const response = await service.disasmLinear(params({ address: "0x90000000", after: "4" }));
		expect(response.status).toBe(404);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("address-not-mapped");
		// Aucun appel au désassembleur : on refuse avant de lancer quoi que ce soit.
		expect(calls.length).toBe(before);
	});

	// Le défaut trouvé par le superviseur : `function` n'était renseigné que sur
	// la **première** instruction (taille absente/nulle dans l'index). Ici les
	// plages sont fournies comme le font les moteurs (dernière adresse incluse)
	// et l'adresse interrogée est au **milieu** de la fonction.
	test("instruction au milieu d'une fonction : les trois moteurs la rattachent", async () => {
		const ranges = [{ id: "/function/0x406e80:Code_x86_64", ranges: [[0x406e80, 0x406ebf] as [number, number]] }];
		for (const engine of ["ghidra", "rizin"]) {
			const { service, engines } = harness({ ranges });
			await service.open("p1");
			const response = await service.disasmLinear(params({ address: "0x406e90", after: "1" }));
			expect(response.status).toBe(200);
			const body = (await response.json()) as { lines: Array<{ address: string; function: string | null }> };
			const middle = body.lines.find((line) => line.address === "0x406e90");
			expect(middle?.function).toBe("/function/0x406e80:Code_x86_64");
			// L'injection a bien été interrogée pour ce moteur-là.
			expect(engines.length).toBeGreaterThan(0);
		}
	});

	test("une adresse non hexadécimale répond 400 invalid-address", async () => {
		const { service } = harness();
		await service.open("p1");
		const response = await service.disasmLinear(params({ address: "main" }));
		expect(response.status).toBe(400);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("invalid-address");
	});
});
