/**
 * G4 — comparaison de **format** entre le listing rizin et le listing Ghidra, sur les mêmes adresses
 * de `ls-x64`, et couverture des zones (octets hors sections comprises).
 *
 * Ce test **lance rizin** (c'est le point) : il est donc séparé de `ghidra-listing.it.test.ts`, dont la
 * preuve est « zéro processus rizin ». Désactivé par défaut (`UV_GHIDRA_IT=1`) :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/rizin-vs-ghidra-listing.it.test.ts"
 *
 * Il écrit le rapport brut des écarts dans `$UV_G4_REPORT` (défaut `/tmp/g4-parity.json`).
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { buildAddressMap } from "../src/engines/address-map";
import { RizinLinear } from "../src/engines/linear-disasm";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus", "ls-x64");
const REPORT = process.env.UV_G4_REPORT ?? "/tmp/g4-parity.json";

interface GhidraLine {
	address: string;
	section: string;
	bytes: string;
	disasm: string;
	kind: string;
}

describe.skipIf(!IT)("listing rizin ↔ ghidra sur ls-x64 (UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-g4-parity-"));
	const projectsDir = join(dir, "projects");
	let service: UltravioletService | null = null;
	let rizin: RizinLinear | null = null;
	process.env.UV_GHIDRA_SESSION = "1";

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		await rizin?.stopAll().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
	});

	test(
		"mêmes adresses, mêmes octets, même colonne section ; mnémoniques comparés ; zones couvertes",
		async () => {
			mkdirSync(projectsDir, { recursive: true });
			service = new UltravioletService({ projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json"), analysisTimeoutMs: 20 * 60_000 });
			const app = createApp(service, join(dir, "web"));
			const call = (path: string, init?: RequestInit) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
			const form = new FormData();
			form.set("file", new File([readFileSync(CORPUS)], "ls-x64"));
			form.set("engine", "ghidra");
			const { id } = (await (await call("/api/uv/projects", { method: "POST", body: form })).json()) as { id: string };
			const started = Date.now();
			for (;;) {
				const project = (await (await call(`/api/uv/projects/${id}`)).json()) as { status: string };
				if (project.status === "ready") break;
				if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
				await Bun.sleep(500);
			}
			expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);

			const binary = join(projectsDir, id, "ls-x64");
			const map = buildAddressMap(readFileSync(binary));
			rizin = new RizinLinear({ rizinBinary: process.env.UV_RIZIN_BINARY ?? "rizin", log: () => undefined });

			const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string; name: string; size: number }> }).functions;
			const entries = functions
				.filter((entry) => entry.size >= 64)
				.slice(0, 40)
				.map((entry) => /\/function\/(0x[0-9a-f]+)/.exec(entry.id)![1]!);
			const probes = [...new Set(entries)];
			const ghidraAt = async (address: string, before: number, after: number): Promise<GhidraLine[] | null> => {
				const response = await call(`/api/uv/disasm/linear?address=${address}&before=${before}&after=${after}`);
				return response.status === 200 ? ((await response.json()) as { lines: GhidraLine[] }).lines : null;
			};

			const report = {
				probes: probes.length,
				compared: 0,
				identicalAddress: 0,
				identicalBytes: 0,
				bytesDiffs: [] as Array<{ address: string; kind: string; rizin: string; ghidra: string }>,
				sectionDiffs: [] as unknown[],
				addressMissing: [] as unknown[],
				mnemonicDiffs: [] as Array<{ address: string; rizin: string; ghidra: string }>,
				identicalDisasm: 0,
				coverage: [] as Array<{ label: string; address: string; rizinMapped: boolean; ghidraMapped: boolean }>,
			};

			for (const address of probes) {
				const rz = await rizin.lines(id, binary, Number.parseInt(address, 16), 0, 24);
				const gh = (await ghidraAt(address, 0, 60)) ?? []; // fenêtre plus large : une même plage d'adresses des deux côtés
				const ghByAddress = new Map(gh.map((line) => [line.address, line]));
				for (const line of rz.filter((entry) => entry.code)) {
					report.compared++;
					const other = ghByAddress.get(line.address);
					if (!other) {
						report.addressMissing.push({ address: line.address, rizin: line.disasm });
						continue;
					}
					report.identicalAddress++;
					if (other.bytes === line.bytes) report.identicalBytes++;
					else report.bytesDiffs.push({ address: line.address, kind: other.kind, rizin: `${line.bytes} ${line.disasm}`, ghidra: `${other.bytes} ${other.disasm}` });
					if (other.section !== line.section) report.sectionDiffs.push({ address: line.address, rizin: line.section, ghidra: other.section });
					if (other.disasm === line.disasm) report.identicalDisasm++;
					else report.mnemonicDiffs.push({ address: line.address, rizin: line.disasm, ghidra: other.disasm });
				}
			}

			// couverture : une zone que rizin charge, Ghidra doit la charger aussi (règle d'arrêt de la tâche)
			const sections = [...(readSections(binary))];
			const labels: Array<[string, number]> = [["en-tête ELF", map.base + 0x10]];
			for (const section of sections) {
				labels.push([`début ${section.name}`, map.base + section.start]);
				labels.push([`fin ${section.name}`, map.base + section.end - 1]);
				labels.push([`après ${section.name}`, map.base + section.end]);
			}
			labels.push(["bien au-delà", map.base + 0x10000000]);
			for (const [label, address] of labels) {
				const rizinMapped = await rizin.mapped(id, binary, address).catch(() => false);
				const response = await call(`/api/uv/disasm/linear?address=0x${address.toString(16)}&before=0&after=1`);
				report.coverage.push({ label, address: `0x${address.toString(16)}`, rizinMapped, ghidraMapped: response.status === 200 });
			}
			writeFileSync(REPORT, JSON.stringify(report, null, 2));
			console.error(
				`[parity] ${report.compared} instructions rizin comparées : adresse identique ${report.identicalAddress}, octets identiques ${report.identicalBytes}, ` +
					`désassemblé identique ${report.identicalDisasm}, mnémoniques différents ${report.mnemonicDiffs.length}, absentes côté ghidra ${report.addressMissing.length}, section différente ${report.sectionDiffs.length}`,
			);
			const gaps = report.coverage.filter((entry) => entry.rizinMapped && !entry.ghidraMapped);
			console.error(`[parity] zones rizin non couvertes par ghidra : ${JSON.stringify(gaps)}`);

			expect(report.compared).toBeGreaterThan(200);
			expect(report.addressMissing).toEqual([]); // toute instruction de rizin a une ligne Ghidra à la même adresse
			// Même adresse mais octets différents : seulement le bourrage d'alignement entre fonctions (`nop dword [rax]`
			// pour rizin), que Ghidra ne désassemble pas et affiche en octets indéfinis (`undefined`).
			expect(report.bytesDiffs.filter((entry) => entry.kind === "code")).toEqual([]);
			expect(report.sectionDiffs).toEqual([]);
			expect(gaps).toEqual([]);
		},
		15 * 60_000,
	);
});

/** Sections du binaire pour les sondes de couverture : `readelf -S` sérialisé, sans dépendre de rizin. */
function readSections(path: string): Array<{ name: string; start: number; end: number }> {
	const out = Bun.spawnSync(["readelf", "-SW", path]).stdout.toString();
	const sections: Array<{ name: string; start: number; end: number }> = [];
	for (const line of out.split("\n")) {
		const match = /^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)/.exec(line);
		if (!match || match[1] === "" || Number.parseInt(match[2]!, 16) === 0) continue;
		sections.push({ name: match[1]!, start: Number.parseInt(match[2]!, 16), end: Number.parseInt(match[2]!, 16) + Number.parseInt(match[3]!, 16) });
	}
	return sections;
}
