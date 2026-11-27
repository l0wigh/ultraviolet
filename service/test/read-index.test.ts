/**
 * Index de lecture (docs/CONTRACT-read.md) : fonctions, imports, chaînes,
 * appelants, recherche, priorité des artefacts, invalidation par epoch.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { DaemonHandle } from "../src/engine";
import { extractStringLiterals, extractStrings, ptmlToText } from "../src/read-index";
import { parseTar } from "../src/indexer";
import { createApp } from "../src/app";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";
import { startReadDaemon, type ReadDaemon } from "./fake-read-daemon";

/** Binaire de test : chaînes ASCII et UTF-16LE à des offsets connus. */
function fixtureBinary(): Uint8Array {
	const bytes = new Uint8Array(4096);
	const write = (offset: number, text: string): void => {
		for (let index = 0; index < text.length; index += 1) bytes[offset + index] = text.charCodeAt(index);
	};
	const writeWide = (offset: number, text: string): void => {
		for (let index = 0; index < text.length; index += 1) {
			bytes[offset + index * 2] = text.charCodeAt(index);
			bytes[offset + index * 2 + 1] = 0;
		}
	};
	write(0x100, "Hello world!!"); // 13 caractères, adresse virtuelle 0x400100
	writeWide(0x200, "Wide"); // 4 caractères, adresse 0x400200
	write(0x300, "ab"); // trop court, doit être ignoré
	// Chaînes utilisées par le faux daemon (littéraux du C) :
	write(0x400, "HELLO_WORLD"); // 0x400400, littéral simple
	write(0x500, "GNU coreutils"); // 0x400500, pointeur vers le milieu (offset 4)
	write(0x600, "DUP_STRING"); // 0x400600, chaîne en double…
	write(0x640, "DUP_STRING"); // 0x400640, …à deux adresses différentes
	write(0x700, "NEVER_USED"); // 0x400700, aucune utilisation
	return bytes;
}

interface Context {
	harness: Harness;
	daemon: ReadDaemon;
	projectId: string;
	app: ReturnType<typeof createApp>;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(options: { extraFunctions?: number; artifactDelayMs?: number } = {}): Promise<Context> {
	const daemon = startReadDaemon(options);
	const harness = makeHarness({ fake: "succeeding" });
	const service = new (await import("../src/service")).UltravioletService({
		revngBin: harness.engine.paths.succeeding,
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
		engineBase: `http://127.0.0.1:${daemon.port}`,
		daemonStarter: (): DaemonHandle => ({
			pid: 7777,
			exited: new Promise<number>(() => undefined),
			logPath: "/tmp/uv-read-test.log",
			stop: async () => undefined,
		}),
		daemonWaiter: async () => true,
	});
	const context: Context = {
		harness: { ...harness, service },
		daemon,
		projectId: "",
		app: createApp(service, `${harness.dir}/web`),
	};

	const response = await service.create(uploadRequest(fixtureBinary(), "fixture.bin"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => {
		const body = await (await service.get(id)).text();
		return (JSON.parse(body) as { status: string }).status === "ready";
	});
	context.projectId = id;
	await service.open(id);

	cleanups.push(async () => {
		await service.shutdown();
		daemon.stop();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return context;
}

const get = (context: Context, path: string) => context.app.fetch(new Request(`http://127.0.0.1:7777${path}`));

const waitReady = async (context: Context): Promise<void> => {
	await waitFor(async () => {
		const response = await get(context, "/api/uv/index/status");
		const body = (await response.json()) as { state: string; error?: string };
		if (body.state === "failed") throw new Error(`index failed: ${body.error}`);
		return body.state === "ready";
	}, 15_000);
};

describe("motifs d'indexation", () => {
	test("les chaînes sont extraites avec adresse et offset justes", async () => {
		const context = await setup();
		await waitReady(context);
		const response = await get(context, "/api/uv/index/strings");
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			epoch: number;
			strings: Array<{ address: string; fileOffset: number; encoding: string; value: string; length: number }>;
		};
		const ascii = body.strings.find((entry) => entry.value === "Hello world!!");
		expect(ascii).toMatchObject({ address: "0x400100", fileOffset: 0x100, encoding: "ascii", length: 13 });
		const wide = body.strings.find((entry) => entry.encoding === "utf-16le");
		expect(wide).toMatchObject({ address: "0x400200", fileOffset: 0x200, value: "Wide", length: 4 });
		// « ab » (2 caractères) ne doit pas apparaître.
		expect(body.strings.some((entry) => entry.value === "ab")).toBe(false);
	});

	test("extractStrings ignore ce qui sort des segments et tronque les longues chaînes", () => {
		const binary = new Uint8Array(80);
		binary.set(new TextEncoder().encode("HorsSegment"), 60);
		// Le segment couvre [0, 60) : la chaîne écrite à 60 est hors segment.
		const strings = extractStrings(binary, [{ startAddress: 0x400000, startOffset: 0, fileSize: 60, virtualSize: 60 }]);
		expect(strings.some((entry) => entry.value.startsWith("HorsSegment"))).toBe(false);
		// Et une chaîne longue est tronquée à 512 caractères.
		const long = new Uint8Array(1024);
		long.set(new TextEncoder().encode("x".repeat(700)), 64);
		const truncated = extractStrings(long, [{ startAddress: 0x400000, startOffset: 0, fileSize: 1024, virtualSize: 1024 }]);
		expect(truncated[0]?.value.length).toBe(512);
		expect(truncated[0]?.length).toBe(700);
	});

	test("PTML → texte brut : balises retirées, entités décodées", () => {
		expect(ptmlToText("<span>a &lt; b</span><span>c</span>")).toBe("a < b" + "c");
	});

	test("parseTar lit les entrées d'une archive", () => {
		const tar = new Uint8Array(1024);
		// archive vide : aucune entrée
		expect(parseTar(tar).size).toBe(0);
	});
});

describe("routes", () => {
	test("status : building puis ready, avec total", async () => {
		const context = await setup();
		const first = await get(context, "/api/uv/index/status");
		expect([200]).toContain(first.status);
		const body = (await first.json()) as { epoch: number; state: string; total: number };
		expect(body.epoch).toBe(8);
		expect(["building", "ready"]).toContain(body.state);
		await waitReady(context);
		const ready = (await (await get(context, "/api/uv/index/status")).json()) as { done: number; total: number };
		expect(ready.total).toBeGreaterThan(0);
		expect(ready.done).toBe(ready.total);
	});

	test("functions et imports : immédiats, depuis le modèle", async () => {
		const context = await setup();
		const functions = (await (await get(context, "/api/uv/index/functions")).json()) as {
			epoch: number;
			functions: Array<{ id: string; address: string; name: string }>;
		};
		expect(functions.epoch).toBe(8);
		const strlen = functions.functions.find((entry) => entry.id === "/function/0x404870:Code_x86_64");
		expect(strlen).toMatchObject({ address: "0x404870", name: "strlen_2" });

		const imports = (await (await get(context, "/api/uv/index/imports")).json()) as {
			imports: Array<{ id: string; name: string }>;
		};
		expect(imports.imports.map((entry) => entry.id)).toEqual([
			"/dynamic-function/strlen",
			"/dynamic-function/printf",
		]);
	});

	test("strings et search répondent 202 tant que l'index n'est pas prêt", async () => {
		const context = await setup({ artifactDelayMs: 300, extraFunctions: 60 });
		const strings = await get(context, "/api/uv/index/strings");
		expect(strings.status).toBe(202);
		const body = (await strings.json()) as { status: { state: string } };
		expect(body.status.state).toBe("building");
		const search = await get(context, "/api/uv/search?q=size_t");
		expect(search.status).toBe(202);
		await waitReady(context);
		expect((await get(context, "/api/uv/index/strings")).status).toBe(200);
	});

	test("xrefs : appelants d'une fonction interne et d'un import", async () => {
		const context = await setup();
		await waitReady(context);

		const internal = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/function/0x404950:Code_x86_64"))
		).json()) as { target: string; callers: Array<{ function: string; name: string; count: number; lines?: number[]; via?: string[] }> };
		expect(internal.target).toBe("/function/0x404950:Code_x86_64");
		expect(internal.callers).toEqual([
			{ function: "/function/0x404870:Code_x86_64", name: "strlen_2", count: 1, lines: [2] },
		]);

		const dynamic = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/dynamic-function/strlen"))
		).json()) as { callers: Array<{ function: string }> };
		expect(dynamic.callers.map((entry) => entry.function)).toContain("/function/0x404870:Code_x86_64");

		const absent = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/function/0xdead:Code_x86_64"))
		).json()) as { callers: unknown[] };
		expect(absent.callers).toEqual([]);
	});

	test("xrefs sans target : 400", async () => {
		const context = await setup();
		const response = await get(context, "/api/uv/xrefs");
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("invalid-target");
	});

	test("search : littéral, insensible à la casse, limité et tronqué", async () => {
		const context = await setup();
		await waitReady(context);

		const hit = (await (await get(context, "/api/uv/search?q=STRlen_2")).json()) as {
			query: string;
			results: Array<{ function: string; name: string; line: number; text: string }>;
			truncated: boolean;
		};
		expect(hit.query).toBe("STRlen_2");
		expect(hit.results.length).toBeGreaterThan(0);
		expect(hit.results[0]!.function).toBe("/function/0x404870:Code_x86_64");

		const limited = (await (await get(context, "/api/uv/search?q=size_t&limit=1")).json()) as {
			results: unknown[];
			truncated: boolean;
		};
		expect(limited.results.length).toBe(1);
		expect(limited.truncated).toBe(true);

		const empty = (await (await get(context, "/api/uv/search?q=zzzz")).json()) as { results: unknown[] };
		expect(empty.results).toEqual([]);

		const tooShort = await get(context, "/api/uv/search?q=a");
		expect(tooShort.status).toBe(400);
		expect(((await tooShort.json()) as { error: { code: string } }).error.code).toBe("query-too-short");
	});

	test("409 no-active-project quand aucun projet n'est ouvert", async () => {
		const daemon = startReadDaemon();
		const harness = makeHarness({ fake: "succeeding" });
		const service = new (await import("../src/service")).UltravioletService({
			revngBin: harness.engine.paths.succeeding,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
			engineBase: `http://127.0.0.1:${daemon.port}`,
		});
		const app = createApp(service, `${harness.dir}/web`);
		cleanups.push(async () => {
			await service.shutdown();
			daemon.stop();
			rmSync(harness.dir, { recursive: true, force: true });
		});
		for (const path of ["/api/uv/index/status", "/api/uv/index/functions", "/api/uv/index/strings", "/api/uv/search?q=ab"]) {
			const response = await app.fetch(new Request(`http://127.0.0.1:7777${path}`));
			expect(response.status).toBe(409);
		}
	});
});

describe("invalidation par epoch", () => {
	test("un renommage reconstruit l'index : nouveau nom dans functions et dans search", async () => {
		const context = await setup();
		await waitReady(context);

		const rename = await context.app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/edits", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					action: "rename",
					target: "/function/0x404870:Code_x86_64",
					value: "renamed_after_edit",
				}),
			}),
		);
		expect(rename.status).toBe(200);

		// Nouvelle epoch : l'index de la précédente n'est plus servi.
		const status = (await (await get(context, "/api/uv/index/status")).json()) as { epoch: number };
		expect(status.epoch).toBe(9);
		await waitReady(context);

		const functions = (await (await get(context, "/api/uv/index/functions")).json()) as {
			functions: Array<{ id: string; name: string }>;
		};
		expect(functions.functions.find((entry) => entry.id === "/function/0x404870:Code_x86_64")?.name).toBe(
			"renamed_after_edit",
		);

		const search = (await (await get(context, "/api/uv/search?q=renamed_after_edit")).json()) as {
			results: Array<{ function: string }>;
		};
		expect(search.results.length).toBeGreaterThan(0);
	});

	test("changer de projet annule l'index en cours et repart sur le nouveau", async () => {
		const context = await setup({ artifactDelayMs: 200, extraFunctions: 60 });
		const second = await context.harness.service.create(uploadRequest(fixtureBinary(), "second.bin"));
		const { id: secondId } = (await second.json()) as { id: string };
		await waitFor(async () => {
			const body = await (await context.harness.service.get(secondId)).text();
			return (JSON.parse(body) as { status: string }).status === "ready";
		});

		await context.harness.service.open(secondId);
		const status = (await (await get(context, "/api/uv/index/status")).json()) as { epoch: number; state: string };
		expect(["building", "ready", "idle"]).toContain(status.state);
		await waitReady(context);
		const functions = (await (await get(context, "/api/uv/index/functions")).json()) as { functions: unknown[] };
		expect(functions.functions.length).toBeGreaterThan(0);
	});

	test("utilisations d'une chaîne : littéral simple, milieu, doublon, sans usage", async () => {
		const context = await setup();
		await waitReady(context);

		const simple = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/string/0x400400"))
		).json()) as { target: string; callers: Array<{ function: string; name: string; count: number; lines: number[]; via?: string[] }> };
		expect(simple.target).toBe("/string/0x400400");
		expect(simple.callers).toEqual([
			{ function: "/function/0x404870:Code_x86_64", name: "strlen_2", count: 1, lines: [3], via: ["literal"] },
		]);

		// `&"GNU coreutils"[4UL]` pointe vers le milieu : l'utilisation revient à
		// l'entrée de base, avec la ligne du littéral.
		const middle = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/string/0x400500"))
		).json()) as { callers: Array<{ count: number; lines: number[]; via?: string[] }> };
		expect(middle.callers.length).toBe(1);
		expect(middle.callers[0]!.lines).toEqual([4]);

		// Deux entrées identiques : l'utilisation est comptée pour les deux (limite
		// connue, rev.ng n'émet aucune référence sur le jeton du littéral).
		for (const address of ["0x400600", "0x400640"]) {
			const duplicate = (await (
				await get(context, `/api/uv/xrefs?target=${encodeURIComponent(`/string/${address}`)}`)
			).json()) as { callers: Array<{ function: string; name: string; count: number; lines: number[]; via?: string[] }> };
			expect(duplicate.callers).toEqual([
				{ function: "/function/0x404870:Code_x86_64", name: "strlen_2", count: 2, lines: [4, 5], via: ["literal"] },
			]);
		}

		const unused = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/string/0x400700"))
		).json()) as { callers: unknown[] };
		expect(unused.callers).toEqual([]);

		// Adresse invalide : 400, jamais une liste vide trompeuse.
		expect((await get(context, "/api/uv/xrefs?target=%2Fstring%2Fpas-une-adresse")).status).toBe(400);
	});

	test("extractStringLiterals : échappements, milieu, littéraux courts", () => {
		expect(extractStringLiterals('getenv((const int8_t *) "QUOTING_STYLE")')).toEqual([
			{ value: "QUOTING_STYLE", offset: 0 },
		]);
		expect(extractStringLiterals('bindtextdomain(&"GNU coreutils"[4UL])')).toEqual([
			{ value: "GNU coreutils", offset: 4 },
		]);
		expect(extractStringLiterals('puts("deux\\nlignes")')).toEqual([{ value: "deux\nlignes", offset: 0 }]);
		expect(extractStringLiterals('x = "ab";')).toEqual([]);
		expect(extractStringLiterals('mixed = "with \\"quote\\" inside";')).toEqual([
			{ value: 'with "quote" inside', offset: 0 },
		]);
	});

	/** Dossier d'index de l'epoch courante. */
	const indexDir = (context: Context, epoch: number): string =>
		join(context.harness.projectsDir, context.projectId, "index", String(epoch));

	const statusOf = async (context: Context): Promise<{ epoch: number; state: string; done: number; total: number }> =>
		(await (await get(context, "/api/uv/index/status")).json()) as {
			epoch: number;
			state: string;
			done: number;
			total: number;
		};

	test("un index d'un format antérieur est reconstruit (migration d'image)", async () => {
		const context = await setup();
		await waitReady(context);
		const before = await statusOf(context);
		// État cohérent : done == total, jamais 0/0 sur un index prêt.
		expect(before.done).toBe(before.total);
		expect(before.total).toBeGreaterThan(0);

		// Index produit par la version précédente : pas de string-uses.json, et
		// status.json sans formatVersion.
		const dir = indexDir(context, before.epoch);
		rmSync(join(dir, "string-uses.json"));
		const stored = JSON.parse(readFileSync(join(dir, "status.json"), "utf8")) as Record<string, unknown>;
		delete stored.formatVersion;
		writeFileSync(join(dir, "status.json"), JSON.stringify(stored));

		// Une route de lecture ne sert jamais cet index : 202 + « building ».
		const pending = await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/string/0x400400"));
		expect(pending.status).toBe(202);
		const pendingBody = (await pending.json()) as { status: { state: string } };
		expect(pendingBody.status.state).toBe("building");
		expect((await statusOf(context)).state).not.toBe("ready");

		// Reconstruction automatique, puis la donnée — et ses lignes — revient.
		await waitReady(context);
		const use = (await (
			await get(context, "/api/uv/xrefs?target=" + encodeURIComponent("/string/0x400400"))
		).json()) as { callers: Array<{ function: string; name: string; count: number; lines: number[]; via?: string[] }> };
		expect(use.callers).toEqual([
			{ function: "/function/0x404870:Code_x86_64", name: "strlen_2", count: 1, lines: [3], via: ["literal"] },
		]);
		const after = await statusOf(context);
		expect(after.done).toBe(after.total);
		const rewritten = JSON.parse(readFileSync(join(dir, "status.json"), "utf8")) as { formatVersion: number };
		expect(rewritten.formatVersion).toBeGreaterThan(1);
	});

	test("un index au formatVersion différent est reconstruit", async () => {
		const context = await setup();
		await waitReady(context);
		const before = await statusOf(context);
		const dir = indexDir(context, before.epoch);
		const stored = JSON.parse(readFileSync(join(dir, "status.json"), "utf8")) as { formatVersion: number };
		stored.formatVersion = 1;
		writeFileSync(join(dir, "status.json"), JSON.stringify(stored));

		expect((await statusOf(context)).state).not.toBe("ready");
		await waitReady(context);
		const after = JSON.parse(readFileSync(join(dir, "status.json"), "utf8")) as { formatVersion: number };
		expect(after.formatVersion).toBeGreaterThan(1);
	});

	test("un index effacé sur disque est reconstruit (état mémoire jamais cru sur parole)", async () => {
		const context = await setup();
		await waitReady(context);

		// Le volume est restauré / /data nettoyé : les fichiers disparaissent.
		rmSync(join(context.harness.projectsDir, context.projectId, "index"), { recursive: true, force: true });

		const status = (await (await get(context, "/api/uv/index/status")).json()) as { epoch: number; state: string };
		expect(["building", "idle"]).toContain(status.state);
		await waitReady(context);
		const functions = (await (await get(context, "/api/uv/index/functions")).json()) as { functions: unknown[] };
		expect(functions.functions.length).toBeGreaterThan(0);
	});

	test("un index prêt est réutilisé après réouverture (aucun recalcul)", async () => {
		const context = await setup();
		await waitReady(context);
		const artifactCount = context.daemon.log.filter((entry) => entry.path === "/api/artifact").length;

		// Fermer/rouvrir : même projet, même epoch → les fichiers suffisent.
		await context.harness.service.open(context.projectId);
		const status = (await (await get(context, "/api/uv/index/status")).json()) as { epoch: number; state: string };
		expect(status.state).toBe("ready");
		await Bun.sleep(100);
		const after = context.daemon.log.filter((entry) => entry.path === "/api/artifact").length;
		expect(after).toBe(artifactCount);
	});
});

describe("priorité des artefacts", () => {
	test("un emit-c demandé pendant l'indexation passe entre deux lots", async () => {
		// 63 fonctions → 3 lots de 150 ms ; l'indexation dure donc ~450 ms.
		const context = await setup({ artifactDelayMs: 150, extraFunctions: 60 });
		const started = performance.now();
		const artifact = await context.harness.service.relay(
			"/api/artifact",
			new Request("http://127.0.0.1:7777/api/artifact", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					artifact: "emit-c",
					epoch: 8,
					format: "tar",
					objects: ["/function/0x404870:Code_x86_64"],
				}),
			}),
		);
		const latency = performance.now() - started;
		expect(artifact.status).toBe(200);

		// Il attend au plus le lot en cours, jamais toute l'indexation.
		expect(latency).toBeLessThan(400);

		await waitReady(context);
		const log = context.daemon.log.map((entry) => entry.path);
		const lastArtifact = log.lastIndexOf("/api/artifact");
		const firstArtifact = log.indexOf("/api/artifact");
		// 3 lots d'index + la requête interactive : elle n'est pas la dernière.
		expect(log.filter((path) => path === "/api/artifact").length).toBeGreaterThan(3);
		expect(firstArtifact).toBeGreaterThan(-1);
		expect(lastArtifact).toBeGreaterThan(firstArtifact);
	});
});
