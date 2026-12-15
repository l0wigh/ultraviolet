/**
 * Outils de test : faux `analyzeHeadless` et service isolé dans un dossier temporaire.
 *
 * Les tests n'ont jamais besoin de Ghidra : un script qui dort suffit à exercer la file, le timeout et
 * l'annulation (le contrat ne dépend pas de ce que fait l'analyseur, seulement du fait qu'il peut être long,
 * tué ou annulé). Le service lit `UV_GHIDRA_ANALYZE` à la première analyse : `makeHarness` le pointe sur le faux.
 */
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UltravioletService, type ServiceOptions } from "../src/service";

export type FakeKind = "sleeping" | "succeeding" | "failing";

export interface FakeEngine {
	dir: string;
	paths: Record<FakeKind, string>;
}

const script = (dir: string, name: string, body: string): string => {
	const path = join(dir, name);
	writeFileSync(path, `#!/usr/bin/env bash\n${body}\n`);
	chmodSync(path, 0o755);
	return path;
};

/** Modèle minimal que le faux analyseur « réussi » écrit (`modelVersion` en première clé, comme `ExportModel`). */
const FAKE_MODEL = JSON.stringify({
	modelVersion: 11,
	program: "fake",
	imageBase: "0x100000",
	functions: [],
	imports: [],
	exports: [],
	segments: [],
	names: [],
	globals: [],
	strings: [],
});

/**
 * Début commun des faux analyseurs : repère le chemin du modèle (l'argument qui suit `ExportModel.java`) et écrit
 * le PID dans `analyzer.pid`, à la racine du dossier du projet (le modèle est dans `<projet>/ghidra/`) : le test
 * peut ainsi vérifier que le processus est bien mort.
 */
const PRELUDE = `model=""; previous=""
for argument in "$@"; do
  if [ "$previous" = "ExportModel.java" ]; then model="$argument"; fi
  previous="$argument"
done
project=$(dirname "$(dirname "$model")")
echo $$ > "$project/analyzer.pid"`;

/**
 * Faux **analyseur** : un script qui dort, réussit (modèle minimal écrit) ou échoue, à la place de
 * `analyzeHeadless`. Le script « sleeping » devient `sleep` par `exec` : son PID est celui que le service tue.
 */
export function makeFakeEngine(dir: string): FakeEngine {
	return {
		dir,
		paths: {
			sleeping: script(dir, "analyzer-sleeping", `${PRELUDE}\nexec sleep 600`),
			succeeding: script(
				dir,
				"analyzer-ok",
				`${PRELUDE}\nmkdir -p "$(dirname "$model")"\nprintf '%s' '${FAKE_MODEL}' > "$model"\nexit 0`,
			),
			failing: script(dir, "analyzer-fail", `${PRELUDE}\necho pipebox exploded >&2\nexit 3`),
		},
	};
}

export interface Harness {
	service: UltravioletService;
	dir: string;
	projectsDir: string;
	cacheDir: string;
	stateFile: string;
	engine: FakeEngine;
}

export function makeHarness(options: ServiceOptions & { fake?: FakeKind } = {}): Harness {
	const dir = mkdtempSync(join(tmpdir(), "uv-service-test-"));
	const engine = makeFakeEngine(dir);
	// Imposables : un test peut réutiliser un dossier de projets et un état existants.
	const projectsDir = options.projectsDir ?? join(dir, "projects");
	const cacheDir = options.cacheDir ?? join(dir, "cache");
	const stateFile = options.stateFile ?? join(dir, "state.json");
	// Le moteur Ghidra est créé à la demande et lit `UV_GHIDRA_ANALYZE` à ce moment : on le pointe sur le faux
	// analyseur, et on rétablit la valeur d'origine à l'arrêt du service.
	const previous = process.env.UV_GHIDRA_ANALYZE;
	process.env.UV_GHIDRA_ANALYZE = engine.paths[options.fake ?? "succeeding"];
	const service = new UltravioletService({ ...options, projectsDir, cacheDir, stateFile });
	const shutdown = service.shutdown.bind(service);
	service.shutdown = async () => {
		await shutdown();
		if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
		else process.env.UV_GHIDRA_ANALYZE = previous;
	};
	return { service, dir, projectsDir, cacheDir, stateFile, engine };
}

/** Construit une requête multipart minimale avec un champ `file`. */
export function uploadRequest(content: Uint8Array, name = "binary", engine?: string, analysis?: string): Request {
	const form = new FormData();
	form.set("file", new File([content], name, { type: "application/octet-stream" }));
	// Champ facultatif : `engine` choisi à l'import.
	if (engine !== undefined) form.set("engine", engine);
	// Profondeur d'analyse ghidra (`docs/CONTRACT-analysis.md`).
	if (analysis !== undefined) form.set("analysis", analysis);
	return new Request("http://127.0.0.1:7777/api/uv/projects", { method: "POST", body: form });
}

/** Attend qu'une condition devienne vraie (la file est asynchrone). */
export async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 5_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (await predicate()) return;
		await Bun.sleep(20);
	}
	throw new Error("condition not met in time");
}

/** Vrai si le processus existe encore. */
export function isAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

/** PID écrits par le faux analyseur dans le dossier du projet. */
export const readPids = (projectDir: string): number[] => {
	const file = join(projectDir, "analyzer.pid");
	if (!existsSync(file)) return [];
	return readFileSync(file, "utf8")
		.split("\n")
		.map((line) => Number(line.trim()))
		.filter((pid) => Number.isInteger(pid) && pid > 0);
};

export const projectJson = async (service: UltravioletService, id: string): Promise<Record<string, unknown>> =>
	JSON.parse(await (await service.get(id)).text()) as Record<string, unknown>;
