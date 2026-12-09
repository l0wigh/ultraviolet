/**
 * Outils de test : faux binaires rev.ng et service isolé dans un dossier temporaire.
 *
 * Les tests n'ont jamais besoin du vrai moteur : un script qui dort suffit à
 * exercer la file, le timeout et l'annulation (le contrat ne dépend pas de ce que
 * fait rev.ng, seulement du fait qu'il peut être long, tué ou annulé).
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

/**
 * Les faux rev.ng écrivent leurs PID dans le dossier de travail (qui est le
 * dossier du projet) : le test peut donc vérifier que le groupe est bien mort.
 * Le script « sleeping » lance en plus un enfant, pour prouver que tuer le seul
 * PID parent ne suffirait pas.
 */
export function makeFakeEngine(dir: string): FakeEngine {
	return {
		dir,
		paths: {
			sleeping: script(
				dir,
				"revng-sleeping",
				'echo $$ > revng.pid\nsleep 600 &\necho $! >> revng.pid\nwait',
			),
			succeeding: script(dir, "revng-ok", 'echo $$ > revng.pid\nexit 0'),
			failing: script(dir, "revng-fail", 'echo $$ > revng.pid\necho pipebox exploded >&2\nexit 3'),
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
	// Imposables : un test peut réutiliser un dossier de projets et un état
	// existants (projet antérieur au champ `engine`, par exemple).
	const projectsDir = options.projectsDir ?? join(dir, "projects");
	const cacheDir = options.cacheDir ?? join(dir, "cache");
	const stateFile = options.stateFile ?? join(dir, "state.json");
	const service = new UltravioletService({
		revngBin: engine.paths[options.fake ?? "succeeding"],
		analysisTimeoutMs: 5_000,
		...options,
		projectsDir,
		cacheDir,
		stateFile,
	});
	return { service, dir, projectsDir, cacheDir, stateFile, engine };
}

/** Construit une requête multipart minimale avec un champ `file`. */
export function uploadRequest(content: Uint8Array, name = "binary", engine?: string, analysis?: string): Request {
	const form = new FormData();
	form.set("file", new File([content], name, { type: "application/octet-stream" }));
	// Champ facultatif du contrat rizin : `engine` choisi à l'import.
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

/** PID écrits par le faux rev.ng dans le dossier du projet (parent puis enfant). */
export const readPids = (projectDir: string): number[] => {
	const file = join(projectDir, "revng.pid");
	if (!existsSync(file)) return [];
	return readFileSync(file, "utf8")
		.split("\n")
		.map((line) => Number(line.trim()))
		.filter((pid) => Number.isInteger(pid) && pid > 0);
};

export const projectJson = async (service: UltravioletService, id: string): Promise<Record<string, unknown>> =>
	JSON.parse(await (await service.get(id)).text()) as Record<string, unknown>;
