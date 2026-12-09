/**
 * Outils de test : faux binaires rev.ng et service isolé dans un dossier temporaire.
 *
 * Les tests n'ont jamais besoin du vrai moteur : un script qui dort suffit à
 * exercer la file, le timeout et l'annulation (le contrat ne dépend pas de ce que
 * fait rev.ng, seulement du fait qu'il peut être long, tué ou annulé).
 */
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startAnalyzer } from "../src/process";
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
 * Faux **analyseur** : un script qui dort, réussit ou échoue, à la place du
 * moteur. Il écrit ses PID dans le dossier de travail (le dossier du projet) :
 * le test peut donc vérifier que le groupe est bien mort. Le script « sleeping »
 * lance en plus un enfant, pour prouver que tuer le seul PID parent ne
 * suffirait pas.
 */
export function makeFakeEngine(dir: string): FakeEngine {
	return {
		dir,
		paths: {
			sleeping: script(
				dir,
				"analyzer-sleeping",
				'echo $$ > analyzer.pid\nsleep 600 &\necho $! >> analyzer.pid\nwait',
			),
			succeeding: script(dir, "analyzer-ok", 'echo $$ > analyzer.pid\nexit 0'),
			failing: script(dir, "analyzer-fail", 'echo $$ > analyzer.pid\necho pipebox exploded >&2\nexit 3'),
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
	const fake = engine.paths[options.fake ?? "succeeding"];
	const service = new UltravioletService({
		// Rizin est le moteur par défaut : c'est **lui** que la file lance, donc
		// c'est son lanceur qu'on remplace par le faux analyseur.
		rizinStarter: ({ path, timeoutMs }) =>
			startAnalyzer({ command: [fake, "project", "init", path], cwd: dirname(path), timeoutMs }),
		// Ouvrir un projet rizin démarre le moteur : un faux rizin répond au pipe.
		rizinBin: writeFakeRizin(dir),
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
/**
 * Lanceur rizin de test : une analyse factice qui réussit (ou qui dort), pour
 * les harnais qui construisent `UltravioletService` directement.
 */
/** Faux rizin : répond au protocole de pipe du moteur (commandes usuelles). */
export function writeFakeRizin(dir: string): string {
	return script(
		dir,
		"rizin-fake",
		`for dernier in "$@"; do :; done
printf "%s" "$$" > "\${dernier}.pid"
printf '\\0'
while IFS= read -r line; do
  case "$line" in
    ij) printf '%s\\0' '{"core":{"file":"b","size":32},"bin":{"baddr":4194304}}' ;;
    aa|aaa|Po*|Ps*|afn*|CC*) printf 'ok\\0' ;;
    drpj) printf '%s\\0' '{"alias_info":[],"reg_info":[{"name":"rax"}]}' ;;
    arj) printf '%s\\0' '{"rax":0,"rip":0}' ;;
    aflj) printf '%s\\0' '[{"offset":4195088,"name":"main","size":48}]' ;;
    izj) printf '%s\\0' '[{"vaddr":4195016,"string":"BONJOUR","size":7,"section":".dynstr","type":"ascii"}]' ;;
    axlj) printf '%s\\0' '[]' ;;
    *) printf '\\0' ;;
  esac
done`,
	);
}

/**
 * Câblage complet d'un moteur rizin factice : analyse (file) et pipe.
 * À étaler dans les options du service : `...fakeRizinWiring()`.
 */
export const fakeRizinWiring = () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-rizin-"));
	const engine = makeFakeEngine(dir);
	return {
		rizinBin: writeFakeRizin(dir),
		rizinStarter: ({ path, timeoutMs }: { path: string; timeoutMs: number }) =>
			startAnalyzer({ command: [engine.paths.succeeding], cwd: dirname(path), timeoutMs }),
	};
};

export const fakeRizinStarter =
	(kind: "succeeding" | "sleeping" = "succeeding") =>
	({ path, timeoutMs }: { path: string; timeoutMs: number }) => {
		const dir = mkdtempSync(join(tmpdir(), "uv-analyzer-"));
		const engine = makeFakeEngine(dir);
		return startAnalyzer({ command: [engine.paths[kind]], cwd: dirname(path), timeoutMs });
	};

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

/**
 * Faux rizin **complet**. Ajouté ici (en fin de fichier) sans toucher à
 * `writeFakeRizin` : mêmes réponses, plus celles dont le cache de lecture, le
 * listing linéaire, le hex et les patchs ont besoin — `iSj` (sections), `pdj`
 * (désassemblage), `wx`, et `[]` pour toute interrogation `…j` inconnue. Sans
 * elles, chaque commande attend son délai de 20 s et les tests tombent en
 * timeout au lieu d'échouer sur une assertion.
 */
export function writeFakeRizinRich(
	dir: string,
	answers: { aflj?: string; izj?: string; iSj?: string; iSSj?: string } = {},
): string {
	const aflj = answers.aflj ?? '[{"offset":4195088,"name":"main","size":48}]';
	const izj =
		answers.izj ??
		'[{"vaddr":4195016,"string":"BONJOUR","size":7,"section":".dynstr","type":"ascii"}]';
	const iSj = answers.iSj ?? '[{"name":".text","vaddr":4194304,"vsize":4096,"paddr":0,"size":4096,"perm":"r-x"}]';
	const iSSj = answers.iSSj ?? "[]";
	return script(
		dir,
		"rizin-rich",
		`for dernier in "$@"; do :; done
printf "%s" "$$" > "\${dernier}.pid"
printf '\\0'
while IFS= read -r line; do
  # Première commande de la ligne : \`axtj @ 0x…\` doit tomber sur \`axtj\`.
  cmd=\${line%% *}
  case "$cmd" in
    ij) printf '%s\\0' '{"core":{"file":"b","size":32},"bin":{"baddr":4194304}}' ;;
    iSj) printf '%s\\0' '${iSj}' ;;
    iSSj) printf '%s\\0' '${iSSj}' ;;
    pdj) printf '%s\\0' '[{"offset":4212848,"size":1,"bytes":"90","disasm":"nop","opcode":"nop"}]' ;;
    wx) printf 'ok\\0' ;;
    aa|aaa|Po|Ps|afn|CC) printf 'ok\\0' ;;
    drpj) printf '%s\\0' '{"alias_info":[],"reg_info":[{"name":"rax"}]}' ;;
    arj) printf '%s\\0' '{"rax":0,"rip":0}' ;;
    aflj) printf '%s\\0' '${aflj}' ;;
    izj) printf '%s\\0' '${izj}' ;;
    *j) printf '%s\\0' '[]' ;;
    *) printf '\\0' ;;
  esac
done`,
	);
}

/** Câblage complet (analyse + pipe) avec le faux rizin **complet**. */
export const fakeRizinRichWiring = () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-rizin-rich-"));
	const engine = makeFakeEngine(dir);
	return {
		rizinBin: writeFakeRizinRich(dir),
		rizinStarter: ({ path, timeoutMs }: { path: string; timeoutMs: number }) =>
			startAnalyzer({ command: [engine.paths.succeeding], cwd: dirname(path), timeoutMs }),
	};
};

/** Seul le binaire rizin factice : le préchargement réel du service reste en place. */
export const fakeRizinRichBin = (answers: { aflj?: string; izj?: string; iSj?: string; iSSj?: string } = {}) => {
	const dir = mkdtempSync(join(tmpdir(), "uv-rizin-rich-"));
	return { rizinBin: writeFakeRizinRich(dir, answers) };
};

/** `makeHarness`, mais le moteur rizin répond à toutes les commandes de lecture. */
export function makeRichHarness(options: ServiceOptions & { fake?: FakeKind } = {}): Harness {
	const dir = mkdtempSync(join(tmpdir(), "uv-rizin-rich-"));
	return makeHarness({ ...options, rizinBin: writeFakeRizinRich(dir) });
}
