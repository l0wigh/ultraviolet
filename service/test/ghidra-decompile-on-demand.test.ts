/**
 * Décompilation à la demande (G2, docs/CONTRACT-decompile.md) — **aucun Ghidra** : la session
 * est injectée, le `model.json` est un export allégé écrit à la main.
 *
 * Couvre : déclenchement par la session, cache disque (relu par un moteur neuf), invalidation
 * après édition, échec du décompilateur, repli sans session, préchauffage (ordre, une requête à
 * la fois, priorité à l'utilisateur, arrêt), avancement et réécriture du modèle.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { GhidraEngine, type SessionLike } from "../src/engines/ghidra-engine";
import { decompileProgress, parseGhidraModel } from "../src/engines/ghidra-model";

const cleanup: string[] = [];
afterEach(() => {
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Modèle allégé : quatre fonctions de tailles différentes, aucune décompilée. */
const FUNCTIONS = [
	{ entry: "00104000", name: "FUN_00104000", size: 30 },
	{ entry: "00104100", name: "FUN_00104100", size: 10 },
	{ entry: "00104200", name: "FUN_00104200", size: 40 },
	{ entry: "00104300", name: "FUN_00104300", size: 20 },
];

function lightModel(extra: Record<string, unknown> = {}) {
	return {
		modelVersion: 11,
		program: "ls",
		imageBase: "0x100000",
		decompileOnDemand: true,
		functions: FUNCTIONS.map((fn) => ({
			...fn,
			signature: `void ${fn.name}(void)`,
			comment: "",
			returnType: "void",
			c: "",
			decompiled: false,
			tokens: [],
			warnings: [],
			highvars: [],
			params: [],
			locals: [],
		})),
		imports: [],
		exports: [],
		segments: [],
		names: [],
		globals: [],
		strings: [],
		...extra,
	};
}

interface Project {
	root: string;
	binary: string;
	modelPath: string;
	decomp: string;
	script: string;
	calls: () => string[];
}

function project(model: unknown = lightModel()): Project {
	const root = mkdtempSync(join(tmpdir(), "uv-decompile-"));
	cleanup.push(root);
	const dir = join(root, "p1");
	const gpr = join(dir, "ghidra", "ghidra-gpr");
	mkdirSync(gpr, { recursive: true });
	writeFileSync(join(gpr, "uv.gpr"), "");
	const binary = join(dir, "ls");
	writeFileSync(binary, "bin");
	const modelPath = join(dir, "ghidra", "model.json");
	writeFileSync(modelPath, JSON.stringify(model));
	// Faux `analyzeHeadless` du repli sans session : il note son appel et écrit l'instantané demandé.
	const log = join(root, "process.log");
	writeFileSync(log, "");
	const script = join(root, "analyzeHeadless");
	writeFileSync(
		script,
		[
			"#!/bin/sh",
			`echo "$@" >> "${log}"`,
			// derniers arguments : <intent.json> <outDir>
			'for a; do prev="$last"; last="$a"; done',
			// seule l'action `ApplyEdit.java <intent> <outDir>` écrit un instantané (pas un ré-export)
			'case "$*" in *ApplyEdit.java*) ;; *) exit 0 ;; esac',
			'intent="$prev"; out="$last"',
			// l'entrée demandée est dans l'intent : /function/0x<entrée>
			`entry=$(sed -n 's/.*0x\\([0-9a-f]*\\).*/\\1/p' "$intent")`,
			'mkdir -p "$out"',
			`printf '{"name":"FUN_%s","params":[],"locals":[],"highvars":[],"tokens":[],"warnings":[],"signature":"void f(void)","returnType":"void","comment":"","c":"void via_process(void){}","decompiled":true}' "$entry" > "$out/$entry.json"`,
			"",
		].join("\n"),
	);
	chmodSync(script, 0o755);
	return {
		root,
		binary,
		modelPath,
		decomp: join(dir, "ghidra", "decomp"),
		script,
		calls: () => readFileSync(log, "utf8").split("\n").filter(Boolean),
	};
}

const snapshot = (entry: string, overrides: Record<string, unknown> = {}) => ({
	name: `FUN_${entry}`,
	params: [],
	locals: [],
	highvars: [{ name: "iVar1", type: "int", size: 4 }],
	tokens: [{ text: "iVar1", line: 3, col: 6, syntax: "variable" }],
	warnings: [],
	signature: `void FUN_${entry}(void)`,
	returnType: "void",
	comment: "",
	c: `void FUN_${entry}(void)\n{\n  int iVar1;\n}`,
	decompiled: true,
	...overrides,
});

interface FakeSession extends Omit<SessionLike, "alive"> {
	alive: boolean;
	requests: Array<{ op: string; payload: Record<string, unknown> }>;
	closed: number;
	killed: number;
}

/** Fausse session : `decompile` rend l'instantané de `answer` ; `gate` peut retenir une réponse. */
function fakeSession(
	options: {
		answer?: (entry: string) => Record<string, unknown> | Error;
		gate?: (entry: string) => Promise<void> | undefined;
	} = {},
): FakeSession {
	let exit!: (code: number) => void;
	const session: FakeSession = {
		alive: true,
		requests: [],
		closed: 0,
		killed: 0,
		exited: new Promise<number>((resolve) => (exit = resolve)),
		async request(op, payload = {}) {
			session.requests.push({ op, payload });
			if (op === "decompile") {
				const entry = String(payload.address);
				await options.gate?.(entry);
				const answer = (options.answer ?? snapshot)(entry);
				if (answer instanceof Error) throw answer;
				return answer;
			}
			if (op === "apply") return { log: "ApplyEdit: RENAME fonction a -> b @ 00104100\n" };
			return {};
		},
		async close() {
			session.alive = false;
			session.closed += 1;
			exit(0);
		},
		kill() {
			session.alive = false;
			session.killed += 1;
			exit(137);
		},
	};
	return session;
}

const engineFor = (p: Project, session: SessionLike | null, extra: Record<string, unknown> = {}) =>
	new GhidraEngine({
		analyze: p.script,
		scripts: "/app/ghidra-scripts",
		log: () => undefined,
		prewarm: false,
		...(session ? { session: true, sessionFactory: () => session } : { session: false }),
		...extra,
	});

const decompiledOf = async (engine: GhidraEngine, p: Project, entry: string) => {
	const model = await engine.model("p1", p.binary);
	return model!.functions.find((fn) => fn.entry === entry)!;
};

const until = async (check: () => boolean, ms = 3000): Promise<void> => {
	const end = Date.now() + ms;
	while (!check() && Date.now() < end) await Bun.sleep(5);
	expect(check()).toBe(true);
};

describe("modèle allégé", () => {
	test("le modèle déclare le C à la demande et ne porte aucun C", () => {
		const model = parseGhidraModel(JSON.stringify(lightModel()))!;
		expect(model.decompileOnDemand).toBe(true);
		expect(model.functions.every((fn) => fn.c === "" && fn.decompiled === false && fn.tokens.length === 0)).toBe(true);
		expect(decompileProgress(model)).toEqual({ done: 0, total: 4 });
	});

	test("un export complet (ancien projet) est « tout décompilé » : done === total", () => {
		const full = { ...lightModel(), decompileOnDemand: undefined };
		const model = parseGhidraModel(JSON.stringify(full))!;
		// même avec des échecs de décompilation (`decompiled:false`), un export complet n'attend rien
		expect(decompileProgress(model)).toEqual({ done: 4, total: 4 });
	});
});

describe("décompilation à la demande", () => {
	test("une fonction non décompilée déclenche `decompile` dans la session, et le C arrive dans le modèle", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(session.requests).toEqual([{ op: "decompile", payload: { address: "00104100" } }]);
		const fn = await decompiledOf(engine, p, "00104100");
		expect(fn.c).toContain("int iVar1;");
		expect(fn.decompiled).toBe(true);
		expect(fn.highvars).toEqual([{ name: "iVar1", type: "int", size: 4 }]);
		expect(fn.tokens).toHaveLength(1);
		expect(engine.decompileStatus("p1", p.binary)).toEqual({ done: 1, total: 4 });
		await engine.closeSession();
	});

	test("l'adresse peut être donnée avec 0x : même fonction", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "0x104100")).toBe(true);
		expect(session.requests.map((r) => r.payload.address)).toEqual(["00104100"]);
		await engine.closeSession();
	});

	test("une fonction déjà décompilée ne redemande rien", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session);
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		expect(session.requests).toHaveLength(1);
		await engine.closeSession();
	});

	test("deux demandes simultanées pour la même fonction : une seule requête", async () => {
		const p = project();
		let release!: () => void;
		const held = new Promise<void>((resolve) => (release = resolve));
		const session = fakeSession({ gate: () => held });
		const engine = engineFor(p, session);
		const first = engine.ensureDecompiled("p1", p.binary, "00104100");
		const second = engine.ensureDecompiled("p1", p.binary, "00104100");
		await Bun.sleep(10);
		release();
		expect(await Promise.all([first, second])).toEqual([true, true]);
		expect(session.requests).toHaveLength(1);
		await engine.closeSession();
	});

	test("fonction inconnue : false, aucune requête", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00999999")).toBe(false);
		expect(session.requests).toEqual([]);
		await engine.closeSession();
	});

	test("un export complet n'appelle jamais la session", async () => {
		const full = lightModel();
		delete (full as { decompileOnDemand?: boolean }).decompileOnDemand;
		const p = project({ ...full, functions: full.functions.map((fn) => ({ ...fn, c: "void x(void){}", decompiled: true })) });
		const session = fakeSession();
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(session.requests).toEqual([]);
	});

	test("le décompilateur échoue sur la fonction : `decompiled:false` gardé, pas de nouvelle tentative", async () => {
		const p = project();
		const session = fakeSession({ answer: (entry) => snapshot(entry, { c: "", decompiled: false, tokens: [], highvars: [] }) });
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(session.requests).toHaveLength(1);
		const fn = await decompiledOf(engine, p, "00104100");
		expect(fn.c).toBe("");
		expect(fn.decompiled).toBe(false);
		// une tentative faite compte comme traitée : le compteur avance, le préchauffage ne boucle pas
		expect(engine.decompileStatus("p1", p.binary)).toEqual({ done: 1, total: 4 });
		await engine.closeSession();
	});
});

describe("cache disque", () => {
	test("le résultat est écrit dans <projet>/ghidra/decomp/<entrée>.json", async () => {
		const p = project();
		const engine = engineFor(p, fakeSession());
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		expect(readdirSync(p.decomp)).toEqual(["00104100.json"]);
		const saved = JSON.parse(readFileSync(join(p.decomp, "00104100.json"), "utf8"));
		expect(saved.c).toContain("int iVar1;");
		expect(saved.decompiled).toBe(true);
		expect(saved.highvars).toHaveLength(1);
		await engine.closeSession();
	});

	test("un moteur neuf (redémarrage du service) relit le C sur disque sans rien redemander", async () => {
		const p = project();
		const first = engineFor(p, fakeSession());
		await first.ensureDecompiled("p1", p.binary, "00104100");
		await first.closeSession();

		const session = fakeSession();
		const second = engineFor(p, session);
		const fn = await decompiledOf(second, p, "00104100");
		expect(fn.c).toContain("int iVar1;");
		expect(await second.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(session.requests).toEqual([]);
		expect(second.decompileStatus("p1", p.binary)).toEqual({ done: 1, total: 4 });
	});

	test("un fichier illisible est ignoré puis réécrit", async () => {
		const p = project();
		mkdirSync(p.decomp, { recursive: true });
		writeFileSync(join(p.decomp, "00104100.json"), "{pas du json");
		const session = fakeSession();
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(session.requests).toHaveLength(1);
		expect(JSON.parse(readFileSync(join(p.decomp, "00104100.json"), "utf8")).decompiled).toBe(true);
		await engine.closeSession();
	});

	test("l'écriture est atomique : aucun fichier .tmp ne reste", async () => {
		const p = project();
		const engine = engineFor(p, fakeSession());
		await Promise.all(["00104000", "00104100", "00104200"].map((entry) => engine.ensureDecompiled("p1", p.binary, entry)));
		expect(readdirSync(p.decomp).sort()).toEqual(["00104000.json", "00104100.json", "00104200.json"]);
		await engine.closeSession();
	});
});

describe("invalidation par une édition", () => {
	test("une édition de la fonction supprime son C sur disque et le fait redemander", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session);
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		await engine.ensureDecompiled("p1", p.binary, "00104200");
		expect(existsSync(join(p.decomp, "00104100.json"))).toBe(true);

		const result = await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100", value: "b" });
		expect(result.ok).toBe(true);
		// seule la fonction éditée est invalidée
		expect(existsSync(join(p.decomp, "00104100.json"))).toBe(false);
		expect(existsSync(join(p.decomp, "00104200.json"))).toBe(true);
		const edited = await decompiledOf(engine, p, "00104100");
		expect(edited.decompiled).toBe(false);
		expect(edited.c).toBe("");
		expect((await decompiledOf(engine, p, "00104200")).c).toContain("int iVar1;");

		// la prochaine ouverture redécompile l'état courant
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		expect(session.requests.filter((r) => r.op === "decompile").map((r) => r.payload.address)).toEqual(["00104100", "00104200", "00104100"]);
		await engine.closeSession();
	});

	// 0x104200 (taille 40) appelle 0x104100 à 0x104210 ; 0x104000 la référence par pointeur (0x104008) ; 0x104300 n'y touche pas.
	const callerModel = () =>
		lightModel({
			xrefs: [
				{ from: "00104210", to: "00104100", type: "UNCONDITIONAL_CALL", isCall: true, targetFunction: "00104100" },
				{ from: "00104008", to: "00104100", type: "DATA", isCall: false, targetFunction: null },
				{ from: "00104310", to: "00104000", type: "UNCONDITIONAL_CALL", isCall: true, targetFunction: "00104000" },
			],
			calls: [{ entry: "00104200", callees: [{ site: "00104210", to: "00104100", name: "FUN_00104100" }] }],
		});

	test("renommer une fonction invalide le C de ses appelants (références du modèle), pas celui des autres", async () => {
		const p = project(callerModel());
		const session = fakeSession();
		const engine = engineFor(p, session);
		for (const entry of ["00104000", "00104100", "00104200", "00104300"]) await engine.ensureDecompiled("p1", p.binary, entry);
		const result = await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100", value: "b" });
		expect(result.ok).toBe(true);
		expect(existsSync(join(p.decomp, "00104100.json"))).toBe(false); // la fonction elle-même
		expect(existsSync(join(p.decomp, "00104200.json"))).toBe(false); // appelant (xref d'appel + calls[])
		expect(existsSync(join(p.decomp, "00104000.json"))).toBe(false); // référence par pointeur
		expect(existsSync(join(p.decomp, "00104300.json"))).toBe(true); // 0x104300 n'y fait pas référence
		expect((await decompiledOf(engine, p, "00104200")).decompiled).toBe(false);
		expect((await decompiledOf(engine, p, "00104300")).decompiled).toBe(true);
		// la prochaine lecture de l'appelant redécompile (le nouveau nom est dans le jeton)
		await engine.ensureDecompiled("p1", p.binary, "00104200");
		expect(session.requests.filter((r) => r.op === "decompile").map((r) => r.payload.address).slice(-1)).toEqual(["00104200"]);
		await engine.closeSession();
	});

	test("la cible du service porte un suffixe d'espace (`:ram`) : les appelants sont invalidés quand même", async () => {
		const p = project(callerModel());
		const engine = engineFor(p, fakeSession());
		for (const entry of ["00104100", "00104200"]) await engine.ensureDecompiled("p1", p.binary, entry);
		await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100:ram", value: "b" });
		expect(existsSync(join(p.decomp, "00104200.json"))).toBe(false);
		await engine.closeSession();
	});

	test("un renommage de membre (paramètre, locale) ou un commentaire ne touche pas les appelants", async () => {
		const p = project(callerModel());
		const engine = engineFor(p, fakeSession());
		for (const entry of ["00104100", "00104200"]) await engine.ensureDecompiled("p1", p.binary, entry);
		await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100/param/0", value: "x" });
		await engine.applyEdit("p1", p.binary, { action: "comment", target: "/function/0x104100", value: "x" });
		expect(existsSync(join(p.decomp, "00104200.json"))).toBe(true);
		await engine.closeSession();
	});

	test("changer la signature d'une fonction invalide aussi ses appelants (arguments, retour)", async () => {
		const p = project(callerModel());
		const engine = engineFor(p, fakeSession());
		for (const entry of ["00104100", "00104200"]) await engine.ensureDecompiled("p1", p.binary, entry);
		await engine.applyEdit("p1", p.binary, { action: "signature", target: "/function/0x104100", value: "int b(int)" });
		expect(existsSync(join(p.decomp, "00104200.json"))).toBe(false);
		await engine.closeSession();
	});

	test("un résultat de l'appelant demandé avant le renommage et rendu après est jeté, puis redemandé", async () => {
		const p = project(callerModel());
		let release!: () => void;
		const held = new Promise<void>((resolve) => (release = resolve));
		let gated = false;
		const session = fakeSession({
			gate: (entry) => {
				if (entry === "00104200" && !gated) {
					gated = true;
					return held;
				}
				return undefined;
			},
		});
		const engine = engineFor(p, session);
		const pending = engine.ensureDecompiled("p1", p.binary, "00104200"); // C d'avant le renommage, retenu
		await until(() => session.requests.some((r) => r.op === "decompile"));
		await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100", value: "b" });
		release();
		await pending;
		const decompiles = session.requests.filter((r) => r.op === "decompile" && r.payload.address === "00104200");
		expect(decompiles).toHaveLength(2); // le résultat périmé n'a pas été gardé
		await engine.closeSession();
	});

	test("une adresse à l'intérieur d'une fonction (commentaire d'instruction) invalide la fonction qui la contient", async () => {
		const p = project();
		const engine = engineFor(p, fakeSession());
		await engine.ensureDecompiled("p1", p.binary, "00104000"); // taille 30 : 0x104000..0x10401d
		await engine.applyEdit("p1", p.binary, { action: "comment", target: "0x104010", value: "x" });
		expect(existsSync(join(p.decomp, "00104000.json"))).toBe(false);
		await engine.closeSession();
	});

	test("un résultat arrivé après une édition de la même fonction est jeté, puis redemandé", async () => {
		const p = project();
		const gates: Array<() => void> = [];
		const session = fakeSession({
			gate: () => new Promise<void>((resolve) => gates.push(resolve)),
			answer: (entry) => snapshot(entry, { c: `void v${gates.length}(void){}` }),
		});
		const engine = engineFor(p, session);
		const pending = engine.ensureDecompiled("p1", p.binary, "00104100");
		await until(() => gates.length === 1);
		// l'édition survient pendant que la décompilation est en vol (ancien état)
		await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100", value: "b" });
		gates[0]!();
		await until(() => gates.length === 2); // la requête périmée est écartée : on redemande
		gates[1]!();
		expect(await pending).toBe(true);
		expect(session.requests.filter((r) => r.op === "decompile")).toHaveLength(2);
		const fn = await decompiledOf(engine, p, "00104100");
		expect(fn.c).toBe("void v2(void){}");
		expect(JSON.parse(readFileSync(join(p.decomp, "00104100.json"), "utf8")).c).toBe("void v2(void){}");
		await engine.closeSession();
	});

	test("reexport (modèle réécrit) vide tout le cache disque", async () => {
		const p = project();
		const engine = engineFor(p, fakeSession());
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		await engine.ensureDecompiled("p1", p.binary, "00104200");
		expect(readdirSync(p.decomp)).toHaveLength(2);
		await engine.reexport("p1", p.binary);
		expect(existsSync(p.decomp)).toBe(false);
		await engine.closeSession();
	});

	test("le modèle réécrit par un export fait redemander ce que le disque ne porte plus", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session);
		await engine.ensureDecompiled("p1", p.binary, "00104100");
		await engine.reexport("p1", p.binary);
		writeFileSync(p.modelPath, JSON.stringify(lightModel())); // ce que l'export allégé écrit
		expect(engine.decompileStatus("p1", p.binary)).toEqual({ done: 0, total: 4 });
		await engine.closeSession();
	});
});

describe("repli sans session", () => {
	test("sans session, un processus ApplyEdit (action decompile) rend le C ; il est mis en cache", async () => {
		const p = project();
		const engine = engineFor(p, null);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		const fn = await decompiledOf(engine, p, "00104100");
		expect(fn.c).toBe("void via_process(void){}");
		expect(p.calls()).toHaveLength(1);
		expect(p.calls()[0]).toContain("ApplyEdit.java");
		expect(p.calls()[0]).not.toContain("ExportModel.java"); // aucun ré-export : seulement la fonction
		expect(existsSync(join(p.decomp, "00104100.json"))).toBe(true);
	});

	test("session défaillante : elle est tuée, le processus prend le relais", async () => {
		const p = project();
		const session = fakeSession({ answer: () => new Error("session exited") });
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(true);
		expect(session.killed).toBe(1);
		expect((await decompiledOf(engine, p, "00104100")).c).toBe("void via_process(void){}");
	});

	test("les processus de repli sont sérialisés (un `.gpr` ne s'ouvre pas deux fois)", async () => {
		const p = project();
		const engine = engineFor(p, null);
		const results = await Promise.all(["00104000", "00104100", "00104200"].map((entry) => engine.ensureDecompiled("p1", p.binary, entry)));
		expect(results).toEqual([true, true, true]);
		expect(p.calls()).toHaveLength(3);
	});

	test("unknown-function de la session : false, sans tuer la session ni lancer de processus", async () => {
		const p = project();
		const session = fakeSession({ answer: () => new Error("unknown-function: aucune fonction") });
		const engine = engineFor(p, session);
		expect(await engine.ensureDecompiled("p1", p.binary, "00104100")).toBe(false);
		expect(session.killed).toBe(0);
		expect(p.calls()).toEqual([]);
		await engine.closeSession();
	});

	test("l'ancien chemin d'édition garde un export complet (le C n'est pas perdu)", async () => {
		const p = project();
		const engine = engineFor(p, null);
		await engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104100", value: "b" });
		const call = p.calls()[0]!;
		expect(call).toContain("ExportModel.java");
		expect(call).not.toContain("skipDecompile");
	});
});

describe("préchauffage", () => {
	const warm = (p: Project, session: SessionLike, extra: Record<string, unknown> = {}) => engineFor(p, session, { prewarm: true, ...extra });

	test("après l'ouverture de la session : toutes les fonctions, par taille croissante, une requête à la fois", async () => {
		const p = project();
		let inFlight = 0;
		let maxInFlight = 0;
		const session = fakeSession({
			gate: async () => {
				inFlight += 1;
				maxInFlight = Math.max(maxInFlight, inFlight);
				await Bun.sleep(3);
				inFlight -= 1;
			},
		});
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		await until(() => engine.decompileStatus("p1", p.binary)!.done === 4);
		// tailles 10, 20, 30, 40
		expect(session.requests.map((r) => r.payload.address)).toEqual(["00104100", "00104300", "00104000", "00104200"]);
		expect(maxInFlight).toBe(1);
		expect(readdirSync(p.decomp)).toHaveLength(4);
		await engine.closeSession();
	});

	test("la progression avance de 0 à total pendant le préchauffage", async () => {
		const p = project();
		const seen: number[] = [];
		const session = fakeSession({ gate: () => Bun.sleep(8) });
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		const deadline = Date.now() + 3000;
		while (Date.now() < deadline) {
			const status = engine.decompileStatus("p1", p.binary)!;
			if (seen.at(-1) !== status.done) seen.push(status.done);
			if (status.done === status.total) break;
			await Bun.sleep(2);
		}
		expect(seen[0]).toBe(0);
		expect(seen.at(-1)).toBe(4);
		expect(seen.length).toBeGreaterThan(2);
		await engine.closeSession();
	});

	test("une requête utilisateur passe devant les fonctions restantes du préchauffage", async () => {
		const p = project();
		const releases: Array<() => void> = [];
		const order: string[] = [];
		const session = fakeSession({
			gate: (entry) => {
				order.push(entry);
				return new Promise<void>((resolve) => releases.push(resolve));
			},
		});
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		await until(() => order.length === 1); // le préchauffage a commencé : 00104100 (la plus petite) est en vol
		const user = engine.ensureDecompiled("p1", p.binary, "00104200"); // la plus grande : dernière du préchauffage
		await until(() => order.length === 2); // la requête de l'utilisateur est partie sans attendre les autres
		expect(order).toEqual(["00104100", "00104200"]);
		releases[0]!(); // la fonction du préchauffage en vol finit…
		await Bun.sleep(60);
		expect(order).toEqual(["00104100", "00104200"]); // …et le préchauffage attend tant que l'utilisateur est servi
		releases[1]!();
		expect(await user).toBe(true);
		// le préchauffage reprend ensuite, sans refaire la fonction de l'utilisateur
		let released = 2;
		const deadline = Date.now() + 3000;
		while (engine.decompileStatus("p1", p.binary)!.done < 4 && Date.now() < deadline) {
			while (released < releases.length) releases[released++]!();
			await Bun.sleep(2);
		}
		expect(engine.decompileStatus("p1", p.binary)).toEqual({ done: 4, total: 4 });
		expect(order.filter((entry) => entry === "00104200")).toHaveLength(1);
		expect(order.slice(0, 2)).toEqual(["00104100", "00104200"]);
		await engine.closeSession();
	});

	test("une édition en cours retient aussi le préchauffage", async () => {
		const p = project();
		const order: string[] = [];
		const releases: Array<() => void> = [];
		const session = fakeSession({
			gate: (entry) => {
				order.push(entry);
				return new Promise<void>((resolve) => releases.push(resolve));
			},
		});
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		await until(() => order.length === 1);
		const edit = engine.applyEdit("p1", p.binary, { action: "rename", target: "/function/0x104200", value: "b" });
		await Bun.sleep(20);
		releases[0]!(); // le préchauffage en vol finit ; l'édition (userBusy) l'emporte sur la fonction suivante
		await edit;
		expect(session.requests.map((r) => r.op).slice(0, 2)).toEqual(["decompile", "apply"]);
		await engine.closeSession();
	});

	test("fermer la session arrête le préchauffage", async () => {
		const p = project();
		const releases: Array<() => void> = [];
		const session = fakeSession({ gate: () => new Promise<void>((resolve) => releases.push(resolve)) });
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		await until(() => releases.length === 1);
		await engine.closeSession("p1");
		releases[0]!();
		await Bun.sleep(50);
		expect(session.requests.filter((r) => r.op === "decompile")).toHaveLength(1);
	});

	test("un échec arrête le préchauffage (pas de boucle sur une session cassée)", async () => {
		const p = project();
		const session = fakeSession({ answer: () => new Error("session exited") });
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		await Bun.sleep(80);
		expect(session.requests.filter((r) => r.op === "decompile")).toHaveLength(1);
	});

	test("pas de préchauffage pour un export complet", async () => {
		const full = lightModel();
		delete (full as { decompileOnDemand?: boolean }).decompileOnDemand;
		const p = project(full);
		const session = fakeSession();
		const engine = warm(p, session);
		await engine.openSession("p1", p.binary);
		await Bun.sleep(30);
		expect(session.requests).toEqual([]);
		await engine.closeSession();
	});

	test("préchauffage désactivé (UV_GHIDRA_PREWARM=0 / option) : rien en tâche de fond", async () => {
		const p = project();
		const session = fakeSession();
		const engine = engineFor(p, session); // prewarm:false
		await engine.openSession("p1", p.binary);
		await Bun.sleep(30);
		expect(session.requests).toEqual([]);
		await engine.closeSession();
	});

	test("reexport rouvre la session et relance le préchauffage sur le nouveau modèle", async () => {
		const p = project();
		const sessions: FakeSession[] = [];
		const engine = new GhidraEngine({
			analyze: p.script,
			scripts: "/app/ghidra-scripts",
			log: () => undefined,
			prewarm: true,
			session: true,
			sessionFactory: () => {
				const next = fakeSession();
				sessions.push(next);
				return next;
			},
		});
		await engine.openSession("p1", p.binary);
		await until(() => engine.decompileStatus("p1", p.binary)!.done === 4);
		// le faux analyzeHeadless n'écrit pas de modèle : on réécrit ce que l'export allégé produirait
		await engine.reexport("p1", p.binary);
		writeFileSync(p.modelPath, JSON.stringify(lightModel()));
		engine.invalidate("p1", p.binary);
		await until(() => sessions.length === 2);
		await until(() => engine.decompileStatus("p1", p.binary)!.done === 4);
		expect(sessions[1]!.requests.filter((r) => r.op === "decompile")).toHaveLength(4);
		await engine.closeSession();
	});
});

test("le dossier du cache est à côté du modèle", () => {
	const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
	expect(engine.decompDir("p1", "/data/projects/p1/ls")).toBe(join(dirname("/data/projects/p1/ls"), "ghidra", "decomp"));
});
