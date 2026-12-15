/**
 * Capacités par moteur : **le seul endroit** qui dit ce que Rizin et Ghidra savent faire
 * (G3, `docs/CONTRACT-capabilities.md`).
 *
 * Trois lecteurs, une seule source :
 *  - `GET /api/uv/capabilities` renvoie `capabilitiesFor(moteur)` ;
 *  - chaque refus `422 unsupported-for-engine` de `service.ts` demande `supports(moteur, famille, action)` ;
 *  - l'interface masque les actions que la table n'accorde pas (`web/src/lib/capabilities.ts`).
 *
 * RÈGLE : un bloc qui ajoute une capacité **met à jour cette table** (et le contrat, et
 * `web/src/test/capabilities.fixture.json`, que `capabilities.test.ts` compare à la table).
 * C'est un critère de revue.
 *
 * Une action absente n'est pas « jamais possible » : elle n'est pas proposée pour **ce moteur**.
 * Les refus par cible (`unsupported-target`, 409 de conflit de nom…) restent au service.
 */
import type { EngineName } from "./engines/engine";

/** Famille de cible, telle que l'interface la manipule (voir le contrat pour la correspondance avec les cibles PTML). */
export type CapabilityFamily = "function" | "local-variable" | "global" | "segment" | "address" | "type" | "decompiler" | "command" | "symbols" | "search" | "analysis" | "scripts" | "interop" | "diff";

export type EngineCapabilities = Record<CapabilityFamily, readonly string[]>;

export const CAPABILITIES: Readonly<Record<EngineName, Readonly<EngineCapabilities>>> = {
	rizin: {
		// `info` : `GET /api/uv/rizin/function` (attributs, convention d'appel, noreturn)
		function: ["rename", "comment", "signature", "create-function", "delete-function", "set-cc", "noreturn", "clear-noreturn", "info"],
		"local-variable": ["rename", "retype"],
		global: ["create-global", "convert-global", "rename-global", "retype-global", "delete-global", "rename-flag"],
		segment: [],
		address: ["comment", "undefine", "define-data", "define-string"],
		// `info` : `GET /api/uv/rizin/type` (déclaration, usages)
		type: ["create-type", "edit-type", "delete-type", "info"],
		// `options` : `GET` et `PUT /api/uv/rizin/options`
		decompiler: ["options"],
		// `uv` : langage uv ; `native` : commandes rizin gardées (`rz …`) ; `rz` : le mode `rz>`
		command: ["uv", "native", "rz"],
		// G9 : arbre, bookmarks, références manuelles et types de commentaire sont propres à Ghidra.
		symbols: [],
		// G10 : la recherche multi-modes (`POST /api/uv/search` avec `mode`) est propre à Ghidra ; le `GET` historique reste commun.
		search: [],
		// G11 (`docs/CONTRACT-analysis.md`) : contrôle de l'analyse, propre à Ghidra.
		analysis: [],
		// G12 (`docs/CONTRACT-scripts.md`) : scripts Ghidra, propres à Ghidra.
		scripts: [],
		// G13 (`docs/CONTRACT-interop.md`) : archives `.gzf`, export `gzf` / SARIF / C, import SARIF — propres à Ghidra.
		interop: [],
		// G14 (`docs/CONTRACT-diff.md`) : diff de versions (Version Tracking), propre à Ghidra.
		diff: [],
	},
	ghidra: {
		// G7 (`docs/CONTRACT-function-attrs.md`) : attributs (`set-cc`…`varargs`), `GET …/functions/<id>/attributes`,
		// `GET` et `POST …/functions/<id>/frame` (`frame`, `edit-frame`). Pas de `info` : c'est `rizin/function`.
		function: [
			"rename",
			"comment",
			"signature",
			"create-function",
			"delete-function",
			"set-cc",
			"noreturn",
			"clear-noreturn",
			"inline",
			"varargs",
			"attributes",
			"frame",
			"edit-frame",
		],
		// G8 (`docs/CONTRACT-decompiler-advanced.md`) : `split-var` et `merge-vars` (`POST /edits`, jeton `t<index>` du C).
		"local-variable": ["rename", "retype", "split-var", "merge-vars"],
		// ghidra édite une globale par sa cible `/global/0x…` avec les actions génériques ; G9 : `rename-global` /
		// `rename-flag` (cible `/address/0x…`) renomment le label (`symbols.labelRename`)
		global: ["rename", "retype", "rename-global", "rename-flag"],
		segment: ["rename"],
		// G8 : `convert` / `equate` sur un opérande scalaire, `call-override` sur une instruction d'appel.
		address: ["comment", "disassemble", "undefine", "define-data", "define-string", "convert", "equate", "call-override", "create-name", "delete-name", "rename-flag"],
		// Data Type Manager (G6, `docs/CONTRACT-types.md`) : pas de `info` (`GET /api/uv/rizin/type` est propre à Rizin)
		type: ["list", "get", "create-type", "edit-type", "delete-type", "apply-type", "auto-struct", "import-header", "archives", "target-type"],
		// G8 : `GET` et `PUT /api/uv/decompiler/options`, `GET /api/uv/decompile/slice`. `rizin/options` reste propre à Rizin.
		decompiler: ["options", "slice"],
		command: ["uv"],
		// G9 (`docs/CONTRACT-symbols.md`) : `GET /symbols/tree`, `GET`/`POST`/`DELETE /bookmarks`, `POST`/`DELETE /references`,
		// et `kind` du commentaire d'adresse (`comment-kinds`).
		symbols: ["tree", "bookmarks", "bookmark-add", "bookmark-delete", "reference-add", "reference-delete", "comment-kinds"],
		// G10 (`docs/CONTRACT-search.md`) : un mode de `POST /api/uv/search` par action.
		search: ["bytes", "instruction", "scalar", "text", "strings"],
		// G11 (`docs/CONTRACT-analysis.md`) : une action par groupe de routes `/api/uv/analysis/*` et `…/debug-info`.
		analysis: ["options", "set-options", "run", "cancel", "fid", "fid-populate", "debug-info", "log"],
		// G12 (`docs/CONTRACT-scripts.md`) : bibliothèque (list, read, write), exécution (run) et arrêt (stop).
		scripts: ["list", "read", "write", "run", "stop"],
		// G13 (`docs/CONTRACT-interop.md`) : `import-gzf` (`POST /projects` d'un `.gzf`), `export-gzf` / `export-sarif` / `export-c`
		// (`GET /projects/:id/export?format=`), `import-sarif` (`POST /projects/:id/import-sarif`).
		interop: ["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"],
		// G14 (`docs/CONTRACT-diff.md`) : `compare` = `POST /api/uv/diff` (+ suivi, annulation, C d'une fonction) ; `apply` = `POST /api/uv/diff/apply`.
		diff: ["compare", "apply"],
	},
};

/**
 * Famille `emulator` (G5) : l'émulateur (Qiling) et l'onglet Debug ne savent faire que de l'**x86**.
 * Elle dépend du **langage du projet**, pas du moteur, donc elle n'est pas dans `CAPABILITIES` :
 *  - langage inconnu (projet rizin, projet ghidra d'avant G5 sans modèle lisible) : famille **absente**,
 *    l'interface ne masque rien (`canDoIfDeclared`) ;
 *  - langage `x86:…` : `emulator: ["debug"]` ;
 *  - tout autre langage (`ARM:…`, `AARCH64:…`, `MIPS:…`) : `emulator: []`, le Debug se masque.
 */
export const EMULATOR_FAMILY = "emulator";

/** Le langage Ghidra est-il de la famille x86 (`x86:LE:64:default`) ? */
export function isX86Language(language: string): boolean {
	return language.startsWith("x86:");
}

/**
 * Ce moteur accepte-t-il cette action sur cette famille ? Inconnu : `false`, jamais d'exception.
 * `language` (langage Ghidra du projet) ne sert qu'à la famille `emulator`.
 */
export function supports(engine: EngineName, family: string, action: string, language?: string): boolean {
	if (family === EMULATOR_FAMILY) return action === "debug" && (language === undefined || isX86Language(language));
	const actions = (CAPABILITIES[engine] as Partial<Record<string, readonly string[]>> | undefined)?.[family];
	return actions?.includes(action) ?? false;
}

/** Corps de `GET /api/uv/capabilities` : une copie, jamais la table partagée. */
export function capabilitiesFor(
	engine: EngineName,
	language?: string,
): { engine: EngineName; actions: Record<string, string[]> } {
	const actions: Record<string, string[]> = {};
	for (const [family, list] of Object.entries(CAPABILITIES[engine])) actions[family] = [...list];
	// G5 : `emulator` n'est publiée que si le langage du projet est connu (sinon l'interface ne masque rien).
	if (language !== undefined) actions[EMULATOR_FAMILY] = supports(engine, EMULATOR_FAMILY, "debug", language) ? ["debug"] : [];
	return { engine, actions };
}
