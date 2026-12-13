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
export type CapabilityFamily = "function" | "local-variable" | "global" | "segment" | "address" | "type" | "decompiler" | "command";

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
	},
	ghidra: {
		function: ["rename", "comment", "signature", "create-function", "delete-function"],
		"local-variable": ["rename", "retype"],
		// ghidra édite une globale par sa cible `/global/0x…` avec les actions génériques
		global: ["rename", "retype"],
		segment: ["rename"],
		address: ["comment", "disassemble", "undefine", "define-data", "define-string"],
		type: [],
		decompiler: [],
		command: ["uv"],
	},
};

/** Ce moteur accepte-t-il cette action sur cette famille ? Inconnu : `false`, jamais d'exception. */
export function supports(engine: EngineName, family: string, action: string): boolean {
	const actions = (CAPABILITIES[engine] as Partial<Record<string, readonly string[]>> | undefined)?.[family];
	return actions?.includes(action) ?? false;
}

/** Corps de `GET /api/uv/capabilities` : une copie, jamais la table partagée. */
export function capabilitiesFor(engine: EngineName): { engine: EngineName; actions: Record<string, string[]> } {
	const actions: Record<string, string[]> = {};
	for (const [family, list] of Object.entries(CAPABILITIES[engine])) actions[family] = [...list];
	return { engine, actions };
}
