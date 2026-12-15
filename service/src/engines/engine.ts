/**
 * Abstraction `Engine`.
 *
 * Le service parle à un `Engine` : `GhidraEngine` lance une analyse `analyzeHeadless` et lit le `model.json` produit.
 */

/** Fonction telle que le service l'expose, adresse **déjà dans notre espace**. */
export interface EngineFunction {
	/** Identifiant du moteur : `/function/0x401136:<espace>`. */
	id: string;
	address: string;
	name: string;
	size: number;
}

export type EngineName = "ghidra";

export interface Engine {
	readonly name: EngineName;
	/** Démarre (ou rejoint) le moteur de ce projet. */
	start(projectId: string, binaryPath: string): Promise<void>;
	/** Arrêt propre : fin du processus, libération du projet. */
	stop(projectId: string): Promise<void>;
	/** Santé du processus pour ce projet. */
	health(projectId: string): Promise<boolean>;
	/** Fonctions du binaire, adresses dans l'espace canonique. */
	functions(projectId: string): Promise<EngineFunction[]>;
}

/** Location → adresse numérique (`null` si ce n'est pas une fonction). */
/** `/address/0x10017c0` → 0x10017c0 ; `null` sinon (contrat structurel). */
export function parseAddressTarget(target: string): number | null {
	const match = /^\/address\/(0x[0-9a-fA-F]+)$/.exec(target);
	return match ? Number.parseInt(match[1]!, 16) : null;
}

export function functionAddress(location: string): number | null {
	const match = /^\/function\/(0x[0-9a-fA-F]+)/.exec(location);
	return match ? Number.parseInt(match[1]!, 16) : null;
}
