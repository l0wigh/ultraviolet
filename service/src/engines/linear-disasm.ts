/**
 * Contrat du listing **linéaire** à n'importe quelle adresse (contrat
 * `docs/CONTRACT-disasm.md` § « Listing linéaire »).
 *
 * Ce module ne porte que l'interface `LinearDisassembler`, la ligne brute et les
 * helpers de sections ; la réalisation est `GhidraLinear` (session Ghidra du
 * projet, `ghidra-linear.ts`).
 */

/** Ligne brute, avant la superposition des noms et des fonctions. */
export interface LinearRawLine {
	/** Adresse dans l'espace du service (`0x…`). */
	address: string;
	section: string;
	bytes: string;
	/** Texte rendu par le moteur, adresses **non** encore remplacées par des noms. */
	disasm: string;
	/** `true` si le moteur a pu désassembler une instruction à cette adresse. */
	code: boolean;
	/**
	 * Unité du listing : `code`, `data` (donnée définie) ou `undefined`. Absent : seuls `code` et
	 * `undefined` sont connus (déduit de `code`).
	 */
	kind?: "code" | "data" | "undefined";
}

/**
 * Ce que le service demande à un listing linéaire (docs/CONTRACT-disasm.md). Réalisée par
 * `GhidraLinear` (la session Ghidra du projet).
 */
export interface LinearDisassembler {
	mapped(projectId: string, binaryPath: string, address: number): Promise<boolean>;
	applyBytes(projectId: string, binaryPath: string, address: number, hex: string): Promise<void>;
	assemble(
		projectId: string,
		binaryPath: string,
		address: number,
		asm: string,
	): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; message: string }>;
	instructionsAt(
		projectId: string,
		binaryPath: string,
		address: number,
		minBytes: number,
	): Promise<Array<{ address: number; size: number; text: string }>>;
	hexdump(projectId: string, binaryPath: string, address: number, length: number): Promise<string>;
	lines(projectId: string, binaryPath: string, address: number, before: number, after: number): Promise<LinearRawLine[]>;
	stop(projectId: string): Promise<void>;
	stopAll(): Promise<void>;
}

/**
 * Nom de la section qui contient l'adresse, ou `""` si elle n'est **dans
 * aucune**. Au-delà de la dernière section mappée, le désassemblage continue de décoder et
 * invente un contenu ; répondre `.text` par défaut faisait afficher des lignes
 * `invalid` étiquetées `.text` jusqu'à l'adresse `0x10000000000000000`.
 */
export function sectionOf(sections: Array<{ name: string; start: number; end: number }>, address: number): string {
	const found = sections.find((section) => address >= section.start && address < section.end);
	return found?.name ?? "";
}

/**
 * Retire les lignes hors sections mappées. Un trou **après** l'ancre arrête la
 * liste (la suite ne peut être que du décodage inventé) ; un trou **avant**
 * l'ancre est ignoré, pour ne pas tronquer la fenêtre `before`.
 */
export function trimToMapped<T extends { address: string }>(
	lines: T[],
	sections: Array<{ name: string; start: number; end: number }>,
	anchor: number,
	maxGap = 16,
): T[] {
	if (sections.length === 0) return lines;
	const kept: T[] = [];
	let previous = -1;
	for (const line of lines) {
		const address = Number.parseInt(line.address, 16);
		if (Number.isNaN(address)) continue;
		if (sectionOf(sections, address) === "") {
			// Un trou **avant** l'ancre est ignoré ; un trou après elle arrête la
			// liste, sauf s'il est court (bourrage d'alignement entre deux
			// sections) : on passe alors à la section suivante.
			if (address < anchor) continue;
			if (previous >= 0 && address - previous <= maxGap) continue;
			break;
		}
		kept.push(line);
		previous = address;
	}
	return kept;
}
