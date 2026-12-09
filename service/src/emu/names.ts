/**
 * Noms des adresses émulées (`pcSymbol`, `symbol` des entrées de pile).
 *
 * Le démon ne connaît que des adresses ; les noms viennent de l'**index du
 * moteur courant**. Chaque moteur a sa forme d'index, d'où trois adaptateurs
 * purs (testables sans démon) qui rendent la même liste `EmuSymbol`, et deux
 * fonctions de rendu communes.
 *
 * Convention de nommage, identique aux trois moteurs :
 *   - `pcSymbol` = `main+0x46` quand l'adresse est **dans** une fonction connue,
 *     et simplement `main` quand elle en est le point d'entrée ;
 *   - `symbol` d'une entrée de pile = `main` (sans décalage : une valeur de
 *     pile pointe une fonction, pas une instruction).
 */

export interface EmuSymbol {
	/** Début de la fonction, en adresse du service. */
	start: number;
	/** Dernière adresse occupée si elle est connue (sinon bornée par la suivante). */
	end?: number;
	name: string;
}

/** Normalise et trie par adresse croissante ; ignore les entrées sans nom. */
function sorted(symbols: EmuSymbol[]): EmuSymbol[] {
	return symbols
		.filter((entry) => entry.name.length > 0 && Number.isFinite(entry.start))
		.sort((left, right) => left.start - right.start);
}

/** Index référence : `functions.json` (`address` en `0x…`, `size` facultatif). */
export function symbolsFromRevng(
	functions: readonly { address: string; name: string; size?: number }[],
): EmuSymbol[] {
	const symbols: EmuSymbol[] = [];
	for (const entry of functions) {
		const start = Number.parseInt(entry.address.replace(/^0x/i, ""), 16);
		if (!Number.isFinite(start)) continue;
		symbols.push({
			start,
			name: entry.name,
			...(typeof entry.size === "number" && entry.size > 0 ? { end: start + entry.size } : {}),
		});
	}
	return sorted(symbols);
}

/** Index rizin : fonctions `aflj` déjà parsées (adresses numériques). */
export function symbolsFromRizin(
	functions: readonly { address: number; name: string; size?: number }[],
): EmuSymbol[] {
	return sorted(
		functions.map((entry) => ({
			start: entry.address,
			name: entry.name,
			...(typeof entry.size === "number" && entry.size > 0 ? { end: entry.address + entry.size } : {}),
		})),
	);
}

/**
 * Index ghidra : `entry` en hexadécimal **sans** `0x`, dans l'espace du moteur ;
 * `toCanonical` rebase vers l'espace du service (comme partout ailleurs).
 */
export function symbolsFromGhidra(
	functions: readonly { entry: string; name: string; size?: number }[],
	toCanonical: (address: number) => number,
): EmuSymbol[] {
	const symbols: EmuSymbol[] = [];
	for (const entry of functions) {
		const engineAddress = Number.parseInt(entry.entry, 16);
		if (!Number.isFinite(engineAddress)) continue;
		const start = toCanonical(engineAddress);
		symbols.push({
			start,
			name: entry.name,
			...(typeof entry.size === "number" && entry.size > 0 ? { end: start + entry.size } : {}),
		});
	}
	return sorted(symbols);
}

/** Fonction qui contient `address` (bornée par la suivante faute de taille). */
export function symbolAt(symbols: readonly EmuSymbol[], address: number): EmuSymbol | null {
	let found: EmuSymbol | null = null;
	for (let index = 0; index < symbols.length; index += 1) {
		const entry = symbols[index]!;
		if (entry.start > address) break;
		const next = symbols[index + 1];
		const limit = entry.end ?? (next ? next.start : Number.POSITIVE_INFINITY);
		// Un point d'entrée est toujours « dans » sa fonction, même de taille nulle.
		if (address >= entry.start && address < limit) found = entry;
	}
	return found;
}

/** Écart maximal admis pour le symbole de repli (4 Kio, contrat E5). */
export const PC_SYMBOL_FALLBACK = 0x1000;

/**
 * `main+0x46` (ou `main` sur le point d'entrée), `null` si rien ne contient
 * l'adresse.
 *
 * **Repli** : quand aucune fonction ne contient l'adresse (cas de rizin, où
 * `main` n'est pas une fonction connue), on nomme le symbole connu **le plus
 * proche en dessous**, mais seulement s'il est à moins de 4 Kio — au-delà, un
 * nom serait une invention.
 */
export function pcSymbolFor(symbols: readonly EmuSymbol[], address: number): string | null {
	const entry = symbolAt(symbols, address);
	if (entry) {
		if (address === entry.start) return entry.name;
		return `${entry.name}+0x${(address - entry.start).toString(16)}`;
	}
	let nearest: EmuSymbol | null = null;
	for (const candidate of symbols) {
		if (candidate.start > address) break;
		nearest = candidate;
	}
	if (!nearest) return null;
	const delta = address - nearest.start;
	if (delta <= 0 || delta > PC_SYMBOL_FALLBACK) return null;
	return `${nearest.name}+0x${delta.toString(16)}`;
}

/** `main` si la valeur pointe **dans** une fonction connue, sinon `null`. */
export function pointerSymbol(symbols: readonly EmuSymbol[], value: number): string | null {
	return symbolAt(symbols, value)?.name ?? null;
}
