import { parseAddress, type AddressRef, type StringEntry } from "./read-index";

/** Nombre de références par adresse visée, calculé en une passe. */
export type RefCounts = Map<number, number>;

/** Rizin : `axlj` (`[{from, to, type}]`) liste toutes les références ; on les groupe par cible. */
export function countRizinRefs(raw: Array<Record<string, unknown>>): RefCounts {
	const counts: RefCounts = new Map();
	for (const entry of raw) {
		if (typeof entry.from !== "number" || typeof entry.to !== "number") continue;
		counts.set(entry.to, (counts.get(entry.to) ?? 0) + 1);
	}
	return counts;
}

/** rev.ng : l'index `address-xrefs.json` (clé = adresse visée) contient déjà les sites. */
export function countRefsByIndexMap(index: Record<string, AddressRef[]>): RefCounts {
	const counts: RefCounts = new Map();
	for (const [key, refs] of Object.entries(index)) {
		const address = parseAddress(key);
		if (address !== null) counts.set(address, refs.length);
	}
	return counts;
}

/** Sans comptes (échec ou calcul en cours), les chaînes restent sans `refs`. */
export function withRefCounts(strings: StringEntry[], counts: RefCounts | null): StringEntry[] {
	if (counts === null) return strings;
	return strings.map((entry) => {
		const address = parseAddress(entry.address);
		return { ...entry, refs: address === null ? 0 : (counts.get(address) ?? 0) };
	});
}

interface Entry {
	value: RefCounts | null | undefined;
	done: Promise<void>;
}

/**
 * Comptes par projet et génération : calculés une fois, jamais attendus plus
 * de `waitMs` par la liste (elle part sans `refs`, les comptes suivent à
 * l'appel suivant). Un échec est mémorisé comme « indisponible » (`null`).
 */
export class RefCountCache {
	readonly #entries = new Map<string, Entry>();

	async get(project: string, generation: number, compute: () => Promise<RefCounts>, waitMs: number): Promise<RefCounts | null> {
		const key = `${project}:${generation}`;
		let entry = this.#entries.get(key);
		if (!entry) {
			for (const stale of [...this.#entries.keys()]) {
				if (stale.startsWith(`${project}:`)) this.#entries.delete(stale);
			}
			const created: Entry = { value: undefined, done: Promise.resolve() };
			created.done = compute().then(
				(counts) => {
					created.value = counts;
				},
				() => {
					created.value = null;
				},
			);
			this.#entries.set(key, created);
			entry = created;
		}
		if (entry.value === undefined) {
			let timer: ReturnType<typeof setTimeout> | undefined;
			await Promise.race([entry.done, new Promise<void>((resolve) => (timer = setTimeout(resolve, waitMs)))]);
			clearTimeout(timer);
		}
		return entry.value ?? null;
	}
}
