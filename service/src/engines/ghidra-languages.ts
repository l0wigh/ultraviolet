/**
 * G5 — catalogue des langages Ghidra, lu dans les `.ldefs` de l'installation.
 *
 * Source : `<ghidraHome>/Ghidra/Processors/<processeur>/data/languages/*.ldefs` (XML). On les lit **à
 * l'exécution**, une fois, et on garde le résultat en mémoire :
 *  - pas de liste figée au build : elle périmerait à chaque mise à jour de Ghidra (nouveaux
 *    processeurs, variantes, compilateurs) et mentirait sur ce que l'import accepte ;
 *  - pas de session JVM : lister les langages par l'API Java demande de démarrer Ghidra (plusieurs
 *    secondes, des centaines de Mo) alors que la page d'import n'a encore aucun projet ;
 *  - lire un XML local est instantané et ne dépend que de l'installation, surchargeable en test.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface GhidraCompiler {
	/** Identifiant de la spécification (`-cspec`) : `gcc`, `windows`, `default`. */
	id: string;
	/** Nom affiché : `Visual Studio`, `default`. */
	name: string;
}

export interface GhidraLanguage {
	/** `x86:LE:64:default` : ce que `-processor` attend. */
	id: string;
	processor: string;
	endian: "LE" | "BE";
	size: number;
	variant: string;
	description: string;
	compilers: GhidraCompiler[];
	/** Testé par l'équipe (x86 32/64, ARM 32, AArch64 64, petit-boutiste) : les autres sont « best effort ». */
	tested: boolean;
}

/** Langages garantis : x86 32/64, ARM 32 LE, AArch64 64 LE. */
const TESTED = [/^x86:LE:(32|64):/, /^ARM:LE:32:/, /^AARCH64:LE:64:/];

export function isTestedLanguage(id: string): boolean {
	return TESTED.some((pattern) => pattern.test(id));
}

const decodeEntities = (value: string): string =>
	value
		.replace(/&lt;/g, "<")
		.replace(/&gt;/g, ">")
		.replace(/&quot;/g, '"')
		.replace(/&apos;/g, "'")
		.replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
		.replace(/&amp;/g, "&");

function attributes(tag: string): Record<string, string> {
	const out: Record<string, string> = {};
	for (const match of tag.matchAll(/([A-Za-z_][\w.-]*)\s*=\s*"([^"]*)"/g)) out[match[1]!] = decodeEntities(match[2]!);
	return out;
}

/** Lit un `.ldefs`. Un XML sans `<language>` (ou illisible) donne une liste vide : jamais d'exception. */
export function parseLdefs(xml: string): GhidraLanguage[] {
	const text = xml.replace(/<!--[\s\S]*?-->/g, "");
	const out: GhidraLanguage[] = [];
	for (const match of text.matchAll(/<language\b([^>]*?)(\/>|>([\s\S]*?)<\/language>)/g)) {
		const attrs = attributes(match[1]!);
		const body = match[3] ?? "";
		const { id, processor } = attrs;
		if (!id || !processor || attrs.deprecated === "true") continue;
		const description = /<description>([\s\S]*?)<\/description>/.exec(body)?.[1];
		const compilers: GhidraCompiler[] = [];
		for (const compiler of body.matchAll(/<compiler\b([^>]*?)\/?>/g)) {
			const parts = attributes(compiler[1]!);
			if (parts.id) compilers.push({ id: parts.id, name: parts.name ?? parts.id });
		}
		out.push({
			id,
			processor,
			endian: attrs.endian === "big" ? "BE" : "LE",
			size: Number.parseInt(attrs.size ?? "", 10) || 0,
			variant: attrs.variant ?? "",
			description: decodeEntities((description ?? "").trim()),
			compilers,
			tested: isTestedLanguage(id),
		});
	}
	return out;
}

const byText = (left: string, right: string): number => left.toLowerCase().localeCompare(right.toLowerCase());

/** Tri du contrat : `tested` d'abord, puis processor, size, variant. */
function compareLanguages(left: GhidraLanguage, right: GhidraLanguage): number {
	if (left.tested !== right.tested) return left.tested ? -1 : 1;
	return byText(left.processor, right.processor) || left.size - right.size || byText(left.variant, right.variant) || byText(left.id, right.id);
}

/** Lit tous les `.ldefs` d'une installation, ou `null` si le dossier des processeurs n'existe pas. */
export function readLanguages(home: string): GhidraLanguage[] | null {
	const processors = join(home, "Ghidra", "Processors");
	if (!existsSync(processors)) return null;
	const byId = new Map<string, GhidraLanguage>();
	for (const processor of readdirSync(processors, { withFileTypes: true })) {
		if (!processor.isDirectory()) continue;
		const dir = join(processors, processor.name, "data", "languages");
		if (!existsSync(dir)) continue;
		for (const file of readdirSync(dir)) {
			if (!file.endsWith(".ldefs")) continue;
			try {
				for (const language of parseLdefs(readFileSync(join(dir, file), "utf8"))) byId.set(language.id, language);
			} catch {
				// Un .ldefs illisible ne retire pas les autres processeurs.
			}
		}
	}
	return [...byId.values()].sort(compareLanguages);
}

/**
 * Catalogue paresseux : le dossier est demandé à chaque appel (`home()`), le résultat est gardé tant
 * que ce dossier ne change pas. Un dossier sans `.ldefs` n'est **pas** mis en cache : l'installation
 * peut apparaître après le démarrage du service.
 */
export class LanguageCatalog {
	readonly #home: () => string;
	#cache: { home: string; languages: GhidraLanguage[] } | null = null;

	constructor(home: () => string) {
		this.#home = home;
	}

	list(): GhidraLanguage[] | null {
		const home = this.#home();
		if (this.#cache?.home === home) return this.#cache.languages;
		const languages = readLanguages(home);
		if (languages === null || languages.length === 0) return null;
		this.#cache = { home, languages };
		return languages;
	}

	find(id: string): GhidraLanguage | undefined {
		return this.list()?.find((language) => language.id === id);
	}
}
