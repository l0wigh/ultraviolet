/**
 * Autocomplétion (C1) — partie pure : découpage, analyse de l'aide rizin,
 * table `uv`. Aucune I/O : le service fournit la sortie d'aide et la garde.
 */
import { describe, expect, test } from "bun:test";
import {
	MAX_ITEMS,
	completeUv,
	currentRizin,
	currentUv,
	helpPrefix,
	parseHelp,
	parseHelpLine,
	splitLine,
} from "../src/command/complete";
import { guardRizin } from "../src/command/rizin-guard";

/** Sortie réelle de `af?` dans le conteneur (rizin 0.9.1). */
const AF_HELP = [
	"Usage: af[?]   # Analyze Functions commands",
	"│ af [<name>]             # Analyze functions recursively (honors `analysis.calls`)",
	"│ afr [<name>]            # Analyze functions recursively",
	"│ af+ <name> [<type>]     # Hand craft a function (requires `afb+`)",
	"│ af-                     # Delete function",
	"│ af-*                    # Delete all function analysis data",
].join("\n");

describe("découpage de la ligne", () => {
	test("premier mot, puis arguments", () => {
		expect(splitLine("af")).toEqual({ segment: "af", word: "af", inArguments: false });
		expect(splitLine("afn x")).toEqual({ segment: "afn x", word: "afn", inArguments: true });
	});

	test("rizin : la commande en cours est le dernier segment", () => {
		expect(splitLine("pd @ 0x10; afn")).toEqual({ segment: "afn", word: "afn", inArguments: false });
		expect(splitLine("pd @ 0x10; afn x")).toEqual({ segment: "afn x", word: "afn", inArguments: true });
	});

	test("préfixe d'aide : 1 à 2 caractères", () => {
		expect(helpPrefix("a")).toBe("a");
		expect(helpPrefix("afn")).toBe("af");
		expect(helpPrefix("")).toBeNull();
	});
});

describe("analyse de l'aide rizin", () => {
	test("une ligne `│ usage  # description`", () => {
		expect(parseHelpLine("│ af [<name>]             # Analyze functions recursively")).toEqual({
			insert: "af ",
			usage: "af [<name>]",
			description: "Analyze functions recursively",
			allowed: true,
		});
	});

	test("les en-têtes et lignes sans description sont ignorés", () => {
		expect(parseHelpLine("Usage: af[?]   # Analyze Functions commands")).toBeNull();
		expect(parseHelpLine("")).toBeNull();
		expect(parseHelpLine("│ truc sans diese")).toBeNull();
	});

	test("dédoublonnage par tête, filtre de garde et limite", () => {
		const all = parseHelp(AF_HELP, () => true);
		expect(all.map((item) => item.usage)).toEqual([
			"af [<name>]",
			"afr [<name>]",
			"af+ <name> [<type>]",
			"af-",
			"af-*",
		]);
		// `af-*` est refusé par la garde (suppression de **toutes** les analyses
		// n'est pas une mutation à adresse) : il ne doit pas être proposé.
		const filtered = parseHelp(AF_HELP, (head) => guardRizin(`${head} @ 0x1000`).ok);
		expect(filtered.map((item) => item.usage)).not.toContain("af-*");
		expect(parseHelp(AF_HELP, () => true, 2)).toHaveLength(2);
	});
});

describe("table uv", () => {
	test("p propose func (nom) et ses alias", () => {
		const items = completeUv("p");
		expect(items.length).toBeGreaterThan(0);
		const names = items.map((item) => item.usage.split(" ")[0]);
		expect(names).toContain("p");
		// `p` est l'alias de `func`, l'insert proposé est bien `p`.
		expect(items[0]!.insert).toBe("p ");
		expect(items[0]!.description).toBe("Create a function at an address");
	});

	test("x propose l'hexdump avant les xrefs", () => {
		const items = completeUv("x");
		expect(items[0]!.usage).toBe("x <address> [length]");
		// `xrefs` commence aussi par « x » : il reste proposé, mais après.
		expect(items.map((item) => item.usage)).toEqual(["x <address> [length]", "xrefs <address|name>"]);
	});

	test("reload existe et ne mute rien", () => {
		const items = completeUv("rel");
		expect(items.map((item) => item.insert)).toContain("reload ");
	});

	test("au plus MAX_ITEMS entrées", () => {
		expect(completeUv("").length).toBeLessThanOrEqual(MAX_ITEMS);
	});

	test("current décrit la commande déjà tapée", () => {
		expect(currentUv("p 0x10017c0 main")).toEqual({
			usage: "p <address> [name]",
			description: "Create a function at an address",
			example: "p 0x10017c0 main",
		});
		expect(currentUv("frobnicate x")).toBeNull();
	});
});

describe("current en mode rizin", () => {
	test("une mutation gagne ` @ <addr>` et un exemple", () => {
		const current = currentRizin("afn x", null);
		expect(current?.usage).toBe("afn x @ <addr>");
		expect(current?.example).toBe("afn @ 0x10017c0");
	});

	test("une commande avec @ déjà tapé n'est pas enrichie", () => {
		expect(currentRizin("afn x @ 0x10017c0", null)?.usage).toBe("afn x @ 0x10017c0");
	});

	test("une lecture n'a pas d'exemple inventé", () => {
		const current = currentRizin("pdg @ 0x10017c0", null);
		expect(current?.usage).toBe("pdg @ 0x10017c0");
		expect(current?.description).toBe("Rizin command");
	});
});
