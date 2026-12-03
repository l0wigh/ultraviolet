/**
 * Autocomplétion (C1) — partie pure : découpage, analyse de l'aide rizin,
 * table `uv`. Aucune I/O : le service fournit la sortie d'aide et la garde.
 *
 * Les sorties d'aide utilisées ici sont **réelles**, relevées dans le
 * conteneur (rizin 0.9.1) : `af?`, `afn?`, `pd?`, `pdg?`.
 */
import { describe, expect, test } from "bun:test";
import {
	MAX_ITEMS,
	completeRizin,
	completeUv,
	currentFromHelp,
	currentUv,
	exampleFromUsage,
	parseHelp,
	parseHelpLine,
	splitLine,
} from "../src/command/complete";
import { guardRizin } from "../src/command/rizin-guard";

/** `af?` (réel). */
const AF_HELP = [
	"Usage: af[?]   # Analyze Functions commands",
	"│ af [<name>]             # Analyze functions recursively (honors `analysis.calls`)",
	"│ afr [<name>]            # Analyze functions recursively",
	"│ af+ <name> [<type>]     # Hand craft a function (requires `afb+`)",
	"│ af-                     # Delete function",
	"│ af-*                    # Delete all function analysis data",
].join("\n");

/** `afn?` (réel). */
const AFN_HELP = [
	"Usage: afn[as]   # Analyze function names",
	"│ afn <new name> # Rename function at current seek",
	"│ afna           # Suggest a name for the function in current seek",
	"│ afns[j]        # Print all strings referenced by the function in current seek",
].join("\n");

/** `pd?` (réel, extrait). */
const PD_HELP = [
	"Usage: pd[?]   # Print Disassembly",
	"│ pd[jqt] [<n_instrs>]  # Disassemble N instructions (can be negative)",
	"│ pda[jq=]              # Disassemble all possible opcodes (byte per byte)",
	"│ pdb[jJ]               # Disassemble basic block",
	"│ pdC [<n_instrs>]      # Prints the comments found in N instructions",
].join("\n");

/** `pdg?` (réel). */
const PDG_HELP = [
	"Usage: pdg[?]   # Native Ghidra decompiler and Sleigh Disassembler plugin",
	"│ pdg         # Decompile current function with the Ghidra decompiler",
	"│ pdgd        # Dump the debug XML Dump",
].join("\n");

const allowed = (head: string) => guardRizin(`${head} @ 0x10017c0`).ok || guardRizin(head).ok;

const heads = (items: Array<{ usage: string }>) => items.map((item) => item.usage.split(/\s+/, 1)[0]!);

describe("découpage de la ligne", () => {
	test("premier mot, puis arguments", () => {
		expect(splitLine("af")).toEqual({ segment: "af", word: "af", inArguments: false });
		expect(splitLine("afn x")).toEqual({ segment: "afn x", word: "afn", inArguments: true });
	});

	test("rizin : la commande en cours est le dernier segment", () => {
		expect(splitLine("pdg @ main;afn")).toEqual({ segment: "afn", word: "afn", inArguments: false });
		expect(splitLine("pdg @ main;afn x")).toEqual({ segment: "afn x", word: "afn", inArguments: true });
	});
});

describe("analyse de l'aide rizin", () => {
	test("une ligne `│ usage  # description`", () => {
		expect(parseHelpLine("│ afn <new name> # Rename function at current seek")).toEqual({
			insert: "afn ",
			usage: "afn <new name>",
			description: "Rename function at current seek",
			allowed: true,
		});
	});

	test("les en-têtes et lignes sans description sont ignorés", () => {
		expect(parseHelpLine("Usage: af[?]   # Analyze Functions commands")).toBeNull();
		expect(parseHelpLine("")).toBeNull();
		expect(parseHelpLine("│ truc sans diese")).toBeNull();
	});

	test("filtre de garde : `af-*` n'est jamais proposé", () => {
		const filtered = parseHelp(AF_HELP, allowed);
		expect(filtered.map((item) => item.usage)).not.toContain("af-*");
	});
});

describe("items : filtrés par le mot tapé en entier", () => {
	test("`afn` ne propose que des `afn*`", () => {
		const items = completeRizin(AFN_HELP, "afn", allowed);
		expect(heads(items)).toEqual(["afn", "afna", "afns[j]"]);
		// Et surtout : aucune entrée `af`/`afr`/`af+`, que le parent proposait.
		expect(heads(items).every((head) => head.startsWith("afn"))).toBe(true);
	});

	test("`pd` propose des `pd*`", () => {
		const items = completeRizin(PD_HELP, "pd", allowed);
		expect(items.length).toBeGreaterThan(1);
		expect(heads(items).every((head) => head.startsWith("pd"))).toBe(true);
	});

	test("le parent ne sert que de repli, et reste filtré par le mot", () => {
		// `af?` contient `af`, `afr`… : filtré par `afn`, il ne reste rien.
		expect(completeRizin(AF_HELP, "afn", allowed)).toEqual([]);
	});

	test("au plus MAX_ITEMS entrées", () => {
		expect(completeRizin(PD_HELP, "pd", allowed, 2)).toHaveLength(2);
	});
});

describe("current : la vraie commande, pas un texte générique", () => {
	test("`afn x` → usage d'origine + ` @ <addr>`, vraie description, exemple valide", () => {
		const current = currentFromHelp("afn x", AFN_HELP);
		expect(current?.usage).toBe("afn <new name> @ <addr>");
		expect(current?.description).toContain("Rename function at current seek");
		expect(current?.example).toBe("afn my_func @ 0x10017c0");
		// L'exemple doit **passer la garde** : c'est ce qu'un utilisateur va taper.
		expect(guardRizin(current!.example).ok).toBe(true);
	});

	test("le segment rizin après `;` donne le même résultat", () => {
		const { segment, word } = splitLine("pdg @ main;afn x");
		expect(currentFromHelp(segment, AFN_HELP)?.usage).toBe("afn <new name> @ <addr>");
		expect(completeRizin(AFN_HELP, word, allowed).map((item) => item.usage)).toContain("afn <new name>");
	});

	test("une lecture : usage et description réels, sans ` @ ` obligatoire", () => {
		const current = currentFromHelp("pdg @ 0x10017c0", PDG_HELP);
		expect(current?.usage).toBe("pdg");
		expect(current?.description).toBe("Decompile current function with the Ghidra decompiler");
		expect(current?.example).toBe("pdg");
	});

	test("repli générique seulement quand l'aide ne dit rien", () => {
		const current = currentFromHelp("afn x", null);
		expect(current?.usage).toBe("afn x @ <addr>");
		expect(current?.description).toContain("Mutating rizin command");
	});

	test("l'exemple retire les groupes optionnels et remplit les placeholders", () => {
		expect(exampleFromUsage("pd[jqt] [<n_instrs>]", false)).toBe("pd 5");
		expect(exampleFromUsage("afn <new name>", true)).toBe("afn my_func @ 0x10017c0");
	});
});

describe("table uv", () => {
	test("p propose func (alias) et sa description", () => {
		const items = completeUv("p");
		expect(items[0]!.insert).toBe("p ");
		expect(items[0]!.usage).toBe("p <address> [name]");
	});

	test("x propose l'hexdump avant les xrefs", () => {
		const items = completeUv("x");
		expect(items.map((item) => item.usage)).toEqual(["x <address> [length]", "xrefs <address|name>"]);
	});

	test("reload existe", () => {
		expect(completeUv("rel").map((item) => item.insert)).toContain("reload ");
	});

	test("au plus MAX_ITEMS entrées", () => {
		expect(completeUv("").length).toBeLessThanOrEqual(MAX_ITEMS);
	});

	test("les têtes d'écriture rizin entre crochets passent la garde (`wx[f]` → `wx`)", () => {
		const help = [
			"│ wx[f]   # Write hex bytes",
			"│ wa[ifo]   # Write assembled instructions",
			"│ waf <file>   # Assemble a file",
			"│ wt <file>   # Write to file",
		].join("\n");
		const allow = (head: string) => guardRizin(`${head} @ 0x10017c0`).ok;
		const items = completeRizin(help, "w", allow);
		expect(items.map((item) => item.insert)).toEqual(["wx ", "wa "]);
		// `waf` reste refusé : c'est un préfixe de `wa`, pas `wa` lui-même.
		expect(items.some((item) => item.insert === "waf ")).toBe(false);
	});

	test("les 7 commandes de patching sont proposées avec usage, description et exemple", () => {
		for (const [word, usage] of [
			["inv", "invert <address|name>"],
			["unp", "unpatch <address|name|all>"],
			["pat", "patch <address|name> <hex bytes>"],
			["patches", "patches"],
			["asm", "asm <address|name> <instruction>"],
			["nop", "nop <address|name> [count]"],
			["exp", "export [dif]"],
		] as const) {
			const found = completeUv(word).find((item) => item.usage === usage);
			expect(found).toBeDefined();
			expect(found!.description.length).toBeGreaterThan(0);
		}
		expect(currentUv("invert 0x1001846")).toEqual({
			usage: "invert <address|name>",
			description: "Invert a conditional jump at an address",
			example: "invert 0x1001846",
		});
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
