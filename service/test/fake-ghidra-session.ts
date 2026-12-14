/**
 * Faux `analyzeHeadless` pour les tests du service : il parle le protocole de
 * la session (docs/CONTRACT-ghidra-session.md) sans Ghidra. Appelé par un
 * wrapper shell : `bun fake-ghidra-session.ts <dossier-d'état> <args d'analyzeHeadless…>`.
 *
 * - avec `-postScript UvServer.java` : session (ready, ping, apply, save, quit) ;
 * - sinon : processus par édition / export, qui note son lancement et copie le modèle.
 */
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DecompilerError, FakeDecompilerStore, decompilerFile } from "./ghidra-decompiler-fake-store";
import { FakeSymbolsStore, SymbolsError, symbolsFile } from "./ghidra-symbols-fake-store";
import { FakeFunctionStore, FunctionError, functionFile } from "./ghidra-function-fake-store";
import { FakeTypeStore, TypeError_, typesFile } from "./ghidra-types-fake-store";

const [stateDir, ...args] = process.argv.slice(2) as [string, ...string[]];

/**
 * Programme simulé de la session (G4) : 16 octets en `.text` à `0x101000` (Ghidra), un bloc EXTERNAL
 * à `0x200000`. Un mini-décodeur relit les octets à chaque `listing`, donc un `write-bytes` change le
 * listing comme dans Ghidra. Ce n'est pas un désassembleur : seulement de quoi tester le protocole.
 */
const PROGRAM_BASE = 0x101000;
const memory = Uint8Array.from([0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xe8, 0xf5, 0x00, 0x00, 0x00, 0xc3, 0xff, 0x68, 0x69, 0x00]);
// Les octets survivent au redémarrage de la session (un ré-export la rouvre) : Ghidra les a sauvés.
const MEMORY_FILE = join(stateDir, "memory.hex");
if (existsSync(MEMORY_FILE)) memory.set(Buffer.from(readFileSync(MEMORY_FILE, "utf8").trim(), "hex"));
const saveMemory = () => writeFileSync(MEMORY_FILE, Buffer.from(memory).toString("hex"));
const DATA_AT = 13;
const EXTERNAL_AT = 0x200000;
const hex8 = (value: number) => value.toString(16).padStart(8, "0");
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

interface SimUnit {
	offset: number;
	length: number;
	unit: "code" | "data" | "undefined";
	mnemonic: string;
	operands: string;
	flow: string;
}
function simDecode(): SimUnit[] {
	const out: SimUnit[] = [];
	let at = 0;
	while (at < memory.length) {
		const rest = memory.subarray(at);
		const unit = (length: number, mnemonic: string, operands: string, flow = "FALL_THROUGH"): SimUnit => ({ offset: at, length, unit: "code", mnemonic, operands, flow });
		let next: SimUnit;
		if (at === DATA_AT) next = { offset: at, length: 3, unit: "data", mnemonic: "ds", operands: '"hi"', flow: "" };
		else if (rest[0] === 0x55) next = unit(1, "PUSH", "RBP");
		else if (rest[0] === 0x90) next = unit(1, "NOP", "");
		else if (rest[0] === 0xc3) next = unit(1, "RET", "", "TERMINATOR");
		else if (rest[0] === 0x31 && rest[1] === 0xc0) next = unit(2, "XOR", "EAX,EAX");
		else if (rest[0] === 0x48 && rest[1] === 0x89 && rest[2] === 0xe5) next = unit(3, "MOV", "RBP,RSP");
		else if (rest[0] === 0xe8 && rest.length >= 5) {
			const target = PROGRAM_BASE + at + 5 + new DataView(rest.buffer, rest.byteOffset, 5).getInt32(1, true);
			next = unit(5, "CALL", `0x${hex8(target)}`, "UNCONDITIONAL_CALL");
		} else next = { offset: at, length: 1, unit: "undefined", mnemonic: "db", operands: `0x${rest[0]!.toString(16)}`, flow: "" };
		out.push(next);
		at += next.length;
	}
	return out;
}
const simLine = (unit: SimUnit) => ({
	address: hex8(PROGRAM_BASE + unit.offset),
	section: ".text",
	length: unit.length,
	bytes: toHex(memory.subarray(unit.offset, unit.offset + unit.length)),
	unit: unit.unit,
	mnemonic: unit.mnemonic,
	operands: unit.operands,
	flow: unit.flow,
});
const simAddress = (request: { address?: string }): number => Number.parseInt(String(request.address).replace(/^0x/, ""), 16);
// Types simulés (bloc G6) : le magasin survit au redémarrage de la session, comme le programme Ghidra.
const typeStore = new FakeTypeStore(typesFile(stateDir));
// Attributs de fonction et frame simulés (bloc G7) : même persistance que les types.
const functionStore = new FakeFunctionStore(functionFile(stateDir));
// Décompilateur avancé simulé (bloc G8) : même persistance.
const decompilerStore = new FakeDecompilerStore(decompilerFile(stateDir));
// Symboles, signets et références simulés (bloc G9) : même persistance.
const symbolsStore = new FakeSymbolsStore(symbolsFile(stateDir));
const note = (line: string) => appendFileSync(join(stateDir, "calls.log"), `${line}\n`);

if (args.includes("UvServer.java")) {
	note(`session-start cwd=${process.cwd()}`);
	process.stdout.write('analyse en cours (log Ghidra)\nUVRPC {"id":null,"ok":true,"body":{"ready":true}}\n');
	let buffer = "";
	process.stdin.setEncoding("utf8");
	process.stdin.on("data", (chunk: string) => {
		buffer += chunk;
		let newline: number;
		while ((newline = buffer.indexOf("\n")) >= 0) {
			const line = buffer.slice(0, newline);
			buffer = buffer.slice(newline + 1);
			const request = JSON.parse(line) as { id: string; op: string; intentPath?: string; outDir?: string };
			const reply = (ok: boolean, body: unknown) => process.stdout.write(`UVRPC ${JSON.stringify({ id: request.id, ok, body })}\n`);
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "save") reply(true, { saved: true });
			else if (request.op === "mapped") {
				const address = simAddress(request as { address?: string });
				note(`mapped ${hex8(address)}`);
				const loaded = address >= PROGRAM_BASE && address < PROGRAM_BASE + memory.length;
				reply(true, { mapped: loaded, section: loaded ? ".text" : "" });
			} else if (request.op === "listing") {
				const { address, before = 0, after = 20 } = request as unknown as { address: string; before?: number; after?: number };
				note(`listing ${address} ${before} ${after}`);
				const units = simDecode();
				const at = simAddress({ address }) - PROGRAM_BASE;
				let index = units.findIndex((unit) => at >= unit.offset && at < unit.offset + unit.length);
				if (index < 0) index = at < 0 ? 0 : units.length;
				reply(true, { lines: units.slice(Math.max(0, index - before), index + after).map(simLine) });
			} else if (request.op === "assemble") {
				const { address, text } = request as unknown as { address: string; text: string };
				note(`assemble ${address} ${text}`);
				// Comme `Assembler.assembleLine` de Ghidra : seule l'écriture Ghidra (majuscules) est reconnue.
				const table: Record<string, string> = { "XOR EAX, EAX": "31c0", NOP: "90", RET: "c3", "PUSH RBP": "55" };
				const found = table[text.trim()];
				reply(true, found ? { assembled: true, bytes: found } : { assembled: false, message: `Cannot assemble: ${text}` });
			} else if (request.op === "read-bytes") {
				const { address, length = 16 } = request as unknown as { address: string; length?: number };
				const from = simAddress({ address }) - PROGRAM_BASE;
				note(`read-bytes ${address} ${length}`);
				reply(true, { bytes: from < 0 || from >= memory.length ? "" : toHex(memory.subarray(from, Math.min(memory.length, from + length))) });
			} else if (request.op === "write-bytes") {
				const { address, hex } = request as unknown as { address: string; hex: string };
				const from = simAddress({ address }) - PROGRAM_BASE;
				const want = Buffer.from(hex, "hex");
				const same = from >= 0 && from + want.length <= memory.length && Buffer.from(memory.subarray(from, from + want.length)).equals(want);
				note(`write-bytes ${address} ${hex} changed=${!same}`);
				if (!same) {
					memory.set(want, from);
					saveMemory();
				}
				reply(true, { changed: !same });
			}
			else if (request.op === "decompile") {
				const entry = String((request as unknown as { address: string }).address);
				note(`decompile ${entry}`);
				reply(true, {
					name: `FUN_${entry}`,
					params: [],
					locals: [],
					highvars: [{ name: "iVar1", type: "int", size: 4 }],
					tokens: [],
					warnings: [],
					signature: `void FUN_${entry}(void)`,
					returnType: "void",
					comment: "",
					c: `void FUN_${entry}(void)\n{\n  int iVar1;\n}`,
					decompiled: true,
				});
			} else if (request.op === "apply") {
				const intent = JSON.parse(readFileSync(request.intentPath!, "utf8")) as Record<string, string>;
				appendFileSync(join(stateDir, "applies.log"), `${JSON.stringify(intent)}\n`);
				if (intent.action === "patch-bytes") {
					const patchAt = Number.parseInt(String(intent.target).replace(/^\/address\/0x/, ""), 16) - PROGRAM_BASE;
					const wanted = Buffer.from(String(intent.value), "hex");
					if (patchAt >= 0 && patchAt + wanted.length <= memory.length) {
						memory.set(wanted, patchAt);
						saveMemory();
					}
					reply(true, { log: `ApplyEdit: UV-PATCH ${hex8(patchAt + PROGRAM_BASE)} ${wanted.length}\n` });
					continue;
				}
				mkdirSync(request.outDir!, { recursive: true });
				writeFileSync(join(request.outDir!, "00106e80.c"), `void ${intent.value}(void)\n{\n}`);
				reply(true, { log: `ApplyEdit: action=${intent.action} target=${intent.target}\nApplyEdit: RENAME fonction FUN_00106e80 -> ${intent.value} @ 00106e80\n` });
			} else if (request.op === "quit") {
				reply(true, { bye: true });
				note("session-quit");
				process.exit(0);
			} else if (request.op.startsWith("function.") || request.op === "types.targetType") {
				note(`${request.op} ${JSON.stringify(request)}`);
				try {
					reply(true, functionStore.handle(request.op, request as unknown as Record<string, unknown>));
				} catch (error) {
					if (!(error instanceof FunctionError)) throw error;
					reply(false, { code: error.code, message: error.message });
				}
			} else if (request.op.startsWith("decompiler.")) {
				note(`${request.op} ${JSON.stringify(request)}`);
				try {
					reply(true, decompilerStore.handle(request.op, request as unknown as Record<string, unknown>));
				} catch (error) {
					if (!(error instanceof DecompilerError)) throw error;
					reply(false, { code: error.code, message: error.message });
				}
			} else if (request.op.startsWith("symbols.")) {
				note(`${request.op} ${JSON.stringify(request)}`);
				try {
					reply(true, symbolsStore.handle(request.op, request as unknown as Record<string, unknown>));
				} catch (error) {
					if (!(error instanceof SymbolsError)) throw error;
					reply(false, { code: error.code, message: error.message });
				}
			} else if (request.op.startsWith("types.")) {
				note(`${request.op} ${JSON.stringify(request)}`);
				try {
					reply(true, typeStore.handle(request.op, request as unknown as Record<string, unknown>));
				} catch (error) {
					if (!(error instanceof TypeError_)) throw error;
					reply(false, { code: error.code, message: error.message, ...error.extra });
				}
			} else reply(false, { code: "unknown-op", message: request.op });
		}
	});
	process.stdin.on("end", () => {
		note("session-eof");
		process.exit(0);
	});
} else {
	note(`spawn ${args.join(" ")}`);
	// la commande d'édition (réouverture) contient aussi `ExportModel.java <modèle>`
	const exportAt = args.indexOf("ExportModel.java");
	if (exportAt >= 0) copyFileSync(join(stateDir, "model-fixture.json"), args[exportAt + 1]!);
	if (args.includes("ApplyEdit.java")) process.stdout.write("ApplyEdit: RENAME fonction FUN_00106e80 -> via_spawn @ 00106e80\n");
}
