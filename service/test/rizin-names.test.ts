/**
 * Noms Rizin dans les listes (bloc `rizin-8`).
 *
 * Cause mesurée : ce n'était **pas** un cache ancien — `displayName` ne
 * nettoyait que les noms « à adresse » (`fcn.00404670`) et laissait passer les
 * noms **nommés** (`sym.imp.puts`, `entry.fini0`) et les noms **à points**
 * (`str.8.32`). Le cache recopiait fidèlement ce que le moteur donnait.
 *
 * Correctif : une seule règle, `cleanSymbolName`, appliquée au C, à
 * l'assembleur, à `index/functions`, à `index/strings` et aux appelants
 * d'`xrefs` ; plus une version de format dans `read-cache.json`.
 */
import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	cleanRizinSymbols,
	cleanSymbolName,
	displayName,
	formatDisassembly,
	formatXrefs,
	hasRizinPrefix,
	type RzNameContext,
} from "../src/engines/rizin-format";
import { makeHarness, uploadRequest, waitFor, fakeRizinStarter, fakeRizinWiring } from "./helpers";

const MAIN = "/function/0x404d10:Code_x86_64";
const context: RzNameContext = {
	nameAt: (address) =>
		address === 0x404670 ? "sv_strlen" : address === 0x404d10 ? "main" : null,
	functionAt: (address) => (address === 0x404d10 ? MAIN : null),
};

describe("cleanSymbolName : une seule règle", () => {
	test("imports et symboles nommés", () => {
		expect(cleanSymbolName("sym.imp.puts", context)).toBe("puts");
		expect(cleanSymbolName("sym.imp.__stack_chk_fail", context)).toBe("__stack_chk_fail");
		expect(cleanSymbolName("sym.imp.memcpy", context)).toBe("memcpy");
		expect(cleanSymbolName("sym.free", context)).toBe("free");
		expect(cleanSymbolName("imp.error", context)).toBe("error");
	});

	test("entrées de section", () => {
		expect(cleanSymbolName("entry.fini0", context)).toBe("fini0");
		expect(cleanSymbolName("entry.init0", context)).toBe("init0");
		expect(cleanSymbolName("entry0", context)).toBe("entry0");
	});

	test("fonctions à adresse : le renommage de Thomas gagne", () => {
		expect(cleanSymbolName("fcn.00404670", context)).toBe("sv_strlen");
		expect(cleanSymbolName("fcn.00417070", context)).toBe("sub_417070");
		expect(cleanSymbolName("fcn.00417070", { nameAt: () => null, functionAt: () => null })).toBe("sub_417070");
	});

	test("données et chaînes, y compris les noms à points", () => {
		expect(cleanSymbolName("str.COLORTERM", context)).toBe("str_COLORTERM");
		expect(cleanSymbolName("str.8.32", context)).toBe("str_8_32");
		expect(cleanSymbolName("str.00419a2b", context)).toBe("str_419a2b");
		expect(cleanSymbolName("data.00422738", context)).toBe("data_422738");
		expect(cleanSymbolName("_data.00422738", context)).toBe("data_422738");
		expect(cleanSymbolName("obj.00419000", context)).toBe("data_419000");
		expect(cleanSymbolName("case.0x404abc", context)).toBe("case_0x404abc");
	});

	test("un vrai nom n'est jamais touché", () => {
		for (const name of ["main", "sv_strlen", "_start", "__libc_csu_init", "puts"]) {
			expect(cleanSymbolName(name, context)).toBe(name);
			expect(hasRizinPrefix(name)).toBe(false);
			expect(displayName(name, 0x404d10)).toBe(name);
		}
	});

	test("displayName nettoie tout nom Rizin, y compris sans contexte", () => {
		expect(displayName("sym.imp.puts", 0x40102a)).toBe("puts");
		expect(displayName("entry.fini0", 0x401090)).toBe("fini0");
		expect(displayName("str.8.32", 0x405b72)).toBe("str_8_32");
		expect(displayName("fcn.00404670", 0x404670)).toBe("sub_404670");
		expect(displayName(null, 0x400000)).toBeNull();
	});
});

describe("texte : str.8.32 ne fuit plus", () => {
	test("`lea rcx, qword str.8.32` (ls, 0x405b72)", () => {
		const disasm = formatDisassembly(
			{
				ops: [
					{
						offset: 0x405b72,
						type: "lea",
						bytes: "488d0da9b20300",
						opcode: "lea rcx, qword [0x0008b432]",
						disasm: "lea rcx, qword str.8.32",
					},
				],
			},
			MAIN,
			"main",
			context,
		);
		const instruction = disasm.instructions[0]!;
		expect(instruction.operands).toBe("rcx, qword str_8_32");
		expect(instruction.tokens!.map((token) => token.text).join("")).not.toContain("str.");
	});

	test("la regex de fuite couvre les noms à points", () => {
		// `_data.00422738` : le `_` de tête fait partie du nom Rizin.
		const leaks = /(?<![\w.])(?:_)?(?:sym|imp|fcn|data|obj|str|entry|loc|bb|unk|method|case|switch)\./;
		for (const raw of ["str.8.32", "sym.imp.puts", "entry.fini0", "_data.00422738", "fcn.00404670"]) {
			expect(leaks.test(raw)).toBe(true);
			expect(leaks.test(cleanSymbolName(raw, context))).toBe(false);
		}
	});

	test("un appel dont la cible est renommée garde le nom renommé", () => {
		const text = cleanRizinSymbols("call fcn.00404670", context);
		expect(text).toBe("call sv_strlen");
	});

	test("les appelants d'xrefs portent des noms nettoyés", () => {
		const callers = formatXrefs(
			[{ from: 0x404d7a, fcn_addr: 0x404d10 }],
			(value) => value,
			(value) => displayName(value === 0x404d10 ? "sym.imp.main" : "0x0", value) ?? "0x0",
		);
		expect(callers[0]!.name).toBe("main");
	});
});

describe("cache de lecture : version de format", () => {
	test("un cache d'une autre version est ignoré et reconstruit", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		const fakeRizin = `${harness.dir}/rizin-names`;
		// Le faux moteur rend des noms Rizin **bruts** : c'est ce que le cache
		// des versions précédentes avait enregistré tel quel.
		const script = `#!/usr/bin/env bash
for dernier in "$@"; do :; done
printf "%s" "$$" > "\${dernier}.pid"
printf '\\0'
while IFS= read -r line; do
  case "$line" in
    ij) printf '%s\\0' '{"core":{"file":"b","size":32},"bin":{"baddr":4194304}}' ;;
    aa|aaa|Po*|Ps*|afn*|CC*) printf 'ok\\0' ;;
    drpj) printf '%s\\0' '{"alias_info":[],"reg_info":[{"name":"rax"}]}' ;;
    arj) printf '%s\\0' '{"rax":0,"rip":0}' ;;
    aflj) printf '%s\\0' '[{"offset":4195088,"name":"sym.imp.puts","size":48},{"offset":4195120,"name":"entry.fini0","size":16}]' ;;
    izj) printf '%s\\0' '[]' ;;
    axlj) printf '%s\\0' '[]' ;;
    *) printf '\\0' ;;
  esac
done
`;
		writeFileSync(fakeRizin, script);
		chmodSync(fakeRizin, 0o755);
		process.env.UV_RIZIN_BINARY = fakeRizin;

		const { UltravioletService } = await import("../src/service");
		const service = new UltravioletService({
		...fakeRizinWiring(),
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 30_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
		});
		try {
			const bytes = new Uint8Array(0x400);
			const view = new DataView(bytes.buffer);
			bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			view.setUint16(16, 3, true);
			view.setBigUint64(0x20, 0x40n, true);
			view.setUint16(0x36, 56, true);
			view.setUint16(0x38, 1, true);
			view.setUint32(0x40, 1, true);
			view.setBigUint64(0x40 + 0x28, 0x400n, true);
			const created = (await (await service.create(uploadRequest(bytes, "n.bin", "rizin"))).json()) as { id: string };
			await waitFor(async () => {
				const body = (await (await service.get(created.id)).text()) as string;
				return ["ready", "failed"].includes((JSON.parse(body) as { status: string }).status);
			}, 30_000);
			await service.open(created.id);

			const cachePath = `${harness.projectsDir}/${created.id}/read-cache.json`;
			expect(existsSync(cachePath)).toBe(true);
			const fresh = JSON.parse(readFileSync(cachePath, "utf8")) as { format: number; functions: Array<{ name: string }> };
			// Le cache frais porte la version et des noms **nettoyés**.
			expect(fresh.format).toBe(1);
			expect(fresh.functions.map((entry) => entry.name)).toEqual(["puts", "fini0"]);

			// Cache ancien : pas de `format`, noms Rizin bruts.
			mkdirSync(`${harness.projectsDir}/${created.id}`, { recursive: true });
			writeFileSync(
				cachePath,
				JSON.stringify({
					functions: [{ id: "/function/0x999999:Code_x86_64", address: "0x999999", name: "sym.imp.ANCIEN" }],
					strings: [],
					registers: [],
					engine: "rizin",
				}),
			);
			const ignored = (await (await service.indexFunctions()).json()) as { functions: Array<{ name: string }> };
			// Ignoré : les noms viennent du moteur (nettoyés), pas du cache périmé.
			expect(ignored.functions.map((entry) => entry.name)).toEqual(["puts", "fini0"]);

			// Et le cache est reconstruit au bon format.
			const rebuilt = JSON.parse(readFileSync(cachePath, "utf8")) as { format: number; functions: Array<{ name: string }> };
			expect(rebuilt.format).toBe(1);
			expect(rebuilt.functions.map((entry) => entry.name)).toEqual(["puts", "fini0"]);

			// Aucune liste ne contient plus de nom Rizin.
			// `_data.00422738` : le `_` de tête fait partie du nom Rizin.
		const leaks = /(?<![\w.])(?:_)?(?:sym|imp|fcn|data|obj|str|entry|loc|bb|unk|method|case|switch)\./;
			const payload = JSON.stringify(await (await service.indexFunctions()).json()) +
				JSON.stringify(await (await service.indexStrings()).json());
			expect(leaks.test(payload)).toBe(false);
		} finally {
			await service.shutdown().catch(() => undefined);
			rmSync(harness.dir, { recursive: true, force: true });
		}
	}, 60_000);
});
