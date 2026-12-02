import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	applyOverlay,
	mergePatch,
	parseHexBytes,
	invertJcc,
	readPatchFile,
	toDif,
	writePatchFile,
	type Patch,
} from "../src/patches";

const file = Uint8Array.from([0x55, 0x48, 0x89, 0xe5, 0x75, 0x10, 0x90, 0xc3]);
const mk = (offset: number, patched: number[], kind: Patch["kind"] = "bytes"): Patch => ({
	id: `p_${offset}`,
	address: `0x${(0x1000 + offset).toString(16)}`,
	offset,
	original: Buffer.from(file.subarray(offset, offset + patched.length)).toString("hex"),
	patched: Buffer.from(patched).toString("hex"),
	kind,
	source: "",
	at: "2026-12-01T00:00:00Z",
});

describe("parseHexBytes", () => {
	test("accepte espaces et majuscules", () => expect(parseHexBytes("90 9A")).toEqual(Uint8Array.from([0x90, 0x9a])));
	test("refuse longueur impaire, vide, non-hex, > 4096", () => {
		for (const bad of ["909", "", "zz", "90".repeat(4097)]) expect(parseHexBytes(bad)).toBeNull();
	});
});

describe("applyOverlay", () => {
	test("superpose les patchs sur une plage lue", () => {
		const out = applyOverlay(file.slice(2, 6), 2, [mk(4, [0x74, 0x10])]);
		expect([...out]).toEqual([0x89, 0xe5, 0x74, 0x10]);
	});
	test("patch partiellement hors plage", () => {
		const out = applyOverlay(file.slice(0, 5), 0, [mk(4, [0x74, 0x10])]);
		expect([...out]).toEqual([0x55, 0x48, 0x89, 0xe5, 0x74]);
	});
});

describe("mergePatch", () => {
	test("chevauchement → un seul patch sur l'union, original relu dans le fichier", () => {
		const merged = mergePatch(file, [mk(4, [0x74, 0x10])], {
			offset: 5,
			bytes: Uint8Array.from([0x20, 0x90]),
			address: 0x1005,
			kind: "bytes",
			source: "20 90",
		});
		expect(merged.patches).toHaveLength(1);
		expect(merged.patches[0]).toMatchObject({ offset: 4, original: "751090", patched: "742090", kind: "merged" });
	});
	test("patch identique à l'origine → supprimé", () => {
		const merged = mergePatch(file, [mk(4, [0x74, 0x10])], {
			offset: 4,
			bytes: Uint8Array.from([0x75, 0x10]),
			address: 0x1004,
			kind: "bytes",
			source: "75 10",
		});
		expect(merged.patches).toHaveLength(0);
	});
});

describe("invertJcc", () => {
	test("court 75 → 74, proche 0f 85 → 0f 84", () => {
		expect([...invertJcc(Uint8Array.from([0x75, 0x10]))!]).toEqual([0x74, 0x10]);
		expect([...invertJcc(Uint8Array.from([0x0f, 0x85, 1, 0, 0, 0]))!]).toEqual([0x0f, 0x84, 1, 0, 0, 0]);
	});
	test("pas un Jcc → null", () => expect(invertJcc(Uint8Array.from([0xeb, 0x10]))).toBeNull());
});

test("toDif", () => {
	expect(toDif("revchall", [mk(4, [0x74, 0x10])])).toBe(
		"This difference file has been created by Ultraviolet\nrevchall\n00000004: 75 74\n",
	);
});

describe("stockage patches.json", () => {
	test("aller-retour et fichier absent", () => {
		const dir = mkdtempSync(join(tmpdir(), "uv-patches-"));
		try {
			const path = join(dir, "patches.json");
			expect(readPatchFile(path)).toEqual({ format: 1, patches: [] });
			const patch = mk(4, [0x74, 0x10]);
			writePatchFile(path, { format: 1, patches: [patch] });
			expect(readPatchFile(path)).toEqual({ format: 1, patches: [patch] });
			// Le contenu sur disque est du JSON lisible, pas un binaire opaque.
			expect(readFileSync(path, "utf8")).toContain("\"patched\": \"7410\"");
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("un fichier corrompu ne fait pas tomber le service", () => {
		const dir = mkdtempSync(join(tmpdir(), "uv-patches-"));
		try {
			const path = join(dir, "patches.json");
			writeFileSync(path, "{ pas du json");
			expect(readPatchFile(path)).toEqual({ format: 1, patches: [] });
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
