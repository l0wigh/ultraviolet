import { describe, expect, test } from "bun:test";
import { RefCountCache, withRefCounts } from "../src/string-refs";
import type { AddressRef, StringEntry } from "../src/read-index";

const string = (address: string, value: string): StringEntry => ({
	address,
	fileOffset: 0,
	encoding: "ascii",
	value,
	length: value.length,
});

const STRINGS = [string("0x498004", "usage"), string("0x498010", "%s: bad"), string("0x498020", "unused")];

describe("comptage des références de chaînes", () => {
	test("adresse illisible : refs absent, jamais 0", () => {
		const out = withRefCounts([string("pas-une-adresse", "x"), string("0x498004", "usage")], new Map([[0x498004, 2]]));
		expect("refs" in out[0]!).toBe(false);
		expect(out[1]!.refs).toBe(2);
	});

	test("comptes indisponibles : le champ refs est absent, jamais 0", () => {
		const out = withRefCounts(STRINGS, null);
		expect(out).toHaveLength(3);
		for (const entry of out) expect("refs" in entry).toBe(false);
	});
});

describe("cache des comptes (RefCountCache)", () => {
	test("un échec rend null, sans relance avant le délai minimal", async () => {
		const cache = new RefCountCache(40);
		let calls = 0;
		const failing = async () => {
			calls += 1;
			throw new Error("calcul des références impossible");
		};
		expect(await cache.get("p", 0, failing, 50)).toBeNull();
		expect(await cache.get("p", 0, failing, 50)).toBeNull();
		expect(calls).toBe(1);
	});

	test("après le délai, un nouvel appel retente et une erreur passagère ne masque plus les refs", async () => {
		const cache = new RefCountCache(30);
		let calls = 0;
		const flaky = async () => {
			calls += 1;
			if (calls === 1) throw new Error("transitoire");
			return new Map([[1, 7]]);
		};
		expect(await cache.get("p", 0, flaky, 50)).toBeNull();
		await Bun.sleep(60);
		expect((await cache.get("p", 0, flaky, 50))?.get(1)).toBe(7);
		expect(await cache.get("p", 0, flaky, 50)).not.toBeNull();
		expect(calls).toBe(2);
	});

	test("un calcul lent n'est pas attendu au-delà du délai, puis les comptes sont servis à l'appel suivant", async () => {
		const cache = new RefCountCache();
		let calls = 0;
		const slow = () => {
			calls += 1;
			return new Promise<Map<number, number>>((resolve) => setTimeout(() => resolve(new Map([[1, 4]])), 150));
		};
		const started = Date.now();
		expect(await cache.get("p", 0, slow, 20)).toBeNull();
		expect(Date.now() - started).toBeLessThan(120);
		await Bun.sleep(200);
		expect((await cache.get("p", 0, slow, 20))?.get(1)).toBe(4);
		expect(calls).toBe(1);
	});

	test("une nouvelle génération recalcule", async () => {
		const cache = new RefCountCache();
		let calls = 0;
		const compute = async () => new Map([[1, ++calls]]);
		expect((await cache.get("p", 0, compute, 50))?.get(1)).toBe(1);
		expect((await cache.get("p", 1, compute, 50))?.get(1)).toBe(2);
	});
});
