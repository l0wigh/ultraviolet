import { describe, expect, test } from "bun:test";
import { countRefsByIndexMap, countRizinRefs, RefCountCache, withRefCounts } from "../src/string-refs";
import type { AddressRef, StringEntry } from "../src/read-index";

const string = (address: string, value: string): StringEntry => ({
	address,
	fileOffset: 0,
	encoding: "ascii",
	value,
	length: value.length,
});

const STRINGS = [string("0x498004", "usage"), string("0x498010", "%s: bad"), string("0x498020", "unused")];

// Sortie réelle de `axlj` (rizin 0.9.1, binaire ELF de test) : from/to/type, toutes les xrefs d'un coup.
// `axj` n'existe pas en 0.9.1 (« Command 'axj' does not exist »).
const AXLJ_REAL =
	'[{"from":4198404,"to":4210656,"type":"DATA"},{"from":4198491,"to":4210648,"type":"CALL"},{"from":4198698,"to":4202500,"type":"DATA"},{"from":4198708,"to":4198448,"type":"CALL"},{"from":4198713,"to":4202500,"type":"DATA"},{"from":4198755,"to":4202536,"type":"DATA"},{"from":4202747,"to":4202753,"type":"CODE"}]';
const AXLJ = JSON.parse(AXLJ_REAL) as Array<Record<string, unknown>>;

const REAL_STRINGS = [string("0x402004", "hello-xrefs-aaaa"), string("0x402028", "only-once-cccc"), string("0x402018", "unused-string-bbbb")];

describe("comptage des références de chaînes", () => {
	test("rizin : un seul axlj réel donne le nombre de refs par adresse visée", () => {
		const counts = countRizinRefs(AXLJ);
		expect(counts.get(0x402004)).toBe(2);
		expect(counts.get(0x402028)).toBe(1);
		expect(counts.get(0x402018)).toBeUndefined();
		const out = withRefCounts(REAL_STRINGS, counts);
		expect(out.map((entry) => entry.refs)).toEqual([2, 1, 0]);
	});

	test("rev.ng : l'index address-xrefs sert directement de source", () => {
		const ref = (address: string): AddressRef => ({ kind: "data", target: "0x498004", function: "", address, text: "" });
		const counts = countRefsByIndexMap({ "0x498004": [ref("0x1"), ref("0x2"), ref("0x3")], "0x498010": [] });
		expect(counts.get(0x498004)).toBe(3);
		expect(counts.get(0x498010)).toBe(0);
	});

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
			throw new Error("Command 'axj' does not exist");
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
