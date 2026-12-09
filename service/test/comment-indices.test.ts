/**
 * Régression : l'ancien moteur mourait (code=139) si les `Index` de `Comments` ne sont pas
 * contigus à partir de 0. Retirer le premier commentaire créé d'une liste de
 * deux laissait `Index: 1` seule — reproduit sur l'ancien moteur avec
 * `sample-vm` (docs/smoke-disasm.md §2).
 *
 * Toute écriture de la liste passe donc par un diff qui retire la liste entière
 * puis la réécrit avec des index contigus.
 */
import { describe, expect, test } from "bun:test";
import { contiguousComments, rewriteComments, type StatementComment } from "../src/edits";

const comment = (index: number, body: string, address = "0x404874"): StatementComment => ({
	index,
	location: [`${address}:Code_x86_64`],
	body,
});

describe("réindexation des commentaires", () => {
	test("contiguousComments renumérote à partir de 0 sans toucher au corps", () => {
		const reindexed = contiguousComments([comment(1, "b"), comment(3, "c")]);
		expect(reindexed.map((entry) => entry.index)).toEqual([0, 1]);
		expect(reindexed.map((entry) => entry.body)).toEqual(["b", "c"]);
	});

	test("retirer le premier de deux retire tout et réécrit un index 0", () => {
		const current = [comment(0, "premier"), comment(1, "second")];
		const changes = rewriteComments("/function/0x10000:Code_x86_64", current, [current[1]!]);
		// Deux retraits puis une seule réécriture : aucun trou possible.
		expect(changes.map((change) => change.kind)).toEqual(["comment-remove", "comment-remove", "comment-add"]);
		const added = changes.filter((change) => change.kind === "comment-add");
		expect(added).toHaveLength(1);
		expect((added[0] as { element: StatementComment }).element).toMatchObject({ index: 0, body: "second" });
	});

	test("ajouter après un trou réécrit toute la liste en contigu", () => {
		const current = [comment(0, "a"), comment(5, "b")];
		const changes = rewriteComments("/function/0x10000:Code_x86_64", current, [...current, comment(9, "c")]);
		const added = changes
			.filter((change) => change.kind === "comment-add")
			.map((change) => (change as { element: StatementComment }).element.index);
		expect(added).toEqual([0, 1, 2]);
	});

	test("une liste vide n'ajoute rien", () => {
		expect(rewriteComments("/function/0x1:Code_x86_64", [], [])).toEqual([]);
	});
});
