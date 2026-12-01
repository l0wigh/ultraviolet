/**
 * Éditions Ghidra — logique **pure**, sans Ghidra ni HTTP (sous-bloc 3.4).
 *
 * Trois responsabilités, chacune testable sans conteneur :
 *
 * 1. **Conversion de cible** : l'interface parle en adresses du service
 *    (`0x406920`), `ApplyEdit.java` en adresses Ghidra (`0x106920`). C'est
 *    exactement l'erreur qui a fait échouer la première sonde du bloc 3.2
 *    (« ERROR cible introuvable /function/0x406920 »), donc elle est isolée ici
 *    et testée.
 * 2. **Inversion** : un `undo` rejoue l'action avec la valeur `before` du
 *    journal ; un `redo` rejoue la valeur `after`. Aucune autre différence.
 * 3. **Cohérence** : avant d'annuler, on vérifie que l'état courant correspond
 *    bien à `after` — sinon `409 history-conflict`, comme rev.ng.
 */
import type { AddressMap } from "./address-map";
import { parseHex } from "./ghidra-model";
import type { Edit, EditHistory } from "../edits";

/** Opérations structurelles (contrat `docs/CONTRACT-structure.md`). */
export type StructureAction =
	| "create-function"
	| "delete-function"
	| "disassemble"
	| "undefine"
	| "define-data"
	| "define-string";

export const STRUCTURE_ACTIONS: readonly StructureAction[] = [
	"create-function",
	"delete-function",
	"disassemble",
	"undefine",
	"define-data",
	"define-string",
];

export function isStructureAction(action: string): action is StructureAction {
	return (STRUCTURE_ACTIONS as readonly string[]).includes(action);
}

/** Cible de l'interface (`/function/0x…`, `/cabi-argument/…`) → cible Ghidra. */
export interface GhidraTarget {
	/** Cible telle que l'écrira `ApplyEdit.java`, en adresse **Ghidra**. */
	target: string;
	/** Adresse du service, conservée pour le journal et les réponses. */
	serviceAddress: string;
}

/**
 * Traduit une cible du service vers l'espace Ghidra. `imageBase` vient du
 * modèle (`model.json`), `map.base` de l'`AddressMap` — même formule que
 * `toServiceAddress`, inversée.
 *
 * Les suffixes `/param/N` et `/local/<nom>` sont conservés tels quels : seules
 * les adresses changent d'espace.
 */
export function toGhidraTarget(
	target: string,
	imageBase: number,
	map: AddressMap,
): GhidraTarget | null {
	const match = /(0x[0-9a-fA-F]+)/.exec(target);
	if (!match) return null;
	const service = Number.parseInt(match[1]!, 16);
	// service = ghidra − imageBase + base  ⇒  ghidra = service + imageBase − base
	const ghidra = service + imageBase - map.base;
	const rewritten = target.replace(match[1]!, `0x${ghidra.toString(16)}`);
	return { target: rewritten, serviceAddress: `0x${service.toString(16)}` };
}

/** Adresse Ghidra du modèle (`model.json`) → nombre, ou `null`. */
export function imageBaseOf(model: { imageBase: string }): number | null {
	return parseHex(model.imageBase);
}

/**
 * Intention d'annulation : même action, même cible, valeur `before`.
 * `null` si l'entrée ne porte pas de `before` exploitable (renommage sans nom
 * d'origine connu, par exemple) — on ne devine pas.
 */
export function invertEdit(edit: Edit): { action: Edit["action"]; target: string; value: string } | null {
	const before = edit.before;
	if (typeof before !== "string" || before === edit.after) return null;
	// Structure : on rétablit un **état d'unité** (`undefined`, `code`,
	// `data:<type>`, `string`, `function:<nom>`), pas une valeur de champ.
	if (isStructureAction(edit.action)) return { action: "restore", target: edit.target, value: before };
	// Un **commentaire** vide est une valeur légitime : c'est la suppression.
	// Le refus de chaîne vide ne vaut que pour un nom ou un type.
	if (before.length === 0 && edit.action !== "comment") return null;
	return { action: edit.action, target: edit.target, value: before };
}

/** Intention de rétablissement : même action, même cible, valeur `after`. */
export function replayEdit(edit: Edit): { action: Edit["action"]; target: string; value: string } | null {
	const after = edit.after;
	if (typeof after !== "string" || after === edit.before) return null;
	if (isStructureAction(edit.action)) return { action: "restore", target: edit.target, value: after };
	// Idem `invertEdit` : vider un commentaire est un rétablissement valide.
	if (after.length === 0 && edit.action !== "comment") return null;
	return { action: edit.action, target: edit.target, value: after };
}

/**
 * L'annulation est-elle cohérente avec l'état courant ?
 *
 * L'état courant d'une cible (`current`) est comparé à `after` : si quelqu'un a
 * modifié la cible entre-temps, on refuse (`history-conflict`) plutôt que
 * d'écraser silencieusement.
 */
export function historyMatches(edit: Edit, current: string | null): boolean {
	if (current === null) return false;
	const after = edit.after;
	if (typeof after !== "string") return false;
	return normalise(current) === normalise(after);
}

/** Comparaison de types tolérante aux espaces (`uint8_t **` = `uint8_t* *`). */
function normalise(value: string): string {
	// `undefined` et `undefined1` sont **le même type** chez Ghidra (nommage du
	// type générique) : sans cette équivalence, un aller-retour de type de retour
	// se terminerait en `409 history-conflict`.
	const text = value.replace(/\s+/g, " ").replace(/\s*\*\s*/g, " *").trim();
	return text === "undefined1" ? "undefined" : text;
}

/** Entrée de journal, au format attendu par le service (`edits.json`). */
export function journalEntry(options: {
	action: Edit["action"];
	target: string;
	label: string;
	before: string;
	after: string;
	/** Horodatage ISO ; injectable pour des tests déterministes. */
	at: string;
}): Edit {
	return {
		id: `${options.action}:${options.target}:${options.at}`,
		action: options.action,
		target: options.target,
		label: options.label,
		before: options.before,
		after: options.after,
		at: options.at,
	};
}

/**
 * Ajoute une entrée : `undo` reçoit l'édition, `redo` est vidé (une nouvelle
 * édition invalide la branche de rétablissement, comme partout).
 */
export function pushEdit(history: EditHistory, edit: Edit): EditHistory {
	return { undo: [...history.undo, edit], redo: [] };
}

/** Dépile pour annuler ; `null` si le journal est vide. */
export function popUndo(history: EditHistory): { history: EditHistory; edit: Edit } | null {
	const edit = history.undo.at(-1);
	if (!edit) return null;
	return { history: { undo: history.undo.slice(0, -1), redo: [...history.redo, edit] }, edit };
}

/** Dépile pour rétablir ; `null` si la branche redo est vide. */
export function popRedo(history: EditHistory): { history: EditHistory; edit: Edit } | null {
	const edit = history.redo.at(-1);
	if (!edit) return null;
	return { history: { undo: [...history.undo, edit], redo: history.redo.slice(0, -1) }, edit };
}
