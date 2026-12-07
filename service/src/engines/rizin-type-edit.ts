/**
 * Application atomique d'une création/édition/suppression de type rizin (T5).
 *
 * La déclaration est validée avant toute commande (`prepareRzTypeEdit`), puis
 * l'effet est relu (`verifyRzTypeEdit`). En cas d'échec, les commandes inverses
 * (restauration de l'ancienne définition) sont exécutées **avant** persist, et
 * aucune entrée de journal n'est produite.
 */
import {
	prepareRzTypeEdit,
	verifyRzTypeEdit,
	type RzTypeAction,
	type RzTypeAfter,
	type RzTypeState,
} from "./rizin-journal";

export interface RzTypeIo {
	command: (command: string) => Promise<void>;
	readState: (name: string) => Promise<RzTypeAfter>;
	invalidate: () => void;
	persist: () => Promise<void>;
}

export type RzTypeApplyResult =
	| {
			ok: true;
			label: string;
			before: string | null;
			after: string;
			commands: string[];
			name: string;
			kind: string;
			declaration: string;
	  }
	| { ok: false; code: string; message: string; status: number };

export async function applyRzTypeEdit(
	io: RzTypeIo,
	action: RzTypeAction,
	before: RzTypeState,
	value: string,
): Promise<RzTypeApplyResult> {
	const prepared = prepareRzTypeEdit(action, before, value);
	if (!prepared.ok) return prepared;
	for (const command of prepared.commands) {
		await io.command(command);
	}
	io.invalidate();
	const after = await io.readState(prepared.name);
	const check = verifyRzTypeEdit(action, before, after, {
		name: prepared.name,
		kind: prepared.kind,
		declaration: prepared.declaration,
	});
	if (!check.ok) {
		for (const command of check.inverse) {
			await io.command(command).catch(() => undefined);
		}
		io.invalidate();
		return {
			ok: false,
			code: "invalid-declaration",
			message: `rizin did not apply the type declaration for ${prepared.name}; the previous definition was restored.`,
			status: 400,
		};
	}
	await io.persist();
	return {
		ok: true,
		label: prepared.label,
		before: prepared.before,
		after: prepared.after ?? `type:${prepared.name}`,
		commands: prepared.commands,
		name: prepared.name,
		kind: prepared.kind,
		declaration: prepared.declaration,
	};
}
