/**
 * Application atomique d'une action globale/donnée rizin (T4).
 *
 * 1. le type est validé **avant** toute commande (`prepareRzGlobalEdit`) ;
 * 2. l'effet réel est relu et comparé (`verifyRzGlobalEdit`) ;
 * 3. en cas d'échec, les commandes inverses sont exécutées **avant** persist,
 *    et aucune entrée de journal n'est produite.
 *
 * Le module ne connaît ni HTTP ni le service : les tests injectent les
 * callbacks `command`/`readState`/`persist`.
 */
import {
	prepareRzGlobalEdit,
	verifyRzGlobalEdit,
	type RzGlobalAction,
	type RzGlobalState,
} from "./rizin-journal";

export interface RzGlobalIo {
	command: (command: string) => Promise<void>;
	readState: () => Promise<RzGlobalState>;
	/** Purge les caches (flags, globales, types) avant la relecture. */
	invalidate: () => void;
	persist: () => Promise<void>;
	address: number;
}

export type RzGlobalApplyResult =
	| {
			ok: true;
			label: string;
			before: string | null;
			after: string;
			commands: string[];
	  }
	| { ok: false; code: string; message: string; status: number };

const hex = (value: number): string => `0x${value.toString(16)}`;

export async function applyRzGlobalEdit(
	io: RzGlobalIo,
	action: RzGlobalAction,
	before: RzGlobalState,
	value: string,
	typeIndex: ReadonlyMap<string, string>,
): Promise<RzGlobalApplyResult> {
	const prepared = prepareRzGlobalEdit(action, before, value, typeIndex);
	if (!prepared.ok) return prepared;
	for (const command of prepared.commands) {
		await io.command(command);
	}
	io.invalidate();
	const after = await io.readState();
	const check = verifyRzGlobalEdit(action, before, after, prepared.wantedName, prepared.wantedType);
	if (!check.ok) {
		for (const command of check.inverse) {
			await io.command(command).catch(() => undefined);
		}
		io.invalidate();
		return {
			ok: false,
			code: "invalid-type",
			message: `rizin did not apply "${value}" for ${hex(io.address)}; the change was rolled back.`,
			status: 400,
		};
	}
	await io.persist();
	const afterValue =
		after.kind === "global"
			? `global:${after.name}:${after.type}`
			: after.kind === "flag"
				? `flag:${after.flagName}`
				: "none";
	return {
		ok: true,
		label: prepared.label,
		before: prepared.before,
		after: afterValue,
		commands: prepared.commands,
	};
}
