/**
 * Types du protocole démon (recopie de `docs/CONTRACT-emu.md`, E1.1).
 *
 * Aucune logique ici : ce fichier ne sert qu'à typer les deux côtés (service et
 * faux démon des tests). Toute divergence se corrige dans le contrat d'abord.
 */

/** État d'une session, tel que le démon le rend et que les routes le servent. */
export interface EmuState {
	seq: number;
	status: "idle" | "paused" | "running" | "exited" | "faulted";
	reason: "breakpoint" | "step" | "watch" | "fault" | "exit" | "user" | "limit" | null;
	pc: string;
	regs: Record<string, string>;
	flags: Record<string, 0 | 1>;
	changed: string[];
	exitCode: number | null;
	fault: { kind: string; address: string; pc: string; text?: string } | null;
	steps: number;
	historyDepth: number;
	/** Ajouté par le **service** (pas par le démon) : `main+0x46`. */
	pcSymbol?: string | null;
	/**
	 * Ajouté par le **service** : les patchs du projet ont changé depuis le
	 * démarrage de la session, qui exécute donc encore l'ancien binaire.
	 */
	patchesStale?: boolean;
}

export interface EmuBreakpoint {
	address: string;
	condition?: string;
	action?: { set: Record<string, number> };
	autoContinue?: boolean;
}

export interface EmuWatchpoint {
	address: string;
	size: number;
	access: "r" | "w" | "rw";
}

export interface EmuEvent {
	seq: number;
	kind: "syscall" | "import" | "bp" | "watch" | "fault";
	pc: string;
	text: string;
}

export interface EmuStackEntry {
	address: string;
	value: string;
	/** Ajouté par le service : nom de la fonction pointée, s'il est connu. */
	symbol?: string | null;
}

export interface EmuMapRegion {
	start: string;
	end: string;
	perms: string;
	label: string;
}

/** Réponse du démon : `{id, ok:true, …}` ou `{id, ok:false, error, message}`. */
export type EmuReply = ({ id: number; ok: true } & Record<string, unknown>) | {
	id: number;
	ok: false;
	error: string;
	message: string;
};

/** Codes d'erreur du contrat (côté démon et côté service). */
export const EMU_ERROR_CODES = [
	"emu_not_running",
	"emu_busy",
	"emu_unsupported_format",
	"emu_unsupported_arch",
	"emu_bad_address",
	"emu_bad_value",
	"emu_bad_condition",
	"emu_limit",
	"emu_fault",
	"emu_daemon_died",
	"emu_no_history",
] as const;

export type EmuErrorCode = (typeof EMU_ERROR_CODES)[number];
