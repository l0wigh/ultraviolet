/**
 * Listing **linéaire** à n'importe quelle adresse (contrat
 * `docs/CONTRACT-disasm.md` § « Listing linéaire »).
 *
 * Un second processus `rizin -q0` par projet ouvert, **sans aucune analyse** :
 * il ne sert qu'à désassembler autour d'une adresse (`pdj`), y compris hors de
 * toute fonction — le moteur du projet, lui, ne connaît que ses fonctions.
 * Comme il n'analyse rien, son démarrage est immédiat (mesuré dans la PR).
 *
 * Il ne reçoit **jamais** de commande utilisateur : les deux commandes
 * envoyées sont construites ici, avec des entiers validés. `cfg.sandbox`
 * n'existe pas dans rizin 0.9.1 (spike R0.5) : il n'y a rien à activer, et
 * c'est la raison pour laquelle la garde de la barre de commandes (B4) doit
 * être une liste blanche côté service.
 */
import { spawn } from "bun";
import { readWholeFile } from "../binary";
import { buildAddressMap } from "./address-map";
import {
	createPipeSession,
	pumpPipe,
	runOnPipe,
	type PipeSession,
} from "./rizin-pipe";

const COMMAND_TIMEOUT_MS = 20_000;
const READY_ATTEMPTS = 40;
const READY_DELAY_MS = 100;

/** Ligne brute, avant la superposition des noms et des fonctions. */
export interface LinearRawLine {
	/** Adresse dans l'espace du service (`0x…`). */
	address: string;
	section: string;
	bytes: string;
	/** Texte rendu par rizin, adresses **non** encore remplacées par des noms. */
	disasm: string;
	/** `true` si le moteur a pu désassembler une instruction à cette adresse. */
	code: boolean;
	/**
	 * Unité du listing : `code`, `data` (donnée définie) ou `undefined`. Absent = rizin, qui ne
	 * connaît que `code` et `undefined` (déduit de `code`).
	 */
	kind?: "code" | "data" | "undefined";
}

/**
 * Ce que le service demande à un listing linéaire (docs/CONTRACT-disasm.md). Deux réalisations :
 * `RizinLinear` (un `rizin -q0` par projet rizin) et `GhidraLinear` (la session Ghidra du projet,
 * **aucun** processus rizin). Le service choisit par moteur du projet actif.
 */
export interface LinearDisassembler {
	mapped(projectId: string, binaryPath: string, address: number): Promise<boolean>;
	applyBytes(projectId: string, binaryPath: string, address: number, hex: string): Promise<void>;
	assemble(
		projectId: string,
		binaryPath: string,
		address: number,
		asm: string,
	): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; message: string }>;
	instructionsAt(
		projectId: string,
		binaryPath: string,
		address: number,
		minBytes: number,
	): Promise<Array<{ address: number; size: number; text: string }>>;
	hexdump(projectId: string, binaryPath: string, address: number, length: number): Promise<string>;
	lines(projectId: string, binaryPath: string, address: number, before: number, after: number): Promise<LinearRawLine[]>;
	stop(projectId: string): Promise<void>;
	stopAll(): Promise<void>;
}

interface Session extends PipeSession {
	binaryPath: string;
	base: number;
	sections: Array<{ name: string; start: number; end: number }>;
	starting: Promise<void> | null;
}

interface RizinPdLine {
	offset?: number;
	bytes?: string;
	disasm?: string;
	opcode?: string;
}


/**
 * Nom de la section qui contient l'adresse, ou `""` si elle n'est **dans
 * aucune**. Au-delà de la dernière section mappée, `pdj` continue de décoder et
 * invente un contenu ; répondre `.text` par défaut faisait afficher des lignes
 * `invalid` étiquetées `.text` jusqu'à l'adresse `0x10000000000000000`.
 */
export function sectionOf(sections: Array<{ name: string; start: number; end: number }>, address: number): string {
	const found = sections.find((section) => address >= section.start && address < section.end);
	return found?.name ?? "";
}

/**
 * Retire les lignes hors sections mappées. Un trou **après** l'ancre arrête la
 * liste (la suite ne peut être que du décodage inventé) ; un trou **avant**
 * l'ancre est ignoré, pour ne pas tronquer la fenêtre `before`.
 */
export function trimToMapped<T extends { address: string }>(
	lines: T[],
	sections: Array<{ name: string; start: number; end: number }>,
	anchor: number,
	maxGap = 16,
): T[] {
	if (sections.length === 0) return lines;
	const kept: T[] = [];
	let previous = -1;
	for (const line of lines) {
		const address = Number.parseInt(line.address, 16);
		if (Number.isNaN(address)) continue;
		if (sectionOf(sections, address) === "") {
			// Un trou **avant** l'ancre est ignoré ; un trou après elle arrête la
			// liste, sauf s'il est court (bourrage d'alignement entre deux
			// sections) : on passe alors à la section suivante.
			if (address < anchor) continue;
			if (previous >= 0 && address - previous <= maxGap) continue;
			break;
		}
		kept.push(line);
		previous = address;
	}
	return kept;
}

export class RizinLinear implements LinearDisassembler {
	readonly #binary: string;
	readonly #sessions = new Map<string, Session>();
	readonly #log: (message: string) => void;
	/** Durée du dernier démarrage, mesurée (exposée pour les tests et la PR). */
	lastStartupMs: number | null = null;

	constructor(options: { rizinBinary: string; log?: (message: string) => void }) {
		this.#binary = options.rizinBinary;
		this.#log = options.log ?? ((message) => console.error(`[linear] ${message}`));
	}

	/** Démarre le processus si besoin et attend qu'il réponde. */
	async #ensure(projectId: string, binaryPath: string): Promise<Session> {
		const existing = this.#sessions.get(projectId);
		if (existing?.alive) return existing;
		if (existing?.starting) {
			await existing.starting;
			return this.#sessions.get(projectId)!;
		}
		const startedAt = Date.now();
		const bytes = readWholeFile(binaryPath);
		const map = buildAddressMap(bytes);
		// `-B <base>` : rizin charge le binaire **dans notre espace d'adresses**,
		// donc `pdj` répond déjà en adresses du service (aucune conversion après).
		const process = spawn({
			// `io.cache=true` : les `wx` de patch restent en mémoire, le fichier
			// n'est **jamais** modifié (docs/CONTRACT-patch.md).
			cmd: [this.#binary, "-q0", "-e", "io.cache=true", "-B", `0x${map.base.toString(16)}`, binaryPath],
			stdin: "pipe",
			stdout: "pipe",
			stderr: "inherit",
		});
		const session = createPipeSession(process) as Session;
		session.binaryPath = binaryPath;
		session.base = map.base;
		session.sections = [];
		session.starting = null;
		this.#sessions.set(projectId, session);
		void pumpPipe(session, () => this.#log(`listing linéaire terminé pour ${projectId}`));

		const starting = (async () => {
			// Sonde de disponibilité : rizin ne lit ses commandes qu'une fois le
			// binaire chargé. `ij` (info JSON) est une **vraie** commande de ce
			// rizin — `?V` n'existe pas et ne renvoyait jamais rien : mesuré, la
			// sonde `?V` coûtait 44 s de démarrage pour rien.
			for (let attempt = 0; attempt < READY_ATTEMPTS; attempt++) {
				const answer = await runOnPipe(session, "ij", { timeoutMs: 2_000, skipEmpty: true }).catch(() => "");
				if (answer.includes('"file"')) break;
				await Bun.sleep(READY_DELAY_MS);
			}
			session.sections = await this.#readSections(session);
			this.lastStartupMs = Date.now() - startedAt;
			this.#log(`listing linéaire prêt pour ${projectId} en ${this.lastStartupMs} ms`);
		})();
		session.starting = starting;
		await starting;
		session.starting = null;
		return this.#sessions.get(projectId)!;
	}

	/** Sections (`iSj`) : sert à nommer la colonne `section`, jamais à décider. */
	async #readSections(session: Session): Promise<Array<{ name: string; start: number; end: number }>> {
		const raw = await runOnPipe(session, "iSj", { timeoutMs: COMMAND_TIMEOUT_MS, skipEmpty: true }).catch(() => "");
		const start = raw.indexOf("[");
		if (start < 0) return [];
		try {
			const parsed = JSON.parse(raw.slice(start)) as Array<{ name?: string; vaddr?: number; vsize?: number }>;
			return parsed
				.filter((entry) => typeof entry.name === "string" && typeof entry.vaddr === "number")
				.map((entry) => ({
					name: entry.name!,
					start: entry.vaddr!,
					end: entry.vaddr! + Math.max(entry.vsize ?? 0, 1),
				}));
		} catch {
			return [];
		}
	}

	/** Section contenant l'adresse, ou `.text` par défaut (comme `/disasm/lines`). */
	#sectionOf(session: Session, address: number): string {
		return sectionOf(session.sections, address);
	}

	/**
	 * L'adresse est-elle dans une section chargée ? C'est **rizin** qui répond
	 * (`iSj`), donc la même source que le désassemblage : pas de rebasage à
	 * refaire, et `false` si rizin n'a rien pu lire (on ne devine pas).
	 */
	async mapped(projectId: string, binaryPath: string, address: number): Promise<boolean> {
		const session = await this.#ensure(projectId, binaryPath);
		if (session.sections.length === 0) return true;
		return session.sections.some((section) => address >= section.start && address < section.end);
	}

	/**
	 * Applique des octets au cache d'io de la session (`wx`). Le texte est
	 * construit **ici** à partir d'un hex validé et d'une adresse entière :
	 * ce processus ne reçoit jamais de commande utilisateur.
	 */
	async applyBytes(projectId: string, binaryPath: string, address: number, hex: string): Promise<void> {
		if (!/^[0-9a-f]+$/.test(hex) || hex.length === 0) throw new Error("applyBytes: hex invalide");
		if (!Number.isInteger(address)) throw new Error("applyBytes: adresse invalide");
		const session = await this.#ensure(projectId, binaryPath);
		await runOnPipe(session, `wx ${hex} @ 0x${address.toString(16)}`, { timeoutMs: 20_000 });
	}

	/**
	 * Assemble une suite d'instructions (`;` séparateur) à partir de `address`.
	 *
	 * **Mesuré en P0.1** : `pa` répond `exit 0` même quand il échoue et n'écrit
	 * l'erreur que sur stderr — un échec se détecte donc sur une **sortie vide**.
	 */
	async assemble(
		projectId: string,
		binaryPath: string,
		address: number,
		asm: string,
	): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; message: string }> {
		const session = await this.#ensure(projectId, binaryPath);
		const instructions = asm
			.split(";")
			.map((part) => part.trim())
			.filter((part) => part !== "");
		if (instructions.length === 0) return { ok: false, message: "Empty assembler input." };
		const out: number[] = [];
		for (const instruction of instructions) {
			if (!/^[A-Za-z0-9_ ,.+\-*\[\]:]+$/.test(instruction)) {
				return { ok: false, message: `Cannot assemble '${instruction}'` };
			}
			const at = address + out.length;
			const answer = (await runOnPipe(session, `pa ${instruction} @ 0x${at.toString(16)}`, { timeoutMs: 20_000 })).trim();
			if (!/^[0-9a-fA-F]+$/.test(answer) || answer.length % 2 !== 0) {
				return { ok: false, message: `Cannot assemble '${instruction}'` };
			}
			for (const byte of Buffer.from(answer, "hex")) out.push(byte);
		}
		return { ok: true, bytes: Uint8Array.from(out) };
	}

	/**
	 * Instructions couvertes à partir de `address`, jusqu'à couvrir `minBytes`.
	 * Sert à `overwritten` et au remplissage en NOP.
	 */
	async instructionsAt(
		projectId: string,
		binaryPath: string,
		address: number,
		minBytes: number,
	): Promise<Array<{ address: number; size: number; text: string }>> {
		const session = await this.#ensure(projectId, binaryPath);
		const raw = await runOnPipe(session, `pdj 12 @ 0x${address.toString(16)}`, { timeoutMs: 20_000 });
		const start = raw.indexOf("[");
		if (start < 0) return [];
		let parsed: Array<{ offset?: number; size?: number; opcode?: string }>;
		try {
			parsed = JSON.parse(raw.slice(start)) as Array<{ offset?: number; size?: number; opcode?: string }>;
		} catch {
			return [];
		}
		const out: Array<{ address: number; size: number; text: string }> = [];
		let covered = 0;
		for (const entry of parsed) {
			if (typeof entry.offset !== "number" || typeof entry.size !== "number" || entry.size <= 0) continue;
			out.push({ address: entry.offset, size: entry.size, text: entry.opcode ?? "" });
			covered += entry.size;
			if (covered >= minBytes) break;
		}
		return out;
	}

	/**
	 * Hexdump `length` octets à `address`, au format `px` de rizin.
	 *
	 * Même processus que le listing linéaire (sans analyse, `-B <base>`) : rien
	 * à démarrer en plus, et les adresses restent dans l'espace du service.
	 */
	async hexdump(
		projectId: string,
		binaryPath: string,
		address: number,
		length: number,
	): Promise<string> {
		const session = await this.#ensure(projectId, binaryPath);
		return runOnPipe(session, `px ${length} @ 0x${address.toString(16)}`, { timeoutMs: 20_000 });
	}

	/** Désassemble `before` instructions avant et `after` après l'adresse. */
	async lines(
		projectId: string,
		binaryPath: string,
		address: number,
		before: number,
		after: number,
	): Promise<LinearRawLine[]> {
		const session = await this.#ensure(projectId, binaryPath);
		const anchor = `0x${address.toString(16)}`;
		const collected = new Map<number, RizinPdLine>();
		const run = async (command: string) => {
			const raw = await runOnPipe(session, command, { timeoutMs: COMMAND_TIMEOUT_MS, skipEmpty: true });
			const start = raw.indexOf("[");
			if (start < 0) return;
			try {
				const parsed = JSON.parse(raw.slice(start)) as RizinPdLine[];
				for (const entry of parsed) {
					if (typeof entry.offset === "number" && !collected.has(entry.offset)) collected.set(entry.offset, entry);
				}
			} catch {
				// sortie non JSON : rien à ajouter, on ne devine pas.
			}
		};
		if (before > 0) await run(`pdj -${before} @ ${anchor}`);
		await run(`pdj ${after} @ ${anchor}`);
		const rows = [...collected.values()]
			.sort((left, right) => left.offset! - right.offset!)
			.map((entry) => ({
				address: `0x${entry.offset!.toString(16)}`,
				section: this.#sectionOf(session, entry.offset!),
				bytes: entry.bytes ?? "",
				disasm: entry.disasm ?? entry.opcode ?? "",
				code: Boolean(entry.disasm ?? entry.opcode),
			}));
		return trimToMapped(rows, session.sections, address);
	}

	async stop(projectId: string): Promise<void> {
		const session = this.#sessions.get(projectId);
		if (!session) return;
		this.#sessions.delete(projectId);
		session.alive = false;
		try {
			session.process.kill();
		} catch {
			// déjà mort
		}
	}

	async stopAll(): Promise<void> {
		for (const id of [...this.#sessions.keys()]) await this.stop(id);
	}
}
