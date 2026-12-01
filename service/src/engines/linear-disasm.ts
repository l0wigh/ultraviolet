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
	/** `true` si rizin a pu désassembler une instruction à cette adresse. */
	code: boolean;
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

export class LinearDisassembler {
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
			cmd: [this.#binary, "-q0", "-B", `0x${map.base.toString(16)}`, binaryPath],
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
		const found = session.sections.find((section) => address >= section.start && address < section.end);
		return found?.name ?? ".text";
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
		return [...collected.values()]
			.sort((left, right) => left.offset! - right.offset!)
			.map((entry) => ({
				address: `0x${entry.offset!.toString(16)}`,
				section: this.#sectionOf(session, entry.offset!),
				bytes: entry.bytes ?? "",
				disasm: entry.disasm ?? entry.opcode ?? "",
				code: Boolean(entry.disasm ?? entry.opcode),
			}));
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
