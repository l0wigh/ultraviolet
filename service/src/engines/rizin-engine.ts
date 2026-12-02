/**
 * `RizinEngine` — un processus `rizin -q0` **persistant par projet**, piloté
 * depuis Bun par un pipe (stdin/stdout). C'est le point « rzpipe depuis Bun »
 * laissé non vérifié dans l'étude (docs/RIZIN-STUDY.md §6) : il est ici prouvé.
 *
 * Protocole : on écrit une commande suivie de `\n`, on lit la sortie jusqu'au
 * marqueur `\x00` que rizin émet en mode `-q0` après chaque commande (`?V` sert
 * de sonde de synchronisation). Une seule commande en vol à la fois.
 *
 * Robustesse (contrat §5) : redémarrage automatique une fois si le processus
 * meurt, file sérialisée, `health`, arrêt propre puis `SIGKILL` au-delà d'un
 * délai.
 */
import { existsSync, unlinkSync } from "node:fs";
import { spawn, type Subprocess } from "bun";
import { readWholeFile } from "../binary";
import { buildAddressMap, type AddressMap } from "./address-map";
import { functionLocation, type Engine, type EngineFunction } from "./engine";
import { displayName } from "./rizin-format";
import { MARKER, discardStale, pumpPipe, runOnPipe } from "./rizin-pipe";

const COMMAND_TIMEOUT_MS = 120_000;
const STOP_TIMEOUT_MS = 3_000;
/** Attentes de la sonde de démarrage : 40 × 150 ms = 6 s au total. */
const READY_ATTEMPTS = 40;
const READY_DELAY_MS = 150;

interface Session {
	process: Subprocess<"pipe", "pipe", "inherit">;
	binaryPath: string;
	map: AddressMap;
	/** File sérialisée : une commande à la fois. */
	queue: Promise<unknown>;
	pending: import("./rizin-pipe").Pending | null;
	buffer: string;
	alive: boolean;
	/** Le projet a déjà été relancé une fois : plus de nouvelle tentative. */
	restarted: boolean;
	/** Sonde de synchronisation franchie (processus prêt). */
	ready: boolean;
	/** Fichier de projet Rizin (`Ps`/`Po`) : renommages et commentaires. */
	projectFile: string | null;
	/**
	 * Registres de l'architecture, **lus dans Rizin** : `drpj` (profil) et les
	 * clés d'`arj` (valeurs). Aucune liste écrite à la main : sur x86,
	 * `drpj` ne décrit que les noms 32 bits même à `asm.bits=64`, et `arj`
	 * apporte les GPR 64 bits (`rax`…`r15`, `rip`, `rflags`).
	 */
	registers: ReadonlySet<string>;
}

export class RizinEngine implements Engine {
	readonly name = "rizin" as const;
	readonly #binary: string;
	readonly #sessions = new Map<string, Session>();
	/** Démarrages en cours, par projet : un seul processus par projet. */
	readonly #starting = new Map<string, Promise<void>>();
	readonly #log: (message: string) => void;
	/** Niveau d'analyse : `aaa` par défaut (190 fonctions sur ls), `aa` possible. */
	readonly #analysis: string;
	readonly #projectFileOf: (projectId: string) => string | null;

	constructor(options: {
		rizinBinary: string;
		analysis?: string;
		log?: (message: string) => void;
		/** Fichier de projet (`Ps`/`Po`) pour un projet donné, ou `null`. */
		projectFile?: (projectId: string) => string | null;
	}) {
		this.#binary = options.rizinBinary;
		const requested = options.analysis ?? process.env.UV_RIZIN_ANALYSIS ?? "aaa";
		this.#analysis = requested === "aa" ? "aa" : "aaa";
		this.#log = options.log ?? ((message) => console.error(`[rizin] ${message}`));
		this.#projectFileOf = options.projectFile ?? (() => null);
	}

	// ------------------------------------------------------------------ cycle

	async start(projectId: string, binaryPath: string): Promise<void> {
		const existing = this.#sessions.get(projectId);
		if (existing?.alive && existing.ready) return;
		await this.#spawn(projectId, binaryPath);
	}

	/** Arrête tous les processus (arrêt du service). */
	async stopAll(): Promise<void> {
		const ids = [...this.#sessions.keys()];
		await Promise.all(ids.map((id) => this.stop(id)));
	}

	async stop(projectId: string): Promise<void> {
		const session = this.#sessions.get(projectId);
		if (!session) return;
		this.#sessions.delete(projectId);
		session.alive = false;
		try {
			session.process.kill();
			const exited = await Promise.race([
				session.process.exited,
				new Promise((resolve) => setTimeout(resolve, STOP_TIMEOUT_MS)),
			]);
			void exited;
			if (session.process.exitCode === null) session.process.kill("SIGKILL");
		} catch {
			// déjà mort : rien à faire.
		}
	}

	async health(projectId: string): Promise<boolean> {
		const session = this.#sessions.get(projectId);
		if (!session?.alive || !session.ready) return false;
		try {
			// `skipEmpty` : un marqueur parasite ne doit pas faire croire que le
			// processus répond alors qu'il n'a rien dit.
			const answer = await this.#run(projectId, "ij", { skipEmpty: true });
			return answer.includes('"file"');
		} catch {
			return false;
		}
	}

	/**
	 * Démarre le processus et **attend qu'il soit prêt**.
	 *
	 * Sérialisé par projet : deux requêtes concurrentes après un `kill -9` ne
	 * lancent qu'un seul processus (sinon la seconde écrase la première dans la
	 * table et les marqueurs de sortie se désynchronisent — c'était la cause du
	 * `aflj` vide après relance).
	 */
	async #spawn(projectId: string, binaryPath: string): Promise<void> {
		const running = this.#starting.get(projectId);
		if (running) return running;
		const started = this.#spawnFresh(projectId, binaryPath).finally(() => {
			this.#starting.delete(projectId);
		});
		this.#starting.set(projectId, started);
		return started;
	}

	async #spawnFresh(projectId: string, binaryPath: string): Promise<void> {
		// `-B <base>` : Rizin charge le binaire **à notre base**, donc `aflj`,
		// `pdfj`, `pdgj`, `izj` et `axtj` sortent déjà dans l'espace Ultraviolet —
		// adresses comprises dans les textes (prouvé sur ls, sample-stripped, sample-vm).
		const map = buildAddressMap(readWholeFile(binaryPath));
		const projectFile = this.#projectFileOf(projectId);
		const process = spawn({
			// `io.cache=true` : les `wx` de patch vivent dans le cache — le binaire
			// d'origine n'est jamais modifié sur disque.
			cmd: [this.#binary, "-q0", "-e", "io.cache=true", "-B", `0x${map.base.toString(16)}`, binaryPath],
			stdin: "pipe",
			stdout: "pipe",
			stderr: "inherit",
		});
		const session: Session = {
			process,
			binaryPath,
			map,
			queue: Promise.resolve(),
			pending: null,
			buffer: "",
			alive: true,
			restarted: false,
			ready: false,
			projectFile: null,
			registers: new Set<string>(),
		};
		this.#sessions.set(projectId, session);
		void this.#pump(projectId, session);
		session.projectFile = projectFile;
		// 1. Sonde de disponibilité : rizin ne lit ses commandes qu'une fois le
		//    binaire chargé. On réessaie tant qu'il ne répond rien, borné.
		await this.#waitReady(projectId);
		// 2. Projet Rizin existant : `Po` rend renommages et commentaires (déjà
		//    sauvés par `Ps`) ; sinon analyse, une seule fois, puis sauvegarde.
		// Toujours une analyse neuve : `Po` sur un projet sauvé avec `-B` a déjà
		// servi un désassemblage incohérent (base appliquée deux fois). Les
		// renommages et commentaires sont rejoués par le service après `start`.
		await this.#run(projectId, this.#analysis);
		await this.#loadRegisters(projectId);
		await this.#saveProject(projectId);
		this.#log(`processus démarré pour ${projectId} (delta ${session.map.delta})`);
	}

	/**
	 * `Po` : rouvre le projet Rizin sauvegardé, **puis vérifie** qu'il est sain.
	 *
	 * Un fichier `Ps` interrompu (arrêt pendant l'écriture) laisse un projet qui
	 * se charge mais dont le désassemblage est du déchet (`invalid`, octets `ff`,
	 * milliers d'instructions) : on préfère alors jeter le fichier et refaire
	 * l'analyse, plutôt que servir un projet corrompu.
	 */
	async #tryRestore(projectId: string, projectFile: string): Promise<boolean> {
		try {
			const answer = await this.#run(projectId, `Po ${projectFile}`);
			if (/cannot|error|failed/i.test(answer)) {
				this.#log(`restauration impossible (${answer.trim().slice(0, 80)}), analyse complète`);
				return false;
			}
			const functions = await this.#run(projectId, "aflj", { skipEmpty: true });
			const start = functions.indexOf("[");
			const parsed = start < 0 ? null : (JSON.parse(functions.slice(start)) as Array<{ offset: number; name: string }>);
			const healthy = Array.isArray(parsed) && parsed.length > 0;
			if (!healthy) {
				this.#log(`projet ${projectId} restauré mais incohérent : fichier jeté, analyse complète`);
				try {
					unlinkSync(projectFile);
				} catch {
					// déjà absent : sans conséquence.
				}
				return false;
			}
			this.#log(`projet restauré depuis ${projectFile} (${parsed!.length} fonctions)`);
			return true;
		} catch {
			return false;
		}
	}

	/**
	 * Charge le jeu de registres depuis Rizin : `drpj` (`reg_info[].name`) et
	 * les clés d'`arj`. Tolérant : un échec laisse un jeu vide, et la
	 * coloration retombe sur `asm.label` plutôt que d'inventer des registres.
	 */
	async #loadRegisters(projectId: string): Promise<void> {
		const session = this.#sessions.get(projectId);
		if (!session) return;
		const names = new Set<string>();
		try {
			const profile = await this.#run(projectId, "drpj", { skipEmpty: true });
			const start = profile.indexOf("{");
			if (start >= 0) {
				const parsed = JSON.parse(profile.slice(start)) as { reg_info?: Array<{ name?: unknown }> };
				for (const entry of parsed.reg_info ?? []) {
					if (typeof entry.name === "string") names.add(entry.name.toLowerCase());
				}
			}
		} catch {
			// profil indisponible : on garde seulement `arj`
		}
		try {
			const values = await this.#run(projectId, "arj", { skipEmpty: true });
			const start = values.indexOf("{");
			if (start >= 0) {
				for (const name of Object.keys(JSON.parse(values.slice(start)) as Record<string, unknown>)) {
					names.add(name.toLowerCase());
				}
			}
		} catch {
			// idem
		}
		session.registers = names;
	}

	/** Registres de l'architecture pour un projet (vide si le process est absent). */
	registers(projectId: string): ReadonlySet<string> {
		return this.#sessions.get(projectId)?.registers ?? new Set<string>();
	}

	/** `Ps` : sauve renommages et commentaires dans le dossier du projet. */
	async #saveProject(projectId: string): Promise<void> {
		const session = this.#sessions.get(projectId);
		const projectFile = session?.projectFile;
		if (!session?.alive || !projectFile) return;
		try {
			await this.#run(projectId, `Ps ${projectFile}`);
		} catch {
			// sauvegarde best-effort : une lecture ne doit pas échouer pour ça.
		}
	}

	/**
	 * Exécute une commande Rizin de lecture sur le projet, avec la relance unique
	 * du socle : processus mort → relance (probe + analyse), puis **un** rejeu.
	 */
	async command(projectId: string, command: string, options: { expectData?: boolean } = {}): Promise<string> {
		let session = this.#sessions.get(projectId);
		if (!session) throw new Error("The rizin process is not running.");
		const restartTried = !session.alive;
		if (restartTried) {
			await this.#spawn(projectId, session.binaryPath);
			session = this.#sessions.get(projectId)!;
		}
		// `expectData` : la commande doit produire une charge utile (JSON). Les
		// commandes muettes (`afn`, `CC`, `Ps`) n'émettent qu'un marqueur et ne
		// doivent **pas** attendre une réponse qui n'arrive jamais.
		const skipEmpty = options.expectData === true;
		let raw = await this.#run(projectId, command, { skipEmpty });
		if (skipEmpty && raw.trim().length === 0 && !restartTried) {
			raw = await this.#run(projectId, command, { skipEmpty });
		}
		return raw;
	}

	/** Sauvegarde le projet (après un renommage ou un commentaire). */
	async persist(projectId: string): Promise<void> {
		await this.#saveProject(projectId);
	}

	/** Attend une première réponse non vide du processus, sans boucle infinie. */
	async #waitReady(projectId: string): Promise<void> {
		for (let attempt = 0; attempt < READY_ATTEMPTS; attempt += 1) {
			const session = this.#sessions.get(projectId);
			if (!session?.alive) throw new Error("The rizin process exited during startup.");
			try {
				// `ij` (info JSON du fichier) est une commande **réelle** de ce rizin :
				// `?V` n'existe pas et ne renvoyait donc jamais de charge utile — la
				// sonde « prête » était fictive, d'où la première commande vide après
				// relance. `ij` prouve en plus que le binaire est chargé.
				const answer = await this.#run(projectId, "ij", { skipEmpty: true });
				if (answer.includes('"file"')) {
					session.ready = true;
					return;
				}
			} catch {
				// processus encore muet : on réessaie.
			}
			await Bun.sleep(READY_DELAY_MS);
		}
		throw new Error("rizin did not become ready in time.");
	}

	async #pump(projectId: string, session: Session): Promise<void> {
		// Protocole partagé avec le listing linéaire (`rizin-pipe.ts`) : une
		// seule implémentation du pipe `-q0`, donc un seul endroit à corriger.
		await pumpPipe(session, () => this.#log(`processus terminé pour ${projectId}`));
	}

	/** Envoie une commande, renvoie sa sortie brute. Sérialisé par projet. */
	async #run(projectId: string, command: string, options: { skipEmpty?: boolean } = {}): Promise<string> {
		const session = this.#sessions.get(projectId);
		if (!session?.alive) throw new Error("The rizin process is not running.");
		return runOnPipe(session, command, { timeoutMs: COMMAND_TIMEOUT_MS, skipEmpty: options.skipEmpty });
	}

	/**
	 * Jette ce qui traîne dans le tampon quand aucune commande n'est en vol.
	 *
	 * rizin `-q0` émet un marqueur NUL **au démarrage**, avant toute commande,
	 * et une commande invalide n'émet qu'un marqueur vide : sans ce nettoyage,
	 * le marqueur de démarrage vole la réponse de la première commande, qui
	 * revient vide (symptôme « rizin did not return JSON for aflj: »).
	 * Tout ce qui précède le dernier marqueur est du passé : personne ne l'attend.
	 */
	#discardStale(session: Session): void {
		discardStale(session);
	}

	/**
	 * Plages **réelles** des fonctions : `[début, fin)` par bloc. `aflj` donne
	 * une taille, mais elle peut être absente (cache de lecture) ou nulle
	 * (`entry0`) : dans ce cas on demande les blocs de base (`afbj`), ce qui
	 * gère aussi les fonctions **non contiguës** — une fonction n'est pas un
	 * intervalle.
	 */
	async functionRanges(
		projectId: string,
	): Promise<Array<{ id: string; ranges: Array<[number, number]> }>> {
		const session = this.#sessions.get(projectId);
		if (!session) throw new Error("The rizin process is not running.");
		const raw = await this.#run(projectId, "aflj", { skipEmpty: true });
		const start = raw.indexOf("[");
		if (start < 0) return [];
		let parsed: Array<{ offset: number; name: string; size?: number }>;
		try {
			parsed = JSON.parse(raw.slice(start)) as Array<{ offset: number; name: string; size?: number }>;
		} catch {
			return [];
		}
		const out: Array<{ id: string; ranges: Array<[number, number]> }> = [];
		for (const entry of parsed) {
			if (typeof entry.offset !== "number") continue;
			const id = functionLocation(entry.offset);
			if (typeof entry.size === "number" && entry.size > 0) {
				out.push({ id, ranges: [[entry.offset, entry.offset + entry.size]] });
				continue;
			}
			const blocksRaw = await this.#run(projectId, `afbj @ 0x${entry.offset.toString(16)}`, {
				skipEmpty: true,
			});
			const blocksStart = blocksRaw.indexOf("[");
			let ranges: Array<[number, number]> = [];
			if (blocksStart >= 0) {
				try {
					const blocks = JSON.parse(blocksRaw.slice(blocksStart)) as Array<{ addr: number; size: number }>;
					ranges = blocks
						.filter((block) => typeof block.addr === "number" && typeof block.size === "number" && block.size > 0)
						.map((block) => [block.addr, block.addr + block.size] as [number, number]);
				} catch {
					ranges = [];
				}
			}
			out.push({ id, ranges: ranges.length > 0 ? ranges : [[entry.offset, entry.offset + 1]] });
		}
		return out;
	}

	// ---------------------------------------------------------------- lecture

	/** `GET /api/uv/index/functions` pour un projet rizin (adresses rebasées). */
	async functions(projectId: string): Promise<EngineFunction[]> {
		let session = this.#sessions.get(projectId);
		if (!session) throw new Error("The rizin process is not running.");
		// Processus mort (kill, OOM) : une relance — qui attend qu'il soit prêt et
		// qui refait l'analyse — puis la commande est **rejouée une seule fois**.
		const restartTried = !session.alive;
		if (restartTried) {
			await this.#spawn(projectId, session.binaryPath);
			session = this.#sessions.get(projectId)!;
		}
		let raw = await this.#requestFunctions(projectId);
		if (!raw.includes("[") && !restartTried) {
			// Marqueur en retard (processus fraîchement démarré) : un seul rejeu.
			raw = await this.#requestFunctions(projectId);
		}
		const start = raw.indexOf("[");
		if (start < 0) throw new Error(`rizin did not return JSON for aflj: ${raw.slice(0, 120)}`);
		const parsed = JSON.parse(raw.slice(start)) as Array<{ offset: number; name: string; size: number }>;
		return parsed.map((entry) => {
			// `-B` a déjà placé Rizin dans notre espace : **aucune** conversion
			// supplémentaire (sinon la base serait appliquée deux fois : 0x804670).
			const address = entry.offset;
			return {
				id: functionLocation(address),
				address: `0x${address.toString(16)}`,
				// `fcn.00417070` contient une adresse Rizin : nom affichable.
				name: displayName(entry.name, address) ?? entry.name,
				size: entry.size,
			};
		});
	}

	/** Une passe `aflj`, sans hériter d'un marqueur vide. */
	async #requestFunctions(projectId: string): Promise<string> {
		try {
			return await this.#run(projectId, "aflj", { skipEmpty: true });
		} catch (error) {
			throw new Error(`rizin did not answer aflj: ${(error as Error).message}`);
		}
	}
}
