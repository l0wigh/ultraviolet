/**
 * Persistance de l'état des projets sous /data.
 *
 * Un simple fichier JSON, écrit de façon atomique (tmp + rename) : pas de base de
 * données, l'état tient en quelques dizaines de projets. Au démarrage, toute
 * analyse `queued` ou `analyzing` est marquée `failed` : son processus est mort
 * avec le conteneur précédent.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Project } from "./types";

interface StateFile {
	version: 1;
	projects: Project[];
}

const INTERRUPTED_MESSAGE = "Interrupted by restart";

export class ProjectStore {
	readonly #file: string;
	#projects = new Map<string, Project>();

	constructor(file: string) {
		this.#file = file;
	}

	/** Charge l'état et répare les analyses interrompues par un redémarrage. */
	load(): Project[] {
		if (!existsSync(this.#file)) return [];
		let state: StateFile;
		try {
			state = JSON.parse(readFileSync(this.#file, "utf8")) as StateFile;
		} catch {
			// Fichier corrompu : on repart d'un état vide plutôt que de refuser de démarrer.
			return [];
		}
		if (!state || !Array.isArray(state.projects)) return [];

		const now = new Date().toISOString();
		for (const project of state.projects) {
			if (project.status === "queued" || project.status === "analyzing") {
				project.status = "failed";
				project.error = INTERRUPTED_MESSAGE;
				project.finishedAt = now;
				if (project.startedAt) {
					project.elapsedMs = Date.parse(now) - Date.parse(project.startedAt);
				}
			}
			this.#projects.set(project.id, project);
		}
		this.#save();
		return this.all();
	}

	all(): Project[] {
		return [...this.#projects.values()].sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
	}

	get(id: string): Project | undefined {
		return this.#projects.get(id);
	}

	has(id: string): boolean {
		return this.#projects.has(id);
	}

	put(project: Project): Project {
		this.#projects.set(project.id, project);
		this.#save();
		return project;
	}

	delete(id: string): boolean {
		const removed = this.#projects.delete(id);
		if (removed) this.#save();
		return removed;
	}

	#save(): void {
		mkdirSync(dirname(this.#file), { recursive: true });
		const state: StateFile = { version: 1, projects: this.all() };
		const tmp = `${this.#file}.tmp`;
		writeFileSync(tmp, JSON.stringify(state, null, 2));
		renameSync(tmp, this.#file);
	}
}

export { INTERRUPTED_MESSAGE };
