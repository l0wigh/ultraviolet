/**
 * Construction des index de lecture, en tâche de fond.
 *
 * Règles du contrat (docs/CONTRACT-read.md) :
 *  - un index par epoch, persistant (`/data/projects/<id>/index/<epoch>/`) ;
 *  - construction déclenchée à l'ouverture et après chaque édition ;
 *  - annulée quand on change de projet ou d'epoch ;
 *  - **jamais prioritaire** sur les requêtes d'artefact de l'interface : chaque
 *    lot acquiert la file du moteur en priorité basse, donc un `emit-c` demandé
 *    par l'interface passe devant le lot en cours ou entre deux lots.
 */
import {
	existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseYaml } from "./edits";
import { parseSections, rebaseDelta } from "./binary";
import { mergeCallersFromDisassembly, relayMapFrom } from "./nav";
import {
	BATCH_SIZE,
	extractAddressTargets,
	extractBlockRanges,
	extractCalls,
	extractStringLiterals,
	extractStrings,
	findStringsCovering,
	parseDisassembly,
	type AddressRef,
	lineByInstruction,
	recordStringUse,
	parseElfImportSlots,
	parseRelativeRelocations,
	IndexStore,
	detectImportRelay,
	foldIntoInstruction,
	INDEX_FORMAT_VERSION,
	type ImportRelay,
	MAX_XREF_LINES,
	type FunctionRange,
	ptmlToText,
	parseAddress,
	type CodeEntry,
	type FunctionEntry,
	type ImportEntry,
	type IndexStatus,
	type Segment,
	type StringEntry,
	type XrefEntry,
} from "./read-index";

export interface ModelSnapshot {
	epoch: number;
	functions: FunctionEntry[];
	imports: ImportEntry[];
	segments: Segment[];
}

export interface IndexerOptions {
	projectsDir: string;
	/** Chemin du binaire importé (pour l'extraction des chaînes). */
	binaryPath: (projectId: string) => string | null;
	/** Requête moteur en priorité BASSE (rend null si la file refuse). */
	runBackground: <T>(job: () => Promise<T>) => Promise<T | null>;
	/** `GET /api/model` : époque + YAML. */
	fetchModel: () => Promise<{ epoch: number; yaml: string } | null>;
	/** `emit-c` en tar pour un lot de locations → HTML par location. */
	fetchEmitC: (locations: string[]) => Promise<Map<string, string> | null>;
	fetchDisassemble: (locations: string[]) => Promise<Map<string, string> | null>;
	log?: (message: string) => void;
}

const asString = (value: unknown): string | null => (typeof value === "string" ? value : null);

/** Extrait du modèle ce dont la lecture a besoin (fonctions, imports, segments). */
export function readModelSnapshot(yaml: string, epoch: number): ModelSnapshot {
	const doc = parseYaml(yaml) as Record<string, unknown>;
	const functions: FunctionEntry[] = [];
	const list = Array.isArray(doc.Functions) ? (doc.Functions as unknown[]) : [];
	for (const raw of list) {
		if (typeof raw !== "object" || raw === null) continue;
		const entry = raw as Record<string, unknown>;
		const id = asString(entry.Entry);
		if (!id) continue;
		const address = id.split(":")[0] ?? "";
		functions.push({
			id: `/function/${id}`,
			address,
			name: asString(entry.Name) ?? address,
		});
	}

	const imports: ImportEntry[] = [];
	const dynamicList = Array.isArray(doc.ImportedDynamicFunctions)
		? (doc.ImportedDynamicFunctions as unknown[])
		: [];
	for (const raw of dynamicList) {
		if (typeof raw !== "object" || raw === null) continue;
		const entry = raw as Record<string, unknown>;
		const name = asString(entry.Name);
		if (!name) continue;
		imports.push({ id: `/dynamic-function/${name}`, name });
	}

	const segments: Segment[] = [];
	const segmentList = Array.isArray(doc.Segments) ? (doc.Segments as unknown[]) : [];
	for (const raw of segmentList) {
		if (typeof raw !== "object" || raw === null) continue;
		const entry = raw as Record<string, unknown>;
		const start = parseAddress(asString(entry.StartAddress) ?? "");
		const offset = Number.parseInt(String(entry.StartOffset ?? "0"), 10);
		const fileSize = Number.parseInt(String(entry.FileSize ?? "0"), 10);
		const virtualSize = Number.parseInt(String(entry.VirtualSize ?? "0"), 10);
		if (start === null || !Number.isFinite(fileSize)) continue;
		segments.push({
			startAddress: start,
			startOffset: Number.isFinite(offset) ? offset : 0,
			fileSize: Number.isFinite(fileSize) ? fileSize : 0,
			virtualSize: Number.isFinite(virtualSize) ? virtualSize : 0,
			executable: entry.IsExecutable === true,
		});
	}

	return { epoch, functions, imports, segments };
}

/** Lecteur tar minimal (ustar) : nom → contenu. Assez pour les artefacts rev.ng. */
export function parseTar(buffer: Uint8Array): Map<string, Uint8Array> {
	const files = new Map<string, Uint8Array>();
	const decoder = new TextDecoder();
	let cursor = 0;
	while (cursor + 512 <= buffer.length) {
		const header = buffer.subarray(cursor, cursor + 512);
		const name = decoder.decode(header.subarray(0, 100)).replace(/\0.*$/, "");
		if (!name) break;
		const sizeText = decoder.decode(header.subarray(124, 136)).replace(/\0.*$/, "").trim();
		const size = Number.parseInt(sizeText, 8) || 0;
		const start = cursor + 512;
		files.set(name, buffer.subarray(start, start + size));
		cursor = start + Math.ceil(size / 512) * 512;
	}
	return files;
}

export class Indexer {
	readonly #store: IndexStore;
	readonly #options: IndexerOptions;
	#status: IndexStatus | null = null;
	/** Dernier modèle indexé, gardé en mémoire pour les listes immédiates. */
	#snapshot: { projectId: string; epoch: number; model: ModelSnapshot } | null = null;
	#projectId: string | null = null;
	#generation = 0;
	#running = false;
	/** Demande arrivée pendant une construction : rejouée à la fin de celle-ci. */
	#pending: { projectId: string; epoch: number; generation: number } | null = null;

	constructor(options: IndexerOptions) {
		this.#options = options;
		this.#store = new IndexStore(options.projectsDir);
	}

	/** État courant (null si aucun index n'a été demandé pour ce projet). */
	status(projectId: string): IndexStatus | null {
		if (!this.#status || this.#projectId !== projectId) return null;
		// « ready » n'est renvoyé que si l'index sur disque est complet et au bon
		// format ; sinon l'état est faux et l'appelant doit relancer.
		if (this.#status.state === "ready" && !this.#store.has(projectId, this.#status.epoch)) {
			this.#status = { epoch: this.#status.epoch, state: "idle", done: 0, total: 0 };
		}
		return this.#status;
	}

	/** Données prêtes pour l'epoch courante, ou null (→ 202 côté HTTP). */
	read<T>(projectId: string, name: string, epoch: number): T | null {
		// `status.json` n'est écrit qu'à la FIN de la construction : sa présence est
		// la seule preuve que l'index de cette epoch est complet. Sans cette garde,
		// `strings.json` (écrit tôt) serait servi alors que le reste se construit.
		if (!this.#store.has(projectId, epoch)) return null;
		return this.#store.read<T>(projectId, epoch, name);
	}

	/** Index complet le plus récent (voir `IndexStore.readNewest`). */
	readNewest<T>(projectId: string, name: string, epoch: number): T | null {
		return this.#store.readNewest<T>(projectId, name, epoch);
	}

	/** Fichier de l'index le plus récent, sans exiger un index prêt. */
	readLatest<T>(projectId: string, name: string): T | null {
		return this.#store.readLatest<T>(projectId, name);
	}

	/** Modèle déjà lu pour cette epoch (fonctions et imports immédiats). */
	snapshot(projectId: string, epoch: number): ModelSnapshot | null {
		if (this.#snapshot && this.#snapshot.projectId === projectId && this.#snapshot.epoch === epoch) {
			return this.#snapshot.model;
		}
		return null;
	}

	/** Index déjà prêt sur disque pour cette epoch ? (réouverture : rien à recalculer) */
	has(projectId: string, epoch: number): boolean {
		return this.#store.has(projectId, epoch);
	}

	/** Annule la construction en cours (changement de projet, arrêt du service). */
	cancel(): void {
		this.#generation += 1;
		if (this.#status?.state === "building") {
			this.#status = { ...this.#status, state: "idle" };
		}
	}

	/** (Re)lance la construction pour ce projet et cette epoch. */
	schedule(projectId: string, epoch: number): void {
		if (this.#projectId === projectId && this.#status?.epoch === epoch) {
			if (this.#status.state === "building") return;
			// « ready » ne vaut que si les fichiers sont toujours là : un index
			// effacé (volume restauré, /data nettoyé) doit être reconstruit.
			if (this.#status.state === "ready" && this.#store.has(projectId, epoch)) return;
		}
		// Un index déjà calculé pour cette epoch n'est jamais recalculé : on
		// reprend son état réel (et non un 0/0 reconstitué).
		if (this.#store.has(projectId, epoch)) {
			const stored = this.#store.read<{ done?: number; total?: number }>(projectId, epoch, "status.json");
			const total = stored?.total ?? stored?.done ?? 0;
			this.#projectId = projectId;
			this.#status = { epoch, state: "ready", done: total, total };
			return;
		}

		this.#generation += 1;
		const generation = this.#generation;
		this.#projectId = projectId;
		this.#status = { epoch, state: "building", done: 0, total: 0 };
		void this.#run(projectId, epoch, generation);
	}

	#log(message: string): void {
		this.#options.log?.(message);
	}

	async #run(projectId: string, epoch: number, generation: number): Promise<void> {
		if (this.#running) {
			// Une construction est en cours : on note la demande, elle sera rejouée
			// dès que la boucle courante se termine (aucune n'est perdue).
			this.#pending = { projectId, epoch, generation };
			return;
		}
		this.#running = true;
		const alive = (): boolean => this.#generation === generation && this.#projectId === projectId;
		try {
			// 1. Modèle : fonctions, imports, segments.
			const model = await this.#options.runBackground(async () => this.#options.fetchModel());
			if (!alive()) return;
			if (!model) throw new Error("the engine did not return the model");
			const snapshot = readModelSnapshot(model.yaml, model.epoch);
			this.#snapshot = { projectId, epoch, model: snapshot };
			this.#store.write(projectId, epoch, "functions.json", snapshot.functions);
			this.#store.write(projectId, epoch, "imports.json", snapshot.imports);
			this.#status = { epoch, state: "building", done: 0, total: snapshot.functions.length };

			// 2. Chaînes : lecture directe du binaire (aucune requête moteur).
			const binaryPath = this.#options.binaryPath(projectId);
			const binaryPathForRead = binaryPath && existsSync(binaryPath) ? binaryPath : null;
			let strings: StringEntry[] = [];
			if (binaryPathForRead) {
				strings = extractStrings(readFileSync(binaryPathForRead), snapshot.segments);
			}
			this.#store.write(projectId, epoch, "strings.json", strings);
			if (!alive()) return;

			// 3. Appelants + texte du C, par lots priorité basse.
			const xrefs = new Map<string, Map<string, XrefEntry>>();
			// Utilisations des chaînes : littéral C → adresses des entrées qui
			// portent exactement ce texte (plusieurs si la chaîne est dupliquée).
			const byValue = new Map<string, string[]>();
			for (const entry of strings) {
				if (entry.encoding !== "ascii") continue;
				const addresses = byValue.get(entry.value) ?? [];
				addresses.push(entry.address);
				byValue.set(entry.value, addresses);
			}
			const stringUses = new Map<string, Map<string, XrefEntry>>();
			const ranges: Record<string, FunctionRange> = {};
			// Une chaîne est « couverte » par une adresse, pas seulement pointée à son
			// début : `&"GNU coreutils"[4]` compte comme une utilisation.
			const stringsAt = (address: number): string[] => findStringsCovering(strings, address);
			// Tables de pointeurs : relocations `R_X86_64_RELATIVE` (une PIE n'a pas
			// ses pointeurs dans les octets bruts, ils sont remplis à l'édition de liens).
			const tableByEntry = new Map<number, string[]>();
			/** Cellule GOT (adresse rebasée) → nom de l'import. */
			const gotImports = new Map<string, string>();
			// Références `call` / `jump` / `data` vers une adresse (bloc désassembleur).
			const addressRefs: Record<string, AddressRef[]> = {};
			const binaryBytes = binaryPathForRead;
			if (binaryBytes) {
				try {
					const bytes = readFileSync(binaryBytes);
					const data = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
					const delta = rebaseDelta(parseSections(data), snapshot.segments.map((segment) => ({
						address: `0x${segment.startAddress.toString(16)}`,
						memorySize: segment.virtualSize || segment.fileSize,
						fileOffset: segment.startOffset,
						fileSize: segment.fileSize,
						flags: "r--",
					})));
					// Cellules GOT qui portent un import : la preuve qui relie le
					// `jmp [rip + …]` d'un relais PLT à son import.
					for (const slot of parseElfImportSlots(data)) {
						gotImports.set(`0x${(slot.slot + delta).toString(16)}`, slot.name);
					}
					for (const relocation of parseRelativeRelocations(data)) {
						const target = relocation.target + delta;
						const covered = stringsAt(target);
						if (covered.length === 0) continue;
						const entry = relocation.entry + delta;
						tableByEntry.set(entry, [...(tableByEntry.get(entry) ?? []), ...covered]);
					}
				} catch {
					// Binaire illisible ou format non géré : pas de tables, sans échouer.
				}
			}
			const recordLine = (entry: XrefEntry, line: number): void => {
				entry.count += 1;
				if (line <= 0) return;
				if (!entry.lines) entry.lines = [];
				if (entry.lines.length < MAX_XREF_LINES && entry.lines[entry.lines.length - 1] !== line) {
					entry.lines.push(line);
				}
			};
			const code: Record<string, CodeEntry> = {};
			// Relais PLT : `adresse → import` (preuve dans le désassemblage du relais).
			const relays: Record<string, ImportRelay> = {};
			const names = new Map(snapshot.functions.map((entry) => [entry.id, entry.name]));
			for (let start = 0; start < snapshot.functions.length; start += BATCH_SIZE) {
				if (!alive()) return;
				const batch = snapshot.functions.slice(start, start + BATCH_SIZE).map((entry) => entry.id);
				const html = await this.#options.runBackground(() => this.#options.fetchEmitC(batch));
				if (!alive()) return;
				// Étendue des fonctions : adresses d'instruction du désassemblage,
				// deuxième artefact du même lot (le modèle ne donne pas de taille).
				const disassembly = await this.#options.runBackground(() =>
					this.#options.fetchDisassemble(batch),
				);
				if (!alive()) return;
				if (disassembly) {
					for (const [name, page] of disassembly) {
						// Références vers une adresse, avec repli d'une cible qui tombe au
						// milieu d'une instruction sur l'adresse de cette instruction.
						const parsed = parseDisassembly(page, name.replace(/^function\//, ""));
						const relayFunction = name.replace(/^function\//, "");
						const relay = detectImportRelay(
							relayFunction,
							parsed.instructions,
							parsed.refs.filter((reference) => reference.function === `/function/${relayFunction}`),
							gotImports,
							parsed.dynamicRefs,
						);
						if (relay) relays[relay.address] = relay;
						const instructionAddresses = [...new Set(parsed.instructions.map((entry) => Number.parseInt(entry.address, 16)))].sort(
							(left, right) => left - right,
						);
						for (const reference of parsed.refs) {
							const target = Number.parseInt(reference.target, 16);
							if (!Number.isFinite(target)) continue;
							const foldedAddress = foldIntoInstruction(target, instructionAddresses);
							const folded = `0x${foldedAddress.toString(16)}`;
							const key = `0x${Number.parseInt(folded, 16).toString(16)}`;
							const list = addressRefs[key] ?? [];
							if (!list.some((entry) => entry.function === reference.function && entry.address === reference.address && entry.kind === reference.kind)) {
								list.push({ ...reference, target: key });
							}
							addressRefs[key] = list;
						}
						const key = name.replace(/^function\//, "");
						const blocks = extractBlockRanges(page, key);
						if (blocks.length === 0) continue;
						const id = `/function/${key}`;
						ranges[id] = { name: names.get(id) ?? id, blocks };
					}
				}
				if (!html) continue;

				for (const location of batch) {
					const page = html.get(`function/${location.replace("/function/", "")}`);
					if (page === undefined) continue;
					// Une ligne de PTML = une ligne de C : on garde les attributs pour
					// les références et le texte pour la recherche et les littéraux,
					// avec la même numérotation (1 = première ligne).
					const lineHtml = page.split("\n");
					const lines = lineHtml.map((html) => ptmlToText(html));
					const name = names.get(location) ?? location;
					code[location] = { name, lines };
					// Adresse d'instruction → ligne du C (pour `lines` d'une utilisation
					// trouvée dans le désassemblage).
					const linesOfPage = lineByInstruction(page);
					const disassemblyPage = disassembly?.get(`function/${location.replace("/function/", "")}`);
					if (disassemblyPage) {
						for (const [address, instructions] of extractAddressTargets(disassemblyPage, location.replace("/function/", ""))) {
							const linesForUse = instructions
								.map((instruction) => linesOfPage.get(instruction))
								.filter((line): line is number => typeof line === "number");
							for (const stringAddress of stringsAt(address)) {
								const perUse = stringUses.get(stringAddress) ?? new Map<string, XrefEntry>();
								perUse.set(location, recordStringUse(perUse, location, name, linesForUse[0] ?? 0, "address"));
								stringUses.set(stringAddress, perUse);
							}
							// Utilisation indirecte : la fonction référence une entrée de table
							// qui pointe vers une chaîne.
							for (const stringAddress of tableByEntry.get(address) ?? []) {
								const perUse = stringUses.get(stringAddress) ?? new Map<string, XrefEntry>();
								perUse.set(location, recordStringUse(perUse, location, name, linesForUse[0] ?? 0, "table"));
								stringUses.set(stringAddress, perUse);
							}
						}
					}
					for (let index = 0; index < lines.length; index += 1) {
						const lineNumber = index + 1;
						const { callees } = extractCalls(lineHtml[index]!, location);
						for (const [callee, count] of callees) {
							const perTarget = xrefs.get(callee) ?? new Map<string, XrefEntry>();
							const entry = perTarget.get(location) ?? { function: location, name, count: 0, lines: [] };
							for (let hit = 0; hit < count; hit += 1) recordLine(entry, lineNumber);
							perTarget.set(location, entry);
							xrefs.set(callee, perTarget);
						}
						for (const use of extractStringLiterals(lines[index]!)) {
							for (const address of byValue.get(use.value) ?? []) {
								const perUse = stringUses.get(address) ?? new Map<string, XrefEntry>();
								const entry = perUse.get(location) ?? { function: location, name, count: 0, lines: [] };
								entry.via = [...new Set([...(entry.via ?? []), "literal" as const])];
								recordLine(entry, lineNumber);
								perUse.set(location, entry);
								stringUses.set(address, perUse);
							}
						}
					}
				}
				this.#status = {
					epoch,
					state: "building",
					done: Math.min(start + BATCH_SIZE, snapshot.functions.length),
					total: snapshot.functions.length,
				};
			}
			if (!alive()) return;

			// Une seule source pour les appels de fonction : les appelants viennent
			// du désassemblage (address-xrefs), le C n'apporte que les numéros de
			// ligne en complément. Sans cela, un appel visible dans le désassemblage
			// mais absent du C donnait un callee sans appelant réciproque.
			mergeCallersFromDisassembly(
				xrefs,
				addressRefs,
				snapshot.functions.map((entry) => ({ id: entry.id, address: entry.address, name: entry.name })),
				relayMapFrom(relays),
			);

			const serialized: Record<string, XrefEntry[]> = {};
			for (const [target, callers] of xrefs) {
				serialized[target] = [...callers.values()].sort((left, right) => right.count - left.count);
			}
			this.#store.write(projectId, epoch, "xrefs.json", serialized);
			const serializedUses: Record<string, XrefEntry[]> = {};
			for (const [address, users] of stringUses) {
				serializedUses[address] = [...users.values()].sort((left, right) => right.count - left.count);
			}
			this.#store.write(projectId, epoch, "string-uses.json", serializedUses);
			this.#store.write(projectId, epoch, "ranges.json", ranges);
			this.#store.write(projectId, epoch, "segments.json", snapshot.segments);
			this.#store.write(projectId, epoch, "address-xrefs.json", addressRefs);
			this.#store.write(projectId, epoch, "relays.json", relays);
			// Cellules GOT des imports : elles donnent le site d'un appel indirect
			// `call qword ptr [rip + GOT]` que le C attribue à un import.
			this.#store.write(projectId, epoch, "import-slots.json", Object.fromEntries(gotImports));
			this.#store.write(projectId, epoch, "code.json", code);
			this.#store.write(projectId, epoch, "strings.json", strings);
			this.#store.write(projectId, epoch, "status.json", {
				formatVersion: INDEX_FORMAT_VERSION,
				epoch,
				state: "ready",
				done: snapshot.functions.length,
				total: snapshot.functions.length,
				strings: strings.length,
			});
			this.#store.pruneOtherEpochs(projectId, epoch);
			this.#status = {
				epoch,
				state: "ready",
				done: snapshot.functions.length,
				total: snapshot.functions.length,
			};
			this.#log(`index ready for ${projectId} (epoch ${epoch})`);
		} catch (error) {
			if (!alive()) return;
			const message = error instanceof Error ? error.message : String(error);
			this.#status = { ...(this.#status ?? { epoch, done: 0, total: 0 }), state: "failed", error: message };
			this.#log(`index failed for ${projectId}: ${message}`);
		} finally {
			this.#running = false;
			const pending = this.#pending;
			this.#pending = null;
			if (pending && pending.generation === this.#generation) {
				this.#status = { epoch: pending.epoch, state: "building", done: 0, total: 0 };
				void this.#run(pending.projectId, pending.epoch, pending.generation);
			}
		}
	}
}

/** Chemin du binaire importé d'un projet (le fichier déposé dans le dossier). */
export function binaryPathFor(projectsDir: string, projectId: string, name: string): string {
	return join(projectsDir, projectId, name);
}
