/**
 * Faux daemon pour les index de lecture : modèle (fonctions, imports, segments),
 * artefacts `emit-c` en tar (PTML minimal) et journal d'arrivée des requêtes
 * (pour prouver la priorité des requêtes interactives sur l'indexation).
 */
import { initialState, renderModel, type FakeModelState } from "./fake-model-daemon";

export interface ReadDaemonOptions {
	/** Latence simulée par requête d'artefact (ms). */
	artifactDelayMs?: number;
	/** Nombre de fonctions générées (au-delà des fonctions du modèle de base). */
	extraFunctions?: number;
}

export interface ReadDaemon {
	port: number;
	state: FakeModelState;
	stop: () => void;
	/** Journal des requêtes reçues : chemin + horodatage. */
	log: Array<{ path: string; at: number }>;
	setName: (id: string, name: string) => void;
}

/** Écrit une archive tar (ustar) minimale. */
export function buildTar(files: Array<{ name: string; content: string }>): Uint8Array {
	const blocks: Uint8Array[] = [];
	const encoder = new TextEncoder();
	for (const file of files) {
		const data = encoder.encode(file.content);
		const header = new Uint8Array(512);
		header.set(encoder.encode(file.name).subarray(0, 100), 0);
		const writeOctal = (offset: number, length: number, value: number): void => {
			const text = value.toString(8).padStart(length - 1, "0");
			header.set(encoder.encode(text).subarray(0, length - 1), offset);
		};
		writeOctal(100, 8, 0o644);
		writeOctal(108, 8, 0);
		writeOctal(116, 8, 0);
		writeOctal(124, 12, data.length);
		writeOctal(136, 12, Math.floor(Date.now() / 1000));
		header[156] = "0".charCodeAt(0);
		header.set(encoder.encode("ustar\0  \0"), 257);
		let checksum = 0;
		for (const byte of header) checksum += byte;
		header.set(encoder.encode(checksum.toString(8).padStart(6, "0") + "\0 "), 148);
		blocks.push(header, data);
		const padding = (512 - (data.length % 512)) % 512;
		if (padding > 0) blocks.push(new Uint8Array(padding));
	}
	blocks.push(new Uint8Array(1024));
	return new Uint8Array(Buffer.concat(blocks));
}

/** Page PTML minimale pour une fonction : appels internes, dynamiques et littéraux. */
export function ptmlPage(name: string, callees: string[], literals: string[] = []): string {
	const tokens = callees
		.map((callee) => `<span data-token="c.function" data-action-context-location="${callee}">${callee.split("/").pop()}</span>`)
		.join(" ");
	// Comme rev.ng : le littéral est dans un span sans aucun attribut de référence.
	// Comme rev.ng, chaque ligne porte l'adresse d'instruction qui l'a produite :
	// `<div data-action-context-location="/instruction/<fn>/<bloc>/<adresse>">`.
	const instruction = (line: number, body: string): string =>
		`\n<div data-action-context-location="/instruction/${name.replace(/^function\//, "")}/${(0x1000 + line * 4).toString(16)}:Code_x86_64/${(0x1000 + line * 4).toString(16)}:Code_x86_64">${body}</div>`;
	const literalLines = literals
		.map((literal, index) =>
			instruction(index + 1, `	${literal.replace(/"(.*?)"/g, '<span data-token="c.string_literal">"$1"</span>')}`),
		)
		.join("");
	return `<div data-scope="c.function"><span>size_t ${name}(void) {</span>\n${tokens}${literalLines}\n<span>return 0;</span>\n<span>}</span></div>`;
}

export function startReadDaemon(options: ReadDaemonOptions = {}): ReadDaemon {
	const state = initialState();
	// Modèle de lecture : segments + imports + fonctions supplémentaires.
	const extra = options.extraFunctions ?? 0;
	const functions = new Map(state.functions);
	if (extra > 0) {
		for (let index = 0; index < extra; index += 1) {
			const address = `0x${(0x405000 + index * 16).toString(16)}`;
			functions.set(`${address}:Code_x86_64`, { name: `func_${index}`, comment: null, comments: [] });
		}
	}
	const rich: FakeModelState = { ...state, functions };

	const log: Array<{ path: string; at: number }> = [];

	const server = Bun.serve({
		port: 0,
		hostname: "127.0.0.1",
		async fetch(request) {
			const url = new URL(request.url);
			log.push({ path: url.pathname, at: Date.now() });
			if (url.pathname === "/status") return new Response("OK");
			if (url.pathname === "/api/epoch") return Response.json({ epoch: rich.epoch });
			if (url.pathname === "/api/model") {
				return Response.json({ epoch: rich.epoch, model: renderReadModel(rich) });
			}
			if (url.pathname === "/api/artifact" && request.method === "POST") {
				if (options.artifactDelayMs) await Bun.sleep(options.artifactDelayMs);
				const body = (await request.json()) as { objects?: string[] | null };
				const objects = body.objects ?? [];
				const files = objects.map((location) => {
					const id = location.replace("/function/", "");
					const name = rich.functions.get(id)?.name ?? id;
					// alpha appelle beta (interne) et strlen (dynamique).
					const callees =
						id === "0x404870:Code_x86_64"
							? ["/function/0x404950:Code_x86_64", "/dynamic-function/strlen"]
							: [];
					// Littéraux connus du binaire de test (voir fixtureBinary) :
					// simple, pointeur vers le milieu, chaîne en double.
					const literals =
						id === "0x404870:Code_x86_64"
							? [
									'getenv((const int8_t *) "HELLO_WORLD")',
									'bindtextdomain((const int8_t *) &"GNU coreutils"[4UL], (const int8_t *) "DUP_STRING")',
									'puts((const int8_t *) "DUP_STRING")',
								]
							: [];
					return { name: `function/${id}`, content: ptmlPage(name, callees, literals) };
				});
				const tar = buildTar(files);
				return new Response(tar, { headers: { "content-type": "application/octet-stream" } });
			}
			if (url.pathname === "/api/analysis" && request.method === "POST") {
				const body = (await request.json()) as { configuration?: { "apply-diff"?: string } };
				const diff = body.configuration?.["apply-diff"] ?? "";
				const match = /Path: '\/(?:Functions)\/([^/]+)\/(?:Name)'[\s\S]*?Add: "([^"]*)"/.exec(diff);
				if (match) {
					const entry = rich.functions.get(match[1]!);
					if (entry) entry.name = match[2]!;
					rich.epoch += 1;
				}
				return Response.json({ epoch: rich.epoch, diff });
			}
			return Response.json({ error: "unknown" }, { status: 404 });
		},
	});

	return {
		port: server.port ?? 0,
		state: rich,
		stop: () => server.stop(true),
		log,
		setName: (id: string, name: string) => {
			const entry = rich.functions.get(id);
			if (entry) entry.name = name;
		},
	};
}

/** Modèle YAML complet pour la lecture : sections attendues par readModelSnapshot. */
export function renderReadModel(state: FakeModelState): string {
	const lines: string[] = ["Version: 15", "Segments:", "  - Binary: \"/Binaries/0\"", "    StartAddress: \"0x400000:Generic64\"", "    StartOffset: 0", "    FileSize: 4096", "    VirtualSize: 4096"];
	lines.push("ImportedLibraries:");
	lines.push("  - libc.so.6");
	lines.push("ImportedDynamicFunctions:");
	lines.push("  - Name: strlen");
	lines.push("  - Name: printf");
	// Réutilise le rendu des fonctions/types du faux daemon d'édition.
	const functions = renderModel(state).split("\n");
	const start = functions.indexOf("Functions:");
	const types = functions.indexOf("TypeDefinitions:");
	lines.push(...functions.slice(start, types));
	lines.push(...functions.slice(types));
	return `${lines.join("\n")}\n`;
}

