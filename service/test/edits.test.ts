/**
 * Tests des routes d'édition (`/api/uv/edits`) sur le faux daemon de modèle.
 *
 * Le faux daemon applique réellement les diffs : ces tests couvrent donc la
 * chaîne complète — traduction de la location, sérialisation du diff, refus du
 * moteur, relecture du modèle, historique et persistance.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import type { DaemonHandle } from "../src/engine";
import { UltravioletService } from "../src/service";
import { applyDiffToState, initialState, renderModel, startFakeDaemon, type RunningFakeDaemon } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness, fakeRizinStarter, fakeRizinWiring } from "./helpers";

interface Context {
	harness: Harness;
	daemon: RunningFakeDaemon;
	app: ReturnType<typeof import("../src/app").createApp>;
	projectId: string;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(options: { port?: number; state?: ReturnType<typeof initialState> } = {}): Promise<Context> {
	const daemon = startFakeDaemon(options.state ?? initialState());
	const handle: DaemonHandle = {
		pid: 4242,
		exited: new Promise<number>(() => undefined),
		logPath: "/tmp/uv-edits-test.log",
		stop: async () => undefined,
	};

	const harness = makeHarness({
		fake: "succeeding",
		engineBase: `http://127.0.0.1:${daemon.port}`,
		daemonStarter: (): DaemonHandle => handle,
		daemonWaiter: async () => true,
	});
	const { createApp } = await import("../src/app");
	const app = createApp(harness.service, `${harness.dir}/web`);

	const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	await harness.service.open(id);

	cleanups.push(async () => {
		await harness.service.shutdown();
		daemon.stop();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return { harness, daemon, app, projectId: id };
}

const post = (context: Context, body: unknown) =>
	context.app.fetch(
		new Request("http://127.0.0.1:7777/api/uv/edits", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

const state = async (context: Context) => (await context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits"))) as Response;
const undo = (context: Context) => context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits/undo", { method: "POST" }));
const redo = (context: Context) => context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits/redo", { method: "POST" }));

const FUNCTION = "/function/0x404870:Code_x86_64";
const OTHER_FUNCTION = "/function/0x404950:Code_x86_64";
const ARGUMENT = "/cabi-argument/69-CABIFunctionDefinition/0";
const RETURN_VALUE = "/return-value/69-CABIFunctionDefinition";
const TYPEDEF = "/type-definition/431-TypedefDefinition";
const INSTRUCTION = "/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64";

describe("faux daemon de modèle", () => {
	test("le modèle rendu est relisible par l'indexeur du service", async () => {
		const { indexModel } = await import("../src/edits");
		const state = initialState();
		const index = indexModel(renderModel(state));
		expect(index.functions.get("0x404870:Code_x86_64")?.name).toBe("strlen_2");
		expect(index.typeDefinitions.get("431-TypedefDefinition")?.name).toBe("size_t");
	});

	test("un diff dont le Remove ne correspond pas est refusé", () => {
		const state = initialState();
		const error = applyDiffToState(
			state,
			"---\nChanges:\n  - Path: '/Functions/0x404870:Code_x86_64/Name'\n    Remove: \"mauvais\"\n    Add: \"x\"\n...\n",
		);
		expect(error).toContain("does not match");
		expect(state.epoch).toBe(8);
	});
});

describe("renommer", () => {
	test("applique le renommage et renvoie l'état", async () => {
		const context = await setup();
		const response = await post(context, { action: "rename", target: FUNCTION, value: "my_strlen" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			epoch: number;
			undo: Array<{ label: string; before: string | null; after: string | null }>;
			canUndo: boolean;
			canRedo: boolean;
		};
		expect(body.epoch).toBe(9);
		expect(body.canUndo).toBe(true);
		expect(body.canRedo).toBe(false);
		expect(body.undo[0]?.label).toBe("Rename strlen_2 \u2192 my_strlen");
		expect(body.undo[0]?.before).toBe("strlen_2");
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.name).toBe("my_strlen");
	});

	test("refuse un identifiant invalide", async () => {
		const context = await setup();
		for (const value of ["1abc", "a-b", "", "while", "x".repeat(129)]) {
			const response = await post(context, { action: "rename", target: FUNCTION, value });
			expect(response.status).toBe(400);
			expect(((await response.json()) as { error: { code: string } }).error.code).toBe("invalid-name");
		}
	});

	test("refuse un nom déjà porté ailleurs (comportement réel de rev.ng : doublon)", async () => {
		const context = await setup();
		const response = await post(context, { action: "rename", target: FUNCTION, value: "free_2" });
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("name-conflict");
	});

	test("renomme un argument et une définition de type", async () => {
		const context = await setup();
		expect((await post(context, { action: "rename", target: ARGUMENT, value: "str" })).status).toBe(200);
		expect((await post(context, { action: "rename", target: TYPEDEF, value: "size_int" })).status).toBe(200);
		expect(context.daemon.state.typeDefinitions.get("69-CABIFunctionDefinition")?.arguments[0]?.name).toBe("str");
		expect(context.daemon.state.typeDefinitions.get("431-TypedefDefinition")?.name).toBe("size_int");
	});

	test("même valeur : 200 sans nouvelle entrée d'historique", async () => {
		const context = await setup();
		await post(context, { action: "rename", target: FUNCTION, value: "my_strlen" });
		const before = context.daemon.state.epoch;
		const response = await post(context, { action: "rename", target: FUNCTION, value: "my_strlen" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { undo: unknown[] };
		expect(body.undo.length).toBe(1);
		expect(context.daemon.state.epoch).toBe(before);
	});
});

describe("commenter", () => {
	test("crée, modifie puis supprime un commentaire de fonction", async () => {
		const context = await setup();
		let response = await post(context, { action: "comment", target: FUNCTION, value: "premier" });
		expect(response.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comment).toBe("premier");

		response = await post(context, { action: "comment", target: FUNCTION, value: "second" });
		expect(response.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comment).toBe("second");

		response = await post(context, { action: "comment", target: FUNCTION, value: "" });
		expect(response.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comment).toBeNull();
	});

	test("supprimer le premier de deux commentaires laisse des index contigus", async () => {
		const context = await setup();
		const first = INSTRUCTION;
		const second = "/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404878:Code_x86_64";
		expect((await post(context, { action: "comment", target: first, value: "premier" })).status).toBe(200);
		expect((await post(context, { action: "comment", target: second, value: "second" })).status).toBe(200);
		const comments = () => context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments ?? [];
		expect(comments().map((entry) => entry.index)).toEqual([0, 1]);

		// Suppression du PREMIER créé : c'est ce qui laissait `Index: 1` seule et
		// faisait mourir le moteur au `disassemble` suivant.
		expect((await post(context, { action: "comment", target: first, value: "" })).status).toBe(200);
		expect(comments().map((entry) => entry.index)).toEqual([0]);
		expect(comments()[0]?.body).toBe("second");
	});

	test("commente un argument, une valeur de retour et une instruction", async () => {
		const context = await setup();
		expect((await post(context, { action: "comment", target: ARGUMENT, value: "input" })).status).toBe(200);
		expect((await post(context, { action: "comment", target: RETURN_VALUE, value: "length" })).status).toBe(200);
		expect((await post(context, { action: "comment", target: INSTRUCTION, value: "boucle" })).status).toBe(200);

		const definition = context.daemon.state.typeDefinitions.get("69-CABIFunctionDefinition");
		expect(definition?.arguments[0]?.comment).toBe("input");
		expect(definition?.returnValueComment).toBe("length");
		const comments = context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments ?? [];
		expect(comments.length).toBe(1);
		expect(comments[0]?.body).toBe("boucle");
	});

	test("refuse un commentaire trop long", async () => {
		const context = await setup();
		const response = await post(context, { action: "comment", target: FUNCTION, value: "x".repeat(2001) });
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("invalid-comment");
	});

	test("accepte un commentaire multi-ligne avec guillemets et accents", async () => {
		const context = await setup();
		const value = "ligne 1\nligne \"2\"\n\tindenté — avec accents";
		expect((await post(context, { action: "comment", target: FUNCTION, value })).status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comment).toBe(value);
	});
});

describe("undo / redo", () => {
	test("annule puis rétablit un renommage", async () => {
		const context = await setup();
		await post(context, { action: "rename", target: FUNCTION, value: "my_strlen" });

		let response = await undo(context);
		expect(response.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.name).toBe("strlen_2");
		let body = (await response.json()) as { canUndo: boolean; canRedo: boolean };
		expect(body.canUndo).toBe(false);
		expect(body.canRedo).toBe(true);

		response = await redo(context);
		expect(response.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.name).toBe("my_strlen");
		body = (await response.json()) as { canUndo: boolean; canRedo: boolean };
		expect(body.canUndo).toBe(true);
		expect(body.canRedo).toBe(false);
	});

	test("une nouvelle modification vide la pile redo", async () => {
		const context = await setup();
		await post(context, { action: "rename", target: FUNCTION, value: "a_name" });
		await undo(context);
		expect((await state(context).then((r) => r.json())) as { canRedo: boolean }).toMatchObject({ canRedo: true });

		await post(context, { action: "rename", target: FUNCTION, value: "b_name" });
		const after = (await (await state(context)).json()) as { canRedo: boolean; redo: unknown[] };
		expect(after.canRedo).toBe(false);
		expect(after.redo).toEqual([]);
	});

	test("archive le commentaire : création annulée, puis rétablie", async () => {
		const context = await setup();
		await post(context, { action: "comment", target: FUNCTION, value: "note" });
		await undo(context);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comment).toBeNull();
		await redo(context);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comment).toBe("note");
	});

	test("409 nothing-to-undo et nothing-to-redo", async () => {
		const context = await setup();
		let response = await undo(context);
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("nothing-to-undo");
		response = await redo(context);
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("nothing-to-redo");
	});

	test("409 history-conflict si le modèle a bougé sous l'historique", async () => {
		const context = await setup();
		await post(context, { action: "rename", target: FUNCTION, value: "my_strlen" });
		// Quelqu'un d'autre modifie le modèle (autre client, rev.ng CLI…).
		const entry = context.daemon.state.functions.get("0x404870:Code_x86_64");
		if (entry) entry.name = "someone_else";
		context.daemon.state.epoch += 1;

		const response = await undo(context);
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("history-conflict");
		// L'historique n'a pas été modifié.
		const body = (await (await state(context)).json()) as { canUndo: boolean; canRedo: boolean };
		expect(body.canUndo).toBe(true);
		expect(body.canRedo).toBe(false);
	});
});

describe("validation et périmètre", () => {
	test("422 sur une location inconnue et sur une action non gérée", async () => {
		const context = await setup();
		let response = await post(context, { action: "comment", target: "/call-site/42", value: "x" });
		expect(response.status).toBe(422);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("unsupported-target");

		response = await post(context, { action: "editType", target: FUNCTION, value: "int" });
		expect(response.status).toBe(422);
	});

	test("422 sur une cible inexistante dans le modèle", async () => {
		const context = await setup();
		const response = await post(context, { action: "rename", target: "/function/0xdead:Code_x86_64", value: "x" });
		expect(response.status).toBe(422);
	});

	test("400 sur un corps qui n'est pas du JSON", async () => {
		const context = await setup();
		const response = await context.app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/edits", { method: "POST", body: "pas du json" }),
		);
		expect(response.status).toBe(400);
	});

	test("409 no-active-project sans projet ouvert", async () => {
		const daemon = startFakeDaemon();
		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${daemon.port}`,
			daemonStarter: (): DaemonHandle => ({
				pid: 1,
				exited: new Promise<number>(() => undefined),
				logPath: "/tmp/uv-edits-test.log",
				stop: async () => undefined,
			}),
			daemonWaiter: async () => true,
		});
		const { createApp } = await import("../src/app");
		const app = createApp(harness.service, `${harness.dir}/web`);
		cleanups.push(async () => {
			await harness.service.shutdown();
			daemon.stop();
			rmSync(harness.dir, { recursive: true, force: true });
		});

		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits"));
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("no-active-project");
	});
});

describe("persistance et sérialisation", () => {
	test("l'historique survit au redémarrage du service (fichier edits.json)", async () => {
		const context = await setup();
		await post(context, { action: "rename", target: FUNCTION, value: "my_strlen" });
		const previous: Context = context;

		// Nouveau service sur le même dossier de projets : c'est ce que fait un
		// redémarrage du conteneur (volume /data conservé).
		const service = new UltravioletService({
		...fakeRizinWiring(),
			revngBin: previous.harness.engine.paths.succeeding,
			analysisTimeoutMs: 5_000,
			projectsDir: previous.harness.projectsDir,
			cacheDir: previous.harness.cacheDir,
			stateFile: previous.harness.stateFile,
			engineBase: `http://127.0.0.1:${previous.daemon.port}`,
			daemonStarter: (): DaemonHandle => ({
				pid: 4343,
				exited: new Promise<number>(() => undefined),
				logPath: "/tmp/uv-edits-restart.log",
				stop: async () => undefined,
			}),
			daemonWaiter: async () => true,
		});
		cleanups.push(async () => {
			await service.shutdown();
		});

		await service.open(previous.projectId);
		const { createApp } = await import("../src/app");
		const app = createApp(service, `${previous.harness.dir}/web`);

		const restored = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits"))).json()) as {
			canUndo: boolean;
			undo: Array<{ label: string }>;
		};
		expect(restored.canUndo).toBe(true);
		expect(restored.undo[0]?.label).toBe("Rename strlen_2 \u2192 my_strlen");

		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits/undo", { method: "POST" }));
		expect(response.status).toBe(200);
		expect(previous.daemon.state.functions.get("0x404870:Code_x86_64")?.name).toBe("strlen_2");
	});

	test("deux modifications simultanées passent une par une dans le moteur", async () => {
		const context = await setup();
		const responses = await Promise.all([
			post(context, { action: "rename", target: FUNCTION, value: "first_name" }),
			post(context, { action: "comment", target: FUNCTION, value: "note" }),
		]);
		expect(responses.map((response) => response.status).sort()).toEqual([200, 200]);
		expect(context.daemon.maxInFlight).toBe(1);
		const body = (await (await state(context)).json()) as { undo: unknown[] };
		expect(body.undo.length).toBe(2);
	});
});

describe("commentaire de ligne depuis le désassemblage", () => {
	// rev.ng expose dans le désassemblage des cibles `/instruction/...` SANS
	// data-allowed-actions, et — une fois un commentaire créé — une cible
	// `/statement-comment/<fonction>/<index>` qui porte, elle, `comment`.
	test("accepte une cible /instruction sans data-allowed-actions", async () => {
		const context = await setup();
		const response = await post(context, { action: "comment", target: INSTRUCTION, value: "note de ligne" });
		expect(response.status).toBe(200);
		const comments = context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments ?? [];
		expect(comments.length).toBe(1);
		expect(comments[0]).toMatchObject({ index: 0, location: ["0x404874:Code_x86_64"], body: "note de ligne" });
	});

	test("accepte la cible /statement-comment émise après création, pour modifier et supprimer", async () => {
		const context = await setup();
		await post(context, { action: "comment", target: INSTRUCTION, value: "premier" });

		// La cible que rev.ng émet ensuite : /statement-comment/<fonction>/<index>
		const modification = await post(context, {
			action: "comment",
			target: "/statement-comment/0x404870:Code_x86_64/0",
			value: "modifie",
		});
		expect(modification.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments[0]?.body).toBe("modifie");

		const suppression = await post(context, {
			action: "comment",
			target: "/statement-comment/0x404870:Code_x86_64/0",
			value: "",
		});
		expect(suppression.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments.length).toBe(0);
	});

	test("suppression via /statement-comment puis undo : la cible est retrouvée par ADRESSE", async () => {
		// Régression trouvée en vérification réelle : la cible /statement-comment
		// désigne un commentaire par son INDEX de liste. Après suppression, l'index
		// n'existe plus et l'annulation échouait (422). L'historique enregistre donc
		// la cible canonique /instruction/<fn>/<adresse>/<adresse>.
		const context = await setup();
		await post(context, { action: "comment", target: INSTRUCTION, value: "a restaurer" });

		const suppression = await post(context, {
			action: "comment",
			target: "/statement-comment/0x404870:Code_x86_64/0",
			value: "",
		});
		expect(suppression.status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments.length).toBe(0);

		const restored = await undo(context);
		expect(restored.status).toBe(200);
		const comments = context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments ?? [];
		expect(comments.length).toBe(1);
		expect(comments[0]).toMatchObject({ location: ["0x404874:Code_x86_64"], body: "a restaurer" });
		expect((await redo(context)).status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments.length).toBe(0);
	});

	test("l'historique enregistre une cible par adresse, pas un index de liste", async () => {
		const context = await setup();
		await post(context, {
			action: "comment",
			target: "/statement-comment/0x404870:Code_x86_64/0",
			value: "x",
		}).then(async () => undefined);
		const response = await post(context, { action: "comment", target: INSTRUCTION, value: "par adresse" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { undo: Array<{ target: string }> };
		const entry = body.undo.at(-1)!;
		expect(entry.target).toBe("/instruction/0x404870:Code_x86_64/0x404874:Code_x86_64/0x404874:Code_x86_64");
	});

	test("422 sur un index de commentaire inexistant, et undo/redo sur la cible de ligne", async () => {
		const context = await setup();
		const inconnu = await post(context, {
			action: "comment",
			target: "/statement-comment/0x404870:Code_x86_64/7",
			value: "x",
		});
		expect(inconnu.status).toBe(422);
		expect(((await inconnu.json()) as { error: { code: string } }).error.code).toBe("unsupported-target");

		await post(context, { action: "comment", target: INSTRUCTION, value: "note" });
		expect((await undo(context)).status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments.length).toBe(0);
		expect((await redo(context)).status).toBe(200);
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments[0]?.body).toBe("note");
	});

	test("deux commentaires de ligne : index distincts, undo dans le désordre sans mélange", async () => {
		const context = await setup();
		const second = "/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404878:Code_x86_64";
		await post(context, { action: "comment", target: INSTRUCTION, value: "premier" });
		await post(context, { action: "comment", target: second, value: "second" });
		expect(context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments.map((c) => c.index)).toEqual([0, 1]);

		await undo(context);
		let comments = context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments ?? [];
		expect(comments.length).toBe(1);
		expect(comments[0]).toMatchObject({ location: ["0x404874:Code_x86_64"], body: "premier" });

		await redo(context);
		comments = context.daemon.state.functions.get("0x404870:Code_x86_64")?.comments ?? [];
		expect(comments.map((c) => c.index)).toEqual([0, 1]);
		expect(comments.map((c) => c.body)).toEqual(["premier", "second"]);
	});
});

