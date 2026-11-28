/**
 * Tests du retype d'argument par `edit-c-type`.
 *
 * Deux niveaux : les fonctions pures qui réécrivent l'entête éditable
 * (`revng-ctype.ts`), puis la chaîne complète contre le faux daemon de modèle —
 * qui sait maintenant servir `emit-c`, `emit-single-type-definition` et
 * appliquer `edit-c-type`, avec la normalisation `generic64_t` → `uint64_t`
 * observée sur le vrai moteur (`docs/EDIT-C-TYPE-NOTES.md` §4).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import type { DaemonHandle } from "../src/engine";
import { UltravioletService } from "../src/service";
import {
	collateralChanges,
	invertDiff,
	parameterTypes,
	parseDiff,
	renameTypedef,
	touchesArgument,
	withParameterType,
} from "../src/revng-ctype";
import { initialState, startFakeDaemon, type RunningFakeDaemon } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

const HEADER = "typedef _ABI(SystemV_x86_64) void cabifunction_69(generic64_t, generic64_t *);\n";

describe("entête éditable", () => {
	test("renomme le typedef : rev.ng refuse un nom déjà déclaré", () => {
		const renamed = renameTypedef(HEADER);
		expect(renamed).toContain("cabifunction_69_edited(");
		expect(renamed).not.toContain("cabifunction_69(");
		// le reste de la déclaration est intact
		expect(renamed).toContain("typedef _ABI(SystemV_x86_64) void");
	});

	test("lit les types de paramètres", () => {
		expect(parameterTypes(HEADER)).toEqual(["generic64_t", "generic64_t *"]);
	});

	test("remplace le type d'un seul paramètre", () => {
		const edited = withParameterType(HEADER, 1, "uint8_t **");
		expect(edited).toBe("typedef _ABI(SystemV_x86_64) void cabifunction_69(generic64_t, uint8_t **);\n");
		expect(parameterTypes(edited ?? "")).toEqual(["generic64_t", "uint8_t **"]);
	});

	test("refuse un index hors bornes et un entête qui n'est pas une définition", () => {
		expect(withParameterType(HEADER, 5, "int8_t *")).toBeNull();
		expect(renameTypedef("int main(void) {}")).toBeNull();
		expect(parameterTypes("int main(void) {}")).toBeNull();
	});
});

const DIFF = `---\nChanges:\n  - Path: '/TypeDefinitions/69-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/0/Type/PrimitiveType::PrimitiveKind'\n    Remove: Generic\n    Add: Unsigned\n  - Path: '/TypeDefinitions/69-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/1/Type'\n    Remove:\n      Kind: PrimitiveType\n    Add:\n      Kind: PointerType\n`;

describe("lecture du diff renvoyé par edit-c-type", () => {
	test("sépare l'argument visé des changements annexes", () => {
		expect(touchesArgument(DIFF, "69-CABIFunctionDefinition", 1)).toBe(true);
		expect(touchesArgument(DIFF, "69-CABIFunctionDefinition", 0)).toBe(true);
		const collateral = collateralChanges(DIFF, "69-CABIFunctionDefinition", 1);
		expect(collateral).toHaveLength(1);
		expect(collateral[0]?.path).toBe(
			"/TypeDefinitions/69-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/0/Type/PrimitiveType::PrimitiveKind",
		);
		expect(collateral[0]?.remove).toBe("Generic");
		expect(collateral[0]?.add).toBe("Unsigned");
	});

	test("le type de retour compte comme changement annexe", () => {
		const diff =
			"---\nChanges:\n  - Path: '/TypeDefinitions/69-CABIFunctionDefinition/CABIFunctionDefinition::ReturnType/PrimitiveType::PrimitiveKind'\n    Remove: Generic\n    Add: Unsigned\n";
		expect(collateralChanges(diff, "69-CABIFunctionDefinition", 1)).toHaveLength(1);
	});

	test("inverse un diff en échangeant Remove et Add", () => {
		const inverted = invertDiff(
			"---\nChanges:\n  - Path: '/A/B'\n    Remove: Generic\n    Add: Unsigned\n",
		);
		expect(inverted).toContain("Remove: Unsigned");
		expect(inverted).toContain("Add: Generic");
	});

	test("lit un diff vide comme aucun changement", () => {
		expect(parseDiff("---\n{}\n...\n")).toEqual([]);
	});
});

/* --- chaîne complète contre le faux daemon -------------------------------- */

interface Context {
	harness: Harness;
	daemon: RunningFakeDaemon;
	projectId: string;
	app: ReturnType<typeof import("../src/app").createApp>;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(): Promise<Context> {
	const daemon = startFakeDaemon(initialState());
	const handle: DaemonHandle = {
		pid: 4242,
		exited: new Promise<number>(() => undefined),
		logPath: "/tmp/uv-ctype-test.log",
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
	return { harness, daemon, projectId: id, app };
}

const post = (context: Context, body: unknown) =>
	context.app.fetch(
		new Request("http://127.0.0.1:7777/api/uv/edits", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);
const undo = (context: Context) =>
	context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits/undo", { method: "POST" }));
const redo = (context: Context) =>
	context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits/redo", { method: "POST" }));

const ARGUMENT = "/cabi-argument/69-CABIFunctionDefinition/1";

/** Types d'arguments tels que le faux moteur les porte après coup. */
const ctypes = (context: Context): string[] =>
	(context.daemon.state.typeDefinitions.get("69-CABIFunctionDefinition")?.arguments ?? []).map(
		(argument) => argument.ctype ?? "",
	);

describe("retype d'argument par edit-c-type", () => {
	test("applique le type, sans toucher aux autres arguments", async () => {
		const context = await setup();
		expect(ctypes(context)).toEqual(["generic64_t", "generic64_t *"]);

		const response = await post(context, { action: "retype", target: ARGUMENT, value: "uint8_t **" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { epoch: number; undo: Array<{ before: string; after: string }> };
		expect(body.undo.at(-1)?.after).toBe("uint8_t **");
		// l'argument visé a changé, l'autre est revenu à son type d'origine
		// (`generic64_t` serait devenu `uint64_t` sans le rétablissement)
		expect(ctypes(context)).toEqual(["generic64_t", "uint8_t **"]);
	});

	test("annuler puis rétablir repasse par le même chemin", async () => {
		const context = await setup();
		expect((await post(context, { action: "retype", target: ARGUMENT, value: "uint8_t **" })).status).toBe(200);
		expect(ctypes(context)[1]).toBe("uint8_t **");

		expect((await undo(context)).status).toBe(200);
		expect(ctypes(context)).toEqual(["generic64_t", "generic64_t *"]);

		expect((await redo(context)).status).toBe(200);
		expect(ctypes(context)).toEqual(["generic64_t", "uint8_t **"]);
	});

	test("409 type-ignored quand le moteur ne change pas le type", async () => {
		const context = await setup();
		// le faux moteur ignore les types `const`, comme rev.ng sur certains arguments
		const response = await post(context, { action: "retype", target: ARGUMENT, value: "const int8_t *" });
		expect(response.status).toBe(409);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("type-ignored");
		// rien n'est entré dans l'historique, et le modèle est revenu en place :
		// un refus ne doit pas laisser `current` et le C diverger.
		const state = (await (await context.app.fetch(new Request("http://127.0.0.1:7777/api/uv/edits"))).json()) as {
			canUndo: boolean;
		};
		expect(state.canUndo).toBe(false);
		expect(ctypes(context)).toEqual(["generic64_t", "generic64_t *"]);
	});

	test("un renommage et un commentaire restent sur apply-diff", async () => {
		const context = await setup();
		const calls = context.daemon.editCTypeCalls;
		expect((await post(context, { action: "rename", target: "/function/0x404870:Code_x86_64", value: "my_strlen" })).status).toBe(200);
		expect((await post(context, { action: "comment", target: ARGUMENT, value: "input" })).status).toBe(200);
		// aucune analyse edit-c-type : ces changements sont scalaires
		expect(context.daemon.editCTypeCalls).toBe(calls);
	});
});
