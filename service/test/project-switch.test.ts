/**
 * Régression du bug « le moteur sert toujours le même projet ».
 *
 * Cause : `#ensureDaemon(id)` se contentait de vérifier qu'un daemon était
 * vivant, sans regarder pour quel projet il avait été lancé. `open(B)` répondait
 * donc 200 alors que le daemon servait encore A, et le relais comme les éditions
 * travaillaient sur le modèle de A.
 *
 * Le faux moteur est un mandataire unique : il transmet au faux daemon du
 * dernier projet démarré, exactement comme une socket d'écoute appartient au
 * processus lancé en dernier. Si le service croit parler à A alors que B vient
 * d'être démarré, les modèles diffèrent et le test le voit.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { basename, join } from "node:path";
import type { DaemonHandle } from "../src/engine";
import { makeHarness, uploadRequest, waitFor, type Harness, fakeRizinStarter, fakeRizinWiring } from "./helpers";
import { initialState, startFakeDaemon, type FakeModelState, type RunningFakeDaemon } from "./fake-model-daemon";

interface Started {
	projectId: string;
	projectDir: string;
}

 /** Modèle distinct par projet : le marqueur permet de savoir qui a répondu. */
const stateFor = (marker: string): FakeModelState => {
	const state = initialState();
	state.functions.set(`0x${marker}:Code_x86_64`, { name: `${marker}_ONLY_FUNCTION`, comment: null, comments: [] });
	return state;
};

interface Context {
	service: import("../src/service").UltravioletService;
	harness: Harness;
	projectA: string;
	projectB: string;
	started: Started[];
	stopped: string[];
	failing: Set<string>;
	blocked: Set<string>;
	release: () => void;
	/** Projet dont le modèle est actuellement servi par le mandataire. */
	served: () => string;
	/** État du faux daemon d'un projet (pour vérifier où l'édition a atterri). */
	daemonState: (projectId: string) => FakeModelState | undefined;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

async function setup(): Promise<Context> {
	const harness = makeHarness({ fake: "succeeding" });
	const started: Started[] = [];
	const stopped: string[] = [];
	const failing = new Set<string>();
	const blocked = new Set<string>();
	let release!: () => void;
	const gate = new Promise<void>((resolve) => {
		release = resolve;
	});

	const daemons = new Map<string, RunningFakeDaemon>();
	let currentProject = "";
	let currentDaemon: RunningFakeDaemon | null = null;

	// Mandataire : le service parle toujours au même port, mais le dernier
	// projet démarré décide de qui répond.
	const proxy = Bun.serve({
		port: 0,
		hostname: "127.0.0.1",
		async fetch(request) {
			if (!currentDaemon) return new Response("no daemon", { status: 503 });
			const url = new URL(request.url);
			const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();
			return fetch(`http://127.0.0.1:${currentDaemon.port}${url.pathname}${url.search}`, {
				method: request.method,
				headers: request.method === "GET" ? undefined : { "content-type": "application/json" },
				body,
			});
		},
	});

	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({
		...fakeRizinWiring(),
		revngBin: harness.engine.paths.succeeding,
		analysisTimeoutMs: 5_000,
		projectsDir: harness.projectsDir,
		cacheDir: harness.cacheDir,
		stateFile: harness.stateFile,
		engineBase: `http://127.0.0.1:${proxy.port}`,
		daemonStarter: (options): DaemonHandle => {
			const projectId = basename(options.projectDir);
			started.push({ projectId, projectDir: options.projectDir });
			// Le nouveau processus remplace l'ancien : c'est lui qui écoute.
			const marker = projectId === projectA ? "aaaa" : "bbbb";
			if (!daemons.has(projectId)) daemons.set(projectId, startFakeDaemon(stateFor(marker)));
			currentDaemon = daemons.get(projectId)!;
			currentProject = projectId;
			return {
				pid: 1000 + started.length,
				exited: new Promise<number>(() => undefined),
				logPath: options.logPath,
				stop: async () => {
					stopped.push(projectId);
				},
			};
		},
		daemonWaiter: async () => {
			const projectId = started.at(-1)?.projectId ?? "";
			if (blocked.has(projectId)) await gate;
			return !failing.has(projectId);
		},
	});

	let projectA = "";
	let projectB = "";
	const create = async (name: string): Promise<string> => {
		const response = await service.create(uploadRequest(new Uint8Array([1, 2, 3]), name));
		const { id } = (await response.json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		return id;
	};
	projectA = await create("alpha");
	projectB = await create("beta");

	cleanups.push(async () => {
		await service.shutdown();
		for (const daemon of daemons.values()) daemon.stop();
		proxy.stop(true);
		rmSync(harness.dir, { recursive: true, force: true });
	});

	return {
		service,
		harness,
		projectA,
		projectB,
		started,
		stopped,
		failing,
		blocked,
		release,
		served: () => currentProject,
		daemonState: (projectId: string) => daemons.get(projectId)?.state,
	};
}

const modelNames = async (response: Response): Promise<string> => {
	const body = (await response.json()) as { model?: string };
	return body.model ?? "";
};

describe("changement de projet", () => {
	test("ouvrir B après A relance le daemon sur le dossier de B", async () => {
		const context = await setup();
		expect((await context.service.open(context.projectA)).status).toBe(200);
		expect(context.started.length).toBe(1);
		expect(context.started[0]?.projectId).toBe(context.projectA);

		expect((await context.service.open(context.projectB)).status).toBe(200);
		expect(context.started.length).toBe(2);
		expect(context.started[1]?.projectId).toBe(context.projectB);
		expect(context.started[1]?.projectDir).toBe(join(context.harness.projectsDir, context.projectB));
		expect(context.stopped).toContain(context.projectA);
	});

	test("ouvrir deux fois le même projet ne relance pas le daemon", async () => {
		const context = await setup();
		await context.service.open(context.projectA);
		await context.service.open(context.projectA);
		expect(context.started.length).toBe(1);
	});

	test("un relais après changement interroge le nouveau projet, jamais l'ancien", async () => {
		const context = await setup();
		await context.service.open(context.projectA);
		const before = await modelNames(
			await context.service.relay("/api/model", new Request("http://127.0.0.1:7777/api/model")),
		);
		expect(before).toContain("aaaa_ONLY_FUNCTION");

		await context.service.open(context.projectB);
		const after = await modelNames(
			await context.service.relay("/api/model", new Request("http://127.0.0.1:7777/api/model")),
		);
		expect(after).toContain("bbbb_ONLY_FUNCTION");
		expect(after).not.toContain("aaaa_ONLY_FUNCTION");
	});

	test("une édition après changement écrit l'historique du projet servi", async () => {
		const context = await setup();
		await context.service.open(context.projectA);
		await context.service.open(context.projectB);

		const response = await context.service.applyEdit(
			new Request("http://127.0.0.1:7777/api/uv/edits", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					action: "rename",
					target: "/function/0x404870:Code_x86_64",
					value: "renamed_in_b",
				}),
			}),
		);
		expect(response.status).toBe(200);

		const historyB = join(context.harness.projectsDir, context.projectB, "edits.json");
		const historyA = join(context.harness.projectsDir, context.projectA, "edits.json");
		expect(existsSync(historyB)).toBe(true);
		expect(existsSync(historyA)).toBe(false);
		const stored = JSON.parse(readFileSync(historyB, "utf8")) as { undo: Array<{ label: string }> };
		expect(stored.undo.length).toBe(1);
		expect(stored.undo[0]?.label).toContain("renamed_in_b");

		// Et surtout : le MODÈLE modifié est celui de B, pas celui de A.
		expect(context.daemonState(context.projectB)?.functions.get("0x404870:Code_x86_64")?.name).toBe("renamed_in_b");
		expect(context.daemonState(context.projectA)?.functions.get("0x404870:Code_x86_64")?.name).toBe("strlen_2");
	});

	test("changement de projet pendant un démarrage en cours : le bon projet finit servi", async () => {
		const context = await setup();
		context.blocked.add(context.projectA);
		const openingA = context.service.open(context.projectA);
		await Bun.sleep(30);

		const openingB = context.service.open(context.projectB);
		await Bun.sleep(30);
		context.release();

		expect((await openingA).status).toBe(200);
		expect((await openingB).status).toBe(200);
		expect(context.started.map((entry) => entry.projectId)).toEqual([context.projectA, context.projectB]);
		expect(context.served()).toBe(context.projectB);
		const model = await modelNames(
			await context.service.relay("/api/model", new Request("http://127.0.0.1:7777/api/model")),
		);
		expect(model).toContain("bbbb_ONLY_FUNCTION");
	});

	test("relais pendant le démarrage d'un autre projet : 503 engine-restarting, jamais le mauvais modèle", async () => {
		const context = await setup();
		await context.service.open(context.projectA);

		context.blocked.add(context.projectB);
		void context.service.open(context.projectB);
		await Bun.sleep(30);

		const response = await context.service.relay("/api/model", new Request("http://127.0.0.1:7777/api/model"));
		expect(response.status).toBe(503);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("engine-restarting");
		context.release();
	});

	test("si le démarrage du nouveau projet échoue, on ne sert pas l'ancien", async () => {
		const context = await setup();
		await context.service.open(context.projectA);

		context.failing.add(context.projectB);
		const opened = await context.service.open(context.projectB);
		expect(opened.status).toBe(503);
		expect(((await opened.json()) as { error: { code: string } }).error.code).toBe("engine-down");

		const response = await context.service.relay("/api/model", new Request("http://127.0.0.1:7777/api/model"));
		expect(response.status).toBe(409);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("no-active-project");
	});
});
