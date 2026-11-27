/**
 * Robustesse du service face aux défaillances du moteur.
 *
 * Le plantage réel (projet `sample-stripped`, core de 131 Mo) a montré deux trous :
 *  - un daemon mort n'était jamais relancé (`open` sautait le démarrage parce que
 *    l'identifiant actif était le bon) ;
 *  - rien ne bornait les requêtes simultanées vers le daemon.
 *
 * Ces tests couvrent les deux, plus les codes 503 du contrat.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import type { DaemonHandle } from "../src/engine";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

interface FakeDaemonOptions {
	delayMs?: number;
}

interface FakeDaemon {
	port: number;
	inFlight: number;
	maxInFlight: number;
	requests: number;
	stop: () => void;
}

async function fakeDaemon(options: FakeDaemonOptions = {}): Promise<FakeDaemon> {
	const state: FakeDaemon = {
		port: 0,
		inFlight: 0,
		maxInFlight: 0,
		requests: 0,
		stop: () => undefined,
	};
	const server = Bun.serve({
		port: 0,
		hostname: "127.0.0.1",
		async fetch() {
			state.inFlight += 1;
			state.requests += 1;
			state.maxInFlight = Math.max(state.maxInFlight, state.inFlight);
			try {
				if (options.delayMs) await Bun.sleep(options.delayMs);
				return Response.json({ epoch: 8, model: "Version: 15\n" });
			} finally {
				state.inFlight -= 1;
			}
		},
	});
	state.port = server.port ?? 0;
	state.stop = () => server.stop(true);
	return state;
}

/** Handle de daemon contrôlable : on décide quand il « meurt ». */
function controllableHandle(port: number): {
	handle: DaemonHandle;
	crash: () => void;
	stops: number;
} {
	let resolveExit!: (code: number) => void;
	const exited = new Promise<number>((resolve) => {
		resolveExit = resolve;
	});
	const box = { stops: 0 };
	return {
		handle: {
			pid: 4242,
			exited,
			logPath: `/tmp/uv-engine-test-${port}.log`,
			stop: async () => {
				box.stops += 1;
			},
		},
		crash: () => resolveExit(139),
		get stops() {
			return box.stops;
		},
	} as never;
}

const harnesses: Harness[] = [];
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

const readyProject = async (harness: Harness): Promise<string> => {
	const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	return id;
};

/**
 * Attend la fin de l'index de lecture : depuis le bloc « lecture », l'ouverture
 * d'un projet lance une indexation qui ajoute du trafic au même faux daemon.
 * Les tests de sérialisation comptent donc les requêtes APRÈS cette attente.
 */
const settleIndex = async (harness: Harness): Promise<void> => {
	await waitFor(async () => {
		const response = await harness.service.indexStatus();
		const body = (await response.json()) as { state?: string };
		// « ready » ou « failed » : la construction est terminée et la file du
		// moteur est rendue. S'arrêter sur `idle` laisserait un travail en attente.
		return body.state === "ready" || body.state === "failed";
	}, 10_000);
};

const relayModel = (harness: Harness) =>
	harness.service.relay("/api/model", new Request("http://127.0.0.1:7777/api/uv/engine/api/model"));

describe("daemon mort", () => {
	test("la requête suivante déclenche un redémarrage et réussit", async () => {
		const engine = await fakeDaemon();
		const starters: string[] = [];
		let current = controllableHandle(engine.port);

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${engine.port}`,
			daemonStarter: () => {
				starters.push("start");
				return current.handle;
			},
			daemonWaiter: async () => true,
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		expect((await harness.service.open(id)).status).toBe(200);
		expect(starters.length).toBe(1);

		// Première requête : le daemon répond.
		expect((await relayModel(harness)).status).toBe(200);

		// Plantage : le processus meurt (code 139 = SIGSEGV).
		const crashed = current;
		crashed.crash();
		await Bun.sleep(20);

		// Le service doit relancer de lui-même et servir la requête.
		const afterCrash = await relayModel(harness);
		expect(afterCrash.status).toBe(200);
		expect(starters.length).toBe(2);
		engine.stop();
	});

	test("open sur le projet actif relance un daemon mort au lieu de répondre « déjà ouvert »", async () => {
		const engine = await fakeDaemon();
		let current = controllableHandle(engine.port);
		let starts = 0;

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${engine.port}`,
			daemonStarter: () => {
				starts += 1;
				return current.handle;
			},
			daemonWaiter: async () => true,
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		await harness.service.open(id);
		expect(starts).toBe(1);

		current.crash();
		await Bun.sleep(20);

		const reopened = await harness.service.open(id);
		expect(reopened.status).toBe(200);
		expect(starts).toBe(2);
		engine.stop();
	});

	test("si le redémarrage échoue : 503 engine-down", async () => {
		const engine = await fakeDaemon();
		let current = controllableHandle(engine.port);
		let attempt = 0;

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${engine.port}`,
			daemonStarter: () => {
				attempt += 1;
				return current.handle;
			},
			// Le premier démarrage réussit, les suivants échouent.
			daemonWaiter: async () => attempt <= 1,
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		expect((await harness.service.open(id)).status).toBe(200);

		current.crash();
		await Bun.sleep(20);

		const response = await relayModel(harness);
		expect(response.status).toBe(503);
		expect(await response.json()).toMatchObject({ error: { code: "engine-down" } });
		engine.stop();
	});
});

describe("requêtes simultanées", () => {
	test("elles sont sérialisées : une seule en vol chez le daemon", async () => {
		const engine = await fakeDaemon({ delayMs: 60 });
		const handle = controllableHandle(engine.port);

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${engine.port}`,
			daemonStarter: () => handle.handle,
			daemonWaiter: async () => true,
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		await harness.service.open(id);
		await settleIndex(harness);
		const before = engine.requests;

		const responses = await Promise.all(Array.from({ length: 6 }, () => relayModel(harness)));
		expect(responses.map((response) => response.status)).toEqual([200, 200, 200, 200, 200, 200]);
		// C'est le cœur de la correction : jamais deux requêtes en vol.
		expect(engine.maxInFlight).toBe(1);
		expect(engine.requests - before).toBe(6);
		engine.stop();
	});

	test("au-delà du délai d'attente : 503 engine-busy", async () => {
		const engine = await fakeDaemon({ delayMs: 300 });
		const handle = controllableHandle(engine.port);

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${engine.port}`,
			daemonStarter: () => handle.handle,
			daemonWaiter: async () => true,
			engineQueueTimeoutMs: 50,
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		await harness.service.open(id);
		await settleIndex(harness);

		const [first, second] = await Promise.all([relayModel(harness), relayModel(harness)]);
		const statuses = [first.status, second.status].sort();
		expect(statuses).toEqual([200, 503]);
		const busy = await second.json();
		expect(busy).toMatchObject({ error: { code: "engine-busy" } });
		engine.stop();
	});
	test("daemon injoignable avant que sa mort soit observée : relance puis rejeu de la requête", async () => {
		// Trouve un port libre, puis le serveur factice s'y lie explicitement pour
		// pouvoir être relancé sur le même port (comme un vrai daemon relancé).
		const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("ok") });
		const port = probe.port ?? 0;
		probe.stop(true);
		const bind = () =>
			Bun.serve({
				port,
				hostname: "127.0.0.1",
				fetch: () => Response.json({ epoch: 8 }),
			});

		let server = bind();
		let starts = 0;
		const handle = controllableHandle(port);

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${port}`,
			daemonStarter: () => {
				starts += 1;
				if (starts > 1) server = bind();
				return handle.handle;
			},
			daemonWaiter: async () => true,
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		await harness.service.open(id);
		expect((await relayModel(harness)).status).toBe(200);

		// Le processus meurt sans que le service l'ait encore observé.
		server.stop(true);
		await Bun.sleep(20);

		const response = await relayModel(harness);
		expect(response.status).toBe(200);
		expect(starts).toBe(2);
		server.stop(true);
	});
	test("une seule relance à la fois : pendant le démarrage, les autres requêtes reçoivent engine-restarting", async () => {
		const engine = await fakeDaemon();
		let current = controllableHandle(engine.port);
		let starts = 0;

		// Le waiter bloque tant qu'on ne le libère pas : on tient le démarrage
		// « en cours » le temps de vérifier le comportement des requêtes voisines.
		let release!: () => void;
		let blocked = false;
		const gate = () => new Promise<void>((resolve) => (release = resolve));

		const harness = makeHarness({
			fake: "succeeding",
			engineBase: `http://127.0.0.1:${engine.port}`,
			daemonStarter: () => {
				starts += 1;
				return current.handle;
			},
			daemonWaiter: async () => {
				if (!blocked) return true;
				await gate();
				return true;
			},
		});
		harnesses.push(harness);

		const id = await readyProject(harness);
		await harness.service.open(id);
		expect(starts).toBe(1);

		current.crash();
		await Bun.sleep(20);

		// Bloque le démarrage du redémarrage.
		blocked = true;
		const restarting = relayModel(harness);
		await Bun.sleep(30);

		// Pendant ce temps, une autre requête ne doit pas lancer une 2e relance.
		const concurrent = await relayModel(harness);
		expect(concurrent.status).toBe(503);
		expect(await concurrent.json()).toMatchObject({ error: { code: "engine-restarting" } });
		expect(starts).toBe(2);

		release();
		expect((await restarting).status).toBe(200);
		expect(starts).toBe(2); // aucune relance supplémentaire
		engine.stop();
	});
});
