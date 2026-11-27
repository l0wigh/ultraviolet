/**
 * Relais `/api/uv/engine/*` — testé avec un faux daemon rev.ng (Bun.serve).
 *
 * On vérifie les trois règles du contrat :
 *  - un chemin `/api/uv/engine/api/model` arrive sur `/api/model` du daemon ;
 *  - `x-project-id` n'est jamais transmis (le storage local le refuse) ;
 *  - une 500 du moteur (traceback texte) devient `{"error":{"code":"engine-error"}}`
 *    en conservant le statut ; et sans projet ouvert, on répond 409.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { createApp } from "../src/app";
import type { DaemonHandle } from "../src/engine";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

let daemon: ReturnType<typeof Bun.serve>;
let seenHeaders: Record<string, string> = {};

beforeAll(() => {
	daemon = Bun.serve({
		port: 0,
		hostname: "127.0.0.1",
		async fetch(request) {
			const url = new URL(request.url);
			seenHeaders = Object.fromEntries(request.headers.entries());
			if (url.pathname === "/api/model") {
				return Response.json({ epoch: 8, model: "Version: 15\nArchitecture: x86_64" });
			}
			if (url.pathname === "/api/explode") {
				return new Response("Traceback (most recent call last):\n  File ...\nValueError: boom", {
					status: 500,
					headers: { "content-type": "text/plain; charset=utf-8" },
				});
			}
			if (url.pathname === "/api/bad-request") {
				return Response.json({ type: "MalformedRequestError", message: "Artifact nope" }, { status: 400 });
			}
			if (url.pathname === "/api/echo") {
				return Response.json({ method: request.method, headers: seenHeaders, body: await request.text() });
			}
			return new Response("not found", { status: 404 });
		},
	});
});

afterAll(() => {
	daemon.stop(true);
});

const harnesses: Harness[] = [];
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

/** Service avec un daemon factice déjà « démarré » (starter/waiter injectés). */
let currentHarnessDir = "";
const harnessDir = (): string => currentHarnessDir;

function harnessWithEngine(): { harness: Harness; app: ReturnType<typeof createApp> } {
	const harness = makeHarness({
		fake: "succeeding",
		engineBase: `http://127.0.0.1:${daemon.port}`,
		// Daemon factice : vivant, jamais terminé (exited ne résout pas).
		daemonStarter: (): DaemonHandle => ({
			pid: 999_999,
			exited: new Promise<number>(() => undefined),
			logPath: `${harnessDir()}/logs/engine-test.log`,
			stop: async () => undefined,
		}),
		daemonWaiter: async () => true,
	});
	harnesses.push(harness);
	currentHarnessDir = harness.dir;
	return { harness, app: createApp(harness.service, `${harness.dir}/web`) };
}

const createReadyProject = async (harness: Harness): Promise<string> => {
	const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	return id;
};

const relay = (app: ReturnType<typeof createApp>, path: string, init?: RequestInit): Promise<Response> => {
	const request = new Request(`http://127.0.0.1:7777${path}`, init);
	return app.fetch(request);
};

describe("relais moteur", () => {
	test("sans projet ouvert : 409 no-active-project", async () => {
		const { app } = harnessWithEngine();
		const response = await relay(app, "/api/uv/engine/api/model");
		expect(response.status).toBe(409);
		expect(await response.json()).toEqual({
			error: { code: "no-active-project", message: "No project is open. Open a project first." },
		});
	});

	test("projet ouvert : /api/uv/engine/api/model arrive sur /api/model", async () => {
		const { harness, app } = harnessWithEngine();
		const id = await createReadyProject(harness);
		expect((await harness.service.open(id)).status).toBe(200);

		const response = await relay(app, "/api/uv/engine/api/model");
		expect(response.status).toBe(200);
		const body = (await response.json()) as { epoch: number; model: string };
		expect(body.epoch).toBe(8);
		expect(body.model).toStartWith("Version: 15");
	});

	test("x-project-id n'est jamais transmis au daemon", async () => {
		const { harness, app } = harnessWithEngine();
		const id = await createReadyProject(harness);
		await harness.service.open(id);

		const response = await relay(app, "/api/uv/engine/api/echo", {
			headers: { "x-project-id": "pierre" },
		});
		const body = (await response.json()) as { headers: Record<string, string> };
		expect(body.headers["x-project-id"]).toBeUndefined();
	});

	test("une 500 du moteur devient engine-error en conservant le statut", async () => {
		const { harness, app } = harnessWithEngine();
		const id = await createReadyProject(harness);
		await harness.service.open(id);

		const response = await relay(app, "/api/uv/engine/api/explode");
		expect(response.status).toBe(500);
		expect(await response.json()).toEqual({
			error: { code: "engine-error", message: "Engine internal error" },
		});
	});

	test("les erreurs 4xx du moteur passent telles quelles", async () => {
		const { harness, app } = harnessWithEngine();
		const id = await createReadyProject(harness);
		await harness.service.open(id);

		const response = await relay(app, "/api/uv/engine/api/bad-request");
		expect(response.status).toBe(400);
		expect(await response.json()).toEqual({ type: "MalformedRequestError", message: "Artifact nope" });
	});

	test("le corps et la méthode sont transmis (POST /api/artifact)", async () => {
		const { harness, app } = harnessWithEngine();
		const id = await createReadyProject(harness);
		await harness.service.open(id);

		const payload = JSON.stringify({ artifact: "emit-c", epoch: 8, format: "tar" });
		const response = await relay(app, "/api/uv/engine/api/echo", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: payload,
		});
		const body = (await response.json()) as { method: string; body: string };
		expect(body.method).toBe("POST");
		expect(body.body).toBe(payload);
	});
});

describe("routes du service", () => {
	test("health expose ok, version et digest court", async () => {
		const { app } = harnessWithEngine();
		const body = (await (await relay(app, "/api/uv/health")).json()) as Record<string, unknown>;
		expect(body.ok).toBe(true);
		expect(body.version).toBeString();
		expect(body.engine).toBeString();
	});

	test("open refuse un projet qui n'est pas ready", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);
		const app = createApp(harness.service, `${harness.dir}/web`);
		const response = await harness.service.create(uploadRequest(new Uint8Array([1]), "slow"));
		const { id } = (await response.json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "analyzing");

		const opened = await relay(app, `/api/uv/projects/${id}/open`, { method: "POST" });
		expect(opened.status).toBe(409);
		expect(await opened.json()).toMatchObject({ error: { code: "project-not-ready" } });
	});

	test("suppression : 204 puis 404", async () => {
		const { harness } = harnessWithEngine();
		const id = await createReadyProject(harness);
		expect((await harness.service.remove(id)).status).toBe(204);
		expect((await harness.service.get(id)).status).toBe(404);
	});
});
