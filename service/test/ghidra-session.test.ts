import { describe, expect, it } from "bun:test";
import { GhidraSession, type SpawnLike } from "../src/engines/ghidra-session";

/** Faux processus : chaque requête reçue renvoie la réponse fabriquée par `answer`. */
function fake(
	answer: (req: { id: string; op: string; [key: string]: unknown }) => string | null,
	options: { ready?: boolean; chunk?: (text: string) => string[] } = {},
): SpawnLike & { pushed: string[]; written: string[]; killed: boolean; push: (text: string) => void; die: (code?: number) => void } {
	let controller!: ReadableStreamDefaultController<Uint8Array>;
	const stdout = new ReadableStream<Uint8Array>({
		start(c) {
			controller = c;
		},
	});
	const enc = new TextEncoder();
	const pushed: string[] = [];
	const written: string[] = [];
	let resolveExit!: (code: number) => void;
	const proc = {
		pushed,
		written,
		killed: false,
		push(text: string) {
			pushed.push(text);
			const parts = options.chunk ? options.chunk(text) : [text];
			for (const part of parts) queueMicrotask(() => controller.enqueue(enc.encode(part)));
		},
		die(code = 137) {
			queueMicrotask(() => {
				try {
					controller.close();
				} catch {
					// déjà fermé
				}
				resolveExit(code);
			});
		},
		stdin: {
			write(text: string) {
				for (const line of text.split("\n").filter(Boolean)) {
					written.push(line);
					const out = answer(JSON.parse(line));
					if (out !== null) proc.push(out + "\n");
				}
			},
			end() {},
		},
		stdout,
		exited: new Promise<number>((r) => (resolveExit = r)),
		kill() {
			proc.killed = true;
			proc.die(137);
		},
	};
	if (options.ready !== false) proc.push('log ghidra\nUVRPC {"id":null,"ok":true,"body":{"ready":true}}\n');
	return proc;
}

const pong = (q: { id: string }) => `UVRPC {"id":"${q.id}","ok":true,"body":{"pong":true}}`;

describe("GhidraSession", () => {
	it("attend ready, corrèle les réponses par id, ignore le log", async () => {
		const session = new GhidraSession(["x"], { spawn: () => fake(pong) });
		expect(await session.request("ping")).toEqual({ pong: true });
	});

	it("ok:false rejette avec code et message", async () => {
		const session = new GhidraSession(["x"], {
			spawn: () => fake((q) => `UVRPC {"id":"${q.id}","ok":false,"body":{"code":"unknown-op","message":"nope"}}`),
		});
		await expect(session.request("nope")).rejects.toThrow("unknown-op: nope");
	});

	it("timeout : rejette et tue le processus", async () => {
		let proc!: ReturnType<typeof fake>;
		const session = new GhidraSession(["x"], { timeoutMs: 20, spawn: () => (proc = fake(() => null)) });
		await expect(session.request("ping")).rejects.toThrow("timeout: ping");
		expect(proc.killed).toBe(true);
		expect(session.alive).toBe(false);
	});

	it("processus mort : les requêtes en cours sont rejetées", async () => {
		let proc!: ReturnType<typeof fake>;
		const session = new GhidraSession(["x"], { spawn: () => (proc = fake(() => null)) });
		const pending = session.request("ping");
		await Bun.sleep(5);
		proc.kill();
		await expect(pending).rejects.toThrow("session exited");
	});

	it("les requêtes d'une session morte échouent tout de suite", async () => {
		let proc!: ReturnType<typeof fake>;
		const session = new GhidraSession(["x"], { spawn: () => (proc = fake(pong)) });
		await session.request("ping");
		proc.die(1);
		await session.exited;
		expect(session.alive).toBe(false);
		await expect(session.request("ping")).rejects.toThrow("session exited");
	});

	it("mort avant `ready` : la requête ne reste pas suspendue", async () => {
		const session = new GhidraSession(["x"], {
			spawn: () => {
				const proc = fake(pong, { ready: false });
				proc.die(1);
				return proc;
			},
		});
		await expect(session.request("ping")).rejects.toThrow("session exited");
	});

	it("`ready` jamais émis : délai de démarrage, le processus est tué", async () => {
		let proc!: ReturnType<typeof fake>;
		const session = new GhidraSession(["x"], { startupMs: 20, spawn: () => (proc = fake(pong, { ready: false })) });
		await expect(session.request("ping")).rejects.toThrow("timeout: ready");
		expect(proc.killed).toBe(true);
	});

	it("une réponse coupée entre deux morceaux est recomposée", async () => {
		const session = new GhidraSession(["x"], { spawn: () => fake(pong, { chunk: (t) => [t.slice(0, 7), t.slice(7, 20), t.slice(20)] }) });
		expect(await session.request("ping")).toEqual({ pong: true });
	});

	it("plusieurs requêtes en vol : chaque réponse va à son id, même dans le désordre", async () => {
		const held: Array<{ id: string; op: string }> = [];
		const proc = fake((q) => {
			held.push(q);
			return null;
		});
		const session = new GhidraSession(["x"], { spawn: () => proc });
		const first = session.request("ping");
		const second = session.request("save");
		await Bun.sleep(5);
		expect(held.map((q) => q.op)).toEqual(["ping", "save"]);
		proc.push(`UVRPC {"id":"${held[1]!.id}","ok":true,"body":{"saved":true}}\n`);
		proc.push(`UVRPC {"id":"${held[0]!.id}","ok":true,"body":{"pong":true}}\n`);
		expect(await second).toEqual({ saved: true });
		expect(await first).toEqual({ pong: true });
	});

	it("une ligne de log qui ressemble à du JSON, une réponse d'un id inconnu, une ligne cassée : ignorées", async () => {
		const proc = fake((q) => {
			proc.push('{"id":"' + q.id + '","ok":true,"body":{"pong":false}}\n');
			proc.push('UVRPC {"id":"inconnu","ok":true,"body":{}}\n');
			proc.push("UVRPC pas du json\n");
			return pong(q);
		});
		const session = new GhidraSession(["x"], { spawn: () => proc });
		expect(await session.request("ping")).toEqual({ pong: true });
		expect(session.alive).toBe(true);
	});

	it("envoie la charge utile avec l'op et l'id", async () => {
		const proc = fake(pong);
		const session = new GhidraSession(["x"], { spawn: () => proc });
		await session.request("apply", { intentPath: "/tmp/i.json", outDir: "/tmp/o" });
		expect(JSON.parse(proc.written[0]!)).toEqual({ id: "1", op: "apply", intentPath: "/tmp/i.json", outDir: "/tmp/o" });
	});

	it("close : envoie quit, puis ne tue pas un processus qui sort seul", async () => {
		const proc = fake((q) => {
			if (q.op === "quit") {
				proc.push(`UVRPC {"id":"${q.id}","ok":true,"body":{"bye":true}}\n`);
				proc.die(0);
				return null;
			}
			return pong(q);
		});
		const session = new GhidraSession(["x"], { spawn: () => proc });
		await session.close();
		expect(proc.written.map((l) => JSON.parse(l).op)).toEqual(["quit"]);
		expect(proc.killed).toBe(false);
		expect(session.alive).toBe(false);
	});

	it("close : un quit qui n'aboutit pas dans le délai tue le processus", async () => {
		const proc = fake(() => null);
		const session = new GhidraSession(["x"], { spawn: () => proc });
		await session.close(20);
		expect(proc.killed).toBe(true);
		expect(session.alive).toBe(false);
	});

	it("close sur une session déjà morte : sans effet", async () => {
		const proc = fake(pong);
		const session = new GhidraSession(["x"], { spawn: () => proc });
		proc.kill();
		await session.exited;
		await session.close();
		expect(proc.written).toEqual([]);
	});

	it("passe la commande et le répertoire de travail au lanceur", () => {
		const seen: Array<{ cmd: string[]; cwd?: string }> = [];
		new GhidraSession(["analyzeHeadless", "a", "b"], {
			cwd: "/tmp/ghidra",
			spawn: (cmd, cwd) => {
				seen.push({ cmd, cwd });
				return fake(pong);
			},
		});
		expect(seen).toEqual([{ cmd: ["analyzeHeadless", "a", "b"], cwd: "/tmp/ghidra" }]);
	});
});
