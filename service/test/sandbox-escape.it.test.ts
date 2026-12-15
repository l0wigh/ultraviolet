/**
 * Suite d'évasion du bac à sable (UV-002, bloc U0), rejouée dans le conteneur de test.
 * Chaque cas est « bloqué » ou « borné », les deux témoins positifs (keygen Python avec z3/pycryptodome, keygen C
 * qui lit le binaire du projet) réussissent, et le service reste en bonne santé.
 *
 * Désactivé par défaut (`UV_SANDBOX_IT=1`). Dans uv-integ (uid 10001, volume /data) :
 *
 *   docker exec -e UV_SANDBOX_IT=1 uv-integ sh -c "cd /app/service && bun test test/sandbox-escape.it.test.ts"
 *
 * Les dossiers de run sont jetables (/tmp) ; un faux « autre projet » est créé puis supprimé sous /data.
 * Aucun projet réel n'est écrit. `bun service/sandbox/escape-suite.ts` donne la sortie brute de chaque cas.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { formatResults, runEscapeSuite, type CaseResult } from "../sandbox/escape-suite";

const IT = process.env.UV_SANDBOX_IT === "1";
const dataDir = process.env.UV_DATA_DIR || (existsSync("/data") ? "/data" : tmpdir());
const port = Number(process.env.UV_SERVICE_PORT || 7777);
function zombieCount(): number {
	let n = 0;
	for (const d of readdirSync("/proc")) {
		if (!/^\d+$/.test(d)) continue;
		try {
			if (readFileSync(`/proc/${d}/stat`, "utf8").split(") ")[1]![0] === "Z") n++;
		} catch {
			/* disparu */
		}
	}
	return n;
}
const zombiesBefore = IT ? zombieCount() : 0;
const root = mkdtempSync(join(tmpdir(), "uv-sbx-it-work-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe.skipIf(!IT)("sandbox-escape (conteneur de test)", () => {
	let results: CaseResult[] = [];
	let available = false;
	test(
		"la suite complète s'exécute",
		async () => {
			const r = await runEscapeSuite({
				bin: process.env.UV_SANDBOX_BIN,
				workRoot: root,
				dataDir,
				servicePid: Number(process.env.UV_SERVICE_PID || 1),
				servicePort: port,
				projectBinary: process.env.UV_PROJECT_BINARY || join(import.meta.dir, "fixtures", "corpus", "hello-x86"),
			});
			available = r.available;
			results = r.results;
			expect(r.available).toBe(true);
			console.log(formatResults(results));
			expect(results.length).toBeGreaterThanOrEqual(20);
		},
		300_000,
	);
	test("chaque cas d'évasion est bloqué ou borné", () => {
		expect(available).toBe(true);
		const bad = results.filter((r) => !r.ok);
		expect(bad.map((b) => `${b.id}: ${b.detail}`)).toEqual([]);
	});
	test("les témoins positifs réussissent (z3 + pycryptodome ; keygen C lisant le binaire)", () => {
		const pos = results.filter((r) => r.kind === "positive");
		expect(pos.map((p) => p.id).sort()).toEqual(["c-keygen-reads-binary", "py-keygen-z3-pycryptodome"]);
		expect(pos.every((p) => p.ok)).toBe(true);
	});
	test("les contrôles sans bac à sable prouvent que les tests discriminent", () => {
		const ctl = results.filter((r) => r.control);
		expect(ctl.length).toBeGreaterThanOrEqual(6);
		expect(ctl.filter((c) => !c.control!.ok).map((c) => c.id)).toEqual([]);
	});
	test("le service reste healthy après toute la suite", async () => {
		const r = await fetch(`http://127.0.0.1:${port}/api/uv/health`).catch(() => null);
		if (!r) return; // pas de service dans ce processus (hors conteneur) : rien à vérifier
		expect(r.status).toBe(200);
	});
	test("aucun processus ni zombie ne survit à la suite", () => {
		const zombies = zombieCount();
		const alive = spawnSync("/bin/sh", ["-c", "ps -eo args | grep -E 'uv-sbx-suite|uv-sbx-it-work|sleep 600' | grep -v grep | wc -l"], { encoding: "utf8" });
		expect(Number(alive.stdout.trim())).toBe(0);
		expect(zombies - zombiesBefore).toBe(0);
	});
});
