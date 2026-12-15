/**
 * Tests unitaires du lanceur `uv-sandbox` (UV-002, bloc U0) : usage, codes de sortie, délai, troncature, rlimits,
 * environnement, et surtout le **refus propre** quand Landlock est absent (jamais d'exécution sans confinement).
 *
 * Le binaire vient de `UV_SANDBOX_BIN`, de `/usr/local/bin/uv-sandbox` (image) ou, à défaut, est compilé depuis
 * `service/sandbox/uv-sandbox.c` avec `cc`. Sans compilateur ni binaire, la suite est ignorée.
 * Les tests qui exigent Landlock (noyau 6.7+) sont ignorés si `--check` échoue ; ceux qui vérifient le refus ne
 * dépendent pas du noyau (ABI plafonnée par `UV_SANDBOX_MAX_ABI`).
 */
import { beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { runC, runPython, runSandboxed, sandboxCheck, UNAVAILABLE_MESSAGE, PYTHON } from "../sandbox/runner";

const SRC = join(import.meta.dir, "..", "sandbox", "uv-sandbox.c");
let BIN = process.env.UV_SANDBOX_BIN || (existsSync("/usr/local/bin/uv-sandbox") ? "/usr/local/bin/uv-sandbox" : "");
const work = mkdtempSync(join(tmpdir(), "uv-sbx-unit-"));
let landlock = false;

beforeAll(async () => {
	if (!BIN) {
		const out = join(work, "uv-sandbox");
		const r = spawnSync("cc", ["-O2", "-Wall", "-Wextra", "-Werror", "-o", out, SRC], { encoding: "utf8" });
		if (r.status === 0) BIN = out;
	}
	if (BIN) landlock = (await sandboxCheck(BIN)).ok;
});

const run = (name: string) => {
	const d = join(work, name);
	mkdirSync(d, { recursive: true });
	return d;
};
const sh = (dir: string, script: string, extra: Partial<Parameters<typeof runSandboxed>[0]> = {}) =>
	runSandboxed({ bin: BIN, phase: "run", runDir: dir, cmd: ["/bin/sh", "-c", script], ...extra });

describe("uv-sandbox : usage (sans Landlock)", () => {
	const cli = (...a: string[]) => spawnSync(BIN, a, { encoding: "utf8" });
	test("--phase obligatoire, run-dir absolu, bornes numériques : code 64", () => {
		if (!BIN) return;
		expect(cli("--run-dir", "/tmp", "--", "/bin/true").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "relatif", "--", "/bin/true").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "/tmp", "--timeout-ms", "0", "--", "/bin/true").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "/tmp", "--timeout-ms", "60001", "--", "/bin/true").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "/tmp", "--max-output", "1048577", "--", "/bin/true").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "/tmp", "--as-mb", "513", "--", "/bin/true").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "/tmp").status).toBe(64);
		expect(cli("--phase", "run", "--run-dir", "/tmp", "--bogus", "1", "--", "/bin/true").status).toBe(64);
	});
});

describe("uv-sandbox : Landlock absent ou trop ancien => refus, jamais d'exécution", () => {
	for (const abi of ["0", "1", "3"]) {
		test(`ABI plafonnée à ${abi}`, async () => {
			if (!BIN) return;
			const d = run(`abi${abi}`);
			const marker = join(d, "executed");
			const r = await sh(d, `echo ran > ${marker}; echo SHOULD-NOT-RUN`, { launcherEnv: { UV_SANDBOX_MAX_ABI: abi } });
			// (ABI 0 : create_ruleset renvoie 0 → « < 4 » ; au besoin le noyau lui-même refuse)
			expect(r.unavailable).toBe(true);
			expect(r.state).toBe("unavailable");
			expect(r.code).toBe(78);
			expect(r.stderr).toContain(UNAVAILABLE_MESSAGE);
			expect(r.stdout).not.toContain("SHOULD-NOT-RUN");
			expect(existsSync(marker)).toBe(false);
		});
	}
	test("--check signale l'indisponibilité avec le message prévu", async () => {
		if (!BIN) return;
		const c = await sandboxCheck(BIN, { UV_SANDBOX_MAX_ABI: "3" });
		expect(c.ok).toBe(false);
		if (!c.ok) expect(c.message).toContain(UNAVAILABLE_MESSAGE);
	});
	test("lanceur introuvable => indisponible, pas d'exception, pas d'exécution", async () => {
		const d = run("nobin");
		const r = await runSandboxed({ bin: join(work, "absent"), phase: "run", runDir: d, cmd: ["/bin/echo", "x"] });
		expect(r.unavailable).toBe(true);
		expect(r.stderr).toContain(UNAVAILABLE_MESSAGE);
		const c = await runC("int main(void){return 0;}", { bin: join(work, "absent"), runDir: run("nobin-c") });
		expect(c.unavailable).toBe(true);
		expect(c.message).toContain(UNAVAILABLE_MESSAGE);
		const p = await runPython("print(1)", { bin: join(work, "absent"), runDir: run("nobin-py") });
		expect(p.unavailable).toBe(true);
	});
	test("dossier du run inexistant => refus (pas de repli sur un autre dossier)", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(join(work, "n'existe-pas"), "echo hi");
		expect(r.unavailable).toBe(true);
	});
});

describe("uv-sandbox : exécution confinée (Landlock requis)", () => {
	test("sortie et code de sortie du programme", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(run("exit"), "echo out; echo err >&2; exit 7");
		expect(r.state).toBe("exited");
		expect(r.code).toBe(7);
		expect(r.exitCode).toBe(7);
		expect(r.stdout).toBe("out\n");
		expect(r.stderr).toBe("err\n");
	});
	test("mort par signal => 128+n", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(run("sig"), "kill -SEGV $$");
		expect(r.state).toBe("signaled");
		expect(r.signal).toBe(11);
		expect(r.code).toBe(139);
	});
	test("délai : SIGKILL du groupe, code 124, à ± 1 s", async () => {
		if (!BIN || !landlock) return;
		const t0 = Date.now();
		const r = await sh(run("timeout"), "while :; do :; done", { timeoutMs: 1000 });
		expect(r.state).toBe("timeout");
		expect(r.code).toBe(124);
		expect(Date.now() - t0).toBeGreaterThanOrEqual(950);
		expect(Date.now() - t0).toBeLessThan(2500);
	});
	test("délai : le groupe entier est tué (phase compile, petits-enfants qui dorment)", async () => {
		if (!BIN || !landlock) return;
		const d = run("group");
		const r = await runSandboxed({ bin: BIN, phase: "compile", runDir: d, timeoutMs: 800, cmd: ["/bin/sh", "-c", "sleep 600 & echo $! > pids; sleep 600 & echo $! >> pids; wait"] });
		expect(r.state).toBe("timeout");
		const pids = readFileSync(join(d, "pids"), "utf8").trim().split("\n").map(Number);
		expect(pids.length).toBe(2);
		await Bun.sleep(200);
		for (const pid of pids) {
			let state = "gone";
			try {
				state = readFileSync(`/proc/${pid}/stat`, "utf8").split(") ")[1]![0]!;
			} catch {
				/* disparu */
			}
			expect(["gone", "Z"]).toContain(state);
		}
	});
	test("sortie tronquée au plafond, programme tué, code 125", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(run("out"), "exec yes", { maxOutput: 4096 });
		expect(r.state).toBe("output-limit");
		expect(r.code).toBe(125);
		expect(r.stdout.length).toBeLessThanOrEqual(4096 + 64);
		expect(r.stdoutTruncated).toBe(true);
	});
	test("rlimits : AS 512 Mo, FSIZE 16 Mo, NOFILE 64, CPU = délai + 1 s, CORE 0", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(run("rlimits"), "cat /proc/self/limits", { timeoutMs: 4000 }).catch(() => null);
		// /proc n'est pas lisible dans le bac à sable : on lit les limites par ulimit
		const u = await sh(run("rlimits2"), "ulimit -v; ulimit -f; ulimit -n; ulimit -t; ulimit -c", { timeoutMs: 4000 });
		expect(r).not.toBeNull();
		expect(u.stdout.split("\n").slice(0, 5)).toEqual([String(512 * 1024), "32768", "64", "5", "0"]);
	});
	test("environnement reconstruit : rien du lanceur ne fuit, --env ajouté", async () => {
		if (!BIN || !landlock) return;
		process.env.UV_TEST_SECRET_FROM_SERVICE = "x";
		const r = await sh(run("env"), "exec env", { env: { FOO: "bar" }, launcherEnv: { UV_LAUNCHER_ONLY: "1" } });
		delete process.env.UV_TEST_SECRET_FROM_SERVICE;
		expect(r.stdout).toContain("FOO=bar");
		expect(r.stdout).toContain("PATH=/usr/bin:/bin");
		expect(r.stdout).not.toContain("UV_");
	});
	test("descripteurs hérités fermés (pipe de bilan inclus)", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(run("fds"), "for i in 3 4 5 6 7 8 9; do [ -e /dev/fd/$i ] && echo open $i; done; echo end");
		expect(r.stdout).not.toContain("open");
	});
	test("compile puis run : C et Python, bilan JSON", async () => {
		if (!BIN || !landlock) return;
		const c = await runC('#include <stdio.h>\nint main(void){puts("hello from C");return 3;}', { bin: BIN, runDir: run("c-ok") });
		expect(c.unavailable).toBe(false);
		expect(c.compile?.code).toBe(0);
		expect(c.run?.stdout).toBe("hello from C\n");
		expect(c.run?.exitCode).toBe(3);
		const bad = await runC("int main(void){ undefined_symbol(); }", { bin: BIN, runDir: run("c-bad") });
		expect(bad.compile?.code).not.toBe(0);
		expect(bad.run).toBeUndefined();
		if (existsSync(PYTHON)) {
			const p = await runPython("import sys; print('py', sys.version_info[0])", { bin: BIN, runDir: run("py") });
			expect(p.run?.stdout).toBe("py 3\n");
		}
	});
	test("Landlock : écriture seulement dans le dossier du run", async () => {
		if (!BIN || !landlock) return;
		const d = run("ll");
		const outside = join(work, "outside.txt");
		const r = await sh(d, `echo a > inside.txt && echo ok-inside; echo b > ${outside} || echo denied-outside`);
		expect(r.stdout).toContain("ok-inside");
		expect(r.stdout).toContain("denied-outside");
		expect(existsSync(outside)).toBe(false);
		expect(readFileSync(join(d, "inside.txt"), "utf8")).toBe("a\n");
	});
	test("seccomp : pas de fork en phase run (le shell n'a pas le droit d'en lancer un)", async () => {
		if (!BIN || !landlock) return;
		const r = await sh(run("nofork"), "/bin/true; echo status=$?");
		expect(r.stdout + r.stderr).toMatch(/Operation not permitted|Cannot fork|status=(126|127|1|2)/i);
	});
});

process.on("exit", () => rmSync(work, { recursive: true, force: true }));
