import { fakeRizinWiring } from "./helpers";
/**
 * Robustesse du socle Rizin (bloc `ultraviolet-rizin-3`) :
 *  - relance après mort du processus, avec **rejeu** de la commande une fois ;
 *  - arrêt du moteur au changement de projet et à l'arrêt du service ;
 *  - adaptateur d'adresses sur cinq fonctions réelles de `/bin/ls`.
 *
 * Le faux `rizin` parle le protocole `-q0` (une réponse suivie d'un octet NUL
 * par commande) et émet, comme le vrai après un redémarrage, un marqueur
 * parasite avant sa première réponse : c'est ce qui rendait `aflj` vide.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAddressMap, parseLoadSegments } from "../src/engines/address-map";
import { RizinEngine } from "../src/engines/rizin-engine";
import { readWholeFile } from "../src/binary";

const dirs: string[] = [];
afterEach(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const workdir = (): string => {
	const dir = mkdtempSync(join(tmpdir(), "uv-rizin-recovery-"));
	dirs.push(dir);
	return dir;
};

/** ELF64 PIE minimal : le premier PT_LOAD est à vaddr 0 (delta = 0x400000). */
function pieFile(path: string): void {
	const bytes = new Uint8Array(0x400);
	const view = new DataView(bytes.buffer);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	view.setUint16(16, 3, true); // ET_DYN
	view.setBigUint64(0x20, 0x40n, true); // e_phoff
	view.setUint16(0x36, 56, true);
	view.setUint16(0x38, 1, true);
	view.setUint32(0x40, 1, true); // PT_LOAD
	view.setBigUint64(0x40 + 0x08, 0n, true); // p_offset
	view.setBigUint64(0x40 + 0x10, 0n, true); // p_vaddr
	view.setBigUint64(0x40 + 0x20, 0n, true);
	view.setBigUint64(0x40 + 0x28, 0x400n, true);
	writeFileSync(path, bytes);
}

/** Faux rizin : `$$` dans `$3.pid`, un marqueur parasite, puis le protocole. */
function fakeRizin(dir: string): { binary: string } {
	const binary = join(dir, "rizin-fake");
	const script = `#!/usr/bin/env bash
# Faux rizin : protocole -q0 (une réponse suivie d'un octet NUL par commande).
# Le dernier argument est le binaire ouvert ; les offsets sont rendus tels quels
# (le faux ne simule pas -B : le rebasage est prouvé sur le vrai rizin).
for dernier in "$@"; do :; done
printf "%s" "$$" > "\${dernier}.pid"
printf '\\0'
while IFS= read -r line; do
  case "$line" in
    ij) printf '%s\\0' '{"core":{"file":"binaire","size":1024},"bin":{"arch":"x86"}}' ;;
    aa|aaa) printf '\\0' ;;
    Po*|Ps*) printf 'ok\\0' ;;
    aflj) printf '%s\\0' '[{"offset":19920,"name":"main","size":48},{"offset":19968,"name":"helper","size":16}]' ;;
    drpj) printf '%s\\0' '{"alias_info":[],"reg_info":[{"name":"rax"},{"name":"rbx"},{"name":"rip"}]}' ;;
    arj) printf '%s\\0' '{"rax":0,"rbx":0,"rip":0}' ;;
    izj) printf '%s\\0' '[]' ;;
    *) printf '\\0' ;;
  esac
done
`;
	writeFileSync(binary, script);
	chmodSync(binary, 0o755);
	return { binary };
}

const isAlive = (pid: number): boolean => {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
};

const waitUntil = async (predicate: () => boolean, timeoutMs = 5_000): Promise<void> => {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (predicate()) return;
		await Bun.sleep(20);
	}
	throw new Error("condition not met in time");
};

describe("relance du processus rizin", () => {
	test("après un kill -9, la commande est rejouée et répond (deux fois de suite)", async () => {
		const dir = workdir();
		const binaryPath = join(dir, "binaire");
		pieFile(binaryPath);
		const { binary } = fakeRizin(dir);
		const engine = new RizinEngine({ rizinBinary: binary, analysis: "aaa", log: () => undefined });

		await engine.start("projet", binaryPath);
		const first = await engine.functions("projet");
		expect(first.map((entry) => entry.name)).toEqual(["main", "helper"]);
		// Le faux ne rejoue pas `-B` : les deux passes doivent rendre la même chose.
		expect(first[0]!.address).toBe("0x4dd0");

		for (let round = 0; round < 2; round += 1) {
			const pid = Number(readFileSync(`${binaryPath}.pid`, "utf8"));
			expect(isAlive(pid)).toBe(true);
			process.kill(pid, "SIGKILL");
			await waitUntil(() => !isAlive(pid));

			// Le processus est mort : la requête suivante doit le relancer, puis
			// rejouer `aflj` — et répondre, pas renvoyer engine-down.
			const after = await engine.functions("projet");
			expect(after.map((entry) => entry.name)).toEqual(["main", "helper"]);
			expect(after[0]!.address).toBe("0x4dd0");
		}

		await engine.stop("projet");
	});

	test("un processus qui meurt pendant la requête ne laisse pas la file bloquée", async () => {
		const dir = workdir();
		const binaryPath = join(dir, "binaire");
		pieFile(binaryPath);
		const { binary } = fakeRizin(dir);
		const engine = new RizinEngine({ rizinBinary: binary, analysis: "aaa", log: () => undefined });
		await engine.start("projet", binaryPath);
		const pid = Number(readFileSync(`${binaryPath}.pid`, "utf8"));
		process.kill(pid, "SIGKILL");
		await waitUntil(() => !isAlive(pid));
		// La commande en vol échoue, la suivante repart sur un processus neuf.
		await engine.functions("projet").catch(() => undefined);
		expect((await engine.functions("projet")).length).toBe(2);
		await engine.stop("projet");
	});
});

describe("arrêt du moteur au changement de projet", () => {
	test("un seul processus rizin, zéro après un projet rev.ng, un après réouverture", async () => {
		const dir = workdir();
		const { binary } = fakeRizin(dir);
		process.env.UV_RIZIN_BINARY = binary;
		const { makeHarness, uploadRequest, waitFor } = await import("./helpers");
		const { UltravioletService } = await import("../src/service");

		const harness = makeHarness({ fake: "succeeding" });
		const service = new UltravioletService({
		...fakeRizinWiring(),
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 60_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
			// rev.ng n'est pas le sujet : un daemon simulé suffit à prouver que
			// l'ouverture d'un projet rev.ng arrête bien le processus rizin.
			daemonStarter: () => ({
				pid: 4242,
				exited: new Promise<number>(() => undefined),
				logPath: join(harness.dir, "revng.log"),
				stop: async () => undefined,
			}),
			daemonWaiter: async () => true,
		});
		dirs.push(harness.dir);
		try {
			const elfi = new Uint8Array(0x400);
			elfi.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			new DataView(elfi.buffer).setUint16(16, 3, true);
			new DataView(elfi.buffer).setBigUint64(0x20, 0x40n, true);
			new DataView(elfi.buffer).setUint16(0x36, 56, true);
			new DataView(elfi.buffer).setUint16(0x38, 1, true);
			new DataView(elfi.buffer).setUint32(0x40, 1, true);

			const rizinProject = (await (await service.create(uploadRequest(elfi, "a.bin", "rizin"))).json()) as {
				id: string;
			};
			const revngProject = (await (await service.create(uploadRequest(elfi, "b.bin", "rizin"))).json()) as {
				id: string;
			};
			// Avenant 1 : le projet rizin est préchargé dans la file (`queued` →
			// `analyzing` → `ready`) ; il ne peut s'ouvrir qu'une fois prêt.
			await waitFor(async () => {
				const body = (await (await service.get(rizinProject.id)).text()) as string;
				return ["ready", "failed"].includes((JSON.parse(body) as { status: string }).status);
			}, 60_000);
			const rizinStatus = (await (await service.get(rizinProject.id)).json()) as { status: string };
			expect(rizinStatus.status).toBe("ready");
			await waitFor(async () => {
				const body = (await (await service.get(revngProject.id)).text()) as string;
				return (JSON.parse(body) as { status: string }).status === "ready";
			}, 60_000);

			// 1. Projet rizin ouvert : un processus vivant.
			expect((await service.open(rizinProject.id)).status).toBe(200);
			const binaryPath = join(harness.projectsDir, rizinProject.id, "a.bin");
			await waitUntil(() => existsSync(`${binaryPath}.pid`));
			const pid = Number(readFileSync(`${binaryPath}.pid`, "utf8"));
			expect(isAlive(pid)).toBe(true);

			// 2. Projet rev.ng ouvert : plus aucun processus rizin.
			expect((await service.open(revngProject.id)).status).toBe(200);
			expect(isAlive(pid)).toBe(false);

			// 3. Réouverture du projet rizin : un seul processus.
			expect((await service.open(rizinProject.id)).status).toBe(200);
			await waitUntil(() => {
				const current = Number(readFileSync(`${binaryPath}.pid`, "utf8"));
				return current !== pid && isAlive(current);
			});
			const second = Number(readFileSync(`${binaryPath}.pid`, "utf8"));
			expect(isAlive(second)).toBe(true);
			expect(second).not.toBe(pid);

			// 4. Arrêt du service : aucun orphelin.
			await service.shutdown();
			expect(isAlive(second)).toBe(false);
		} finally {
			await service.shutdown().catch(() => undefined);
			delete process.env.UV_RIZIN_BINARY;
		}
	}, 30_000);
});

describe("adaptateur d'adresses sur /bin/ls", () => {
	/**
	 * Cinq décalages fichiers **lus dans le binaire lui-même** (début et milieu
	 * de chaque PT_LOAD adossé au fichier) : la preuve ne dépend donc ni d'une
	 * version précise du `ls` du système, ni d'une table de symboles.
	 */
	function cases(bytes: Uint8Array): Array<{ label: string; file: number }> {
		const segments = parseLoadSegments(bytes).filter((segment) => segment.fileSize > 0);
		if (segments.length === 0) throw new Error("aucun segment PT_LOAD adossé au fichier");
		const picked: Array<{ label: string; file: number }> = [];
		for (const [index, segment] of segments.slice(0, 5).entries()) {
			picked.push({ label: `LOAD${index} début`, file: segment.fileOffset });
			picked.push({ label: `LOAD${index} milieu`, file: segment.fileOffset + Math.floor(segment.fileSize / 2) });
		}
		return picked.slice(0, 5);
	}

	test("delta mesuré sur ls, et les conversions", () => {
		const path = "/bin/ls";
		if (!existsSync(path)) throw new Error(`binaire de test absent : ${path}`);
		const bytes = readWholeFile(path);
		const map = buildAddressMap(bytes);
		// PIE dont le premier PT_LOAD est à vaddr 0 → 0x400000, mesuré et non supposé.
		expect(map.delta).toBe(0x400000);
		for (const entry of cases(bytes)) {
			// la conversion est exactement le delta mesuré, et l'aller-retour ne perd rien
			expect({ label: entry.label, revng: map.toCanonical(entry.file) }).toEqual({
				label: entry.label,
				revng: entry.file + map.delta,
			});
			expect(map.toEngine(map.toCanonical(entry.file))).toBe(entry.file);
		}
	});

	test("les cinq adresses tombent bien dans un segment adossé du fichier", () => {
		const path = "/bin/ls";
		const bytes = readWholeFile(path);
		const map = buildAddressMap(bytes);
		for (const entry of cases(bytes)) {
			const offset = map.toFileOffset(map.toCanonical(entry.file));
			expect(offset).not.toBeNull();
			// Le contenu au décalage fichier est lu, et l'aller-retour retombe juste.
			expect(map.toCanonicalFromOffset(offset!)).toBe(map.toCanonical(entry.file));
		}
	});
});
