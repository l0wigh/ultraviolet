#!/usr/bin/env bun
/**
 * Faux démon d'émulation pour les tests du service (bloc E2.1).
 *
 * Lit des JSON lines sur stdin, répond sur stdout, comme `uv_emu.py`. Aucun
 * Python, aucune émulation : un scénario fixe, calqué sur `revchall`
 * (entrée `0x1001780`, `main` `0x10017c0`, recette `0x1001846` / `0x1001922`).
 *
 * Journal de bord : le démon écrit dans son dossier de travail
 *   - `fake-load.json` : les arguments du `load` reçus (dont la base) ;
 *   - `fake-commands.log` : une ligne par commande reçue (`cmd` + horodatage) ;
 *   - `fake-output.txt` : la sortie programme accumulée.
 * Les tests y lisent ce que le service a réellement envoyé.
 *
 * Réglages par variables d'environnement :
 *   - `FAKE_EMU_CONT_MS` : durée simulée d'un `cont` (défaut 15) ;
 *   - `FAKE_EMU_DIE_ON` : nom de commande qui tue le démon sans réponse
 *     (test `emu_daemon_died`) ;
 *   - `FAKE_EMU_FLAG` : texte rendu par `output` après la recette.
 */
import { appendFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const CONT_MS = Number(process.env.FAKE_EMU_CONT_MS ?? "15");
const DIE_ON = process.env.FAKE_EMU_DIE_ON ?? "";
const FLAG = process.env.FAKE_EMU_FLAG ?? "Correct! flag{jump_table_in_the_ghost}";
const ENTITY = Number(process.env.FAKE_EMU_ENTRY ?? "0x1001780");
/** `1` : le démon ne fait pas avancer son `seq` (il « retarde » sur le service). */
const SEQ_LAG = process.env.FAKE_EMU_SEQ_LAG === "1";

const dir = process.cwd();
const loadFile = join(dir, "fake-load.json");
const logFile = join(dir, "fake-commands.log");
const outputFile = join(dir, "fake-output.txt");

const REGS = [
	"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
];
const flags = (zf: number): Record<string, number> => ({
	CF: 0, PF: 1, AF: 0, ZF: zf, SF: 0, TF: 0, IF: 1, DF: 0, OF: 0,
});

let seq = 0;
let pc = 0;
let steps = 0;
let status: "idle" | "paused" | "running" | "exited" | "faulted" = "idle";
let reason: string | null = null;
let exitCode: number | null = null;
let zf = 0;
let base = "0x0";
const breakpoints = new Map<string, { condition?: string; action?: { set: Record<string, number> }; autoContinue?: boolean }>();
const watchpoints = new Map<string, { size: number; access: string }>();
const output: string[] = [];
let stdin = "";
let contCount = 0;
let traceOn = false;
const traceRows: Array<{ address: string; instruction?: string; changed: string[] }> = [];

const regs = (): Record<string, string> => {
	const values: Record<string, string> = {};
	for (const name of REGS) values[name] = "0x0";
	values.rsp = "0x80000000de30";
	values.rip = `0x${pc.toString(16)}`;
	return values;
};

/** Watchpoints en **objets** `{address, size, access}`, comme le vrai démon. */
const watchList = (): Array<{ address: string; size: number; access: string }> =>
	[...watchpoints.entries()]
		.sort(([left], [right]) => left.localeCompare(right))
		.map(([address, spec]) => ({ address, size: spec.size, access: spec.access }));

const state = () => ({
	seq,
	status,
	reason,
	pc: `0x${pc.toString(16)}`,
	regs: regs(),
	flags: flags(zf),
	changed: [],
	exitCode,
	fault: null,
	steps,
	historyDepth: Math.min(steps, 10_000),
});

const touch = (next: typeof status, why: string | null): void => {
	status = next;
	reason = why;
	// Avec `FAKE_EMU_SEQ_LAG`, le démon garde son `seq` bas : c'est au service de
	// renuméroter, et c'est exactement le cas qui cassait le long-poll.
	if (!SEQ_LAG) seq += 1;
};

const reply = (id: number, payload: Record<string, unknown>): void => {
	process.stdout.write(`${JSON.stringify({ id, ok: true, ...payload })}\n`);
};
const fail = (id: number, error: string, message: string): void => {
	process.stdout.write(`${JSON.stringify({ id, ok: false, error, message })}\n`);
};

const commands: Record<string, (request: Record<string, unknown>) => Record<string, unknown> | "exit" | "async"> = {
	load: (request) => {
		pc = ENTITY;
		steps = 0;
		seq = 0;
		zf = 0;
		exitCode = null;
		stdin = Buffer.from(String(request.stdin_b64 ?? ""), "base64").toString("utf8");
		base = String(request.base ?? "0x0");
		writeFileSync(loadFile, JSON.stringify({ ...request, base }, null, 2));
		touch("paused", "step");
		return { state: state() };
	},
	step: (request) => {
		const count = Number(request.count ?? 1);
		for (let index = 0; index < count; index += 1) {
			// Le démon réel rend le texte de l'instruction (capstone) : le faux
			// démon fait de même, pour que le CSV soit éprouvé bout en bout.
			if (traceOn) traceRows.push({ address: `0x${pc.toString(16)}`, instruction: "nop", changed: ["rip"] });
			pc += 2;
			steps += 1;
		}
		touch("paused", "step");
		return { state: state() };
	},
	stepOver: () => {
		pc += 5;
		steps += 1;
		touch("paused", "step");
		return { state: state() };
	},
	stepOut: () => {
		pc += 16;
		steps += 2;
		touch("paused", "step");
		return { state: state() };
	},
	runTo: (request) => {
		const target = String(request.address ?? "0x0");
		pc = Number.parseInt(target.replace(/^0x/i, ""), 16);
		steps += 1;
		touch("paused", "breakpoint");
		return { state: state() };
	},
	cont: () => "async",
	pause: () => {
		touch("paused", "user");
		return { state: state() };
	},
	regSet: (request) => {
		if (String(request.name).toUpperCase() === "ZF") zf = Number(request.value) ? 1 : 0;
		touch("paused", "user");
		return { state: state() };
	},
	stepBack: (request) => {
		const count = Number(request.count ?? 1);
		pc = Math.max(ENTITY, pc - 2 * count);
		steps = Math.max(0, steps - count);
		touch("paused", "user");
		return { state: state() };
	},
	bpSet: (request) => {
		const address = String(request.address);
		breakpoints.set(address, {
			...(request.condition ? { condition: String(request.condition) } : {}),
			...(request.action ? { action: request.action as { set: Record<string, number> } } : {}),
			...(request.autoContinue ? { autoContinue: true } : {}),
		});
		return { breakpoints: [...breakpoints.keys()].sort() };
	},
	bpDel: (request) => {
		breakpoints.delete(String(request.address));
		return { breakpoints: [...breakpoints.keys()].sort() };
	},
	bpList: () => ({ breakpoints: [...breakpoints.keys()].sort() }),
	watchSet: (request) => {
		watchpoints.set(String(request.address), {
			size: Number(request.size ?? 8),
			access: String(request.access ?? "w"),
		});
		return { watchpoints: watchList() };
	},
	watchDel: (request) => {
		watchpoints.delete(String(request.address));
		return { watchpoints: watchList() };
	},
	watchList: () => ({ watchpoints: watchList() }),
	memRead: (request) => {
		const size = Number(request.size ?? 16);
		if (!Number.isFinite(size) || size <= 0 || size > 65536) {
			return { __error: ["emu_bad_address", `taille hors bornes : ${size}`] } as never;
		}
		const bytes = Buffer.alloc(size);
		// Octets de `revchall` à 0x1001846 (`0f 85 23 01 00 00`), répétés.
		const pattern = [0x0f, 0x85, 0x23, 0x01, 0x00, 0x00];
		for (let index = 0; index < size; index += 1) bytes[index] = pattern[index % pattern.length]!;
		return { address: String(request.address), bytes: bytes.toString("base64") };
	},
	memWrite: () => ({ state: state() }),
	stack: () => ({
		sp: "0x80000000de30",
		entries: [
			{ address: "0x80000000de30", value: "0x10017c0" },
			{ address: "0x80000000de38", value: "0x7ffff7ddb480" },
		],
	}),
	maps: () => ({
		regions: [
			{ start: "0x1000000", end: "0x1003000", perms: "r-x", label: "revchall" },
			{ start: "0x80000000d000", end: "0x80000000e000", perms: "rw-", label: "[stack]" },
		],
	}),
	output: () => ({
		chunks: output.length === 0 ? [] : [{ fd: 1, b64: Buffer.from(output.join("")).toString("base64"), seq }],
	}),
	events: () => ({
		events: [...breakpoints.keys()].map((address) => ({
			seq,
			kind: "bp",
			pc: address,
			text: "breakpoint",
		})),
	}),
	stdinWrite: (request) => {
		const chunk = Buffer.from(String(request.b64 ?? ""), "base64").toString("utf8");
		stdin += chunk;
		// Comme le vrai démon : la taille **du morceau**, pas le cumul.
		return { written: chunk.length };
	},
	snapshot: (request) => ({ snapshot: String(request.name ?? "default") }),
	restore: () => ({ state: state() }),
	coverage: () => ({ addresses: ["0x1001780", "0x10017c0"], limit: 200000, truncated: false }),
	trace: (request) => {
		traceOn = Boolean(request.on);
		if (!traceOn) traceRows.length = 0;
		return { on: traceOn, lines: traceRows.length, limit: 1_000_000 };
	},
	traceLines: () => ({ rows: traceRows, total: traceRows.length, limit: 1_000_000, truncated: false }),
	quit: () => "exit",
};

/** `cont` : arrêt sur le premier point d'arrêt, sinon sortie du programme. */
function finishContinue(id: number): void {
	const target = [...breakpoints.keys()].sort()[0];
	if (target) {
		pc = Number.parseInt(target.replace(/^0x/i, ""), 16);
		const spec = breakpoints.get(target);
		if (spec?.action) {
			if (spec.action.set.ZF !== undefined) zf = Number(spec.action.set.ZF) ? 1 : 0;
		}
		steps += 7;
		contCount += 1;
		touch("paused", "breakpoint");
		reply(id, { state: state() });
		return;
	}
	// Pas de point d'arrêt : la recette se termine.
	output.push("password: ");
	output.push(`${FLAG}\n`);
	steps += 42;
	exitCode = 0;
	pc = 0x7fffb7ecd198;
	touch("exited", "exit");
	reply(id, { state: state() });
}

const decoder = new TextDecoder();
let buffer = "";
for await (const chunk of Bun.stdin.stream()) {
	buffer += decoder.decode(chunk, { stream: true });
	let index = buffer.indexOf("\n");
	while (index >= 0) {
		const line = buffer.slice(0, index).trim();
		buffer = buffer.slice(index + 1);
		index = buffer.indexOf("\n");
		if (line === "") continue;
		const request = JSON.parse(line) as Record<string, unknown>;
		const id = Number(request.id);
		const cmd = String(request.cmd);
		appendFileSync(logFile, `${cmd} ${Date.now()}\n`);
		if (DIE_ON !== "" && cmd === DIE_ON) {
			process.exit(7);
		}
		const handler = commands[cmd];
		if (!handler) {
			fail(id, "emu_unsupported_format", `commande inconnue : ${cmd}`);
			continue;
		}
		let result = handler(request);
		if (result && typeof result === "object" && "__error" in (result as Record<string, unknown>)) {
			const [code, message] = (result as Record<string, unknown>).__error as [string, string];
			fail(id, code, message);
			continue;
		}
		if (result === "exit") {
			reply(id, { bye: true });
			process.exit(0);
		}
		if (result === "async") {
			setTimeout(() => finishContinue(id), CONT_MS);
			continue;
		}
		// Comme le vrai démon : toute réponse qui n'en porte pas déjà un est
		// accompagnée de l'état courant (c'est ce que fait `uv_emu.main`).
		if (result && typeof result === "object" && !("state" in result)) {
			result = { ...result, state: state() };
		}
		reply(id, result);
	}
}
