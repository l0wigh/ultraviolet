/**
 * Faux `analyzeHeadless` pour les tests du service : il parle le protocole de
 * la session (docs/CONTRACT-ghidra-session.md) sans Ghidra. Appelé par un
 * wrapper shell : `bun fake-ghidra-session.ts <dossier-d'état> <args d'analyzeHeadless…>`.
 *
 * - avec `-postScript UvServer.java` : session (ready, ping, apply, save, quit) ;
 * - sinon : processus par édition / export, qui note son lancement et copie le modèle.
 */
import { appendFileSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [stateDir, ...args] = process.argv.slice(2) as [string, ...string[]];
const note = (line: string) => appendFileSync(join(stateDir, "calls.log"), `${line}\n`);

if (args.includes("UvServer.java")) {
	note(`session-start cwd=${process.cwd()}`);
	process.stdout.write('analyse en cours (log Ghidra)\nUVRPC {"id":null,"ok":true,"body":{"ready":true}}\n');
	let buffer = "";
	process.stdin.setEncoding("utf8");
	process.stdin.on("data", (chunk: string) => {
		buffer += chunk;
		let newline: number;
		while ((newline = buffer.indexOf("\n")) >= 0) {
			const line = buffer.slice(0, newline);
			buffer = buffer.slice(newline + 1);
			const request = JSON.parse(line) as { id: string; op: string; intentPath?: string; outDir?: string };
			const reply = (ok: boolean, body: unknown) => process.stdout.write(`UVRPC ${JSON.stringify({ id: request.id, ok, body })}\n`);
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "save") reply(true, { saved: true });
			else if (request.op === "decompile") {
				const entry = String((request as unknown as { address: string }).address);
				note(`decompile ${entry}`);
				reply(true, {
					name: `FUN_${entry}`,
					params: [],
					locals: [],
					highvars: [{ name: "iVar1", type: "int", size: 4 }],
					tokens: [],
					warnings: [],
					signature: `void FUN_${entry}(void)`,
					returnType: "void",
					comment: "",
					c: `void FUN_${entry}(void)\n{\n  int iVar1;\n}`,
					decompiled: true,
				});
			} else if (request.op === "apply") {
				const intent = JSON.parse(readFileSync(request.intentPath!, "utf8")) as Record<string, string>;
				appendFileSync(join(stateDir, "applies.log"), `${JSON.stringify(intent)}\n`);
				mkdirSync(request.outDir!, { recursive: true });
				writeFileSync(join(request.outDir!, "00106e80.c"), `void ${intent.value}(void)\n{\n}`);
				reply(true, { log: `ApplyEdit: action=${intent.action} target=${intent.target}\nApplyEdit: RENAME fonction FUN_00106e80 -> ${intent.value} @ 00106e80\n` });
			} else if (request.op === "quit") {
				reply(true, { bye: true });
				note("session-quit");
				process.exit(0);
			} else reply(false, { code: "unknown-op", message: request.op });
		}
	});
	process.stdin.on("end", () => {
		note("session-eof");
		process.exit(0);
	});
} else {
	note(`spawn ${args.join(" ")}`);
	// la commande d'édition (réouverture) contient aussi `ExportModel.java <modèle>`
	const exportAt = args.indexOf("ExportModel.java");
	if (exportAt >= 0) copyFileSync(join(stateDir, "model-fixture.json"), args[exportAt + 1]!);
	if (args.includes("ApplyEdit.java")) process.stdout.write("ApplyEdit: RENAME fonction FUN_00106e80 -> via_spawn @ 00106e80\n");
}
