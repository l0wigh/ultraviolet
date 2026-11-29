/**
 * Preuve des routes binaires ghidra sur `/bin/ls` (sha256 833d6f9c…).
 *
 * Le service est monté exactement comme en production (projet `ghidra`, modèle
 * écrit par un faux `analyzeHeadless`), puis on appelle `binary/info`,
 * `binary/locate`, `binary/bytes` et `resolve`. Les offsets sont ensuite
 * comparés à `readelf -l` par l'appelant (`prove-ghidra-binary.sh`).
 *
 * Sortie : un tableau JSON sur la dernière ligne, exploitable par le shell.
 */
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeHarness, uploadRequest, waitFor } from "../../service/test/helpers";

const LS = process.argv[2] ?? "/bin/ls";
const ADDRESSES = (process.argv[3] ?? "0x400000,0x404d10,0x402000,0x450000,0x490000")
	.split(",")
	.map((value) => value.trim())
	.filter(Boolean);

const main = async (): Promise<void> => {
	const binary = readFileSync(LS);
	const scratch = mkdtempSync(join(tmpdir(), "uv-proof-bin-"));
	const fake = join(scratch, "analyze.sh");
	// `imageBase: 0x0` : les adresses du modèle sont celles du fichier, donc
	// l'adresse du service est exactement `vaddr + base` de l'AddressMap.
	const fixture = {
		program: "ls",
		imageBase: "0x0",
		format: "Executable and Linking Format (ELF)",
		language: "x86:LE:64:default",
		functions: [
			{ entry: "0x4d10", name: "main", size: 0x100, signature: "", c: "", tokens: [], params: [], locals: [] },
		],
		imports: [{ name: "getenv", library: "<EXTERNAL>" }],
		exports: [],
		segments: [],
		strings: [],
		names: [],
		literals: [],
		calls: [],
		xrefs: [],
		disasm: [],
	};
	const fixturePath = join(scratch, "model.json");
	writeFileSync(fixturePath, JSON.stringify(fixture));
	writeFileSync(fake, `#!/bin/sh\nmkdir -p "$(dirname "$9")"\ncat "${fixturePath}" > "$9"\n`);
	chmodSync(fake, 0o755);
	const previous = process.env.UV_GHIDRA_ANALYZE;
	process.env.UV_GHIDRA_ANALYZE = fake;

	const harness = makeHarness();
	const { createApp } = await import("../../service/src/app");
	const app = createApp(harness.service, `${harness.dir}/web`);
	try {
		const created = await harness.service.create(uploadRequest(new Uint8Array(binary), "ls", "ghidra"));
		const { id } = (await created.json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
		await harness.service.open(id);

		const info = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/binary/info"))).json()) as {
			size: number;
			sha256: string;
			format: string;
			language?: string;
			imageBase?: string;
		};
		console.error(`info  size=${info.size} sha256=${info.sha256.slice(0, 8)} format=${info.format}`);
		console.error(`      language=${info.language} imageBase=${info.imageBase}`);

		const located: unknown[] = [];
		for (const address of ADDRESSES) {
			const locate = (await (
				await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/binary/locate?address=${address}`))
			).json()) as { address: string; offset: number };
			const bytes = Buffer.from(
				await (await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/binary/bytes?address=${address}&length=16`))).arrayBuffer(),
			);
			const fromFile = binary.subarray(locate.offset, locate.offset + 16);
			const same = bytes.length === fromFile.length && [...bytes].every((byte, index) => byte === fromFile[index]);
			located.push({ address: locate.address, offset: locate.offset, bytes: bytes.toString("hex"), same });
			console.error(`locate ${locate.address} -> offset ${locate.offset} | bytes match file: ${same}`);
		}

		const resolved = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/resolve?q=main"))).json()) as {
			kind: string;
			address?: string;
			name?: string;
		};
		console.error(`resolve q=main -> ${JSON.stringify(resolved)}`);

		console.log(JSON.stringify({ size: info.size, sha256: info.sha256, located, resolved }));
	} finally {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
		if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
		else process.env.UV_GHIDRA_ANALYZE = previous;
		rmSync(scratch, { recursive: true, force: true });
	}
};

await main();
