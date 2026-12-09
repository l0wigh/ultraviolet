import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { makeHarness, uploadRequest, waitFor } from "./helpers";

type Strings = { strings: Array<{ value: string; refs?: number }> };

describe("index/strings rizin : comptes de refs", () => {
	test("mis en cache, puis un échec d'axlj laisse refs absent et le suivant retente", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		const fakeRizin = `${harness.dir}/rizin-refs`;
		const flag = `${harness.dir}/axlj-down`;
		const script = `#!/usr/bin/env bash
for dernier in "$@"; do :; done
printf "%s" "$$" > "\${dernier}.pid"
printf '\\0'
while IFS= read -r line; do
  case "$line" in
    ij) printf '%s\\0' '{"core":{"file":"b","size":32},"bin":{"baddr":4194304}}' ;;
    aa|aaa|Po*|Ps*|afn*|CC*) printf 'ok\\0' ;;
    drpj) printf '%s\\0' '{"alias_info":[],"reg_info":[{"name":"rax"}]}' ;;
    arj) printf '%s\\0' '{"rax":0,"rip":0}' ;;
    aflj) printf '%s\\0' '[{"offset":4195088,"name":"main","size":48}]' ;;
    izj) printf '%s\\0' '[{"vaddr":4195016,"string":"BONJOUR","size":7,"section":".dynstr","type":"ascii"}]' ;;
    axlj)
      if [ -e "${flag}" ]; then printf 'ERROR: panne\\0'
      else printf '%s\\0' '[{"from":4195088,"to":4195016,"type":"DATA"}]'
      fi ;;
    *) printf '\\0' ;;
  esac
done
`;
		writeFileSync(fakeRizin, script);
		chmodSync(fakeRizin, 0o755);
		process.env.UV_RIZIN_BINARY = fakeRizin;

		const { UltravioletService } = await import("../src/service");
		const options = {
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 30_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
			refCountRetryMs: 60,
		};
		let service = new UltravioletService(options);
		try {
			const bytes = new Uint8Array(0x400);
			const view = new DataView(bytes.buffer);
			bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			view.setUint16(16, 3, true);
			view.setBigUint64(0x20, 0x40n, true);
			view.setUint16(0x36, 56, true);
			view.setUint16(0x38, 1, true);
			view.setUint32(0x40, 1, true);
			view.setBigUint64(0x40 + 0x28, 0x400n, true);
			const created = (await (await service.create(uploadRequest(bytes, "r.bin", "rizin"))).json()) as { id: string };
			await waitFor(async () => {
				const body = (await (await service.get(created.id)).text()) as string;
				return ["ready", "failed"].includes((JSON.parse(body) as { status: string }).status);
			}, 30_000);
			expect(existsSync(`${harness.projectsDir}/${created.id}/read-cache.json`)).toBe(true);
			await service.open(created.id);
			const read = async () => ((await (await service.indexStrings()).json()) as Strings).strings[0]!;

			expect((await read()).refs).toBe(1);
			writeFileSync(flag, "");
			expect((await read()).refs).toBe(1);

			await service.shutdown();
			service = new UltravioletService(options);
			await service.open(created.id);
			const failed = await read();
			expect(failed.value).toBe("BONJOUR");
			expect("refs" in failed).toBe(false);

			rmSync(flag);
			await Bun.sleep(100);
			expect((await read()).refs).toBe(1);
		} finally {
			await service.shutdown().catch(() => undefined);
			rmSync(harness.dir, { recursive: true, force: true });
		}
	}, 60_000);
});
