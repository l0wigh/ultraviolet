/**
 * Test d'intégration contre le VRAI daemon rev.ng (projet `ls`, epoch 9).
 *
 * Ignoré par défaut : il ne s'exécute que si UV_ENGINE_URL est défini.
 *
 *   UV_ENGINE_URL=http://127.0.0.1:8000 npx vitest run src/api/daemon.integration.test.ts
 *
 * Il passe par la couche `src/api` réelle (createDaemonSource), pas par curl :
 * c'est le contrat — chemins d'objets, format JSON, reprise 409, en-têtes — qui
 * est vérifié, pas seulement l'API HTTP du daemon.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { createDaemonSource, DaemonError } from "./daemon";

const BASE = process.env.UV_ENGINE_URL ?? "";
const STR_LEN = "/function/0x404870:Code_x86_64";

describe.skipIf(!BASE)("rev.ng daemon (real integration)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists 258 functions from /api/model (YAML)", async () => {
    const source = createDaemonSource({ baseUrl: BASE });
    const functions = await source.listFunctions();

    expect(functions.length).toBe(258);
    const strlen = functions.find((fn) => fn.id === STR_LEN);
    expect(strlen, "the renamed function must be in the model").toBeTruthy();
    expect(strlen?.name).toBe("spike_renamed_strlen");
    expect(strlen?.address).toBe("0x404870");
    // identifiants = chemins, pas des noms
    expect(functions.every((fn) => fn.id.startsWith("/function/") && fn.id.includes(":Code_x86_64"))).toBe(true);
    console.log(`[daemon] functions: ${functions.length}, e.g. ${functions[0].id}`);
  });

  it("renders C for 0x404870 (json format, object by path)", async () => {
    const source = createDaemonSource({ baseUrl: BASE });
    const page = await source.getPtml(STR_LEN, "c");
    expect(page.html).toContain("spike_renamed_strlen");
    expect(page.html).toContain("data-scope=\"c.function\"");
    expect(page.html).toContain("data-token=\"c.type\"");
    console.log(`[daemon] C: ${page.html.length} bytes of PTML`);
  });

  it("renders the assembly of the same function", async () => {
    const source = createDaemonSource({ baseUrl: BASE });
    const asm = await source.getPtml(STR_LEN, "disassembly");
    expect(asm.html).toContain("data-token=\"asm.mnemonic\"");
    expect(asm.html).toContain("data-token=\"asm.instruction-address\"");
    console.log(`[daemon] asm: ${asm.html.length} B`);
  });

  it("never sends x-project-id and retries once after a 409", async () => {
    const realFetch = globalThis.fetch;
    const sent: { url: string; headers: Record<string, string>; epoch?: number }[] = [];
    let sabotaged = false;

    // On périme volontairement la PREMIÈRE requête d'artefact pour obtenir un
    // vrai 409 du daemon ; la couche doit relire /api/epoch et rejouer.
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = Object.fromEntries(
        Object.entries((init?.headers ?? {}) as Record<string, string>).map(([key, value]) => [key.toLowerCase(), value]),
      );

      if (url.endsWith("/api/artifact") && typeof init?.body === "string") {
        const body = JSON.parse(init.body) as Record<string, unknown>;
        if (!sabotaged) {
          // epoch périmé : le daemon doit répondre 409
          sabotaged = true;
          body.epoch = 0;
          sent.push({ url, headers, epoch: 0 });
          return realFetch(input, { ...init, body: JSON.stringify(body) });
        }
        sent.push({ url, headers, epoch: Number(body.epoch) });
        return realFetch(input, { ...init, body: JSON.stringify(body) });
      }

      sent.push({ url, headers });
      return realFetch(input, init);
    });

    const source = createDaemonSource({ baseUrl: BASE });
    const page = await source.getPtml(STR_LEN, "c");

    expect(page.html).toContain("spike_renamed_strlen");
    expect(sabotaged).toBe(true);

    const artifacts = sent.filter((entry) => entry.url.endsWith("/api/artifact"));
    expect(artifacts.length, "409 → une seule reprise").toBe(2);
    expect(artifacts[0].epoch).toBe(0); // la requête périmée
    expect(artifacts[1].epoch).toBeGreaterThan(0); // l'epoch relu
    expect(sent.some((entry) => "x-project-id" in entry.headers)).toBe(false);
    expect(sent.some((entry) => entry.url.endsWith("/api/epoch"))).toBe(true);
    console.log(`[daemon] 409 then success: epochs ${artifacts.map((entry) => entry.epoch).join(" → ")}`);
  });

  it("does not parse a 500 body (text traceback)", async () => {
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, _init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/api/artifact")) {
        return new Response("Traceback (most recent call last):\n  ...\nLocalStorageProvider supports only one project\n", {
          status: 500,
          headers: { "content-type": "text/plain" },
        });
      }
      return new Response(JSON.stringify({ epoch: 9 }), { headers: { "content-type": "application/json" } });
    });

    const source = createDaemonSource({ baseUrl: BASE });
    const failure = await source.getPtml(STR_LEN, "c").catch((cause: unknown) => cause);

    expect(failure).toBeInstanceOf(DaemonError);
    expect((failure as DaemonError).status).toBe(500);
    expect((failure as DaemonError).message).toBe("/api/artifact emit-c: engine internal error (HTTP 500)");
    expect((failure as DaemonError).message).not.toContain("Traceback");
    console.log(`[daemon] 500: "${(failure as DaemonError).message}"`);
  });
});
