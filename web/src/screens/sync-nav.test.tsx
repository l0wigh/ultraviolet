/**
 * Régression : navigation rapide entre fonctions avec des réponses retardées et
 * désordonnées. Chaque vue doit rester sur la fonction courante.
 *
 * Le défaut visé : `Workspace`/`RizinWorkspace` gardaient un document non
 * indexé par la fonction, et le document d'une fonction précédente était
 * réaffiché pour la suivante (C d'une fonction, lignes d'une autre).
 *
 * Les délais sont posés par un intercepteur **local** de `rz/decompile` (le faux
 * service n'a pas de latence par fonction) : A (0x1000) répond en dernier.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = {
  id: "p1",
  name: "sample-stripped",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Trois fonctions distinctes : 0x1000 (lente), 0x1010 (moyenne), 0x1020 (rapide). */
const DELAYS: Record<string, number> = {
  "/function/0x1000:Code_x86_64": 400,
  "/function/0x1010:Code_x86_64": 150,
  "/function/0x1020:Code_x86_64": 0,
};

/** Intercepteur local : `rz/decompile` répond avec la latence de la fonction. */
function serveDecompileWithDelays(): void {
  const inner = window.fetch;
  window.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const path = url.replace(/^https?:\/\/[^/]+/, "");
    if (path.startsWith("/api/uv/rz/decompile")) {
      const functionId = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("function") ?? "");
      const delay = DELAYS[functionId] ?? 0;
      if (delay > 0) await new Promise((resolve) => window.setTimeout(resolve, delay));
      const name = (functionId.match(/^\/function\/(0x[0-9a-f]+)/)?.[1] ?? "0x0").replace("0x", "fn_0x");
      return new Response(
        JSON.stringify({
          function: functionId,
          code: `void ${name}(void)\n{\n    return;\n}`,
          lines: [{ addresses: [functionId.match(/0x[0-9a-f]+/)?.[0] ?? "0x0"] }, { addresses: [] }, { addresses: [] }, { addresses: [] }],
          spans: [],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return inner(input, init);
  }) as typeof window.fetch;
}

async function open(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    artifactDelayMs: 0,
    ...options,
  }).install();
  serveDecompileWithDelays();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

async function selectFunction(user: ReturnType<typeof userEvent.setup>, name: string) {
  const option = await screen.findByRole("option", { name: new RegExp(name) });
  await user.click(option);
}

it("en split : après A → B → C avec des réponses désordonnées, tout est sur C", async () => {
  const { user, view } = await open();

  // split activé, puis navigation rapide : la réponse de A arrive en dernier
  await user.click(screen.getByRole("button", { name: "Split" }));
  await waitFor(() => expect(view.container.querySelector(".split-view")).toBeTruthy());

  await selectFunction(user, "demo_entry"); // A (0x1000), artefact lent
  await selectFunction(user, "demo_helper"); // B (0x1010)
  await selectFunction(user, "demo_tail"); // C (0x1020), rapide

  // on laisse la réponse retardée de A arriver
  await new Promise((resolve) => setTimeout(resolve, 600));

  const split = view.container.querySelector(".split-view") as HTMLElement;
  const cPane = split.querySelector('[aria-label="Rizin C"]') as HTMLElement;
  const asmPane = split.querySelector('[aria-label="Rizin disassembly"]') as HTMLElement;

  // les deux volets et l'en-tête sont sur C
  await waitFor(
    () => {
      expect(cPane.textContent).toContain("fn_0x1020");
      expect(asmPane.textContent).not.toContain("fn_0x1000");
    },
    { timeout: 10_000 },
  );

  expect(cPane.textContent).not.toContain("fn_0x1000");
  expect(cPane.textContent).not.toContain("fn_0x1010");
  expect(asmPane.textContent).not.toContain("fn_0x1010");
  expect(view.container.querySelector("header")?.textContent).toContain("demo_tail");
}, 40_000);

it("hors split : après A → B → C, l'onglet C ne montre que le document de C", async () => {
  const { user, view } = await open();

  await selectFunction(user, "demo_entry");
  await selectFunction(user, "demo_helper");
  await selectFunction(user, "demo_tail");

  await new Promise((resolve) => setTimeout(resolve, 600));
  await waitFor(
    () => {
      const host = view.container.querySelector(".ptml") as HTMLElement | null;
      expect(host?.textContent ?? "").toContain("fn_0x1020");
    },
    { timeout: 10_000 },
  );
  const host = view.container.querySelector(".ptml") as HTMLElement;
  expect(host.textContent ?? "").not.toContain("fn_0x1000");
  expect(host.textContent ?? "").not.toContain("fn_0x1010");
}, 40_000);
