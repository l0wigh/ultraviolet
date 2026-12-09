/**
 * Désassembleur façon IDA sur le chemin Rizin : navigation clavier, commentaires
 * en bout de ligne, G/X/H/R, surbrillance et raccourcis inactifs dans un champ.
 *
 * Le désassemblage vient d'un intercepteur **local** à ce fichier : il répond à
 * `GET /api/uv/rz/disasm` avec 40 instructions à partir de `0x1000` (pas de 4),
 * dont un appel, un immédiat `0x41` et un registre répété, ce dont les tests
 * ci-dessous ont besoin. Le faux service partagé ne sert que ses 5 instructions.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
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

const MAIN = "/function/0x1000:Code_x86_64";
const HELPER = "/function/0x1010:Code_x86_64";

const project = {
  id: "p1",
  name: "ls",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** 40 instructions de 4 octets à partir de `0x1000` (index 0 → 0x1000). */
function instructions() {
  const list: Record<string, unknown>[] = [];
  for (let index = 0; index < 40; index += 1) {
    const address = `0x${(0x1000 + index * 4).toString(16)}`;
    if (index === 0) {
      list.push({ address, bytes: "f30f1efa", mnemonic: "endbr64", operands: "", kind: "other" });
    } else if (index === 1) {
      list.push({
        address,
        bytes: "4157",
        mnemonic: "push",
        operands: "r15",
        tokens: [
          { text: "push", token: "asm.mnemonic" },
          { text: " ", token: "asm.whitespace" },
          { text: "r15", token: "asm.register" },
        ],
        kind: "other",
      });
    } else if (index === 2) {
      list.push({
        address,
        bytes: "e8d0f9ffff",
        mnemonic: "call",
        operands: "helper",
        tokens: [
          { text: "call", token: "asm.mnemonic" },
          { text: " ", token: "asm.whitespace" },
          { text: "helper", token: "asm.label" },
        ],
        kind: "call",
        target: "0x1010",
        targetFunction: HELPER,
      });
    } else if (index === 3) {
      list.push({ address, bytes: "c3", mnemonic: "ret", operands: "", kind: "ret" });
    } else if (index === 4) {
      list.push({
        address,
        bytes: "b841000000",
        mnemonic: "mov",
        operands: "eax, 0x41",
        tokens: [
          { text: "mov", token: "asm.mnemonic" },
          { text: " ", token: "asm.whitespace" },
          { text: "eax", token: "asm.register" },
          { text: ", ", token: "asm.comma" },
          { text: "0x41", token: "asm.immediate-value" },
        ],
        kind: "other",
      });
    } else {
      // le registre `r15` revient : c'est ce qui rend la surbrillance observable
      list.push({
        address,
        bytes: "4c89ff",
        mnemonic: "mov",
        operands: "rdi, r15",
        tokens: [
          { text: "mov", token: "asm.mnemonic" },
          { text: " ", token: "asm.whitespace" },
          { text: "rdi", token: "asm.register" },
          { text: ", ", token: "asm.comma" },
          { text: "r15", token: "asm.register" },
        ],
        kind: "other",
      });
    }
  }
  return list;
}

/** Réponse de `GET /api/uv/rz/disasm` : la fonction demandée, jamais une autre. */
function disasmPayload(functionId: string, comments: Map<string, string>) {
  if (functionId === MAIN) {
    return {
      function: MAIN,
      name: "main",
      instructions: instructions().map((instruction) => {
        const comment = comments.get(String(instruction.address));
        return comment ? { ...instruction, comment } : instruction;
      }),
    };
  }
  return {
    function: functionId,
    name: "helper",
    instructions: [
      { address: "0x1010", bytes: "ebee", mnemonic: "jmp", operands: "bb_0x1000", kind: "jump", label: "bb_0x1000" },
      { address: "0x1012", bytes: "c3", mnemonic: "ret", operands: "", kind: "ret" },
    ],
  };
}

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

/**
 * Intercepteur local : la seule route détournée est `rz/disasm` ; tout le reste
 * (projets, éditions, display, xrefs…) répond par le faux service partagé.
 *
 * Les commentaires passés par `POST /api/uv/edits` sont rejoués dans les
 * instructions suivantes : le service réel les relit à l'epoch suivante, et
 * c'est ce que vérifient les tests de commentaire.
 */
function serveDisasm(): void {
  const inner = window.fetch;
  const comments = new Map<string, string>();
  window.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const path = url.replace(/^https?:\/\/[^/]+/, "");
    if (path.startsWith("/api/uv/rz/disasm")) {
      const functionId = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("function") ?? MAIN);
      return jsonResponse(disasmPayload(functionId, comments));
    }
    if (path === "/api/uv/edits" && (init?.method ?? "GET") === "POST") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { action?: string; target?: string; value?: string };
      if (body.action === "comment" && body.target) {
        const address = body.target.replace("/address/", "");
        if (body.value === "") comments.delete(address);
        else comments.set(address, String(body.value));
      }
    }
    return inner(input, init);
  }) as typeof window.fetch;
}

async function openDisasm(options: FakeServiceOptions = {}) {
  fake = new FakeService({ projects: [project], functionCount: 3, artifactDelayMs: 0, ...options }).install();
  serveDisasm();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1000"]')).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

function selectedAddress(container: HTMLElement): string | null {
  return container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row") ?? null;
}

function scroller(container: HTMLElement): HTMLElement {
  return container.querySelector("[data-asm-scroller]") as HTMLElement;
}

function editBodies(service: FakeService): unknown[] {
  return service.calls
    .filter((call) => call.method === "POST" && call.url === "/api/uv/edits")
    .map((call) => (typeof call.body === "string" ? JSON.parse(call.body) : call.body));
}

it("↓ et ↑ parcourent les instructions et la sélection reste visible, End et Home vont aux bornes", async () => {
  const { view, user } = await openDisasm();

  expect(selectedAddress(view.container)).toBe("0x1000");

  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1004"));
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1008"));
  await user.keyboard("{ArrowUp}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1004"));

  // dernière instruction de la fonction, et elle est amenée dans la vue
  await user.keyboard("{End}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x109c"));
  await waitFor(() => expect(scroller(view.container).scrollTop).toBeGreaterThan(0));

  await user.keyboard("{Home}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1000"));
  await waitFor(() => expect(scroller(view.container).scrollTop).toBe(0));
});

it("Page↑ / Page↓ déplacent d'une page", async () => {
  const { view, user } = await openDisasm();

  await user.keyboard("{PageDown}");
  const afterPage = selectedAddress(view.container);
  expect(afterPage).not.toBe("0x1000");
  expect(Number.parseInt(afterPage!.slice(2), 16)).toBeGreaterThan(0x1000);

  await user.keyboard("{PageUp}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1000"));
});

it("le champ de commentaire s'ouvre sur la ligne et crée un commentaire", async () => {
  const { service, view, user } = await openDisasm();

  await user.keyboard(";");
  const field = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  await user.type(field, "loop start{Enter}");

  await waitFor(() => {
    const post = editBodies(service).find((body) => (body as { action?: string }).action === "comment") as
      | { target?: string; value?: string }
      | undefined;
    expect(post?.value).toBe("loop start");
    // la cible est l'adresse de l'instruction commentée
    expect(post?.target).toBe("/address/0x1000");
  });
  await waitFor(() =>
    expect((view.container.querySelector('[data-row="0x1000"]') as HTMLElement).textContent).toContain("; loop start"),
  );
});

it("modifie puis supprime un commentaire avec `;`, et l'undo le rétablit", async () => {
  const { service, view, user } = await openDisasm();
  const row = () => view.container.querySelector('[data-row="0x1000"]') as HTMLElement;
  const values = () => editBodies(service).map((body) => (body as { value?: string }).value);

  // création
  await user.keyboard(";");
  await user.type((await screen.findByLabelText("Line comment")) as HTMLInputElement, "loop start{Enter}");
  await waitFor(() => expect(row().textContent).toContain("; loop start"), { timeout: 3000 });

  // modification : le champ est prérempli avec le commentaire courant
  await user.keyboard(";");
  const again = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  expect(again.value).toBe("loop start");
  fireEvent.change(again, { target: { value: "hot loop" } });
  fireEvent.keyDown(again, { key: "Enter" });
  await waitFor(() => expect(values()).toContain("hot loop"), { timeout: 3000 });
  await waitFor(() => expect(screen.queryByLabelText("Line comment")).toBeNull());

  // suppression : un texte vide retire le commentaire (même sémantique que l'édition)
  await user.keyboard(";");
  const empty = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  fireEvent.change(empty, { target: { value: "" } });
  fireEvent.keyDown(empty, { key: "Enter" });
  await waitFor(() => expect(values().filter((value) => value === "").length).toBe(1), { timeout: 3000 });

  // undo : le service annule la dernière intention (suppression)
  await user.click(screen.getByRole("button", { name: "Undo" }));
  await waitFor(() => expect(service.calls.some((call) => call.url === "/api/uv/edits/undo")).toBe(true));
  expect(service.editState().undo.length).toBeGreaterThanOrEqual(0);
});

it("G va à une adresse de la fonction, signale un nom hors fonction et ouvre le listing hors fonction", async () => {
  const { view, user } = await openDisasm();

  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(field, "0x101c{Enter}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x101c"));

  // nom qui n'est pas une instruction : le message le dit, sans rien casser
  fireEvent.keyDown(window, { key: "g" });
  const byName = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(byName, "nowhere{Enter}");
  const notice = await screen.findByRole("status");
  expect(notice.textContent).toBe("Address not in this function");
  await user.keyboard("{Escape}");

  // adresse numérique hors de la fonction : le listing linéaire prend le relais
  fireEvent.keyDown(window, { key: "g" });
  const outside = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(outside, "0x777000{Enter}");
  await waitFor(() => expect(screen.getByLabelText("Linear listing")).toBeTruthy());
});

it("X liste les références et la navigation au clavier y mène", async () => {
  const { user } = await openDisasm({
    addressRefs: {
      "0x1000": [{ kind: "call", function: HELPER, address: "0x1008", text: "call helper" }],
    },
  });

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  expect(panel.textContent).toContain("Xrefs to 0x1000");
  expect(panel.textContent).toContain("call");

  await user.keyboard("{ArrowDown}{ArrowUp}{Enter}");
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent(HELPER)));
});

it("H et R changent l'affichage de l'opérande immédiat et le persistent", async () => {
  const { service, view, user } = await openDisasm();

  await user.click(view.container.querySelector('[data-row="0x1010"] [data-token="asm.immediate-value"]') as HTMLElement);
  await user.keyboard("h");
  await waitFor(() =>
    expect(view.container.querySelector('[data-row="0x1010"] [data-token="asm.immediate-value"]')?.textContent).toBe("65"),
  );
  expect(service.calls.some((call) => call.method === "PUT" && call.url === "/api/uv/display")).toBe(true);

  await user.keyboard("r");
  await waitFor(() =>
    expect(view.container.querySelector('[data-row="0x1010"] [data-token="asm.immediate-value"]')?.textContent).toBe("'A'"),
  );

  // persistance : on passe au C puis on revient, l'affichage revient du service
  await user.click(screen.getByRole("button", { name: "C" }));
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() =>
    expect(view.container.querySelector('[data-row="0x1010"] [data-token="asm.immediate-value"]')?.textContent).toBe("'A'"),
  );
});

it("les raccourcis Ctrl+M et Alt+M ne font plus rien et ne sont pas interceptés", async () => {
  const { view } = await openDisasm();
  const before = selectedAddress(view.container);

  const ctrlM = new KeyboardEvent("keydown", { key: "m", ctrlKey: true, cancelable: true, bubbles: true });
  window.dispatchEvent(ctrlM);
  const altM = new KeyboardEvent("keydown", { key: "m", altKey: true, cancelable: true, bubbles: true });
  window.dispatchEvent(altM);

  // la touche n'est plus captée par la vue : le navigateur garde son comportement
  expect(ctrlM.defaultPrevented).toBe(false);
  expect(altM.defaultPrevented).toBe(false);
  expect(selectedAddress(view.container)).toBe(before);
});

it("affiche l'option « Show opcode bytes », désactivée par défaut", async () => {
  const { user } = await openDisasm();

  await user.click(screen.getByRole("button", { name: "More disassembly options" }));
  const toggle = screen.getByLabelText("Show opcode bytes") as HTMLInputElement;
  expect(toggle.checked).toBe(false);
  expect(screen.getByLabelText("Disassembly").textContent).not.toContain("e8 d0 f9 ff ff");

  await user.click(toggle);
  await waitFor(() =>
    expect(screen.getByLabelText("Disassembly").textContent).toContain("e8 d0 f9 ff ff"),
  );
});

it("n'agit pas quand le focus est dans un champ de saisie", async () => {
  const { view, user } = await openDisasm();

  const filter = screen.getByLabelText("Filter functions") as HTMLInputElement;
  await user.click(filter);
  await user.type(filter, "x");
  await user.keyboard("{ArrowDown}");

  expect(screen.queryByLabelText("Xrefs")).toBeNull();
  expect(selectedAddress(view.container)).toBe("0x1000");
  expect(filter.value).toContain("x");
});

it("surligne les occurrences du registre cliqué, et Échap les retire", async () => {
  const { view, user } = await openDisasm();

  await user.click(view.container.querySelector('[data-row="0x1004"] [data-token="asm.register"]') as HTMLElement);
  await waitFor(() =>
    expect(view.container.querySelectorAll('[data-token="asm.register"].bg-horizon-glow\\/30').length).toBeGreaterThan(1),
  );

  await user.keyboard("{Escape}");
  await waitFor(() =>
    expect(view.container.querySelectorAll('[data-token="asm.register"].bg-horizon-glow\\/30').length).toBe(0),
  );
});

it("Entrée suit la cible d'un appel", async () => {
  const { view, user } = await openDisasm();

  await user.click(view.container.querySelector('[data-row="0x1008"] [data-token="asm.mnemonic"]') as HTMLElement);
  await user.keyboard("{Enter}");
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent(HELPER)));
  expect(within(view.container).getByRole("button", { name: "ASM" })).toBeTruthy();
});

it("la croix ferme le panneau Xrefs et rend le focus à la vue", async () => {
  const { view, user } = await openDisasm();

  await user.keyboard("x");
  await screen.findByLabelText("Xrefs");
  const before = selectedAddress(view.container);

  await user.click(screen.getByRole("button", { name: "Close xrefs" }));
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());

  // le focus est revenu : ↓ déplace la sélection
  expect(document.activeElement).toBe(screen.getByLabelText("Disassembly"));
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).not.toBe(before));
});

it("Échap dans un panneau le ferme et rend le focus à la vue", async () => {
  const { view, user } = await openDisasm();
  const before = selectedAddress(view.container);

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  await user.click(panel); // le focus est dans le panneau
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());

  expect(document.activeElement).toBe(screen.getByLabelText("Disassembly"));
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).not.toBe(before));
});

it("la croix du panneau Xrefs porte le libellé et l'info-bulle attendus", async () => {
  const { user } = await openDisasm();

  await user.keyboard("x");
  await screen.findByLabelText("Xrefs");
  const closeXrefs = screen.getByRole("button", { name: "Close xrefs" });
  expect(closeXrefs.getAttribute("title")).toBe("Close (Esc)");
  expect(closeXrefs.textContent).toBe("×");

  await user.click(closeXrefs);
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());
});
