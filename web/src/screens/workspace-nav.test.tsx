/**
 * Finitions de l'espace de travail : historique, onglet mémorisé, cibles de
 * saut, copie. Le routage est testé sur `App` (URL réelle) et les interactions
 * sur `Workspace` avec une source inerte.
 */
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { inertIndex } from "../test/inert-index";
import { Workspace } from "./Workspace";
import { FakeService } from "../test/fake-service";
import type { FunctionSummary, ProjectSource } from "../api";
import type { DisasmSource } from "../api/disasm";

const ASM_HTML = [
  '<div data-scope="asm.function">',
  '<div data-scope="asm.basic-block">',
  '<span data-location-definition="/basic-block/0x1000/0x1010" data-token="asm.label">bb_0x1010</span>',
  '<div data-scope="asm.instruction" data-action-context-location="/instruction/0x1000:Code_x86_64/0x1000:Code_x86_64/0x1010:Code_x86_64">',
  '<span data-token="indentation">  </span>',
  '<span data-token="asm.instruction-address">1010</span>',
  '<span data-token="asm.mnemonic">je </span>',
  '<span data-location-references="/basic-block/0x1000/0x1010">bb_0x1010</span>',
  "</div>",
  '<div data-scope="asm.instruction" data-action-context-location="/instruction/0x1000:Code_x86_64/0x1000:Code_x86_64/0x1020:Code_x86_64">',
  '<span data-token="asm.instruction-address">1020</span>',
  '<span data-token="asm.mnemonic">call </span>',
  '<span data-location-references="/function/0x2000:Code_x86_64">demo_helper</span>',
  "</div>",
  "</div>",
  "</div>",
].join("");

const fakeDisasm: DisasmSource = {
  lines: async (functionId) => ({
    epoch: 0,
    function: functionId,
    lines: [
      { address: "0x1010", section: ".text", bytes: "7405" },
      { address: "0x1020", section: ".text", bytes: "e800000000" },
    ],
  }),
  resolve: async (q) => ({ q, kind: "none" }),
  xrefs: async (address) => ({ epoch: 0, address, refs: [] }),
  display: async () => ({ operands: {} }),
  setDisplay: async () => ({ operands: {} }),
};


let fake: FakeService | null = null;

function readyProject() {
  return {
    id: "p1",
    name: "ls",
    size: 1000,
    sha256: "a".repeat(64),
    status: "ready" as const,
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 10,
  };
}

beforeEach(() => {
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

afterEach(() => {
  fake?.uninstall();
  fake = null;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

/** Faux service avec 3 fonctions, projet déjà prêt. */
function installService(): FakeService {
  fake = new FakeService({ projects: [readyProject()], functionCount: 3, artifactDelayMs: 0 }).install();
  return fake;
}

describe("historique de navigation", () => {
  it("chaque fonction visitée entre dans l'URL, et le retour navigateur y revient", async () => {
    const service = installService();
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: "Open" }));
    await waitFor(() => expect(window.location.hash).toContain("/fn/"));

    const first = window.location.hash;
    await user.click(await screen.findByRole("option", { name: /demo_helper/ }));
    await waitFor(() => expect(window.location.hash).toContain("0x1010"));

    const second = window.location.hash;
    expect(second).not.toBe(first);

    // retour navigateur : jsdom applique l'entrée précédente de l'historique
    await act(async () => {
      window.history.back();
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    await waitFor(() => expect(window.location.hash).toBe(first));

    await act(async () => {
      window.history.forward();
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    await waitFor(() => expect(window.location.hash).toBe(second));

    // tout est passé par le service local, jamais par une URL directe
    expect(service.calls.every((call) => call.url.startsWith("/api/uv/"))).toBe(true);
  });

  it("recharger sur #/project/p1/fn/<id> sélectionne cette fonction", async () => {
    const source: ProjectSource = {
      status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
      listFunctions: async () => [
        { id: "/function/0x1000:Code_x86_64", name: "demo_entry", address: "0x1000", size: 0, kind: "function" },
        { id: "/function/0x1010:Code_x86_64", name: "demo_helper", address: "0x1010", size: 0, kind: "function" },
      ],
      getPtml: async (_id, kind) => ({ kind, html: "<div>body</div>" }),
    };
    const functions = await source.listFunctions();

    const { container } = render(
      <Workspace
        index={inertIndex}
        disasm={fakeDisasm}
        functions={functions}
        projectId="p1"
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId="/function/0x1010:Code_x86_64"
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );

    expect(container.querySelector("header")?.textContent).toContain("demo_helper");
  });
});

describe("onglet mémorisé", () => {
  it("reste sur Disassembly quand on change de fonction", async () => {
    const source: ProjectSource = {
      status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
      listFunctions: async () => [],
      getPtml: async (_id, kind) => ({ kind, html: "<div>body</div>" }),
    };
    const functions: FunctionSummary[] = [
      { id: "/function/0x1000:Code_x86_64", name: "demo_entry", address: "0x1000", size: 0, kind: "function" },
      { id: "/function/0x1010:Code_x86_64", name: "demo_helper", address: "0x1010", size: 0, kind: "function" },
    ];
    const user = userEvent.setup();
    const onSelect = vi.fn();

    const { rerender } = render(
      <Workspace
        index={inertIndex}
        disasm={fakeDisasm}
        functions={functions}
        projectId="p1"
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId={functions[0].id}
        onSelect={onSelect}
        onHome={() => {}}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    expect(screen.getByRole("button", { name: "Disassembly" }).getAttribute("aria-pressed")).toBe("true");

    rerender(
      <Workspace
        index={inertIndex}
        disasm={fakeDisasm}
        functions={functions}
        projectId="p1"
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId={functions[1].id}
        onSelect={onSelect}
        onHome={() => {}}
      />,
    );

    expect(screen.getByRole("button", { name: "Disassembly" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("false");
  });
});

describe("cibles de saut dans le désassemblage", () => {
  const functions: FunctionSummary[] = [
    { id: "/function/0x1000:Code_x86_64", name: "demo_entry", address: "0x1000", size: 0, kind: "function" },
  ];

  function renderAsm(onSelect = vi.fn()) {
    const source: ProjectSource = {
      status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
      listFunctions: async () => functions,
      getPtml: async (_id, kind) => ({ kind, html: kind === "disassembly" ? ASM_HTML : "<div>x</div>" }),
    };
    const view = render(
      <Workspace
        index={inertIndex}
        disasm={fakeDisasm}
        functions={functions}
        projectId="p1"
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId={functions[0].id}
        onSelect={onSelect}
        onHome={() => {}}
      />,
    );
    return { view, onSelect };
  }

  it("une cible /function/ navigue vers la fonction", async () => {
    const user = userEvent.setup();
    const { view, onSelect } = renderAsm();

    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await waitFor(() => expect(view.container.querySelector('[data-location-references^="/function/"]')).toBeTruthy());

    // un clic sélectionne, Entrée suit la cible (comme dans IDA)
    await user.click(view.container.querySelector('[data-location-references^="/function/"]') as HTMLElement);
    await user.keyboard("{Enter}");
    // la sélection passe désormais par la route : fonction + instruction (`/at/`)
    expect(onSelect).toHaveBeenCalledWith("/function/0x2000:Code_x86_64", null);
  });

  it("une cible interne fait défiler jusqu'à sa définition (surlignage)", async () => {
    const user = userEvent.setup();
    const { view } = renderAsm();

    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    const jump = await waitFor(() => {
      const element = view.container.querySelector('[data-location-references^="/basic-block/"]');
      expect(element).toBeTruthy();
      return element as HTMLElement;
    });

    await user.click(jump);
    await user.keyboard("{Enter}");

    // la cible interne désigne l'instruction de ce bloc : elle est sélectionnée
    const row = view.container.querySelector('[data-row="0x1010"]');
    expect(row?.className).toContain("bg-ultraviolet-core/30");
  });

  it("une adresse d'instruction saute à l'instruction qui la porte", async () => {
    const user = userEvent.setup();
    const { view, onSelect } = renderAsm();

    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    const address = await waitFor(() => {
      // le mnémonique de la première instruction (les adresses sont dans leur colonne)
      const element = view.container.querySelector('[data-row="0x1010"] [data-token="asm.mnemonic"]');
      expect(element).toBeTruthy();
      return element as HTMLElement;
    });

    await user.click(address);
    const row = view.container.querySelector('[data-row="0x1010"]');
    expect(row?.className).toContain("bg-ultraviolet-core/30");
    expect(onSelect).not.toHaveBeenCalled();
  });
});

describe("copie du panneau", () => {
  it("copie le texte brut affiché", async () => {
    // `userEvent.setup()` installe son propre presse-papiers simulé : on lit le
    // contenu après le clic plutôt que d'espionner une fonction qu'il remplace.
    const user = userEvent.setup();

    const source: ProjectSource = {
      status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
      listFunctions: async () => [],
      getPtml: async (_id, kind) => ({ kind, html: '<div><span data-token="c.type">int</span> main(void) {}</div>' }),
    };
    const functions: FunctionSummary[] = [
      { id: "/function/0x1000:Code_x86_64", name: "demo_entry", address: "0x1000", size: 0, kind: "function" },
    ];
    render(
      <Workspace
        index={inertIndex}
        disasm={fakeDisasm}
        functions={functions}
        projectId="p1"
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId={functions[0].id}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );

    const copy = await screen.findByRole("button", { name: "Copy" });
    await waitFor(() => expect((copy as HTMLButtonElement).disabled).toBe(false));
    await user.click(copy);

    await waitFor(async () =>
      expect(await navigator.clipboard.readText()).toContain("int main(void) {}"),
    );
    expect(await screen.findByText("Copied")).toBeTruthy();
  });
});

describe("aucune requête de graphe", () => {
  it("le client ne demande jamais render-svg-cfg", async () => {
    const service = installService();
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: "Open" }));
    await waitFor(() => expect(document.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await waitFor(() => expect(document.querySelector(".ptml")).toBeTruthy());

    const artifacts = service.calls
      .filter((call) => call.url.endsWith("/api/artifact"))
      .map((call) => String((call.body as { artifact?: string } | undefined)?.artifact ?? ""));
    expect(artifacts.length).toBeGreaterThan(0);
    expect(artifacts).not.toContain("render-svg-cfg");
    expect(JSON.stringify(service.calls.map((call) => call.body ?? ""))).not.toContain("render-svg-cfg");
  });
});
