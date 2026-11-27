/**
 * Split view C ↔ Désassemblage, sur les fixtures **réelles** de `ls`
 * (`0x404d10`) et avec le **vrai `index.css`**.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SPLIT_KEY, Workspace } from "../screens/Workspace";
import { inertIndex } from "../test/inert-index";
import type { FunctionSummary, ProjectSource } from "../api";
import type { DisasmSource } from "../api/disasm";
import type { NavSource } from "../api/nav";
import { buildSyncMap, nearestCLine } from "../lib/sync";
import { sanitizePtml } from "../lib/sanitize";
import { lineOfNode } from "../components/PtmlView";
import { SYNC_HIGHLIGHT } from "../lib/highlight";

const CSS = readFileSync(resolve(__dirname, "../index.css"), "utf8");
const C = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.c.html"), "utf8");
const ASM = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.disassemble.html"), "utf8");

const FUNCTION: FunctionSummary = {
  id: "/function/0x404d10:Code_x86_64",
  name: "main",
  address: "0x404d10",
  size: 512,
  kind: "function",
};

/** Petite paire cohérente (mêmes adresses de part et d'autre) pour les tests
 *  de mise en page et de bascule Tab : rapide, sans les 1 500 instructions. */
const C_SMALL = [
  '<div data-scope="c.function"><span data-action-context-location="/function/0x404d10:Code_x86_64" data-allowed-actions="rename">main</span>() {\n',
  '<span data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d1e:Code_x86_64" data-token="c.variable">x</span> = 1;\n',
  '<span data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d22:Code_x86_64" data-token="c.variable">y</span> = 2;\n',
  "}</div>",
].join("");
const ASM_SMALL = [
  '<div data-scope="asm.function">',
  ['0x404d1e', '0x404d22']
    .map(
      (address) =>
        `<div data-scope="asm.instruction" data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/${address}:Code_x86_64">` +
        `<span data-token="indentation">  </span><span data-token="asm.instruction-address">${address.slice(2)}</span>` +
        `<span data-token="asm.mnemonic">mov</span> <span data-token="asm.register">eax</span></div>`,
    )
    .join(""),
  "</div>",
].join("");

function makeSource(cHtml: string, asmHtml: string): ProjectSource {
  return {
    status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
    listFunctions: async () => [FUNCTION],
    getPtml: async (_id, kind) => ({ kind, html: kind === "c" ? cHtml : asmHtml }),
  };
}

const source = makeSource(C, ASM);

const disasm: DisasmSource = {
  lines: async (functionId) => ({ epoch: 13, function: functionId, lines: [] }),
  resolve: async (q) => ({ q, kind: "none" }),
  xrefs: async (address) => ({ epoch: 13, address, refs: [] }),
  display: async () => ({ operands: {} }),
  setDisplay: async () => ({ operands: {} }),
};

const nav: NavSource = {
  xrefsFrom: async (functionId) => ({ epoch: 13, function: functionId, callees: [], data: [] }),
  callGraph: async (functionId) => ({ epoch: 13, root: { target: functionId, name: "main", kind: "function" } }),
  names: async () => ({ epoch: 13, names: [] }),
  exports: async () => ({ epoch: 13, exports: [] }),
  segments: async () => ({ epoch: 13, segments: [] }),
};

function renderWorkspace(projectSource: ProjectSource = source) {
  return render(
    <Workspace
      index={inertIndex}
      functions={[FUNCTION]}
      projectId="p1"
      source={projectSource}
      disasm={disasm}
      nav={nav}
      status={projectSource.status}
      loading={false}
      error={null}
      selectedId={FUNCTION.id}
      onSelect={vi.fn()}
      onHome={vi.fn()}
    />,
  );
}

beforeEach(() => {
  document.head.innerHTML = "";
  const style = document.createElement("style");
  style.textContent = CSS;
  document.head.appendChild(style);
  window.localStorage.clear();
});

afterEach(() => {
  window.localStorage.clear();
});

describe("split view", () => {
  it("est désactivé par défaut, s'active, et reste mémorisé", async () => {
    const user = userEvent.setup();
    const first = renderWorkspace();

    await waitFor(() => expect(first.container.querySelector(".ptml")).toBeTruthy());
    expect(first.container.querySelector(".split-view")).toBeNull();
    expect(window.localStorage.getItem(SPLIT_KEY)).toBeNull();

    await user.click(screen.getByRole("button", { name: "Split" }));
    await waitFor(() => expect(first.container.querySelector(".split-view")).toBeTruthy());
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("1");

    first.unmount();

    // second montage : le split est mémorisé
    const second = renderWorkspace();
    await waitFor(() => expect(second.container.querySelector(".split-view")).toBeTruthy());
  }, 60_000);

  it("pose deux vues côte à côte (vrai index.css) sans mélanger les artefacts", async () => {
    window.localStorage.setItem(SPLIT_KEY, "1");
    const { container } = renderWorkspace(makeSource(C_SMALL, ASM_SMALL));

    const splitView = await waitFor(() => {
      const element = container.querySelector(".split-view") as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    });

    const style = getComputedStyle(splitView);
    expect(style.display).toBe("flex");
    expect(style.flexDirection).toBe("row");
    expect(splitView.querySelectorAll("section")).toHaveLength(2);

    // la vue désassemblage ne contient aucun jeton de C
    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBe(2));
    const asmPane = splitView.querySelectorAll("section")[1];
    expect(asmPane.querySelectorAll('[data-token^="c."]').length).toBe(0);
    expect(asmPane.querySelectorAll("[data-row]").length).toBe(2);
    // la colonne C est bien celle du C (jetons c.*)
    expect(splitView.querySelectorAll("section")[0].querySelectorAll('[data-token^="c."]').length).toBeGreaterThan(0);
  }, 60_000);

  it("surligne la ligne C de l'instruction sélectionnée (et inversement)", async () => {
    window.localStorage.setItem(SPLIT_KEY, "1");
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    const map = buildSyncMap(sanitizePtml(C).html, sanitizePtml(ASM).html);
    const split = await waitFor(() => {
      const element = container.querySelector(".split-view") as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    });
    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBeGreaterThan(100), {
      timeout: 30_000,
    });

    // on sélectionne une instruction qui **a** une ligne C (fixtures réelles)
    const withLineAddress = [...map.linesByAddress.entries()].find(([, lines]) => lines.length > 0)![0];
    await user.click(container.querySelector(`[data-row="${withLineAddress}"]`) as HTMLElement);
    // le C reçoit la ligne de l'instruction sélectionnée : elle est surlignée
    // par un `Range` (API CSS Custom Highlight), sans marqueur dans le DOM.
    const cPaneC = split.querySelectorAll("section")[0];
    const cHost = cPaneC.querySelector(".ptml") as HTMLElement;
    const cHtmlBefore = cHost.innerHTML;
    const highlighted = async () => {
      // `CSS` est ici la feuille de style lue plus haut : on vise le global.
      const registry = (globalThis.CSS as unknown as { highlights: Map<string, { ranges: Range[] }> }).highlights;
      const range = registry.get(SYNC_HIGHLIGHT)?.ranges[0] ?? null;
      expect(range).toBeTruthy();
      return range!;
    };
    await waitFor(async () => {
      const range = await highlighted();
      const selectedAddress = container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row");
      const wanted = selectedAddress ? map.linesByAddress.get(selectedAddress)?.[0] : undefined;
      if (wanted !== undefined) {
        expect(range.toString()).toBe((cHost.textContent ?? "").split("\n")[wanted - 1] ?? "");
      }
    });
    // aucun attribut de synchronisation dans le C, et contenu inchangé
    expect(split.querySelector("[data-sync-line]")).toBeNull();
    expect(cHost.innerHTML).toBe(cHtmlBefore);

    // clic sur une expression C : les instructions en face sont marquées
    const cPane = split.querySelectorAll("section")[0];
    const target = cPane.querySelector('[data-action-context-location^="/instruction/"]') as HTMLElement;
    await user.click(target);
    await waitFor(() => expect(container.querySelector('[data-row][data-sync="true"]')).toBeTruthy(), {
      timeout: 30_000,
    });
  }, 90_000);

  it("garde les raccourcis du bloc A dans la vue désassemblage", async () => {
    window.localStorage.setItem(SPLIT_KEY, "1");
    const user = userEvent.setup();
    const { container } = renderWorkspace(makeSource(C_SMALL, ASM_SMALL));

    await waitFor(() => expect(container.querySelector('[data-row="0x404d1e"]')).toBeTruthy());
    const selected = () => container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row");
    const before = selected();

    await user.keyboard("{ArrowDown}");
    await waitFor(() => expect(selected()).not.toBe(before));

    // X ouvre toujours les xrefs
    await user.keyboard("x");
    expect(await screen.findByLabelText("Xrefs")).toBeTruthy();
  }, 60_000);
});

describe("Tab hors split", () => {
  // correspondance réelle, calculée une fois pour tous les tests
  const map = buildSyncMap(sanitizePtml(C).html, sanitizePtml(ASM).html);
  const withLine = [...map.linesByAddress.entries()].find(([, lines]) => lines.length > 0)!;
  const [withLineAddress, withLineLines] = withLine;
  const withoutLine = map.instructionOrder.find((address) => !map.linesByAddress.has(address))!;

  async function selectRow(user: ReturnType<typeof userEvent.setup>, container: HTMLElement, address: string) {
    const row = await waitFor(() => {
      const element = container.querySelector(`[data-row="${address}"]`) as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    }, { timeout: 30_000 });
    await user.click(row.querySelector('[data-token="asm.mnemonic"]') as HTMLElement ?? row);
    await waitFor(() =>
      expect(container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row")).toBe(address),
    );
  }

  it("d'une instruction qui a une ligne C : ouvre C et surligne la bonne ligne", async () => {
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await selectRow(user, container, withLineAddress);

    await user.keyboard("{Tab}");

    await waitFor(() => expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true"), {
      timeout: 30_000,
    });
    await waitFor(() => {
      const host = container.querySelector(".ptml") as HTMLElement | null;
      expect(host?.getAttribute("data-focus-line")).toBe(String(withLineLines[0]));
    }, { timeout: 30_000 });
  }, 90_000);

  it("d'une ligne C qui a des instructions : ouvre Disassembly sur la première", async () => {
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    // on clique une expression C rattachée à une instruction
    const host = await waitFor(() => {
      const element = container.querySelector(".ptml") as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    }, { timeout: 30_000 });
    const target = host.querySelector('[data-action-context-location^="/instruction/"]') as HTMLElement;
    // la ligne C contient plusieurs instructions : on prend la première, comme la vue
    const line = lineOfNode(host, target) as number;
    const address = map.addressesByLine.get(line)?.[0];
    expect(address).toBeTruthy();
    await user.click(target);

    await user.keyboard("{Tab}");
    await waitFor(
      () => expect(screen.getByRole("button", { name: "Disassembly" }).getAttribute("aria-pressed")).toBe("true"),
      { timeout: 30_000 },
    );
    await waitFor(
      () => {
        const selected = container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row");
        // une des instructions de la ligne C (la première en principe)
        expect(map.addressesByLine.get(line)).toContain(selected);
      },
      { timeout: 30_000 },
    );
  }, 90_000);

  it("d'une instruction sans ligne C : montre la ligne de la précédente et le dit", async () => {
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await selectRow(user, container, withoutLine);

    const expected = nearestCLine(map, withoutLine);
    expect(expected.exact).toBe(false);

    await user.keyboard("{Tab}");
    await waitFor(
      () => expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true"),
      { timeout: 30_000 },
    );
    // repli utile : la ligne C la plus proche en amont, avec un message explicite
    await waitFor(() => {
      const host = container.querySelector(".ptml") as HTMLElement | null;
      expect(host?.getAttribute("data-focus-line")).toBe(String(expected.line));
    }, { timeout: 30_000 });
    expect(screen.getByRole("status").textContent).toContain("closest previous");
  }, 90_000);
});
