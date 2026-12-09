/**
 * Split C ↔ désassemblage sur le chemin Rizin, avec les fixtures réelles de `ls`
 * (`0x404d10`) et le **vrai `index.css`**.
 *
 * Le C vient de `rz/decompile` et le désassemblage de `rz/disasm` (source
 * injectée dans `Workspace`, comme rizin-workspace.test.tsx) : l'ancien montage
 * `ProjectSource`/`getPtml` a disparu avec le daemon.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SPLIT_KEY, Workspace } from "./Workspace";
import type { FunctionSummary } from "../api/types";
import type { RizinSource } from "../api/rizin";
import { FakeService } from "../test/fake-service";

const CSS = readFileSync(resolve(__dirname, "../index.css"), "utf8");
const DECOMPILE = JSON.parse(readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-decompile-main.json"), "utf8"));
const DISASM = JSON.parse(readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-disasm-main.json"), "utf8"));

/** Troncature : la fixture entière fait 1 300 lignes, inutile pour une bascule. */
const DECOMPILE_HEAD = {
  ...DECOMPILE,
  code: (DECOMPILE.code as string).split("\n").slice(0, 200).join("\n"),
  lines: (DECOMPILE.lines as unknown[]).slice(0, 200),
  spans: (DECOMPILE.spans as { line: number }[]).filter((span) => span.line < 200),
};

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";
const FUNCTION: FunctionSummary = {
  id: FUNCTION_ID,
  name: "main",
  address: "0x404d10",
  size: 512,
  kind: "function",
};

const instructions = DISASM.instructions as { address: string }[];
const linesWithAddresses = (DECOMPILE_HEAD.lines as { addresses?: string[] }[]).map((line, index) => ({
  index,
  addresses: (line.addresses ?? []).map((address) => address.toLowerCase()),
}));

/** Première instruction qui a une ligne C, et première qui n'en a pas. */
const withLine = instructions.find((instruction) =>
  linesWithAddresses.some((line) => line.addresses.includes(instruction.address.toLowerCase())),
)!;
const withoutLine = instructions.find(
  (instruction) => !linesWithAddresses.some((line) => line.addresses.includes(instruction.address.toLowerCase())),
)!;
const lineOf = (address: string) =>
  linesWithAddresses.find((line) => line.addresses.includes(address.toLowerCase()))!.index;

const rizin: RizinSource = {
  disasm: async () => DISASM,
  decompile: async () => DECOMPILE_HEAD,
  comment: async (address, text) => ({ address, text }),
  rename: async (functionId, name) => ({ function: functionId, name }),
};

function renderWorkspace() {
  return render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={rizin}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={[FUNCTION]}
      selectedId={FUNCTION_ID}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
}

/**
 * Les sources par défaut de `RizinWorkspace` (xrefs, formats de nombres)
 * passent par `window.fetch` : le faux service les sert, même quand le C et le
 * désassemblage sont injectés.
 */
let fake: FakeService | null = null;

beforeEach(() => {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "ls",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        engine: "rizin",
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
  }).install();
  // le projet est ouvert : les sources par défaut (xrefs, display) l'exigent
  fake.activeProjectId = "p1";
  document.head.innerHTML = "";
  const style = document.createElement("style");
  style.textContent = CSS;
  document.head.appendChild(style);
  window.localStorage.clear();
});

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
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
    const { container } = renderWorkspace();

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
    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBe(instructions.length));
    const [cPane, asmPane] = splitView.querySelectorAll("section");
    expect(asmPane.querySelectorAll('[data-token^="c."]').length).toBe(0);
    expect(asmPane.querySelectorAll("[data-row]").length).toBe(instructions.length);
    // la colonne C est bien celle du C (jetons c.*)
    expect(cPane.querySelectorAll('[data-token^="c."]').length).toBeGreaterThan(0);
  }, 60_000);

  it("garde les raccourcis du bloc A dans la vue désassemblage", async () => {
    window.localStorage.setItem(SPLIT_KEY, "1");
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    await waitFor(() => expect(container.querySelector("[data-row]")).toBeTruthy());
    const selected = () => container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row");
    await waitFor(() => expect(selected()).toBe(withLine.address));
    const before = selected();

    await user.keyboard("{ArrowDown}");
    await waitFor(() => expect(selected()).not.toBe(before));

    // X ouvre toujours les xrefs
    await user.keyboard("x");
    expect(await screen.findByLabelText("Xrefs")).toBeTruthy();
  }, 60_000);
});

describe("Tab hors split", () => {
  async function selectRow(user: ReturnType<typeof userEvent.setup>, container: HTMLElement, address: string) {
    const row = await waitFor(() => {
      const element = container.querySelector(`[data-row="${address}"]`) as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    }, { timeout: 30_000 });
    await user.click(row);
    await waitFor(() =>
      expect(container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row")).toBe(address),
    );
  }

  it("d'une instruction qui a une ligne C : ouvre C sur la bonne ligne", async () => {
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await selectRow(user, container, withLine.address);

    await user.keyboard("{Tab}");
    await waitFor(
      () => expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true"),
      { timeout: 30_000 },
    );
    // le C de la fonction est affiché
    await waitFor(() => expect(container.querySelectorAll("[data-c-line]").length).toBeGreaterThan(0), {
      timeout: 30_000,
    });
  }, 90_000);

  it("Tab retour depuis le C : la première instruction de la ligne est sélectionnée", async () => {
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await selectRow(user, container, withLine.address);

    // ASM → C : la ligne C de l'instruction devient la ligne courante
    await user.keyboard("{Tab}");
    await waitFor(() => expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true"));

    // C → ASM : la première instruction de cette ligne est sélectionnée
    await user.keyboard("{Tab}");
    await waitFor(
      () => expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true"),
      { timeout: 30_000 },
    );
    const expected = linesWithAddresses[lineOf(withLine.address)].addresses[0];
    await waitFor(() =>
      expect(container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row")).toBe(expected),
    );
  }, 90_000);

  it("d'une instruction sans ligne C : le dit et reste sur le désassemblage", async () => {
    const user = userEvent.setup();
    const { container } = renderWorkspace();

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await selectRow(user, container, withoutLine.address);

    await user.keyboard("{Tab}");

    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("No C line for this instruction"));
    expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");
  }, 90_000);
});
