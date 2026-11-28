/**
 * Menu de format des nombres dans les trois vues qui rendent des littéraux :
 * désassemblage rev.ng, C Rizin et désassemblage Rizin.
 *
 * Chaque test fait un vrai clic droit sur le littéral, choisit un format dans le
 * menu, puis vérifie le **texte rendu** — c'est ce que les mesures dans Chromium
 * avaient cassé : menu qui s'ouvre mais texte inchangé (Rizin C, rev.ng
 * désassemblage), ou pas de menu du tout (désassemblage Rizin).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { DisasmView } from "./DisasmView";
import { Workspace } from "../screens/Workspace";
import type { DisasmSource } from "../api/disasm";
import type { RizinSource } from "../api/rizin";
import type { FunctionSummary, ProjectSource } from "../api/types";
import type { DisplayStore } from "./useNumberFormats";

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";
const FUNCTION = { id: FUNCTION_ID, name: "main", address: "0x404d10" } as unknown as FunctionSummary;

type Format = "hex" | "dec" | "char";

/**
 * Magasin `/display` en mémoire. `dropOnWrite` simule un service qui normalise
 * la clé et ne la renvoie pas : le choix ne doit pas disparaître pour autant.
 */
function makeStore(options: { dropOnWrite?: boolean } = {}) {
  const operands: Record<string, Format> = {};
  const calls: Array<[string, Format | null]> = [];
  const store = {
    calls,
    operands,
    display: async () => ({ operands: { ...operands } }),
    setDisplay: async (key: string, format: Format | null) => {
      calls.push([key, format]);
      if (format === null) delete operands[key];
      else operands[key] = format;
      return { operands: options.dropOnWrite ? {} : { ...operands } };
    },
  } as unknown as DisplayStore & { calls: typeof calls; operands: typeof operands };
  return store;
}

/* --- 1. désassemblage rev.ng ------------------------------------------------ */

const ASM_HTML = [
  '<div data-scope="asm.instruction" data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d1e:Code_x86_64">',
  '<span data-token="asm.mnemonic">sub</span> <span data-token="asm.register">rsp</span>',
  '<span data-token="asm.immediate-value">0x78</span>',
  "</div>",
].join("");

function disasmSource(): DisasmSource {
  return {
    lines: async () => ({
      epoch: 9,
      function: FUNCTION_ID,
      lines: [{ address: "0x404d1e", section: ".text", bytes: "4883ec78" }],
    }),
    resolve: async (q: string) => ({ q, kind: "none" }),
    xrefs: async (address: string) => ({ epoch: 9, address, refs: [] }),
    display: (async () => ({ operands: {} })) as DisasmSource["display"],
    setDisplay: (async () => ({ operands: {} })) as DisasmSource["setDisplay"],
  } as unknown as DisasmSource;
}

function renderDisasm(store: DisplayStore) {
  return render(
    <DisasmView
      projectId="p1"
      html={ASM_HTML}
      functionId={FUNCTION_ID}
      functionName="main"
      disasm={{ ...disasmSource(), display: store.display, setDisplay: store.setDisplay } as DisasmSource}
      functions={[FUNCTION]}
      onNavigate={() => {}}
    />,
  );
}

const immediate = (container: HTMLElement) =>
  container.querySelector<HTMLElement>('[data-token="asm.immediate-value"]');

describe("désassemblage rev.ng", () => {
  it("applique le format choisi au clic droit sur un immédiat", async () => {
    const store = makeStore();
    const { container } = renderDisasm(store);
    const token = await waitFor(() => {
      const element = immediate(container);
      expect(element).toBeTruthy();
      return element!;
    });
    expect(token.textContent).toBe("0x78");

    fireEvent.contextMenu(token, { clientX: 30, clientY: 40 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());
    // le navigateur émet `mousedown` avant `click` : c'est cette séquence qui
    // doit aboutir, sinon le menu se ferme sans appliquer le choix.
    const item = screen.getByText("Decimal");
    fireEvent.mouseDown(item);
    fireEvent.click(item);

    await waitFor(() => expect(immediate(container)?.textContent).toBe("120"));
    expect(store.calls.at(-1)?.[1]).toBe("dec");
  });

  it("garde le choix même si le service ne renvoie pas la clé", async () => {
    const store = makeStore({ dropOnWrite: true });
    const { container } = renderDisasm(store);
    const token = await waitFor(() => {
      const element = immediate(container);
      expect(element).toBeTruthy();
      return element!;
    });

    fireEvent.contextMenu(token, { clientX: 30, clientY: 40 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());
    const item = screen.getByText("Decimal");
    fireEvent.mouseDown(item);
    fireEvent.click(item);

    // le service a répondu sans notre clé : le littéral doit rester converti,
    // y compris après l'arrivée de sa réponse (c'est là que le texte revenait
    // à `0x78` dans Chromium).
    await waitFor(() => expect(immediate(container)?.textContent).toBe("120"));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(immediate(container)?.textContent).toBe("120");
  });
});

/* --- 2 et 3. Rizin : C et désassemblage ------------------------------------- */

const DECOMPILE = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-decompile-main.json"), "utf8"),
);
const DISASM = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-disasm-main.json"), "utf8"),
);

/** Tranche documentée : le début du C suffit et garde le test rapide. */
const DECOMPILE_HEAD = {
  ...DECOMPILE,
  lines: (DECOMPILE.lines as unknown[]).slice(0, 260),
  spans: (DECOMPILE.spans as { line: number }[]).filter((span) => span.line < 260),
};
const DISASM_HEAD = { ...DISASM, instructions: (DISASM.instructions as unknown[]).slice(0, 60) };

function rizinSource(): RizinSource {
  return {
    disasm: async () => DISASM_HEAD,
    decompile: async () => DECOMPILE_HEAD,
    comment: async (address: string, text: string) => ({ address, text }),
    rename: async (functionId: string, name: string) => ({ function: functionId, name }),
  } as unknown as RizinSource;
}

function renderRizin(store: DisplayStore) {
  return render(
    <Workspace
      projectId="p1"
      engine="rizin"
      index={
        {
          functions: () => ({ status: "ready", value: [] }),
          strings: () => ({ status: "ready", value: [] }),
        } as never
      }
      rizin={rizinSource()}
      functions={[FUNCTION]}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local", detail: "", ok: true }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
      displayStore={store}
    />,
  );
}

beforeEach(() => {
  window.localStorage.clear();
});

describe("C Rizin", () => {
  it("applique Hexadecimal au clic droit sur un littéral décimal", async () => {
    const store = makeStore();
    const { container } = renderRizin(store);
    const token = await waitFor(() => {
      const found = [...container.querySelectorAll<HTMLElement>('[data-token="c.constant"]')].find((candidate) =>
        /^\d+[uUlL]*$/.test((candidate.textContent ?? "").trim()),
      );
      expect(found).toBeTruthy();
      return found!;
    });
    const before = (token.textContent ?? "").trim();

    fireEvent.contextMenu(token, { clientX: 20, clientY: 30 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());
    const item = screen.getByText("Hexadecimal");
    fireEvent.mouseDown(item);
    fireEvent.click(item);

    await waitFor(() => {
      const texts = [...container.querySelectorAll<HTMLElement>('[data-token="c.constant"]')].map((candidate) =>
        (candidate.textContent ?? "").trim(),
      );
      expect(texts.some((text) => /^0x[0-9a-f]+[uUlL]*$/.test(text) && text !== before)).toBe(true);
    });
  });
});

describe("désassemblage Rizin", () => {
  it("ouvre le menu au clic droit et applique Decimal", async () => {
    const store = makeStore();
    const { container } = renderRizin(store);
    const toggle = await waitFor(() => {
      const button = screen.getAllByRole("button").find((candidate) => candidate.textContent?.trim() === "Disassembly");
      expect(button).toBeTruthy();
      return button!;
    });
    fireEvent.click(toggle);

    const token = await waitFor(() => {
      const candidates = [...container.querySelectorAll<HTMLElement>('[data-token="asm.immediate-value"]')];
      expect(candidates.length).toBeGreaterThan(0);
      return candidates[0]!;
    });
    const before = token.textContent ?? "";

    fireEvent.contextMenu(token, { clientX: 20, clientY: 30 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());
    const item = screen.getByText("Decimal");
    fireEvent.mouseDown(item);
    fireEvent.click(item);

    await waitFor(() => {
      const texts = [...container.querySelectorAll<HTMLElement>('[data-token="asm.immediate-value"]')].map(
        (candidate) => candidate.textContent ?? "",
      );
      expect(texts.some((text) => text !== before && /^-?\d+$/.test(text))).toBe(true);
    });
  });
});
