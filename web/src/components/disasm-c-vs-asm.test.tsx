/**
 * Régression : la vue désassemblage ne doit **jamais** afficher le PTML du C.
 *
 * Captures réelles (conteneur d'intégration, lecture seule) de la fonction
 * `0x404d10` (`main`) du `ls` du système :
 * - `emit-c` : les expressions C sont rattachées à leur instruction par des
 *   références `/instruction/…` et des jetons `c.*` ;
 * - `disassemble` : 1 535 `asm.instruction`, aucun jeton `c.*`.
 *
 * Le défaut : `Workspace` rendait `DisasmView` avec le contenu de l'onglet
 * précédent, car seule la variable `tab` était testée, pas `content.tab`.
 * `lib/disasm.ts` acceptait ensuite toute cible `/instruction/…`, donc les
 * expressions C passaient pour des instructions.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

// On observe le HTML réellement confié à l'extracteur : c'est ce qui prouve le
// chemin par lequel le C arrivait dans la vue.
const parsedHtml: string[] = [];
vi.mock("../lib/disasm", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/disasm")>();
  return {
    ...actual,
    parseDisasmRows: (html: string, ...rest: Parameters<typeof actual.parseDisasmRows> extends never ? never : any[]) => {
      parsedHtml.push(html);
      return (actual.parseDisasmRows as (...args: unknown[]) => unknown)(html, ...rest);
    },
  };
});
import { Workspace } from "../screens/Workspace";
import { inertIndex } from "../test/inert-index";
import { parseDisasmRows } from "../lib/disasm";
import type { DisasmSource } from "../api/disasm";
import type { NavSource } from "../api/nav";
import type { FunctionSummary, ProjectSource } from "../api";

const RAW_C = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.c.html"), "utf8");
const RAW_ASM = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.disassemble.html"), "utf8");

/**
 * Tranche **documentée** des deux fixtures réelles : les 20 premiers nœuds.
 * Le test d'enchaînement C ↔ Disassembly n'a besoin ni des 1 200 blocs de C ni
 * des 1 535 instructions de `main` ; les rendres en entier coûtait plus de 30 s
 * sous charge et rendait le test instable. La provenance et le contenu des
 * nœuds restent ceux de `ls` `0x404d10`.
 */
function sliceHtml(html: string, selector: string, count: number): string {
  const host = document.createElement("div");
  host.innerHTML = html;
  const nodes = [...host.querySelectorAll(selector)].slice(0, count);
  expect(nodes.length).toBe(count);
  return nodes.map((node) => (node as Element).outerHTML).join("\n");
}

const C = sliceHtml(RAW_C, '[data-scope="c.scope"]', 20);
const LINES = 20;
const ASM = sliceHtml(RAW_ASM, '[data-scope="asm.instruction"]', LINES);

const FUNCTION: FunctionSummary = {
  id: "/function/0x404d10:Code_x86_64",
  name: "main",
  address: "0x404d10",
  size: 7568,
  kind: "function",
};

const source: ProjectSource = {
  status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
  listFunctions: async () => [FUNCTION],
  getPtml: async (_id, kind) => ({ kind, html: kind === "c" ? C : ASM }),
};

const disasm: DisasmSource = {
  lines: async (functionId) => ({ epoch: 9, function: functionId, lines: [] }),
  resolve: async (q) => ({ q, kind: "none" }),
  xrefs: async (address) => ({ epoch: 9, address, refs: [] }),
  display: async () => ({ operands: {} }),
  setDisplay: async () => ({ operands: {} }),
};

const nav: NavSource = {
  xrefsFrom: async (functionId) => ({ epoch: 9, function: functionId, callees: [], data: [] }),
  callGraph: async (functionId) => ({ epoch: 9, root: { target: functionId, name: "main", kind: "function" } }),
  names: async () => ({ epoch: 9, names: [] }),
  exports: async () => ({ epoch: 9, exports: [] }),
  segments: async () => ({ epoch: 9, segments: [] }),
};

beforeEach(() => {
  parsedHtml.length = 0;
});

describe("PTML d'assembleur uniquement", () => {
  it("n'extrait aucune ligne du PTML de emit-c", () => {
    // les expressions C portent bien une cible `/instruction/…`…
    expect(C).toContain('data-action-context-location="/instruction/');
    expect(C).toContain('data-token="c.');
    expect(C).not.toContain('data-token="asm.');
    // …mais aucune ligne n'est retenue
    expect(parseDisasmRows(C, [])).toHaveLength(0);
  });

  it("extrait exactement les 20 instructions de la tranche disassemble", () => {
    const rows = parseDisasmRows(ASM, []);
    expect(rows).toHaveLength(LINES);
    expect(rows.every((row) => row.text.length > 0)).toBe(true);
    expect(rows.some((row) => row.html.includes('data-token="c.'))).toBe(false);
  });
});

describe("aller-retour C → Disassembly → C → Disassembly", () => {
  it("n'affiche que des instructions asm, autant que d'asm.instruction", async () => {
    const user = userEvent.setup();
    const { container } = render(
      <Workspace
        index={inertIndex}
        functions={[FUNCTION]}
        projectId="p1"
        source={source}
        disasm={disasm}
        nav={nav}
        status={source.status}
        loading={false}
        error={null}
        selectedId={FUNCTION.id}
        onSelect={vi.fn()}
        onHome={vi.fn()}
      />,
    );

    // premier passage : le C doit être affiché (et contenir des jetons c.*)
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    expect(container.querySelectorAll('[data-token^="c."]').length).toBeGreaterThan(0);

    for (let tour = 0; tour < 2; tour += 1) {
      await user.click(screen.getByRole("button", { name: "ASM" }));
      await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBe(LINES));
      expect(container.querySelectorAll('[data-token^="c."]').length).toBe(0);
      await user.click(screen.getByRole("button", { name: "More disassembly options" }));
      expect(container.textContent).toContain(`${LINES} instructions`);

      await user.click(screen.getByRole("button", { name: "C" }));
    }
  }, 30_000);
});

describe("fenêtre de rendu pendant le chargement", () => {
  it("n'affiche jamais le C de l'onglet précédent en attendant l'artefact d'assembleur", async () => {
    // l'artefact d'assembleur reste en attente : la vue ne doit rien montrer
    // plutôt que le C déjà chargé (c'était le chemin exact du défaut)
    const pending: { release: (() => void) | null } = { release: null };
    const slowSource: ProjectSource = {
      status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
      listFunctions: async () => [FUNCTION],
      getPtml: async (_id, kind) => {
        if (kind === "c") return { kind, html: C };
        await new Promise<void>((resolvePromise) => {
          pending.release = resolvePromise;
        });
        return { kind, html: ASM };
      },
    };

    const user = userEvent.setup();
    const { container } = render(
      <Workspace
        index={inertIndex}
        functions={[FUNCTION]}
        projectId="p1"
        source={slowSource}
        disasm={disasm}
        nav={nav}
        status={slowSource.status}
        loading={false}
        error={null}
        selectedId={FUNCTION.id}
        onSelect={vi.fn()}
        onHome={vi.fn()}
      />,
    );

    await waitFor(() => expect(container.querySelectorAll('[data-token^="c."]').length).toBeGreaterThan(0));
    await user.click(screen.getByRole("button", { name: "ASM" }));

    // pendant l'attente : ni lignes, ni jetons de C
    await waitFor(() => expect(container.textContent).toContain("Loading"));
    expect(container.querySelectorAll('[data-token^="c."]').length).toBe(0);
    expect(container.querySelectorAll("[data-row]").length).toBe(0);
    // l'extracteur n'a jamais reçu le HTML du C (c'était le défaut)
    expect(parsedHtml.some((html) => html.includes('data-token="c.'))).toBe(false);

    pending.release?.();
    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBe(LINES));
  }, 30_000);
});
