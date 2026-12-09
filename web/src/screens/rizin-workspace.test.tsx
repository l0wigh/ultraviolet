/**
 * Régression : le C d'un projet Rizin doit s'afficher à travers `Workspace`
 * (barre d'onglets unique), et pas seulement quand `RizinWorkspace` est monté
 * seul. On s'appuie sur les fixtures réelles `rz-decompile-main.json` et
 * `rz-disasm-main.json` du contrat.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Workspace } from "./Workspace";
import type { RizinSource } from "../api/rizin";
import type { FunctionSummary, ProjectSource } from "../api/types";
import { parseDisasmRows } from "../lib/disasm";

beforeEach(() => {
  // état mémorisé par les autres fichiers de test (split, stubs PLT) et route
  window.localStorage.clear();
  window.location.hash = "#/";
});

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
});

const DECOMPILE = JSON.parse(readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-decompile-main.json"), "utf8"));
const CSS = readFileSync(resolve(__dirname, "../index.css"), "utf8");
const DISASM = JSON.parse(readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-disasm-main.json"), "utf8"));

/**
 * Troncature du désassemblage pour les tests d'enchaînement : la fixture
 * complète fait plusieurs milliers d'instructions et rend la suite lente sous
 * charge parallèle (dépassement du budget de test), sans rien ajouter à ce qui
 * est vérifié ici (la vue C et la bascule d'onglet).
 */
/** Tranche du C pour les enchaînements d'onglets : même forme que la fixture
 *  (code, lines, spans), 200 premières lignes — jsdom n'a pas à rendre les
 *  1 300 lignes pour vérifier une bascule d'onglet. */
const DECOMPILE_HEAD = {
  ...DECOMPILE,
  code: (DECOMPILE.code as string).split("\n").slice(0, 200).join("\n"),
  lines: (DECOMPILE.lines as unknown[]).slice(0, 200),
  spans: (DECOMPILE.spans as { line: number }[]).filter((span) => span.line < 200),
};

const DISASM_HEAD = { ...DISASM, instructions: (DISASM.instructions as unknown[]).slice(0, 200) };

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";

const rizin: RizinSource = {
  disasm: async () => DISASM_HEAD,
  decompile: async () => DECOMPILE_HEAD,
  comment: async (address, text) => ({ address, text }),
  rename: async (functionId, name) => ({ function: functionId, name }),
};

const functions = [{ id: FUNCTION_ID, name: "main", address: "0x404d10" } as unknown as FunctionSummary];

function renderRizin() {
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      rizin={rizin}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  return { view, user: userEvent.setup() };
}

it("affiche le C décompilé par l'onglet de Workspace", async () => {
  const { view, user } = renderRizin();

  await user.click(screen.getByRole("button", { name: "C" }));
  await waitFor(() => expect(view.container.textContent ?? "").toContain("WARNING: Variable defined"));
});

it("Tab depuis Disassembly ouvre le C sur la ligne de l'instruction", async () => {
  const { view, user } = renderRizin();

  // 1. le C est chargé une première fois (état réel : `decompiled` en mémoire)
  await user.click(screen.getByRole("button", { name: "C" }));
  // le texte est réparti dans des jetons `data-token` : on lit le conteneur
  await waitFor(() => expect(view.container.textContent ?? "").toContain("WARNING: Variable defined"));

  // 2. retour au désassemblage : la sélection est sur la première instruction
  await user.click(screen.getByRole("button", { name: "ASM" }));
  const rows = await waitFor(() => {
    const found = view.container.querySelectorAll("[data-row]");
    expect(found.length).toBeGreaterThan(0);
    return found;
  });
  expect(rows[0].getAttribute("data-selected")).toBe("true");

  // 3. Tab : la vue bascule sur le C, à la ligne de l'instruction sélectionnée
  await user.keyboard("{Tab}");
  await waitFor(() => expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true"));
  expect(view.container.querySelector(".ptml")?.textContent ?? "").toContain("WARNING: Variable defined");
});

it("le split affiche le C et le désassemblage de la même fonction", async () => {
  const { view, user } = renderRizin();

  await user.click(screen.getByRole("button", { name: "Split" }));
  await waitFor(() => expect(view.container.querySelector('[aria-label="Rizin C"]')).toBeTruthy());
  await waitFor(() =>
    expect(view.container.querySelector('[aria-label="Rizin C"]')!.textContent ?? "").toContain("WARNING: Variable defined"),
  );
  expect(view.container.querySelector('[aria-label="Rizin disassembly"]')!.textContent ?? "").toContain("endbr64");
});

it("accepte un C dont la fonction est nommée sans suffixe d'architecture", async () => {
  const shortName: RizinSource = {
    ...rizin,
    // le service peut répondre `/function/0x404d10` là où l'index donne le suffixe
    decompile: async () => ({ ...DECOMPILE, function: "/function/0x404d10" }),
  };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={shortName}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );

  await userEvent.setup().click(screen.getByRole("button", { name: "C" }));
  await waitFor(() => expect(view.container.textContent ?? "").toContain("WARNING: Variable defined"));
});

it("les lignes du C ne sont pas dissoutes par la règle PTML (vrai index.css)", async () => {
  document.getElementById("rizin-css")?.remove();
  const style = document.createElement("style");
  style.id = "rizin-css";
  style.textContent = CSS;
  document.head.appendChild(style);

  const { view, user } = renderRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const line = await waitFor(() => {
    const element = view.container.querySelector("[data-c-line]") as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // la règle `.ptml div:not([data-row]) { display: contents }` dissolvait la
  // ligne : elle garde désormais sa boîte (même leçon que `[data-row]`).
  expect(getComputedStyle(line).display).toBe("block");
  document.getElementById("rizin-css")?.remove();
});

it("n'écrit jamais un caractère deux fois, même avec des spans en double", async () => {
  const text = "iVar9 = sub_4010a0(puVar3);";
  const doubled: RizinSource = {
    ...rizin,
    decompile: async () => ({
      function: FUNCTION_ID,
      code: text,
      lines: [{ addresses: ["0x404d10"] }],
      // doublons et recouvrements, tels que le service peut les envoyer
      spans: [
        { line: 0, start: 0, end: 15, token: "c.variable" },
        { line: 0, start: 0, end: 15, token: "c.variable" },
        { line: 0, start: 8, end: 22, token: "c.function", target: "/function/0x4010a0:Code_x86_64" },
        { line: 0, start: 3, end: 9, token: "c.operator" },
      ],
    }),
  };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={doubled}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );

  await userEvent.setup().click(screen.getByRole("button", { name: "C" }));
  const line = await waitFor(() => {
    const element = view.container.querySelector("[data-c-line]") as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(line.textContent).toBe(text);
});

it("sur la fixture réelle, chaque ligne affichée est exactement la ligne du code", async () => {
  // fixture **entière** : c'est elle qui contient les 1 565 chevauchements
  const full: RizinSource = { ...rizin, decompile: async () => DECOMPILE };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={full}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  await userEvent.setup().click(screen.getByRole("button", { name: "C" }));

  const source = (DECOMPILE.code as string).split("\n");
  await waitFor(() => expect(view.container.querySelectorAll("[data-c-line]").length).toBe(source.length));

  const lines = [...view.container.querySelectorAll("[data-c-line]")] as HTMLElement[];
  const mismatches = lines
    .map((element, index) => ({ index, shown: element.textContent ?? "", expected: source[index] ?? "" }))
    .filter((entry) => entry.shown !== entry.expected);
  // une ligne vide s'affiche avec une espace insécable de remplissage
  const real = mismatches.filter((entry) => entry.expected.trim() !== "" || entry.shown.trim() !== "");
  expect(real).toEqual([]);
});

it("sur la fixture réelle, chaque instruction affiche exactement mnémonique + opérandes", async () => {
  const full: RizinSource = { ...rizin, disasm: async () => DISASM };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={full}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "ASM" }));

  const rows = await waitFor(() => {
    const found = view.container.querySelectorAll("[data-row]");
    expect(found.length).toBe((DISASM.instructions as unknown[]).length);
    return found;
  });

  const instructions = DISASM.instructions as { mnemonic: string; operands: string }[];
  const mismatches: { index: number; shown: string; expected: string }[] = [];
  rows.forEach((row, index) => {
    const body = row.querySelector("[data-asm-body]") as HTMLElement;
    const expected = instructions[index].operands
      ? `${instructions[index].mnemonic} ${instructions[index].operands}`
      : instructions[index].mnemonic;
    // la gouttière d'indentation (4 espaces, comme rev.ng) précède le mnémonique
    const shown = (body.textContent ?? "").trimStart();
    if (shown !== expected) {
      mismatches.push({ index, shown, expected });
    }
  });
  expect(mismatches).toEqual([]);
});

it("le clic sur la cible d'un appel navigue toujours", async () => {
  const onSelect = vi.fn();
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={rizin}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={onSelect}
      onHome={() => {}}
    />,
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "ASM" }));

  const target = await waitFor(() => {
    const element = view.container.querySelector('[data-row] [data-asm-body] button') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  await user.click(target);
  expect(onSelect).toHaveBeenCalled();
});

it("affiche les avertissements repliés, puis dépliés", async () => {
  const withWarnings: RizinSource = { ...rizin, decompile: async () => ({ ...DECOMPILE_HEAD, warnings: ["w un", "w deux"] }) };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={withWarnings}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "C" }));

  const toggle = await screen.findByRole("button", { name: /2 warnings/ });
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  expect(view.container.textContent ?? "").not.toContain("w un");

  await user.click(toggle);
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  await waitFor(() => expect(view.container.textContent ?? "").toContain("w un"));
  expect(view.container.textContent ?? "").toContain("w deux");
});

it("un clic sur une cible de saut `bb_0x…` sélectionne l'instruction", async () => {
  const jumpTarget: RizinSource = {
    ...rizin,
    disasm: async () => ({
      function: FUNCTION_ID,
      name: "main",
      instructions: [
        {
          address: "0x404d14",
          bytes: "ebfa",
          mnemonic: "jmp",
          operands: "bb_0x404d10",
          kind: "jump",
          label: "bb_0x404d10",
          tokens: [
            { text: "jmp", token: "asm.mnemonic" },
            { text: " ", token: "" },
            { text: "bb_0x404d10", token: "asm.label" },
          ],
        },
        { address: "0x404d10", bytes: "f3", mnemonic: "endbr64", operands: "", kind: "other" },
      ],
    }),
  };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      rizin={jumpTarget}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "ASM" }));

  const jump = await waitFor(() => {
    const element = [...view.container.querySelectorAll("[data-asm-body] button")].find(
      (candidate) => (candidate.textContent ?? "").startsWith("bb_"),
    ) as HTMLElement | undefined;
    expect(element).toBeTruthy();
    return element!;
  });
  await user.click(jump);

  await waitFor(() =>
    expect(view.container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row")).toBe("0x404d10"),
  );
});

it("espace l'adresse et l'instruction comme la vue rev.ng (8 px mesurés)", async () => {
  const { view, user } = renderRizin();
  await user.click(screen.getByRole("button", { name: "ASM" }));
  const body = await waitFor(() => {
    const element = view.container.querySelector("[data-asm-body]") as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // même gabarit que rev.ng : `ml-2` (0.5rem) et pas de marge supplémentaire
  expect(body.className).toBe("ml-2 shrink-0 whitespace-pre");
  expect((body as HTMLElement).style.marginLeft).toBe("");
});


it("rend entre l'adresse et le mnémonique exactement ce que rend rev.ng", () => {
  const html = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.disassemble.html"), "utf8");
  const rows = parseDisasmRows(html, []);
  // rev.ng retire le jeton `indentation` : il ne reste rien entre `ml-2` et le mnémonique
  const first = rows[0];
  // ce que rev.ng rend **avant** le mnémonique : uniquement des blancs
  const before = first.html.slice(0, first.html.indexOf("endbr64")).replace(/<[^>]+>/g, "");
  expect(before.trim()).toBe("");
  // et le texte de la ligne commence bien au mnémonique
  expect(first.text.startsWith("endbr64")).toBe(true);
  // design v3 § 3 : la colonne du mnémonique commence au premier caractère, sans gouttière
  expect(before.length).toBe(0);
});

function renderWithCalls(instructions: unknown[]) {
  const onSelect = vi.fn();
  const source: RizinSource = { ...rizin, disasm: async () => ({ ...DISASM_HEAD, instructions }) as never };
  const view = render(
    <Workspace
      projectId="p1"
      engine="rizin"
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      rizin={source}
      functions={[...functions, { id: CALLEE, name: "sub__slen", address: "0x401020" } as unknown as FunctionSummary]}
      selectedId={FUNCTION_ID}
      source={{} as unknown as ProjectSource}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={onSelect}
      onHome={() => {}}
    />,
  );
  return { view, onSelect, user: userEvent.setup() };
}

const CALLEE = "/function/0x401020:Code_x86_64";

it("clic sur le nom d'une fonction appelée : ouvre la fonction sans /at/<nom>", async () => {
  const { onSelect, user } = renderWithCalls([
    {
      address: "0x404d4c",
      bytes: "e8affbffff",
      mnemonic: "call",
      operands: "sub__slen",
      tokens: [
        { text: "call", token: "asm.mnemonic" },
        { text: " ", token: "" },
        { text: "sub__slen", token: "asm.label" },
      ],
      kind: "call",
      target: "0x401020",
      targetFunction: CALLEE,
    },
  ]);
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await user.click(await screen.findByRole("button", { name: "sub__slen" }));

  expect(onSelect).toHaveBeenCalledWith(CALLEE, null);
  expect(onSelect.mock.calls.some((call) => call[1] === "sub__slen")).toBe(false);
});

it("une cible qui n'est pas une adresse n'arrive jamais dans /at/", async () => {
  const { onSelect, user } = renderWithCalls([
    {
      address: "0x404d4c",
      bytes: "e8affbffff",
      mnemonic: "call",
      operands: "sub__slen",
      kind: "call",
      target: "sub__slen",
      targetFunction: CALLEE,
    },
  ]);
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await user.click(await screen.findByRole("button", { name: "sub__slen" }));

  expect(onSelect).toHaveBeenCalledWith(CALLEE, null);
});
