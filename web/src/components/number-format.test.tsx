/**
 * Menu de format d'un nombre : clic droit sur un littéral du C (fixture réelle
 * `ls` `0x404d10`), conversion, infobulle des suffixes et persistance via
 * `/api/uv/display`.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { NumberFormatMenu } from "./NumberFormatMenu";
import { PtmlView } from "./PtmlView";
import { sanitizePtml } from "../lib/sanitize";
import { parseLiteral } from "../lib/number";
import { parseDisasmRows } from "../lib/disasm";

const C_FIXTURE = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.c.html"), "utf8");

/** Faux magasin `/api/uv/display` : garde la carte en mémoire et les appels. */
function makeStore(initial: Record<string, string> = {}) {
  const operands: Record<string, string> = { ...initial };
  const calls: Array<[string, string | null]> = [];
  return {
    operands,
    calls,
    display: async () => ({ operands }),
    setDisplay: async (key: string, format: "hex" | "dec" | "char" | null) => {
      calls.push([key, format]);
      if (format === null) {
        for (const existing of Object.keys(operands)) {
          if (existing === key || existing.startsWith(`${key}~`)) delete operands[existing];
        }
      } else {
        operands[key] = format;
      }
      return { operands };
    },
  };
}

describe("menu de format", () => {
  const literal = parseLiteral("33UL")!;

  it("propose les formats disponibles, l'info et Default", () => {
    render(
      <NumberFormatMenu literal={literal} current={null} x={10} y={20} onPick={() => {}} onClose={() => {}} />,
    );
    expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy();
    for (const label of ["Hexadecimal", "Decimal", "Binary", "Character", "Default"]) {
      expect(screen.getByText(label)).toBeTruthy();
    }
    // la ligne d'information donne les autres bases
    expect(screen.getByText("0x21 · 33 · 0b100001 · '!'")).toBeTruthy();
  });

  it("n'offre ni Character ni Signed decimal quand ils n'ont pas de sens", () => {
    render(
      <NumberFormatMenu
        literal={parseLiteral("7")!}
        current={null}
        x={0}
        y={0}
        onPick={() => {}}
        onClose={() => {}}
      />,
    );
    expect(screen.queryByText("Character")).toBeNull();
    expect(screen.queryByText("Signed decimal")).toBeNull();
  });

  it("rend le format choisi et se ferme", () => {
    const picked: Array<string | null> = [];
    let closed = 0;
    render(
      <NumberFormatMenu
        literal={literal}
        current={null}
        x={0}
        y={0}
        onPick={(format) => picked.push(format)}
        onClose={() => (closed += 1)}
      />,
    );
    fireEvent.click(screen.getByText("Binary"));
    expect(picked).toEqual(["binary"]);
    expect(closed).toBe(1);
  });

  it("navigue au clavier", () => {
    const picked: Array<string | null> = [];
    render(
      <NumberFormatMenu
        literal={literal}
        current={null}
        x={0}
        y={0}
        onPick={(format) => picked.push(format)}
        onClose={() => {}}
      />,
    );
    fireEvent.keyDown(document, { key: "ArrowDown" });
    fireEvent.keyDown(document, { key: "Enter" });
    expect(picked).toEqual(["dec"]);
  });

  it("ferme par Échap", () => {
    let closed = 0;
    render(
      <NumberFormatMenu literal={literal} current={null} x={0} y={0} onPick={() => {}} onClose={() => (closed += 1)} />,
    );
    fireEvent.keyDown(document, { key: "Escape" });
    expect(closed).toBe(1);
  });
});

describe("C l'ancien moteur : clic droit sur un littéral (fixture réelle)", () => {
  const html = sanitizePtml(C_FIXTURE).html;
  const FUNCTION = "-0x404d10:Code_x86_64";

  function firstLiteral(container: HTMLElement): HTMLElement {
    const tokens = [...container.querySelectorAll<HTMLElement>('[data-token="c.constant"]')];
    const token = tokens.find((candidate) => parseLiteral(candidate.textContent ?? ""));
    if (!token) throw new Error("aucun littéral numérique dans la fixture");
    return token;
  }

  it("ouvre le menu, applique le format et persiste la clé", async () => {
    const store = makeStore();
    const { container } = render(<PtmlView html={html} onNavigate={() => {}} functionId={FUNCTION} numberStore={store} />);
    const token = firstLiteral(container);
    const original = token.textContent ?? "";
    const literal = parseLiteral(original)!;

    fireEvent.contextMenu(token, { clientX: 40, clientY: 60 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());

    fireEvent.click(screen.getByText("Hexadecimal"));
    await waitFor(() => expect(token.textContent).toBe(`0x${literal.value.toString(16)}${literal.suffix}`));

    const key = store.calls.at(-1)![0];
    expect(key.startsWith(`c:${FUNCTION}:`)).toBe(true);
    expect(store.calls.at(-1)).toEqual([key, "hex"]);
  }, 60_000);

  it("relit un format stocké au chargement (persistance)", async () => {
    // Le magasin joue le rôle du service : ce que le menu enregistre est ce qui
    // sera relu à la réouverture.
    const store = makeStore();
    const first = render(<PtmlView html={html} onNavigate={() => {}} functionId={FUNCTION} numberStore={store} />);
    const token = firstLiteral(first.container);
    fireEvent.contextMenu(token, { clientX: 0, clientY: 0 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());
    fireEvent.click(screen.getByText("Binary"));
    await waitFor(() => expect(token.textContent?.startsWith("0b")).toBe(true));
    const storedKey = store.calls.at(-1)![0];
    first.unmount();

    const reopened = makeStore({ [storedKey]: "dec" });
    const { container } = render(
      <PtmlView html={html} onNavigate={() => {}} functionId={FUNCTION} numberStore={reopened} />,
    );
    // la préférence enregistrée est réappliquée à la réouverture (l'état du
    // service arrive de façon asynchrone, comme au chargement réel)
    await waitFor(() => {
      const rendered = [...container.querySelectorAll<HTMLElement>('[data-token="c.constant"]')].some(
        (candidate) => (candidate.textContent ?? "").startsWith("0b"),
      );
      expect(rendered).toBe(true);
    }, { timeout: 10_000 });
  }, 60_000);

  it("sans choix, le rendu du moteur ne bouge pas", () => {
    const store = makeStore();
    const withStore = render(<PtmlView html={html} onNavigate={() => {}} functionId={FUNCTION} numberStore={store} />);
    const withHtml = (withStore.container.querySelector(".ptml") as HTMLElement).innerHTML.length;
    withStore.unmount();
    const without = render(<PtmlView html={html} onNavigate={() => {}} functionId={FUNCTION} />);
    const withoutHtml = (without.container.querySelector(".ptml") as HTMLElement).innerHTML.length;
    // même contenu, même taille : aucun format n'est appliqué, aucune décoration ajoutée
    expect(withHtml).toBe(withoutHtml);
    expect(store.calls).toEqual([]);
  }, 60_000);
});

describe("infobulle des suffixes", () => {
  it("explique « 33UL = 33, unsigned long (64-bit) »", () => {
    const html =
      '<div><span data-token="c.constant">33UL</span> <span data-token="c.constant">0x21</span></div>';
    const { container } = render(<PtmlView html={html} onNavigate={() => {}} functionId="f" />);
    const [suffixed, plain] = [...container.querySelectorAll<HTMLElement>('[data-token="c.constant"]')];
    // rien avant le survol…
    expect(suffixed!.getAttribute("title")).toBeNull();
    fireEvent.mouseOver(suffixed!);
    fireEvent.mouseOver(plain!);
    // … puis l'explication du suffixe sur le littéral concerné seulement
    expect(suffixed!.getAttribute("title")).toBe("33UL = 33, unsigned long (64-bit)");
    expect(plain!.getAttribute("title")).toBeNull();
  });
});

describe("désassemblage : immédiats", () => {
  // Structure exacte produite par l'ancien moteur pour une instruction (PTML nettoyé) :
  // l'immédiat porte `data-token="asm.immediate-value"`, comme dans l'artefact
  // `disassemble` réel de `ls`.
  const ASM = [
    '<div data-scope="asm.instruction" data-action-context-location="/instruction/-0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d1e:Code_x86_64">',
    '<span data-token="asm.mnemonic">cmp</span> <span data-token="asm.register">rdi</span>',
    '<span data-token="asm.immediate-value">0x21</span>',
    "</div>",
  ].join("");

  it("applique le format stocké à un immédiat et garde le texte d'origine", () => {
    const base = parseDisasmRows(ASM, [], {}, null, "-0x404d10:Code_x86_64");
    expect(base).toHaveLength(1);
    const operand = base[0]!.operands[0]!;
    expect(operand.text).toBe("0x21");
    const formatted = parseDisasmRows(ASM, [], { [`${operand.key}~binary`]: "dec" }, null, "-0x404d10:Code_x86_64");
    expect(formatted[0]!.html).toContain("0b100001");
    // le texte d'origine reste disponible pour le menu et le retour au défaut
    expect(formatted[0]!.html).toContain('data-operand-text="0x21"');
  });
});
