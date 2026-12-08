import { describe, expect, it, vi } from "vitest";
import { CELL_H, CELL_W, WAREZ_LOGO, WAREZ_LOGO_COMPACT, WarezLogo, warezCells, warezViewBox } from "./WarezLogo";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { FunctionList } from "./FunctionList";
import { PtmlView } from "./PtmlView";
import { inertIndex } from "../test/inert-index";
import { Workspace } from "../screens/Workspace";
import { Home } from "../screens/Home";
import type { ProjectSource } from "../api";

/** Source inerte : ces tests ne regardent que la coquille de l'espace de travail. */
const inertSource: ProjectSource = {
  status: { kind: "daemon", label: "Local engine", detail: "", ok: true },
  listFunctions: async () => [],
  getPtml: async (_id, kind) => ({ kind, html: "" }),
};
import type { FunctionSummary } from "../api";

const many: FunctionSummary[] = Array.from({ length: 5000 }, (_, index) => ({
  id: `sub_${index.toString(16)}`,
  name: `sub_${index.toString(16)}`,
  address: `0x${(0x8000000 + index * 16).toString(16)}`,
  size: 16,
  kind: "function",
}));

describe("FunctionList", () => {
  it("mounts only a window of rows for 5,000 entries", () => {
    const { container } = render(<FunctionList items={many} selectedId={null} onSelect={() => {}} />);
    const rows = container.querySelectorAll('[role="option"]');
    expect(many.length).toBe(5000);
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.length).toBeLessThan(80);
  });

  it("flags the selected row", () => {
    const { container } = render(<FunctionList items={many} selectedId="sub_2" onSelect={() => {}} />);
    const row = container.querySelector('[title="sub_2 — 0x8000020"]');
    expect(row?.getAttribute("aria-selected")).toBe("true");
    expect(container.querySelectorAll('[aria-selected="true"]').length).toBe(1);
  });
});

describe("PtmlView", () => {
  const html = [
    '<div><span data-token="c.type">uint64_t</span> <span data-token="c.function" data-action-context-location="/function/0x1111:Code_x86_64" data-allowed-actions="rename,comment">main</span>()</div>',
    "<script>window.__pwned = true</script>",
  ].join("\n");

  it("renders coloured PTML and navigates on click", async () => {
    const onNavigate = vi.fn();
    const { container } = render(<PtmlView html={html} onNavigate={onNavigate} />);
    expect(container.querySelector('[data-token="c.type"]')?.textContent).toBe("uint64_t");
    expect((window as unknown as { __pwned?: boolean }).__pwned).toBeUndefined();
    await userEvent.click(screen.getByText("main"));
    expect(onNavigate).toHaveBeenCalledWith("/function/0x1111:Code_x86_64");
  });
});


describe("workspace status bar", () => {
  // `binary` porte volontairement un autre nom : la barre ne doit pas le lire
  const status = { kind: "daemon" as const, label: "Local engine", detail: "/api/uv/engine", ok: true, binary: "stale", epoch: 9 };

  it("has no status footer in normal use: nothing duplicates the header, no epoch", () => {
    const { container } = render(
      <Workspace
        projectId="p1"
        index={inertIndex}
        projectName="ls"
        functions={many}
        source={inertSource}
        status={status}
        loading={false}
        error={null}
        selectedId={null}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );
    // le moteur, le nom du projet et le nombre de fonctions sont déjà dans l'en-tête
    expect(container.querySelector("footer")).toBeNull();
    const text = container.textContent ?? "";
    expect(text).not.toMatch(/epoch \d/);
    expect(text).not.toContain("daemon");
  });

  it("engine badge: absent when the engine runs, present when it is starting, stopped or in demo", () => {
    const base = {
      projectId: "p1",
      index: inertIndex,
      projectName: "ls",
      functions: many,
      source: inertSource,
      selectedId: null,
      onSelect: () => {},
      onHome: () => {},
    };
    const badge = (container: HTMLElement) => container.querySelector("header [role='status']");
    const normal = render(<Workspace {...base} status={status} loading={false} error={null} />);
    expect(badge(normal.container)).toBeNull();
    normal.unmount();

    const starting = render(<Workspace {...base} status={status} loading error={null} />);
    expect(badge(starting.container)?.textContent).toBe("Starting engine…");
    starting.unmount();

    const failed = render(<Workspace {...base} status={status} loading={false} error="Engine unavailable" />);
    expect(badge(failed.container)?.textContent).toBe("Engine stopped");
    failed.unmount();

    const demo = render(
      <Workspace {...base} status={{ ...status, kind: "samples" }} loading={false} error={null} />,
    );
    expect(badge(demo.container)?.textContent).toBe("Demo samples");
  });
});


describe("Ultraviolet identity", () => {
  it("home carries the product name and a single engine credit", () => {
    const { container } = render(<Home demo onOpen={() => {}} />);

    // l'accroche marketing a laissé la place au logo ASCII du README, en SVG
    expect(container.textContent).not.toContain("Decompile a binary without leaving the browser.");
    // l'accueil v3 affiche la version compacte du lettrage (maquette)
    const homeLogo = screen.getByRole("img", { name: "Ultraviolet" });
    expect(homeLogo.textContent).toContain("uv!");
    expect(homeLogo.querySelectorAll("rect").length).toBe(
      warezCells(WAREZ_LOGO_COMPACT).filter((cell) => cell.kind !== "text").length,
    );
    // le lettrage complet du README reste disponible et fidèle
    const full = render(<WarezLogo />);
    const logo = full.container.querySelector("svg")!;
    expect(logo.tagName.toLowerCase()).toBe("svg");
    // le texte du README est rendu cellule par cellule : les blocs en `<rect>`,
    // le reste en `<text>` (sinon la police de secours casse la grille)
    // les espaces sont des cellules vides : le lettrage se lit sans eux
    expect(logo.textContent).toContain("ULTRAViOLETpresents");
    expect(logo.textContent).toContain("uv!");

    const { width, height } = warezViewBox(WAREZ_LOGO);
    const expected = warezCells(WAREZ_LOGO).filter((cell) => cell.kind !== "text");
    const rects = [...logo.querySelectorAll("rect")];
    expect(rects.length).toBe(expected.length);

    // aucune cellule ne dépasse la viewBox
    for (const rect of rects) {
      const x = Number(rect.getAttribute("x"));
      const y = Number(rect.getAttribute("y"));
      const w = Number(rect.getAttribute("width"));
      const h = Number(rect.getAttribute("height"));
      expect(x).toBeGreaterThanOrEqual(0);
      expect(y).toBeGreaterThanOrEqual(0);
      expect(x + w).toBeLessThanOrEqual(width);
      expect(y + h).toBeLessThanOrEqual(height);
      expect(w).toBeLessThanOrEqual(CELL_W);
      expect(h).toBeLessThanOrEqual(CELL_H);
    }

    // le dégradé couvre tout le logo, pas chaque cellule (sinon : rayures)
    const gradient = logo.querySelector("linearGradient");
    expect(gradient?.getAttribute("gradientUnits")).toBe("userSpaceOnUse");
    expect(Number(gradient?.getAttribute("y2"))).toBe(height);

    // chaque caractère du bloc a bien sa cellule (aucun trou dans la frise)
    const lastRow = WAREZ_LOGO.split("\n").length - 1;
    const frieze = warezCells(WAREZ_LOGO).filter((cell) => cell.row === lastRow);
    expect(frieze.length).toBe([...WAREZ_LOGO.split("\n")[lastRow]].filter((glyph) => glyph !== " ").length);
    expect(frieze.every((cell) => cell.kind === "half")).toBe(true);

    expect(screen.getByRole("heading", { level: 1 })).toBeTruthy();
    expect(container.textContent).toContain("Ultraviolet");

    // mention de licence : obligatoire et unique
    const credit = container.querySelector('a[href="https://github.com/revng/revng"]');
    expect(credit?.textContent).toBe("rev.ng");
    expect(container.textContent).toContain("Credits:");
    expect(container.textContent).toContain("GPLv2");
    // le hash d'image n'est plus affiché : seulement en info-bulle
    expect(container.textContent).not.toContain("sha256");
    expect(container.querySelector('[title*="sha256:aaafb2bc57cdc4d6f499b99453a48dfd622ef5611f5eb57927e43b80d03063ac"]')).toBeTruthy();
    // le crédit de licence reste obligatoire ; d'autres mentions du moteur sont
    // permises depuis que la page nomme les trois moteurs (bloc `engines`).
    const mentions = (container.textContent ?? "").match(/rev\.ng/g) ?? [];
    expect(mentions.length, "engine credited at least once").toBeGreaterThanOrEqual(1);
  });

  it("workspace shows »ultraviolet« and no former name", () => {
    const { container } = render(
      <Workspace
        projectId="p1"
        index={inertIndex}
        functions={many.slice(0, 3)}
        source={inertSource}
        status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 9 }}
        loading={false}
        error={null}
        selectedId={null}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );
    const header = container.querySelector("header");
    expect(header?.querySelector('button[aria-label="Projects"]')?.textContent).toBe("U");
    // Le nom d'ancien produit est écrit avec une classe de caractères : le
    // garde-fou reste aussi large (insensible à la casse), sans réintroduire le
    // littéral dans le dépôt après renommage.
    // Décision de Thomas (avenant Rizin) : « rev.ng » est désormais le nom
    // affiché du moteur par défaut, sur le badge du projet. Le garde-fou ne
    // vise donc plus que l'ancien nom de l'interface (`revng-ui`).
    expect(container.textContent ?? "").not.toMatch(/revng[-_]ui/i);
    expect(header?.textContent ?? "").toMatch(/rev\.ng/);
  });
});
