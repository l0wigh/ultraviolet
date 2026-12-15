/**
 * Mise en page modulable (L1/L2/L3) : préférences, poignées, seuils et
 * **hauteur de ligne dérivée de la taille du code**.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import codeWorkspaceSrc from "../components/CodeWorkspace.tsx?raw";
import { FakeService } from "../test/fake-service";
import { ResizeHandle } from "../components/ResizeHandle";
import {
  CODE_SIZE_KEY,
  DEBUG_DRAWER_KEY,
  CODE_FONT_KEY,
  SIDEBAR_KEY,
  SIDEBAR_WIDTH,
  SPLIT_KEY,
  UI_SIZE_KEY,
  codeRowHeight,
  readLayoutPrefs,
  resetLayoutPrefs,
  setLayoutPrefs,
} from "../lib/layout-prefs";

let fake: FakeService | null = null;

const project = {
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

beforeEach(() => {
  window.localStorage.clear();
  resetLayoutPrefs();
});

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  resetLayoutPrefs();
  window.location.hash = "#/";
});

async function openWorkspace(options: { split?: boolean } = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    disasmExtra: [
      // première instruction : le début de fonction (un saut vers une autre ligne affiche l'ASM)
      { address: "0xffc", mnemonic: "nop" },
      { address: "0x1001846", mnemonic: "nop" },
      // un saut vers 0x1001846 : c'est ce qui crée le label de bloc
      { address: "0x1008", mnemonic: "jne", kind: "cjump" as const, target: "0x1001846" },
    ],
  }).install();
  if (options.split) window.localStorage.setItem("ultraviolet.split", "1");
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { view, user };
}

describe("préférences", () => {
  it("a des valeurs par défaut et les borne", () => {
    expect(readLayoutPrefs()).toMatchObject({ sidebarOpen: true, split: 0.435, codeSize: 12, uiSize: 13, debugDrawerHeight: 0 });
    setLayoutPrefs({ split: 3, codeSize: 99, uiSize: 1, debugDrawerHeight: -5 });
    expect(readLayoutPrefs()).toMatchObject({ split: 0.85, codeSize: 20, uiSize: 11, debugDrawerHeight: 0 });
  });

  it("mémorise chaque clé au format attendu", () => {
    setLayoutPrefs({
      sidebarOpen: false,
      split: 0.25,
      codeFont: "Fira Code",
      codeSize: 16,
      uiSize: 14,
      debugDrawerHeight: 300,
    });
    expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("0");
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("0.25");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Fira Code");
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("16");
    expect(window.localStorage.getItem(UI_SIZE_KEY)).toBe("14");
    expect(window.localStorage.getItem(DEBUG_DRAWER_KEY)).toBe("300");
  });

  it("dérive la hauteur de ligne de la taille du code", () => {
    expect(codeRowHeight(12)).toBe(24);
    expect(codeRowHeight(16)).toBe(32);
    expect(codeRowHeight(10)).toBe(20);
  });

  it("applique les variables CSS", () => {
    setLayoutPrefs({ codeFont: "IBM Plex Mono", codeSize: 15, uiSize: 14 });
    const style = document.documentElement.style;
    expect(style.getPropertyValue("--uv-code-font")).toBe("IBM Plex Mono");
    expect(style.getPropertyValue("--uv-code-size")).toBe("15px");
    expect(style.getPropertyValue("--uv-code-row")).toBe("30px");
    expect(style.getPropertyValue("--uv-ui-size")).toBe("14px");
  });
});

describe("gouttière du split (UV-004)", () => {
  it("la poignée fait la largeur de la gouttière commune --uv-gutter", () => {
    render(<ResizeHandle label="Resize split" value={0.5} min={0.15} max={0.85} onChange={() => undefined} />);
    const handle = screen.getByRole("separator", { name: "Resize split" });
    expect(handle.className).toContain("w-(--uv-gutter)");
    expect(handle.className).not.toContain("11px");
  });

  it("les volets se partagent le reste par flex-grow : la gouttière est réservée à tout ratio", () => {
    const css = readFileSync(resolve("src/index.css"), "utf8");
    expect(css).toMatch(/--uv-gutter:\s*11px/);
    const rule = /\.split-view > \[data-split-pane\] \{([^}]*)\}/.exec(css)?.[1] ?? "";
    expect(rule).toContain("flex: 1 1 0%");
    expect(rule).toContain("min-width: 0");
    const src = codeWorkspaceSrc;
    expect(src).toContain("basis={`${splitRatio} ${splitRatio} 0%`}");
    expect(src).toContain("basis={`${1 - splitRatio} ${1 - splitRatio} 0%`}");
    expect(src).not.toMatch(/gap-\[11px\]/);
  });
});

describe("ResizeHandle", () => {
  it("expose le rôle séparateur et la valeur courante", () => {
    render(<ResizeHandle label="Resize split" value={0.5} min={0.15} max={0.85} onChange={() => undefined} />);
    const handle = screen.getByRole("separator", { name: "Resize split" });
    expect(handle.getAttribute("aria-orientation")).toBe("vertical");
    expect(Number(handle.getAttribute("aria-valuenow"))).toBeCloseTo(0.5, 3);
  });

  it("avance de 2 % au clavier et se réinitialise au double-clic", () => {
    const seen: number[] = [];
    let reset = 0;
    render(
      <ResizeHandle
        label="Resize split"
        value={0.5}
        min={0.15}
        max={0.85}
        onChange={(value) => seen.push(value)}
        onReset={() => {
          reset += 1;
        }}
      />,
    );
    const handle = screen.getByRole("separator", { name: "Resize split" });
    fireEvent.keyDown(handle, { key: "ArrowRight" });
    // pas de 2 % de la plage complète (0,7), pas 2 % de la valeur
    expect(seen.at(-1)).toBeCloseTo(0.5 + 0.02 * 0.7, 5);
    fireEvent.keyDown(handle, { key: "ArrowLeft" });
    expect(seen.at(-1)).toBeCloseTo(0.5 - 0.02 * 0.7, 5);
    fireEvent.doubleClick(handle);
    expect(reset).toBe(1);
  });

  it("suit le pointeur au pixel (unité px d'une poignée générique)", () => {
    let width = 280;
    const view = render(
      <ResizeHandle
        label="Resize sidebar"
        unit="px"
        value={width}
        min={180}
        max={900}
        onChange={(value) => {
          width = value;
          view.rerender(
            <ResizeHandle label="Resize sidebar" unit="px" value={width} min={180} max={900} onChange={(v) => (width = v)} />,
          );
        }}
      />,
    );
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });
    fireEvent.pointerDown(handle, { pointerId: 1, clientX: 300 });
    // plusieurs pas, comme un vrai glisser
    for (const x of [330, 360, 400, 450]) fireEvent.pointerMove(handle, { pointerId: 1, clientX: x });
    fireEvent.pointerUp(handle, { pointerId: 1 });
    expect(width).toBe(430);
  });

  it("suit le pointeur pour un ratio, sur la largeur du conteneur", () => {
    let ratio = 0.5;
    const view = render(
      <div style={{ width: 800 }}>
        <ResizeHandle
          label="Resize split"
          value={ratio}
          min={0.15}
          max={0.85}
          onChange={(value) => {
            ratio = value;
            view.rerender(
              <div style={{ width: 800 }}>
                <ResizeHandle label="Resize split" value={ratio} min={0.15} max={0.85} onChange={(v) => (ratio = v)} />
              </div>,
            );
          }}
        />
      </div>,
    );
    const handle = screen.getByRole("separator", { name: "Resize split" });
    // conteneur de 800 px (jsdom ne calcule pas la largeur : on la force)
    Object.defineProperty(handle.parentElement!, "clientWidth", { value: 800, configurable: true });
    fireEvent.pointerDown(handle, { pointerId: 1, clientX: 400 });
    for (const x of [350, 300, 250, 200]) fireEvent.pointerMove(handle, { pointerId: 1, clientX: x });
    fireEvent.pointerUp(handle, { pointerId: 1 });
    expect(ratio).toBeCloseTo(0.5 - 200 / 800, 5);
  });

  it("glisse avec les pointer events et capture le pointeur", () => {
    const seen: number[] = [];
    render(<ResizeHandle label="Resize sidebar" value={300} min={180} max={900} onChange={(value) => seen.push(value)} />);
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });
    let captured = 0;
    handle.setPointerCapture = () => {
      captured += 1;
    };
    handle.hasPointerCapture = () => true;
    handle.releasePointerCapture = () => undefined;

    fireEvent.pointerDown(handle, { pointerId: 1, clientX: 300 });
    expect(captured).toBe(1);
    expect(document.body.style.userSelect).toBe("none");
    fireEvent.pointerMove(handle, { pointerId: 1, clientX: 400 });
    expect(seen.at(-1)).toBeGreaterThan(300);
    fireEvent.pointerUp(handle, { pointerId: 1 });
    expect(document.body.style.userSelect).toBe("");
  });
});

describe("barre latérale", () => {
  it("se ferme par le bouton, ne prend plus de largeur, et se rouvre par le même bouton", async () => {
    const { view, user } = await openWorkspace();
    expect(view.container.querySelector("[data-sidebar]")).toBeTruthy();

    await user.click(screen.getByLabelText("Toggle sidebar"));
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeNull());
    expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("0");
    // fermée : plus rien du navigateur (ni bande, ni colonne, ni bordure)
    expect(screen.queryByLabelText("Show sidebar")).toBeNull();
    expect(view.container.querySelector("[data-sidebar-handle]")).toBeNull();

    await user.click(screen.getByLabelText("Toggle sidebar"));
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeTruthy());
    expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("1");
  });

  it("Ctrl+B plie et déplie", async () => {
    const { view } = await openWorkspace();
    fireEvent.keyDown(window, { key: "b", ctrlKey: true });
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeNull());
    fireEvent.keyDown(window, { key: "b", ctrlKey: true });
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeTruthy());
  });

  it("ne déborde pas verticalement : chaîne min-h-0 et liste qui défile", async () => {
    const { view } = await openWorkspace();
    const wrapper = view.container.querySelector("[data-sidebar]") as HTMLElement;
    const aside = wrapper.querySelector("aside") as HTMLElement;

    // la chaîne flex est contrainte verticalement, sinon la liste déborde sur la
    // barre de commandes quand le tiroir Debug réduit la hauteur
    expect(wrapper.className).toContain("min-h-0");
    expect(aside.className).toContain("min-h-0");
    expect(aside.className).toContain("h-full");

    // la liste défile à l'intérieur : [role="listbox"] de FunctionList
    const list = view.container.querySelector('[aria-label="Function list"]') as HTMLElement;
    expect(list).toBeTruthy();
    expect(list.className).toContain("overflow-y-auto");

    // et toujours aucun rognage horizontal : la largeur reste celle du wrapper
    expect(wrapper.className).not.toContain("overflow-hidden");
    expect(wrapper.className).not.toContain("overflow-x-hidden");
    expect(wrapper.style.width).toBe(`${SIDEBAR_WIDTH}px`);
  });

  it("n'a qu'une seule largeur déclarée : celle du wrapper, sans rognage", async () => {
    const { view } = await openWorkspace();
    const wrapper = view.container.querySelector("[data-sidebar]") as HTMLElement;
    const aside = wrapper.querySelector("aside") as HTMLElement;
    // le wrapper donne la largeur, l'aside se contente de la remplir
    expect(wrapper.style.width).toBe(`${SIDEBAR_WIDTH}px`);
    expect(SIDEBAR_WIDTH).toBe(244);
    expect(aside.className).toContain("w-full");
    expect(aside.className).not.toMatch(/w-\[\d+px\]/);
    expect(wrapper.className).not.toMatch(/w-\[\d+px\]/);
    // aucun rognage : le contenu de la barre ne doit pas être coupé par le bord
    expect(wrapper.className).not.toContain("overflow-hidden");
  });

  it("a une largeur fixe, sans poignée de redimensionnement", async () => {
    const { view } = await openWorkspace();
    const sidebar = view.container.querySelector("[data-sidebar]") as HTMLElement;
    expect(sidebar.style.width).toBe(`${SIDEBAR_WIDTH}px`);
    // la poignée a été retirée (retour de Thomas)
    expect(screen.queryByRole("separator", { name: "Resize sidebar" })).toBeNull();
    expect(window.localStorage.getItem("uv.layout.sidebarWidth")).toBeNull();
  });
});

describe("Settings", () => {
  it("change la police, les tailles, et restaure les valeurs par défaut", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByLabelText("Settings"));
    const popover = await screen.findByRole("dialog", { name: "Settings" });
    expect(popover).toBeTruthy();

    await user.selectOptions(screen.getByLabelText("Code font"), "Fira Code");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Fira Code");
    expect(document.documentElement.style.getPropertyValue("--uv-code-font")).toBe("Fira Code");

    fireEvent.change(screen.getByLabelText("Code size"), { target: { value: "16" } });
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("16");
    expect(document.documentElement.style.getPropertyValue("--uv-code-row")).toBe("32px");

    fireEvent.change(screen.getByLabelText("UI size"), { target: { value: "15" } });
    expect(window.localStorage.getItem(UI_SIZE_KEY)).toBe("15");
    // la taille de l'UI ne touche pas celle du code
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("16");

    await user.click(screen.getByRole("button", { name: "Reset" }));
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("12");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("JetBrains Mono");
  });

  it("accepte une police personnalisée", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByLabelText("Settings"));
    await user.selectOptions(screen.getByLabelText("Code font"), "custom");
    const field = await screen.findByLabelText("Custom code font");
    await user.type(field, "Iosevka");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Iosevka");
  });

  it("le champ Custom se vide complètement et se retape", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByLabelText("Settings"));
    await user.selectOptions(screen.getByLabelText("Code font"), "custom");
    const field = (await screen.findByLabelText("Custom code font")) as HTMLInputElement;

    await user.type(field, "Foo");
    expect(field.value).toBe("Foo");
    expect(document.documentElement.style.getPropertyValue("--uv-code-font")).toBe("Foo");

    // tout effacer : le champ reste vide et la préférence n'est pas réécrite
    await user.clear(field);
    expect(field.value).toBe("");
    expect(document.documentElement.style.getPropertyValue("--uv-code-font")).toBe("Foo");

    // et on peut retaper un nom
    await user.type(field, "Iosevka");
    expect(field.value).toBe("Iosevka");
    expect(document.documentElement.style.getPropertyValue("--uv-code-font")).toContain("Iosevka");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Iosevka");
  });
});

describe("défilement en split à grande taille (L3)", () => {
  it("g amène la ligne dans le scroller du volet ASM du split", async () => {
    const { view, user } = await openWorkspace({ split: true });
    setLayoutPrefs({ codeSize: 16 });
    // le volet ASM du split charge le désassemblage comme l'onglet
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector('[data-pane="asm"] [data-row]')).toBeTruthy());

    const scrollers = [...view.container.querySelectorAll('[data-pane="asm"][data-asm-scroller]')] as HTMLElement[];
    expect(scrollers.length).toBeGreaterThan(0);
    for (const element of scrollers) {
      Object.defineProperty(element, "clientHeight", { value: 400, configurable: true });
    }
    // le volet ASM est celui qui contient les lignes : le scroller qui défile
    const asmScroller = scrollers.find((element) => element.querySelector("[data-row]"));
    expect(asmScroller).toBeTruthy();

    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.type(field, "0x1001846{Enter}");

    await waitFor(() => {
      const row = asmScroller!.querySelector('[data-row="0x1001846"]') as HTMLElement;
      expect(row.getAttribute("data-selected")).toBe("true");
      const rows = [...asmScroller!.querySelectorAll("[data-row]")];
      const top = rows.indexOf(row) * 32;
      expect(asmScroller!.scrollTop).toBeLessThanOrEqual(top);
      expect(top + 32).toBeLessThanOrEqual(asmScroller!.scrollTop + 400);
    });
  });
});

describe("défilement à grande taille (L3)", () => {
  it("g amène la ligne ciblée dans le viewport du scroller à 16 px", async () => {
    const { view, user } = await openWorkspace();
    setLayoutPrefs({ codeSize: 16 });
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());

    const scroller = view.container.querySelector('[data-pane="asm"]') as HTMLElement;
    Object.defineProperty(scroller, "clientHeight", { value: 400, configurable: true });

    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.type(field, "0x1001846{Enter}");

    await waitFor(() => {
      const row = view.container.querySelector('[data-row="0x1001846"]') as HTMLElement;
      expect(row.getAttribute("data-selected")).toBe("true");
      const rows = [...view.container.querySelectorAll('[data-pane="asm"] [data-row]')];
      const index = rows.indexOf(row);
      const top = index * 27;
      // entièrement dans [scrollTop, scrollTop + clientHeight]
      expect(scroller.scrollTop).toBeLessThanOrEqual(top);
      expect(top + 32).toBeLessThanOrEqual(scroller.scrollTop + 400);
    });
  });
});

describe("taille de l'interface", () => {
  it("pose l'échelle et agrandit les textes de l'UI sans toucher au code", async () => {
    const { view, user } = await openWorkspace();
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());

    const tab = () => view.container.querySelector("[data-sidebar] button");
    const toolbarButton = () => view.container.querySelector("[data-pane=\"asm\"]")?.closest("section") as HTMLElement;
    expect(document.documentElement.style.getPropertyValue("--uv-ui-scale")).toBe("1");
    expect(tab()?.className).toContain("var(--uv-ui-scale)");

    setLayoutPrefs({ uiSize: 16 });
    await waitFor(() =>
      expect(document.documentElement.style.getPropertyValue("--uv-ui-scale")).toBe("1.2308"),
    );
    // les tailles de l'UI sont écrites en calc(... × --uv-ui-scale) : le rendu suit
    expect(tab()?.className).toContain("calc(");
    expect(toolbarButton()).toBeTruthy();

    // le code, lui, ne dépend que de --uv-code-size
    const codeRow = view.container.querySelector("[data-row]") as HTMLElement;
    expect(codeRow.className).not.toContain("uv-ui-scale");
    expect(codeRow.closest(".uv-code")).toBeTruthy();
    expect(document.documentElement.style.getPropertyValue("--uv-code-size")).toBe("12px");
  });

  it("une ligne .uv-code garde sa taille quand l'UI grandit", async () => {
    const { view, user } = await openWorkspace();
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());
    const before = document.documentElement.style.getPropertyValue("--uv-code-size");
    setLayoutPrefs({ uiSize: 16 });
    await waitFor(() => expect(document.documentElement.style.getPropertyValue("--uv-ui-scale")).toBe("1.2308"));
    expect(document.documentElement.style.getPropertyValue("--uv-code-size")).toBe(before);
  });
});

describe("popover Settings", () => {
  it("se ferme sur Échap, au clic extérieur et sur l'engrenage", async () => {
    const { view, user } = await openWorkspace();
    const gear = screen.getByLabelText("Settings");

    await user.click(gear);
    expect(await screen.findByRole("dialog", { name: "Settings" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Settings" })).toBeNull());

    await user.click(gear);
    expect(await screen.findByRole("dialog", { name: "Settings" })).toBeTruthy();
    fireEvent.mouseDown(view.container.querySelector(".ptml") as HTMLElement);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Settings" })).toBeNull());

    await user.click(gear);
    expect(await screen.findByRole("dialog", { name: "Settings" })).toBeTruthy();
    await user.click(gear);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Settings" })).toBeNull());
  });

  it("les lignes de code suivent la taille du code (labels, xrefs, commentaires)", async () => {
    const { view, user } = await openWorkspace();
    setLayoutPrefs({ codeSize: 16, split: 0.5 });
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await user.click(screen.getByLabelText("Show mnemonic explanations"));
    (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.type(field, "0x1001846{Enter}");

    const label = await waitFor(() => {
      const element = view.container.querySelector('[data-block-label="loc_1001846"]') as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    });
    // les conteneurs portent la classe du code : la taille vient des variables
    expect(label.className).toContain("uv-code");
    // le panneau entier porte la classe du code : labels, xrefs et commentaires
    // héritent de --uv-code-size
    expect(label.closest('[data-pane="asm"]')?.className).toContain("uv-code");
    const comment = view.container.querySelector("[data-asm-comment]") as HTMLElement;
    expect(comment.className).toContain("uv-code");
  });
});

describe("hauteur de ligne dérivée (L3)", () => {
  it("la gouttière et les lignes suivent la taille du code", async () => {
    const { view, user } = await openWorkspace();
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector("svg[data-jump-arrows]")).toBeTruthy());

    const gutterHeight = () =>
      Number((view.container.querySelector("svg[data-jump-arrows]") as SVGSVGElement).getAttribute("height"));
    const rows = () =>
      view.container.querySelectorAll(
        '[data-pane="asm"] [data-row], [data-pane="asm"] [data-visual], [data-pane="asm"] [data-block-label]',
      ).length;

    const before = gutterHeight();
    expect(before).toBe(rows() * 24);

    setLayoutPrefs({ codeSize: 16 });
    await waitFor(() => expect(gutterHeight()).toBe(rows() * 32));
  });
});
