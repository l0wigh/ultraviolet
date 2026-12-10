/**
 * Popover d'aperçu d'une référence en ligne : les cinq genres, les données
 * absentes (masquées, jamais inventées), les références croisées, les actions.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AsmComment, type AsmRef } from "./AsmComment";
import type { InlineRefInspector } from "./InlineRefPopover";
import type { RefDetails } from "../lib/ref-details";

const STRING: AsmRef = { kind: "string", address: "0x1002004", text: "password: " };
const GLOBAL: AsmRef = { kind: "data", address: "0x104010", text: "g_retry_limit" };
const DATA: AsmRef = { kind: "data", address: "0x104080", text: "__bss_start" };
const IMPORT: AsmRef = { kind: "data", address: "0x101040", text: "reloc.puts" };

const details = (over: Partial<RefDetails> = {}): RefDetails => ({
  kind: "string",
  name: null,
  section: ".rodata",
  type: null,
  value: null,
  fileOffset: 0x2004,
  xrefs: [
    { function: "/function/0x1001846:Code_x86_64", address: "0x1001850", kind: "data", text: "lea rsi" },
    { function: "/function/0x1002000:Code_x86_64", address: "0x1002010", kind: "data", text: "lea rdi" },
  ],
  ...over,
});

function setup(ref: AsmRef, loaded: RefDetails | Promise<RefDetails>, extra: Partial<InlineRefInspector> = {}) {
  const inspector: InlineRefInspector = {
    load: vi.fn(() => Promise.resolve(loaded)),
    functionName: (id) => (id.includes("0x1001846") ? "check_password" : null),
    onOpenListing: vi.fn(),
    onShowHex: vi.fn(),
    onNavigateXref: vi.fn(),
    ...extra,
  };
  const onOpenData = vi.fn();
  const utils = render(
    <div data-pane="asm" tabIndex={0}>
      <AsmComment ref={ref} mnemonicText="lea rsi, [rip + 0x10]" explain={false} onOpenData={onOpenData} inspect={inspector} />
    </div>,
  );
  const trigger = utils.container.querySelector("[data-inline-ref]") as HTMLElement;
  return { inspector, onOpenData, trigger, ...utils };
}

const open = async (trigger: HTMLElement) => {
  fireEvent.click(trigger);
  return screen.findByRole("dialog", { name: "Reference preview" });
};

describe("InlineRefPopover : les types", () => {
  it("string : badge, texte entre guillemets, adresse et section, xrefs", async () => {
    const { trigger } = setup(STRING, details());
    const dialog = await open(trigger);
    expect(dialog.getAttribute("data-inline-ref-popover")).toBe("string");
    expect(dialog.querySelector("[data-ref-kind]")?.textContent).toBe("string");
    expect(dialog.querySelector("[data-ref-value]")?.textContent).toBe('"password: "');
    expect(dialog.querySelector("[data-ref-address]")?.textContent).toBe("0x1002004");
    await waitFor(() => expect(dialog.querySelector("[data-ref-section]")?.textContent).toBe(".rodata"));
    expect(within(dialog).getAllByRole("button", { name: /0x100/ }).length).toBe(2);
  });

  it("global : nom, type C et xrefs ; la valeur, absente du service, n'est pas rendue", async () => {
    const { trigger } = setup(GLOBAL, details({ kind: "global", name: "g_retry_limit", section: ".data", type: "int32_t" }));
    const dialog = await open(trigger);
    await waitFor(() => expect(dialog.getAttribute("data-inline-ref-popover")).toBe("global"));
    expect(dialog.querySelector("[data-ref-value]")?.textContent).toBe("g_retry_limit");
    expect(dialog.querySelector("[data-ref-type]")?.textContent).toBe("int32_t");
    expect(dialog.querySelector("[data-ref-value-read]")).toBeNull();
    expect(dialog.textContent).not.toContain("Value");
  });

  it("global avec une valeur lue : la ligne Value s'affiche", async () => {
    const { trigger } = setup(GLOBAL, details({ kind: "global", type: "int32_t", value: "0x00000003 (3)" }));
    const dialog = await open(trigger);
    await waitFor(() => expect(dialog.querySelector("[data-ref-value-read]")?.textContent).toBe("0x00000003 (3)"));
  });

  it("data : aucune xref indexée → message", async () => {
    const { trigger } = setup(DATA, details({ kind: "data", name: "__bss_start", section: ".bss", fileOffset: null, xrefs: [] }));
    const dialog = await open(trigger);
    await waitFor(() => expect(dialog.querySelector("[data-ref-xrefs-empty]")?.textContent).toBe("No cross-references indexed"));
    expect(dialog.getAttribute("data-inline-ref-popover")).toBe("data");
  });

  it("import : badge import, symbole", async () => {
    const { trigger } = setup(IMPORT, details({ kind: "import", name: "puts", section: ".got" }));
    const dialog = await open(trigger);
    await waitFor(() => expect(dialog.getAttribute("data-inline-ref-popover")).toBe("import"));
    expect(dialog.querySelector("[data-ref-value]")?.textContent).toBe("puts");
  });

  it("function : un cinquième genre, porté par le service (entrée de fonction)", async () => {
    const { trigger } = setup({ kind: "function", address: "0x1001846", text: "check_password" }, details({ kind: "function", name: "check_password" }));
    const dialog = await open(trigger);
    expect(dialog.getAttribute("data-inline-ref-popover")).toBe("function");
  });
});

describe("InlineRefPopover : données absentes", () => {
  it("avant la réponse, la ref seule s'affiche ; les xrefs montrent « Loading… »", async () => {
    let release: (value: RefDetails) => void = () => undefined;
    const pending = new Promise<RefDetails>((resolve) => (release = resolve));
    const { trigger } = setup(STRING, pending);
    const dialog = await open(trigger);
    expect(dialog.querySelector("[data-ref-value]")?.textContent).toBe('"password: "');
    expect(dialog.textContent).toContain("Loading…");
    expect(dialog.querySelector("[data-ref-section]")).toBeNull();
    await act(async () => release(details()));
    await waitFor(() => expect(dialog.querySelector("[data-ref-section]")).toBeTruthy());
    expect(dialog.textContent).not.toContain("Loading…");
  });

  it("sans section, sans type, sans xrefs du service : seuls les champs connus restent", async () => {
    const { trigger } = setup(GLOBAL, details({ kind: "global", section: null, type: null, xrefs: null, fileOffset: null }));
    const dialog = await open(trigger);
    await waitFor(() => expect(dialog.textContent).toContain("Cross-references unavailable"));
    expect(dialog.querySelector("[data-ref-section]")).toBeNull();
    expect(dialog.querySelector("[data-ref-meta]")).toBeNull();
    // le nom, l'adresse et « Open in Listing » restent
    expect(dialog.querySelector("[data-ref-address]")?.textContent).toBe("0x104010");
    expect(screen.getByRole("button", { name: "Open in Listing" })).toBeTruthy();
  });

  it("« Show in Hex » disparaît quand le décalage dans le fichier est inconnu (.bss) et sans hôte", async () => {
    const { trigger, unmount } = setup(DATA, details({ kind: "data", fileOffset: null }));
    await open(trigger);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Show in Hex" })).toBeNull());
    unmount();
    const second = setup(STRING, details(), { onShowHex: undefined });
    await open(second.trigger);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Show in Hex" })).toBeNull());
  });

  it("une chaîne longue défile dans une boîte bornée", async () => {
    const long = "Authentication failed after %d attempts. ".repeat(12);
    const { trigger } = setup({ ...STRING, text: long }, details());
    const dialog = await open(trigger);
    const box = dialog.querySelector("[data-ref-value]") as HTMLElement;
    expect(box.className).toContain("max-h-[92px]");
    expect(box.className).toContain("overflow-y-auto");
    expect(box.className).toContain("whitespace-pre-wrap");
  });

  it("une liste de xrefs longue défile dans une liste bornée", async () => {
    const xrefs = Array.from({ length: 12 }, (_, index) => ({
      function: "/function/0x1001846:Code_x86_64",
      address: `0x10020${index.toString(16).padStart(2, "0")}`,
      kind: "data",
    }));
    const { trigger } = setup(GLOBAL, details({ kind: "global", xrefs }));
    const dialog = await open(trigger);
    const list = await within(dialog).findByRole("list", { name: "Cross-references" });
    expect(list.className).toContain("max-h-24");
    expect(list.className).toContain("overflow-y-auto");
    expect(within(list).getAllByRole("button").length).toBe(12);
  });
});

describe("InlineRefPopover : interactions", () => {
  it("Échap ferme le popover et rend le focus à la référence", async () => {
    const { trigger } = setup(STRING, details());
    await open(trigger);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull());
    expect(document.activeElement).toBe(trigger);
  });

  it("Échap ne remonte pas à la vue (le suivi de saut n'est pas déclenché)", async () => {
    const { trigger } = setup(STRING, details());
    await open(trigger);
    const seen = vi.fn();
    window.addEventListener("keydown", seen);
    fireEvent.keyDown(document.body, { key: "Escape" });
    window.removeEventListener("keydown", seen);
    expect(seen).not.toHaveBeenCalled();
  });

  it("un clic à l'extérieur ferme ; un clic dans le popover ne ferme pas", async () => {
    const { trigger } = setup(STRING, details());
    const dialog = await open(trigger);
    fireEvent.mouseDown(dialog);
    expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeTruthy();
    fireEvent.mouseDown(document.body);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull());
  });

  it("les événements du popover ne remontent pas à la ligne qui le porte (pas de sélection, pas de bulle de cible)", async () => {
    const onRow = vi.fn();
    const inspector: InlineRefInspector = {
      load: () => Promise.resolve(details()),
      functionName: () => null,
      onOpenListing: vi.fn(),
    };
    const { container } = render(
      <div data-row="0x10" onClick={onRow} onMouseOver={onRow} onContextMenu={onRow}>
        <AsmComment ref={STRING} mnemonicText="lea" explain={false} inspect={inspector} />
      </div>,
    );
    fireEvent.click(container.querySelector("[data-inline-ref]") as HTMLElement);
    onRow.mockClear();
    const dialog = await screen.findByRole("dialog", { name: "Reference preview" });
    fireEvent.click(dialog);
    fireEvent.mouseOver(dialog);
    fireEvent.contextMenu(dialog);
    expect(onRow).not.toHaveBeenCalled();
  });

  it("un second clic sur la référence referme le popover", async () => {
    const { trigger } = setup(STRING, details());
    await open(trigger);
    fireEvent.mouseDown(trigger);
    fireEvent.click(trigger);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull());
  });

  it("Ctrl+clic et ⌘+clic ouvrent directement le Listing, sans popover", () => {
    const { trigger, onOpenData } = setup(STRING, details());
    fireEvent.click(trigger, { ctrlKey: true });
    fireEvent.click(trigger, { metaKey: true });
    expect(onOpenData).toHaveBeenCalledTimes(2);
    expect(onOpenData).toHaveBeenCalledWith("0x1002004");
    expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull();
  });

  it("le clic molette ouvre directement le Listing", () => {
    const { trigger, onOpenData } = setup(STRING, details());
    expect(fireEvent.mouseDown(trigger, { button: 1 })).toBe(false); // pas de défilement automatique
    fireEvent(trigger, new MouseEvent("auxclick", { bubbles: true, cancelable: true, button: 1 }));
    expect(onOpenData).toHaveBeenCalledWith("0x1002004");
    expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull();
  });

  it("sans aperçu disponible (pas d'`inspect`), le clic ouvre directement, comme avant", () => {
    const onOpenData = vi.fn();
    const { container } = render(<AsmComment ref={STRING} mnemonicText="lea" explain={false} onOpenData={onOpenData} />);
    fireEvent.click(container.querySelector("[data-inline-ref]") as HTMLElement);
    expect(onOpenData).toHaveBeenCalledWith("0x1002004");
  });

  it("Open in Listing ferme le popover et ouvre le Listing à l'adresse de la ref", async () => {
    const { trigger, inspector } = setup(STRING, details());
    await open(trigger);
    fireEvent.click(screen.getByRole("button", { name: "Open in Listing" }));
    expect(inspector.onOpenListing).toHaveBeenCalledWith("0x1002004");
    expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull();
  });

  it("Show in Hex ouvre le Hex au décalage du fichier", async () => {
    const { trigger, inspector } = setup(STRING, details());
    await open(trigger);
    const button = await screen.findByRole("button", { name: "Show in Hex" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    expect(inspector.onShowHex).toHaveBeenCalledWith(0x2004);
  });

  it("un clic sur une xref navigue (fonction et instruction) et ferme", async () => {
    const { trigger, inspector } = setup(STRING, details());
    const dialog = await open(trigger);
    const entry = await within(dialog).findByRole("button", { name: /check_password/ });
    expect(entry.textContent).toContain("0x1001850");
    fireEvent.click(entry);
    expect(inspector.onNavigateXref).toHaveBeenCalledWith(
      expect.objectContaining({ function: "/function/0x1001846:Code_x86_64", address: "0x1001850" }),
    );
    expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull();
  });

  describe("Copy", () => {
    const writeText = vi.fn(() => Promise.resolve());
    let original: Clipboard | undefined;
    beforeEach(() => {
      original = navigator.clipboard;
      Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
      writeText.mockClear();
    });
    afterEach(() => {
      Object.defineProperty(navigator, "clipboard", { value: original, configurable: true });
    });

    it("copie le texte de la chaîne (sans guillemets) et confirme « Copied »", async () => {
      const { trigger } = setup(STRING, details());
      await open(trigger);
      fireEvent.click(screen.getByRole("button", { name: "Copy" }));
      expect(writeText).toHaveBeenCalledWith("password: ");
      await screen.findByRole("button", { name: "Copied" });
      await waitFor(() => expect(screen.queryByRole("button", { name: "Copied" })).toBeNull(), { timeout: 2500 });
      expect(screen.getByRole("button", { name: "Copy" })).toBeTruthy();
    });

    it("copie le nom d'un symbole", async () => {
      const { trigger } = setup(GLOBAL, details({ kind: "global", name: "g_retry_limit" }));
      await open(trigger);
      await screen.findByRole("button", { name: "Copy" });
      await waitFor(() => expect(screen.getByText("g_retry_limit", { selector: "[data-ref-value]" })).toBeTruthy());
      fireEvent.click(screen.getByRole("button", { name: "Copy" }));
      expect(writeText).toHaveBeenCalledWith("g_retry_limit");
    });
  });
});
