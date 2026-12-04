/**
 * Point 1 de la vérification navigateur : `display: contents` du PTML dissolvait
 * les conteneurs de la vue ASM (gouttière empilée au-dessus du code, lignes
 * visuelles à 0 px). jsdom n'applique pas les feuilles de style, donc on vérifie
 * ici **le sélecteur réel** lu dans `src/index.css`, appliqué au DOM réel.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

const CSS = readFileSync(resolve("src/index.css"), "utf8");

/** Sélecteur de la règle qui dissout les div du PTML. */
function contentsSelector(): string {
  const rule = /(\.ptml div:not\(\[data-row\][^{]*)\{[^}]*display:\s*contents/.exec(CSS);
  if (!rule) throw new Error("règle `display: contents` introuvable dans index.css");
  return rule[1].trim();
}

/** Corps de la règle dédiée à un `data-asm-layout`. */
function layoutRule(value: string): string {
  const rule = new RegExp(`\\.ptml \\[data-asm-layout="${value}"\\]\\s*\\{([^}]*)\\}`).exec(CSS);
  if (!rule) throw new Error(`règle .ptml [data-asm-layout="${value}"] absente`);
  return rule[1];
}

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

async function openAsm() {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "revchall",
        size: 4096,
        sha256: "a".repeat(64),
        status: "ready" as const,
        engine: "rizin" as const,
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 2,
    disasmExtra: [
      { address: "0x1001846", mnemonic: "jne", kind: "cjump" as const, target: "0x100196f" },
      // la cible doit exister pour qu'un label de bloc (donc une ligne vide) soit inséré
      { address: "0x100196f", mnemonic: "nop" },
    ],
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());
  return view;
}

it("la règle `display: contents` du PTML exclut les conteneurs de la vue ASM", async () => {
  const view = await openAsm();
  const selector = contentsSelector();
  // la règle existe bien et vise les div du PTML…
  expect(selector).toContain(":not([data-row])");
  // …mais exclut explicitement nos conteneurs structurels et les lignes du C
  expect(selector).toContain(":not([data-asm-layout])");
  expect(selector).toContain(":not([data-c-line])");

  const structural = [...view.container.querySelectorAll("[data-asm-layout]")];
  expect(structural.length).toBeGreaterThan(3);
  for (const element of structural) {
    expect(element.matches(selector), `${element.getAttribute("data-asm-layout")} dissous`).toBe(false);
  }
  // aucun conteneur structurel dans le résultat du sélecteur
  const dissolved = [...view.container.querySelectorAll(selector)].filter((element) =>
    element.hasAttribute("data-asm-layout"),
  );
  expect(dissolved).toEqual([]);
});

it("chaque conteneur structurel a une vraie boîte", () => {
  expect(layoutRule("flex")).toMatch(/display:\s*flex/);
  expect(layoutRule("column")).toMatch(/display:\s*block/);
  expect(layoutRule("column")).toMatch(/min-width:\s*0/);
  // la hauteur des lignes visuelles vient de la taille du code (L3)
  expect(layoutRule("row")).toMatch(/height:\s*var\(--uv-code-row\)/);
  expect(CSS).toMatch(/--uv-code-row:\s*20px/);
  expect(layoutRule("label")).toMatch(/display:\s*flex/);
});

it("les lignes visuelles portent l'attribut de mise en page", async () => {
  const view = await openAsm();
  const blank = view.container.querySelector('[data-visual="blank"]') as HTMLElement;
  const label = view.container.querySelector("[data-block-label]") as HTMLElement;
  expect(blank?.getAttribute("data-asm-layout")).toBe("row");
  expect(blank?.style.height).toBe("20px");
  expect(label?.getAttribute("data-asm-layout")).toBe("label");
});
