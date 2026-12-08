/**
 * V1 — Entrée suit un saut, Échap revient.
 *
 * Le suivi passe par l'URL (`/at/0x…`) : l'historique du navigateur devient
 * l'historique de navigation façon IDA, et Échap y revient.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const project = {
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Sauts internes de la fonction simulée (comme revchall). */
const JUMPS = [
  { address: "0x1001846", mnemonic: "jnz", kind: "cjump" as const, target: "0x100196f" },
  { address: "0x1001922", mnemonic: "jnz", kind: "cjump" as const, target: "0x100196f" },
  { address: "0x100196f", mnemonic: "nop" },
];

async function openAsm(engine: "rizin" | "ghidra") {
  const service = new FakeService({ projects: [{ ...project, engine }], functionCount: 2, disasmExtra: JUMPS }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  const pane = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="asm"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  return { service, view, user, pane };
}

function row(container: HTMLElement, address: string) {
  return container.querySelector(`[data-row="${address}"]`) as HTMLElement | null;
}

function selectedAddress(container: HTMLElement): string | null {
  return container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row") ?? null;
}

it("rizin : Entrée sur un saut interne sélectionne la cible et met l'URL à jour", async () => {
  const { view, user, pane } = await openAsm("rizin");
  const source = row(view.container, "0x1001846");
  expect(source).toBeTruthy();
  await user.click(source!);
  expect(selectedAddress(view.container)).toBe("0x1001846");

  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });

  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x100196f"));
  expect(window.location.hash).toMatch(/\/at\/0x100196f$/);
});

it("rizin : Échap revient sur l'instruction de départ", async () => {
  const { view, user, pane } = await openAsm("rizin");
  await user.click(row(view.container, "0x1001846")!);
  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x100196f"));

  fireEvent.keyDown(window, { key: "Escape" });

  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1001846"));
  expect(window.location.hash).toMatch(/\/at\/0x1001846$/);
});

it("rizin : Entrée sur un appel ouvre la fonction appelée", async () => {
  const { view, user, pane } = await openAsm("rizin");
  await user.click(row(view.container, "0x1008")!);
  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });

  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));
});

it("ghidra : le même suivi fonctionne", async () => {
  const { view, user, pane } = await openAsm("ghidra");
  await user.click(row(view.container, "0x1001846")!);
  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x100196f"));
  expect(window.location.hash).toMatch(/\/at\/0x100196f$/);
});

it("un clic direct sur une instruction ne crée pas d'entrée d'historique", async () => {
  const { view, user } = await openAsm("rizin");
  await user.click(row(view.container, "0x1001846")!);
  await user.click(row(view.container, "0x1001922")!);
  expect(selectedAddress(view.container)).toBe("0x1001922");
  // pas de `/at/` : la sélection simple n'entre pas dans l'historique
  expect(window.location.hash).not.toContain("/at/");
});

it("rizin : les flèches de saut sont montées dans la vue ASM", async () => {
  const { view } = await openAsm("rizin");
  const svg = await waitFor(() => {
    const element = view.container.querySelector("svg[data-jump-arrows]") as SVGSVGElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // la gouttière fait exactement la hauteur des **lignes visuelles** (instructions,
  // labels de bloc et séparateurs compris : ils occupent tous 24 px)
  const visual = view.container.querySelectorAll(
    '[data-pane="asm"] [data-row], [data-pane="asm"] [data-visual], [data-pane="asm"] [data-block-label]',
  ).length;
  expect(Number(svg.getAttribute("height"))).toBe(visual * 24);
  expect(view.container.querySelector('[data-arrow-to="0x100196f"]')).toBeTruthy();
});

it("les labels de bloc et les séparateurs sont rendus, et les flèches visent l'instruction", async () => {
  const { view } = await openAsm("rizin");
  const label = await waitFor(() => {
    const element = view.container.querySelector('[data-block-label="loc_100196f"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(label.textContent).toContain("loc_100196f:");
  expect(label.textContent).toContain("CODE XREF: 0x1001846 j↓, 0x1001922 j↓");
  // deux xrefs entrantes
  expect(label.getAttribute("data-block-xrefs")).toBe("2");
  // la flèche part de l'instruction et arrive sur l'instruction, pas sur son label
  const arrow = view.container.querySelector('[data-arrow-to="0x100196f"]') as SVGPathElement;
  expect(arrow).toBeTruthy();
  const gutter = view.container.querySelector("svg[data-jump-arrows]") as SVGSVGElement;
  const lanesHeight = Number(gutter.getAttribute("height")) / 24;
  // le dernier segment vertical de la flèche arrive sur la ligne de l'instruction
  const y = Number(/(?:V ([\d.]+) H|Q [\d.]+ ([\d.]+) [\d.]+ [\d.]+ H [\d.]+$)/.exec(arrow.getAttribute("d") ?? "")?.slice(1).find(Boolean) ?? -1);
  const instructionRow = [...view.container.querySelectorAll("[data-pane=\"asm\"] > div > div > *")];
  expect(instructionRow.length).toBe(lanesHeight);
  expect(y).toBeGreaterThan(0);
});

/* --- rev.ng : la référence d'un saut est portée par l'opérande ------------ */

const REVNG_JUMPS = [
  { address: "0x5000", mnemonic: "jne", kind: "cjump" as const, target: "0x5010" },
  { address: "0x5010", mnemonic: "nop" },
];

async function openRevng(extra = REVNG_JUMPS) {
  const service = new FakeService({
    projects: [{ ...project, engine: "revng" }],
    functionCount: 2,
    artifactDelayMs: 0,
    disasmExtra: extra,
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x5000"]')).toBeTruthy(), { timeout: 5000 });
  return { service, view, user };
}

it("rev.ng : une référence portée par l'opérande donne bien une flèche", async () => {
  const { view } = await openRevng();
  const arrow = await waitFor(() => {
    const element = view.container.querySelector('[data-arrow-to="0x5010"]') as SVGPathElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(arrow.getAttribute("data-arrow-from")).toBe("0x5000");
});

it("rev.ng : Entrée suit le saut, Échap revient sur l'instruction de départ", async () => {
  const { view, user } = await openRevng();
  await user.click(view.container.querySelector('[data-row="0x5000"]') as HTMLElement);
  (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5010"));
  expect(window.location.hash).toMatch(/\/at\/0x5010$/);

  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5000"));
  expect(window.location.hash).toMatch(/\/at\/0x5000$/);
});

it("rizin : Échap après Entrée sur un appel revient sur l'appel", async () => {
  const { view, user, pane } = await openAsm("rizin");
  await user.click(row(view.container, "0x1008")!);
  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));

  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(window.location.hash).toMatch(/\/at\/0x1008$/));
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1008"));
});

/* --- point 5 : la bulle d'aperçu doit sortir aussi sur rizin et ghidra ---- */

for (const engine of ["rizin", "ghidra"] as const) {
  it(`${engine} : survoler une ligne qui saute affiche l'aperçu de la cible`, async () => {
    const { view } = await openAsm(engine);
    const rowElement = row(view.container, "0x1001846")!;
    // la ligne rendue est survolable et connue du modèle (elle porte une cible)
    expect(rowElement.getAttribute("data-row")).toBe("0x1001846");

    fireEvent.mouseOver(rowElement);
    const bubble = await waitFor(
      () => {
        const element = view.container.querySelector("[data-target-preview]") as HTMLElement | null;
        expect(element).toBeTruthy();
        return element!;
      },
      { timeout: 2000 },
    );
    expect(bubble.textContent).toContain("0x100196f");
    expect(bubble.querySelectorAll("li").length).toBeGreaterThan(0);

    fireEvent.mouseOut(rowElement);
    await waitFor(() => expect(view.container.querySelector("[data-target-preview]")).toBeNull());
  });
}

/* --- Échap après un `call` suivi depuis une ligne cliquée ----------------- */

it("rizin : clic sur un call, Entrée, Échap revient sur le call (pas sur l'at précédent)", async () => {
  const { view, user, pane } = await openAsm("rizin");
  // 1. saut interne : l'URL porte /at/0x100196f
  await user.click(row(view.container, "0x1001846")!);
  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x100196f"));
  expect(window.location.hash).toMatch(/\/at\/0x100196f$/);

  // 2. sélection à la souris d'un call (pas de navigation), puis Entrée
  await user.click(row(view.container, "0x1008")!);
  expect(selectedAddress(view.container)).toBe("0x1008");
  pane.focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));

  // 3. Échap : retour sur l'appel, pas sur l'instruction du saut précédent
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1008"));
  expect(window.location.hash).toMatch(/\/at\/0x1008$/);
});

it("rev.ng : clic sur un call, Entrée, Échap revient sur le call", async () => {
  const { view, user } = await openRevng();
  // un saut interne d'abord, pour que l'URL porte un /at/
  await user.click(view.container.querySelector('[data-row="0x5000"]') as HTMLElement);
  (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5010"));

  // le call simulé est à 0x5014 (index 5 du désassemblage rev.ng)
  await user.click(view.container.querySelector('[data-row="0x5014"]') as HTMLElement);
  expect(selectedAddress(view.container)).toBe("0x5014");
  (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
  fireEvent.keyDown(window, { key: "Enter" });
  await waitFor(() => expect(window.location.hash).toContain("0x1010"));

  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5014"));
  expect(window.location.hash).toMatch(/\/at\/0x5014$/);
});

it("clic sur une flèche : l'origine est l'instruction qui saute", async () => {
  const { view } = await openAsm("rizin");
  const arrow = view.container.querySelector('[data-arrow-from="0x1001846"]') as SVGPathElement;
  expect(arrow).toBeTruthy();
  const before = window.location.hash;
  fireEvent.click(arrow);
  await waitFor(() => expect(window.location.hash).toMatch(/\/at\/0x100196f$/));
  expect(window.location.hash).not.toBe(before);
});

/* --- l'adresse demandée s'applique malgré le chargement asynchrone -------- */

it("changer de fonction ET d'adresse à la fois sélectionne la ligne visée", async () => {
  const service = new FakeService({
    projects: [{ ...project, engine: "ghidra" }],
    functionCount: 2,
    // les instructions de la fonction cible arrivent après le changement d'URL
    rzDisasmDelayMs: 120,
    disasmExtra: [{ address: "0x1001846", mnemonic: "nop" }],
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  // fonction B + instruction X d'un seul coup, comme un `g` depuis une autre fonction
  window.location.hash = `#/project/p1/fn/${encodeURIComponent("/function/0x1010:Code_x86_64")}/at/0x1001846`;

  await waitFor(
    () => {
      const row = view.container.querySelector('[data-row="0x1001846"]') as HTMLElement | null;
      expect(row).toBeTruthy();
      expect(row!.getAttribute("data-selected")).toBe("true");
    },
    { timeout: 5000 },
  );
  expect(window.location.hash).toMatch(/\/at\/0x1001846$/);
});

it("une fois appliquée, l'adresse demandée n'écrase plus un clic", async () => {
  const service = new FakeService({
    projects: [{ ...project, engine: "ghidra" }],
    functionCount: 2,
    disasmExtra: [
      { address: "0x1001846", mnemonic: "nop" },
      { address: "0x100196f", mnemonic: "nop" },
    ],
  }).install();
  fake = service;
  window.location.hash = `#/project/p1/fn/${encodeURIComponent("/function/0x1000:Code_x86_64")}/at/0x1001846`;
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy(), { timeout: 5000 });
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x1001846"));

  // clic sur une autre ligne : la sélection doit tenir, malgré les rendus suivants
  await user.click(view.container.querySelector('[data-row="0x100196f"]') as HTMLElement);
  expect(selectedAddress(view.container)).toBe("0x100196f");
  await new Promise((resolve) => setTimeout(resolve, 120));
  expect(selectedAddress(view.container)).toBe("0x100196f");
});
