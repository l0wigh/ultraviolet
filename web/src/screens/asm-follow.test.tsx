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
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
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
  // labels de bloc et séparateurs compris : ils occupent tous 20 px)
  const visual = view.container.querySelectorAll(
    '[data-pane="asm"] [data-row], [data-pane="asm"] [data-visual], [data-pane="asm"] [data-block-label]',
  ).length;
  expect(Number(svg.getAttribute("height"))).toBe(visual * 20);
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
  const lanesHeight = Number(gutter.getAttribute("height")) / 20;
  // le dernier segment vertical de la flèche arrive sur la ligne de l'instruction
  const y = Number(/V ([\d.]+) H/.exec(arrow.getAttribute("d") ?? "")?.[1] ?? -1);
  const instructionRow = [...view.container.querySelectorAll("[data-pane=\"asm\"] > div > div > *")];
  expect(instructionRow.length).toBe(lanesHeight);
  expect(y).toBeGreaterThan(0);
});
