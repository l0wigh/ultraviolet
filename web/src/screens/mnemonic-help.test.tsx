/**
 * Explication des mnémoniques en commentaire (façon x64dbg) : rendu, ordre des
 * commentaires, interrupteur, préférence partagée et raccourci Shift+E.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { EXPLAIN_KEY, readExplainPreference, setExplainPreference, useExplainPreference } from "../lib/asm-explain-pref";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  setExplainPreference(false);
  window.location.hash = "#/";
});

const project = {
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** `0x1001846` : un `lea` qui référence la chaîne « password: ». */
const STRING_REF = {
  address: "0x1001846",
  mnemonic: "lea",
  kind: "other" as const,
  ref: { kind: "string" as const, address: "0x1002004", text: "password: " },
};

async function openAsm(extra: unknown[] = [STRING_REF]) {
  fake = new FakeService({
    projects: [project],
    functionCount: 2,
    disasmExtra: extra as never,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());
  return { view, user };
}

function helpOf(container: HTMLElement, mnemonic?: string): HTMLElement | null {
  const selector = mnemonic ? `[data-mnemonic-help="${mnemonic}"]` : "[data-mnemonic-help]";
  return container.querySelector(selector) as HTMLElement | null;
}

it("l'explication est masquée par défaut", async () => {
  const { view } = await openAsm();
  expect(helpOf(view.container)).toBeNull();
  expect((screen.getByLabelText("Show mnemonic explanations") as HTMLInputElement).checked).toBe(false);
  expect(readExplainPreference()).toBe(false);
});

it("l'interrupteur Explain affiche l'explication et la mémorise", async () => {
  const { view, user } = await openAsm();
  await user.click(screen.getByLabelText("Show mnemonic explanations"));

  const help = await waitFor(() => {
    const element = helpOf(view.container, "lea");
    expect(element).toBeTruthy();
    return element!;
  });
  expect(help.textContent).toBe("; Load effective address");
  expect(help.className).toContain("italic");
  expect(help.getAttribute("title")).toContain("effective address");
  expect(window.localStorage.getItem(EXPLAIN_KEY)).toBe("1");

  await user.click(screen.getByLabelText("Show mnemonic explanations"));
  await waitFor(() => expect(helpOf(view.container)).toBeNull());
  expect(window.localStorage.getItem(EXPLAIN_KEY)).toBe("0");
});

it("Shift+E bascule l'explication", async () => {
  const { view } = await openAsm();
  const pane = view.container.querySelector('[data-pane="asm"]') as HTMLElement;
  pane.focus();

  fireEvent.keyDown(window, { key: "E", shiftKey: true });
  await waitFor(() => expect(helpOf(view.container, "lea")).toBeTruthy());

  fireEvent.keyDown(window, { key: "E", shiftKey: true });
  await waitFor(() => expect(helpOf(view.container)).toBeNull());
});

it("ordre des commentaires : utilisateur, référence, explication", async () => {
  const { view, user } = await openAsm();
  await user.click(screen.getByLabelText("Show mnemonic explanations"));

  // commentaire utilisateur sur la ligne qui porte déjà une référence
  await user.click(view.container.querySelector('[data-row="0x1001846"]') as HTMLElement);
  fireEvent.keyDown(window, { key: ";" });
  const input = await screen.findByLabelText("Line comment");
  await user.type(input, "mine{Enter}");

  const comment = await waitFor(() => {
    // le commentaire de la ligne éditée, pas celui de la première ligne
    const element = view.container.querySelector('[data-row="0x1001846"] [data-asm-comment]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  const parts = [...comment.querySelectorAll("[data-inline-ref], [data-mnemonic-help], span")]
    .map((element) => element.textContent ?? "")
    .filter((text) => text.startsWith(";"));
  // ordre imposé, séparés par ·
  expect(comment.textContent).toContain("; mine");
  const text = comment.textContent ?? "";
  expect(text.indexOf("; mine")).toBeLessThan(text.indexOf('; "password: "'));
  expect(text.indexOf('; "password: "')).toBeLessThan(text.indexOf("; Load effective address"));
  expect(text).toContain(" · ");
  expect(parts.length).toBeGreaterThanOrEqual(3);
});

/** Sonde : deux composants qui lisent la même préférence. */
function Probe({ name }: { name: string }) {
  const explain = useExplainPreference();
  return <span data-probe={name}>{explain ? "on" : "off"}</span>;
}

it("la préférence est partagée entre deux vues montées", async () => {
  const view = render(
    <div>
      <Probe name="asm" />
      <Probe name="listing" />
    </div>,
  );
  const read = () =>
    [...view.container.querySelectorAll("[data-probe]")].map((element) => element.textContent).join(",");
  expect(read()).toBe("off,off");

  setExplainPreference(true);
  await waitFor(() => expect(read()).toBe("on,on"));
});
