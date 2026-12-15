/**
 * L3 : l'ASM s'affiche en minuscules par défaut ; l'option « Uppercase » du menu « … » passe le
 * mnémonique et les registres en majuscules sans toucher aux noms, aux littéraux ni aux commentaires.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { ASM_CASE_KEY, resetAsmCase } from "../lib/asm-case-pref";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  resetAsmCase();
  window.location.hash = "#/";
});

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

async function openAsm() {
  fake = new FakeService({ projects: [project], functionCount: 2 }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1004"]')).toBeTruthy());
  return { view, user };
}

const row = (container: HTMLElement, address: string) =>
  (container.querySelector(`[data-row="${address}"] [data-asm-body]`) as HTMLElement).textContent!.replace(/\s+/g, " ").trim();

it("minuscules par défaut ; Uppercase met mnémonique et registres en majuscules et le mémorise", async () => {
  const { view, user } = await openAsm();
  expect(row(view.container, "0x1004")).toBe("mov edi, 0x28");
  expect(row(view.container, "0x1000")).toBe("endbr64");

  await user.click(screen.getByRole("button", { name: "More disassembly options" }));
  const box = within(screen.getByRole("group", { name: "Disassembly options" })).getByRole("checkbox", {
    name: "Uppercase mnemonics and registers",
  }) as HTMLInputElement;
  expect(box.checked).toBe(false);
  await user.click(box);

  await waitFor(() => expect(row(view.container, "0x1004")).toBe("MOV EDI, 0x28"));
  expect(row(view.container, "0x1000")).toBe("ENDBR64"); // ligne sans jetons : repli sur le mnémonique
  expect(row(view.container, "0x1008")).toBe("RET");
  expect(window.localStorage.getItem(ASM_CASE_KEY)).toBe("upper");

  await user.click(box);
  await waitFor(() => expect(row(view.container, "0x1004")).toBe("mov edi, 0x28"));
});

it("les commentaires gardent leur casse en majuscules", async () => {
  const { view, user } = await openAsm();
  await user.click(screen.getByRole("button", { name: "More disassembly options" }));
  await user.click(screen.getByRole("checkbox", { name: "Uppercase mnemonics and registers" }));
  await waitFor(() => expect(row(view.container, "0x1004")).toBe("MOV EDI, 0x28"));

  await user.click(view.container.querySelector('[data-row="0x1004"]') as HTMLElement);
  await user.keyboard(";");
  const input = await screen.findByRole("textbox", { name: "Comment" });
  await user.type(input, "keep Mixed case edi{Control>}{Enter}{/Control}");
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1004"]')!.textContent).toContain("keep Mixed case edi"));
  expect(row(view.container, "0x1004")).toBe("MOV EDI, 0x28");
});

it("la préférence est lue au démarrage", async () => {
  window.localStorage.setItem(ASM_CASE_KEY, "upper");
  resetAsmCase();
  const { view } = await openAsm();
  expect(row(view.container, "0x1004")).toBe("MOV EDI, 0x28");
});
