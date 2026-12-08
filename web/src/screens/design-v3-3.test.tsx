/**
 * Design v3, lot 3 : le dock du bas (barre de commande à gauche, patch à droite),
 * le mode uv> / rz> et le tiroir flottant.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { commandModeKey } from "../components/CommandBar";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.sessionStorage.clear();
  window.location.hash = "#/";
});

const project = (engine: "ghidra" | "rizin" | "revng") => ({
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "f".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

async function open(engine: "ghidra" | "rizin" | "revng") {
  fake = new FakeService({ projects: [project(engine)], functionCount: 2 }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector("[data-command-bar]")).toBeTruthy());
  return { view, user, service: fake };
}

const input = () => screen.getByLabelText("Command line") as HTMLInputElement;
const modeButton = () => screen.getByLabelText(/^Command mode/);

describe("dock inversé", () => {
  it("commande à gauche, actions de patch à droite, dans la même rangée", async () => {
    const { view } = await open("rizin");
    const dock = view.container.querySelector("[data-dock]") as HTMLElement;
    expect(dock.className).toContain("uv-island");
    const row = dock.querySelector("[data-dock-command]")!.parentElement as HTMLElement;
    expect(row.className).toContain("min-[1100px]:flex-nowrap");
    const children = [...row.children];
    expect(children[0].hasAttribute("data-dock-command")).toBe(true);
    // la PatchBar n'est plus un étage séparé : elle est dans la rangée, après la commande
    expect(dock.querySelector("[data-patch-bar]") === null || children.indexOf(dock.querySelector("[data-patch-bar]") as Element) === 1).toBe(true);
  });
});

describe("bascule uv> / rz>", () => {
  it("n'existe pas hors Rizin (rev.ng et Ghidra restent en uv>)", async () => {
    for (const engine of ["revng", "ghidra"] as const) {
      const { view } = await open(engine);
      expect(screen.queryByLabelText(/^Command mode/)).toBeNull();
      expect(screen.getByText("uv>")).toBeTruthy();
      fireEvent.keyDown(window, { key: ".", ctrlKey: true });
      expect(screen.getByText("uv>")).toBeTruthy();
      expect(screen.queryByText("rz>")).toBeNull();
      view.unmount();
      fake?.uninstall();
      window.localStorage.clear();
    }
  });

  it("Ctrl+. bascule sur Rizin et le mode est mémorisé par projet", async () => {
    await open("rizin");
    expect(screen.getByText("uv>")).toBeTruthy();
    fireEvent.keyDown(window, { key: ".", ctrlKey: true });
    await waitFor(() => expect(screen.getByText("rz>")).toBeTruthy());
    expect(window.localStorage.getItem(commandModeKey("p1"))).toBe("rz");
    fireEvent.keyDown(window, { key: ".", ctrlKey: true });
    await waitFor(() => expect(screen.getByText("uv>")).toBeTruthy());
    expect(window.localStorage.getItem(commandModeKey("p1"))).toBe("uv");
  });

  it("un clic sur l'invite bascule ; le mode mémorisé est repris à l'ouverture", async () => {
    const first = await open("rizin");
    fireEvent.click(modeButton());
    await waitFor(() => expect(screen.getByText("rz>")).toBeTruthy());
    first.view.unmount();
    fake?.uninstall();
    await open("rizin");
    expect(screen.getByText("rz>")).toBeTruthy();
  });
});

describe("tiroir d'aide", () => {
  it("« ? » liste les commandes uv> ; un clic préremplit sans exécuter", async () => {
    const { service, user } = await open("revng");
    await user.click(screen.getByLabelText("Help: uv commands"));
    const drawer = await screen.findByRole("dialog", { name: "uv> commands" });
    expect(drawer.className).toContain("bg-island");
    const posts = () => service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/command").length;
    const before = posts();
    await user.click(within(drawer).getByLabelText("Prefill goto"));
    await waitFor(() => expect(input().value).toBe("goto "));
    expect(screen.queryByRole("dialog", { name: "uv> commands" })).toBeNull();
    expect(posts()).toBe(before);
    expect(document.activeElement).toBe(input());
  });

  it("le focus entre dans le tiroir ; Échap le ferme et rend le focus au champ", async () => {
    const { user } = await open("revng");
    await user.click(screen.getByLabelText("Help: uv commands"));
    const drawer = await screen.findByRole("dialog", { name: "uv> commands" });
    await waitFor(() => expect(drawer.contains(document.activeElement)).toBe(true));
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "uv> commands" })).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(input()));
  });

  it("un clic hors du tiroir le ferme", async () => {
    const { user } = await open("revng");
    await user.click(screen.getByLabelText("Help: uv commands"));
    await screen.findByRole("dialog", { name: "uv> commands" });
    fireEvent.mouseDown(document.body);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "uv> commands" })).toBeNull());
  });

  it("en rz>, l'aide montre la liste blanche", async () => {
    const { user } = await open("rizin");
    fireEvent.click(modeButton());
    await user.click(screen.getByLabelText("Help: rz commands"));
    const drawer = await screen.findByRole("dialog", { name: "rz> commands" });
    await user.click(within(drawer).getByLabelText("Prefill px"));
    await waitFor(() => expect(input().value).toBe("px "));
  });
});

describe("sortie rz>", () => {
  it("affiche la sortie dans le tiroir, avec Copy", async () => {
    const { service, user } = await open("rizin");
    const written: string[] = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: async (text: string) => void written.push(text) },
    });
    fireEvent.click(modeButton());
    await user.type(input(), "afl{Enter}");
    const call = await waitFor(() => {
      const found = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/command");
      expect(found).toBeTruthy();
      return found!;
    });
    expect(JSON.parse(String(call.body))).toEqual({ line: "afl", mode: "rz" });
    const drawer = await screen.findByRole("region", { name: "Command output" });
    expect(drawer.className).toContain("bg-island");
    const pre = drawer.querySelector("[data-rz-output]") as HTMLElement;
    expect(pre.textContent).toContain("0x00401010  second line");
    expect(pre.className).toContain("font-mono");
    await user.click(within(drawer).getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(written[0]).toContain("second line"));
  });

  it("Échap ferme le tiroir de sortie et le focus reste dans le champ", async () => {
    const { user } = await open("rizin");
    fireEvent.click(modeButton());
    await user.type(input(), "afl{Enter}");
    await screen.findByRole("region", { name: "Command output" });
    fireEvent.keyDown(input(), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("region", { name: "Command output" })).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(input()));
  });

  it("un refus s'affiche en rouge dans le résultat du dock et dans le tiroir", async () => {
    const { user } = await open("rizin");
    fireEvent.click(modeButton());
    await user.type(input(), "w 90 @ 0x401000{Enter}");
    await waitFor(() => {
      const result = document.querySelector("[data-command-result='error']") as HTMLElement;
      expect(result.textContent).toContain("not allowed");
      expect(result.className).toContain("text-danger");
    });
    const output = document.querySelector("[data-rz-output]") as HTMLElement;
    expect(output.className).toContain("text-danger");
  });
});

describe("patch en Split rev.ng", () => {
  it("le DisasmView du Split reçoit onCommand : Shift+A / Shift+N envoient la commande", async () => {
    const { view, user, service } = await open("revng");
    await user.click(screen.getByRole("button", { name: "Split" }));
    await waitFor(() => expect(view.container.querySelectorAll("[data-split-pane]").length).toBe(2));
    const pane = view.container.querySelector("[data-split-pane='asm']") as HTMLElement;
    await waitFor(() => expect(pane.querySelector("[data-row]")).toBeTruthy());
    const row = pane.querySelector("[data-row]") as HTMLElement;
    const address = row.getAttribute("data-row")!;
    fireEvent.click(row);
    const sent = () =>
      service.calls.filter((entry) => entry.method === "POST" && entry.url === "/api/uv/command").map((entry) => JSON.parse(String(entry.body)).line);
    fireEvent.keyDown(window, { key: "N", shiftKey: true });
    await waitFor(() => expect(sent()).toContain(`nop ${address}`));
    // les actions du dock (à droite) passent par la même commande
    const toolbar = await screen.findByRole("toolbar", { name: "Patch instruction" });
    expect(within(toolbar).getByRole("button", { name: /NOP/ })).toBeTruthy();
    expect(view.container.querySelector("[data-dock]")!.contains(toolbar)).toBe(true);
    await waitFor(() => expect(sent().length).toBe(1));
    fireEvent.click(within(toolbar).getByRole("button", { name: /NOP/ }));
    await waitFor(() => expect(sent().length).toBe(2));
  });
});

describe("popup de sortie unique (uv> et rz>)", () => {
  it("une commande uv> à sortie ouvre le popup, sans zone ni Clear dans le dock", async () => {
    const { service, user } = await open("rizin");
    service.nextCommandEffects = { reload: false, functionsChanged: false, navigate: null };
    service.nextCommandOutput = "0x401000 main\n0x401020 helper";
    await user.type(input(), "xrefs main{Enter}");
    const popup = await screen.findByRole("region", { name: "Command output" });
    expect(popup.getAttribute("data-command-popup")).toBe("");
    expect(popup.textContent).toContain("uv> xrefs main");
    expect(popup.textContent).toContain("helper");
    expect(within(popup).getByRole("button", { name: "Copy" })).toBeTruthy();
    expect(within(popup).getByRole("button", { name: "Close output" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Clear output" })).toBeNull();
    expect(document.querySelector("[data-command-output]")).toBeNull();
    expect(document.querySelector("[data-command-result='ok']")?.textContent).toContain("stdout");
  });

  it("une commande sans sortie (navigation) n'ouvre pas de popup", async () => {
    const { service, user } = await open("rizin");
    service.nextCommandEffects = { reload: false, functionsChanged: false, navigate: "/function/0x1000:Code_x86_64" };
    await user.type(input(), "g main{Enter}");
    await waitFor(() => expect(document.querySelector("[data-command-result='ok']")).toBeTruthy());
    expect(screen.queryByRole("region", { name: "Command output" })).toBeNull();
  });

  it("Échap ferme, le clic sur l'état rouvre, une nouvelle commande remplace le contenu", async () => {
    const { user } = await open("rizin");
    fireEvent.click(modeButton());
    await user.type(input(), "afl{Enter}");
    await screen.findByRole("region", { name: "Command output" });
    fireEvent.keyDown(input(), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("region", { name: "Command output" })).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(input()));

    await user.click(document.querySelector("[data-command-result]") as HTMLElement);
    const reopened = await screen.findByRole("region", { name: "Command output" });
    expect(reopened.textContent).toContain("rz> afl");

    await user.type(input(), "px 16{Enter}");
    await waitFor(() => expect(document.querySelector("[data-rz-output]")?.textContent).toContain("px 16"));
    expect(document.querySelectorAll("[data-command-popup]")).toHaveLength(1);

    fireEvent.mouseDown(document.body);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Command output" })).toBeNull());
  });
});
