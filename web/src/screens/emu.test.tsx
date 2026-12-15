/**
 * Mode Debug de l'émulation (bloc E3) : boîte de démarrage, barre de commandes,
 * ligne courante, points d'arrêt, registres, console et long-poll.
 *
 * Le démon n'est pas mergé : tout passe par le faux service, sur les routes du
 * contrat (`docs/CONTRACT-emu.md`).
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { resetLayoutPrefs } from "../lib/layout-prefs";
import { defaultDebugDrawerHeight } from "../components/DebugDrawer";
import { breakpointsKey } from "../lib/use-emu";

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

async function openWorkspace(options: { switchFunction?: boolean; listing?: boolean } = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    // 0xffc : début de fonction ; `g 0x1001846` vise une instruction au milieu (vue ASM)
    disasmExtra: [
      { address: "0xffc", mnemonic: "nop" },
      { address: "0x1001846", mnemonic: "nop" },
    ],
    // variante « changer de fonction » : `pc` appartient à 0x1010 ; par défaut
    // `pc` n'est dans aucune fonction connue, donc `g <pc>` ouvre le Listing
    resolveTo: options.listing
      ? {}
      : {
          "0x1001846": {
            kind: "instruction" as const,
            function: options.switchFunction ? "/function/0x1010:Code_x86_64" : "/function/0x1000:Code_x86_64",
            address: "0x1001846",
          },
        },
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  // les lignes ASM (marqueur pc, pastilles) vivent dans l'onglet Disassembly
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy(), { timeout: 5000 });
  return { view, user };
}

/** Ouvre la boîte de démarrage et lance la session. */
async function startSession(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Debug" }));
  await screen.findByRole("dialog", { name: "Start debug session" });
  await user.click(screen.getByRole("button", { name: "Start emulation" }));
  await screen.findByRole("toolbar", { name: "Debug controls" });
}

describe("démarrage (point 1)", () => {
  it("le bouton Debug ouvre la boîte et démarre une session", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    expect(screen.getByRole("toolbar", { name: "Debug controls" })).toBeTruthy();
    // le tiroir s'ouvre et montre les registres
    expect(await screen.findByRole("tab", { name: "Registers" })).toBeTruthy();
    expect(fake?.emuStarts.length).toBe(1);
  });

  it("F9 sans session ouvre la même boîte", async () => {
    await openWorkspace();
    fireEvent.keyDown(window, { key: "F9" });
    expect(await screen.findByRole("dialog", { name: "Start debug session" })).toBeTruthy();
  });

  it("F9 en session continue", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    const before = fake!.calls.filter((call) => call.url.includes("/emu/continue")).length;
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() =>
      expect(fake!.calls.filter((call) => call.url.includes("/emu/continue")).length).toBe(before + 1),
    );
  });
});

describe("exécution (points 2 et 5)", () => {
  it("F7 fait un pas, F8 un pas par-dessus, Shift+F8 sort de la fonction", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    const count = (suffix: string) => fake!.calls.filter((call) => call.url.endsWith(`/emu${suffix}`)).length;

    fireEvent.keyDown(window, { key: "F7" });
    await waitFor(() => expect(count("/step")).toBe(1));

    fireEvent.keyDown(window, { key: "F8" });
    await waitFor(() => expect(count("/step-over")).toBe(1));

    fireEvent.keyDown(window, { key: "F8", shiftKey: true });
    await waitFor(() => expect(count("/step-out")).toBe(1));
  });

  it("Shift+F7 remonte d'un pas et Shift+F5 arrête", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    // un pas d'abord : sans historique, stepBack est refusé
    fireEvent.keyDown(window, { key: "F7" });
    await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/emu/step"))).toBe(true));

    fireEvent.keyDown(window, { key: "F7", shiftKey: true });
    await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/emu/step-back"))).toBe(true));

    fireEvent.keyDown(window, { key: "F5", shiftKey: true });
    await waitFor(() => expect(screen.queryByRole("toolbar", { name: "Debug controls" })).toBeNull());
  });

  it("F4 exécute jusqu'à l'instruction sélectionnée", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    const row = view.container.querySelector('[data-row="0x1001846"]') as HTMLElement;
    expect(row).toBeTruthy();
    await user.click(row);

    fireEvent.keyDown(window, { key: "F4" });
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.url.endsWith("/emu/run-to"));
      expect(call).toBeTruthy();
      expect(String(call!.body)).toContain("0x1001846");
    });
  });
});

describe("ligne courante (point 3)", () => {
  it("marque la ligne du pc avec ▶ et le fond dédié", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    // continuer place le pc sur une instruction du listing (0x1001846)
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => {
      const line = view.container.querySelector('[data-emu-pc="true"]');
      expect(line).toBeTruthy();
      expect(line!.querySelector("[data-emu-pc-marker]")).toBeTruthy();
    });
  });

  it("hors session, aucune ligne n'est marquée", async () => {
    const { view } = await openWorkspace();
    expect(view.container.querySelector("[data-emu-pc]")).toBeNull();
    expect(view.container.querySelector("[data-debug-bar]")).toBeNull();
  });
});

describe("points d'arrêt (point 4)", () => {
  it("F2 pose puis retire un point d'arrêt et le mémorise par projet", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    const row = view.container.querySelector('[data-row="0x1001846"]') as HTMLElement;
    await user.click(row);

    fireEvent.keyDown(window, { key: "F2" });
    await waitFor(() => {
      const stored = window.localStorage.getItem(breakpointsKey("p1"));
      expect(stored).toContain("0x1001846");
    });
    await waitFor(() => expect(view.container.querySelector('[data-emu-bp="true"]')).toBeTruthy());

    fireEvent.keyDown(window, { key: "F2" });
    await waitFor(() => expect(window.localStorage.getItem(breakpointsKey("p1"))).toBe("[]"));
  });

  it("g puis F2 pose le point d'arrêt sur la ligne atteinte", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.type(field, "0x1001846{Enter}");
    await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"][data-selected="true"]')).toBeTruthy());

    fireEvent.keyDown(window, { key: "F2" });
    await waitFor(() =>
      expect(view.container.querySelector('[data-row="0x1001846"][data-emu-bp="true"]')).toBeTruthy(),
    );
    expect(window.localStorage.getItem(breakpointsKey("p1"))).toContain("0x1001846");
  });

  it("flèche bas puis F2 pose le point d'arrêt sur la ligne suivante", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    // la sélection de départ est relue après la navigation du suivi de pc
    await waitFor(() => expect(view.container.querySelector('[data-pane="asm"] [data-row]')).toBeTruthy());
    const rows = [...view.container.querySelectorAll("[data-pane=\"asm\"] [data-row]")] as HTMLElement[];
    (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
    await user.click(rows[0]);
    const next = rows[1];
    fireEvent.keyDown(window, { key: "ArrowDown" });

    await waitFor(() => expect(view.container.querySelector(`[data-row="${next.dataset.row}"][data-selected="true"]`)).toBeTruthy());
    fireEvent.keyDown(window, { key: "F2" });
    // la ligne suivante reçoit le point d'arrêt (la pastille se pose sur la ligne
    // sélectionnée, quelle que soit la fonction affichée)
    await waitFor(() => expect(window.localStorage.getItem(breakpointsKey("p1"))).toContain(next.dataset.row!));
    expect(view.container.querySelector(`[data-emu-bp="true"]`)).toBeTruthy();
  });

  it("F2 pose un point d'arrêt sans session (on les pose avant de démarrer)", async () => {
    const { view, user } = await openWorkspace();
    // aucune session : pas de barre Debug
    expect(view.container.querySelector("[data-debug-bar]")).toBeNull();
    const row = view.container.querySelector('[data-row="0x1001846"]') as HTMLElement;
    await user.click(row);

    fireEvent.keyDown(window, { key: "F2" });
    await waitFor(() =>
      expect(view.container.querySelector('[data-row="0x1001846"][data-emu-bp="true"]')).toBeTruthy(),
    );
    expect(window.localStorage.getItem(breakpointsKey("p1"))).toContain("0x1001846");
    // aucune route d'émulation appelée : tout est local avant le démarrage
    expect(fake!.calls.some((call) => call.url.includes("/emu/breakpoints"))).toBe(false);
  });

  it("les points d'arrêt posés hors session sont reposés au démarrage", async () => {
    const { view, user } = await openWorkspace();
    await user.click(view.container.querySelector('[data-row="0x1001846"]') as HTMLElement);
    fireEvent.keyDown(window, { key: "F2" });
    await waitFor(() => expect(window.localStorage.getItem(breakpointsKey("p1"))).toContain("0x1001846"));

    await startSession(user);
    await waitFor(() =>
      expect(fake!.calls.some((call) => call.url.endsWith("/emu/breakpoints") && String(call.body).includes("0x1001846"))).toBe(true),
    );
  });

  it("sur exited, F9 rouvre la boîte préremplie au lieu de continuer", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    // un démarrage avec stdin : la boîte doit le retrouver
    fireEvent.keyDown(window, { key: "F5", shiftKey: true });
    await waitFor(() => expect(screen.queryByRole("toolbar", { name: "Debug controls" })).toBeNull());

    fireEvent.keyDown(window, { key: "F9" });
    await user.type(await screen.findByLabelText("Stdin"), "AAAA{Enter}");
    await user.click(screen.getByRole("button", { name: "Start emulation" }));
    await screen.findByRole("toolbar", { name: "Debug controls" });

    fake!.emuExitOnContinue = true;
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain("exited"));

    const before = fake!.calls.filter((call) => call.url.endsWith("/emu/continue")).length;
    fireEvent.keyDown(window, { key: "F9" });
    const dialog = await screen.findByRole("dialog", { name: "Start debug session" });
    expect(dialog).toBeTruthy();
    // préremplie avec le dernier stdin
    expect((screen.getByLabelText("Stdin") as HTMLTextAreaElement).value).toContain("AAAA");
    expect(fake!.calls.filter((call) => call.url.endsWith("/emu/continue")).length).toBe(before);
  });

  it("le clic droit sur la pastille ouvre Condition / Action", async () => {
    const { view, user } = await openWorkspace();
    window.localStorage.setItem(breakpointsKey("p1"), JSON.stringify([{ address: "0x1001846" }]));
    fake!.uninstall();
    fake = new FakeService({
      projects: [project],
      functionCount: 3,
      disasmExtra: [{ address: "0x1001846", mnemonic: "nop" }],
      // `pc` appartient à la fonction 0x2000, pas à celle affichée au départ
      resolveTo: {
        "0x1001846": { kind: "instruction", function: "/function/0x1010:Code_x86_64", address: "0x1001846" },
      },
    }).install();
    window.location.hash = "#/project/p1";
    view.unmount();
    const again = render(<App />);
    await waitFor(() => expect(again.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(again.container.querySelector("[data-row]")).toBeTruthy(), { timeout: 5000 });
    await startSession(user);

    const pip = again.container.querySelector("[data-emu-bp-pip]") as HTMLElement;
    expect(pip).toBeTruthy();
    fireEvent.contextMenu(pip);
    const dialog = await screen.findByRole("dialog", { name: "Breakpoint 0x1001846" });
    expect(dialog).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Breakpoint condition"), { target: { value: "rcx==0" } });
    fireEvent.change(screen.getByLabelText("Breakpoint action register"), { target: { value: "ZF" } });
    fireEvent.change(screen.getByLabelText("Breakpoint action value"), { target: { value: "1" } });
    fireEvent.click(screen.getByLabelText("Breakpoint auto continue"));
    fireEvent.click(screen.getByRole("button", { name: "Save breakpoint" }));

    await waitFor(() => {
      const stored = window.localStorage.getItem(breakpointsKey("p1")) ?? "";
      expect(stored).toContain("rcx==0");
      expect(stored).toContain("ZF");
      expect(stored).toContain("autoContinue");
    });
  });
});

describe("registres (point 6)", () => {
  it("un clic sur un drapeau envoie POST /registers avec ZF", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Registers" }));
    const flag = await screen.findByRole("button", { name: "Toggle flag ZF" });
    await user.click(flag);
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.url.endsWith("/emu/registers"));
      expect(call).toBeTruthy();
      expect(String(call!.body)).toContain('"ZF"');
      // un drapeau s'écrit "0"/"1" : le service ignore "0x1" en silence
      expect(String(call!.body)).toBe('{"name":"ZF","value":"1"}');
    });
  });
});

describe("sortie de session (point 2)", () => {
  it("relit /output à l'arrêt : la sortie arrivée avant exited s'affiche", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Console" }));
    fake!.emuExitOnContinue = true;
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain("exited"));
    await waitFor(() =>
      expect(document.querySelector("[data-emu-console]")?.textContent ?? "").toContain("Correct!"),
    );
  });
});

describe("suivi de pc hors de la fonction affichée", () => {
  it("ouvre la fonction qui contient pc (comme g) et y place le marqueur", async () => {
    const { view, user } = await openWorkspace({ switchFunction: true });
    await startSession(user);
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => {
      // la vue a changé de fonction : la cible est 0x1001846 dans 0x2000
      const marker = view.container.querySelector('[data-emu-pc="true"]');
      expect(marker).toBeTruthy();
      expect(marker!.getAttribute("data-row")).toBe("0x1001846");
    });
    expect(window.location.hash).toContain("0x1010");
  });
});

describe("suivi de pc par onglet (point 3)", () => {
  // le test monte tout l'espace de travail en jsdom : ~4,7 s avant G5, ~5,6 s après, trop juste pour 5 s
  it("onglet Listing : il navigue jusqu'à pc à l'arrêt", async () => {
    const { view, user } = await openWorkspace({ listing: true });
    // un `g` hors fonction ouvre le Listing (l'onglet n'existe qu'à ce moment)
    (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.type(field, "0x9900{Enter}");
    const listing = await screen.findByRole("button", { name: "Listing" });
    await user.click(listing);

    await startSession(user);
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"][data-emu-pc="true"]')).toBeTruthy());
    // le listing a suivi pc (le défilement lui-même est couvert par le test
    // « Listing déjà ouvert sur une autre adresse »)
    await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x1001846"]')).toBeTruthy());
  }, 15_000);

  it("onglet C : on bascule sur l'ASM pour montrer le marqueur", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByRole("button", { name: "C" }));
    await startSession(user);
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true"),
    );
  });
});

describe("Listing déjà ouvert sur une autre adresse (recette)", () => {
  it("l'arrêt déplace le listing sur pc, ligne centrée et visible", async () => {
    const { view, user } = await openWorkspace({ listing: true });
    // on ouvre le Listing ailleurs, comme dans le parcours g 0x1001922
    (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.type(field, "0x9900{Enter}");
    await user.click(await screen.findByRole("button", { name: "Listing" }));
    await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy());

    await startSession(user);
    fireEvent.keyDown(window, { key: "F9" });

    const scroller = view.container.querySelector('[data-pane="listing"]') as HTMLElement;
    Object.defineProperty(scroller, "clientHeight", { value: 400, configurable: true });
    await waitFor(() => {
      const row = view.container.querySelector('[data-row="0x1001846"][data-emu-pc="true"]');
      expect(row).toBeTruthy();
      const rows = [...view.container.querySelectorAll('[data-pane="listing"] [data-row]')];
      const top = rows.indexOf(row as HTMLElement) * 27;
      expect(scroller.scrollTop).toBeLessThanOrEqual(top);
      expect(top + 27).toBeLessThanOrEqual(scroller.scrollTop + 400);
    });
  });
});

describe("console (point 8)", () => {
  it("Entrée envoie la ligne suivie de \\n à /stdin", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Console" }));
    const field = await screen.findByLabelText("Emulation stdin");
    await user.type(field, "hello{Enter}");
    await waitFor(() => expect(fake!.emuStdin).toContain("hello\n"));
  });
});

describe("long-poll et disposition (points 9 et 10)", () => {
  it("le tiroir est fermable et sa hauteur par défaut se calcule", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    const drawer = await waitFor(() => {
      const element = view.container.querySelector("[data-debug-drawer]") as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    // onglets + eflags + cinq lignes de registres + châssis du panneau
    expect(drawer.style.height).toBe(`${defaultDebugDrawerHeight(18, 24, 24)}px`);
    const handle = drawer.querySelector('[role="separator"]') as HTMLElement;
    expect(handle.getAttribute("aria-orientation")).toBe("horizontal");
    expect(Number(handle.getAttribute("aria-valuemin"))).toBe(defaultDebugDrawerHeight(18, 24, 24));

    await user.click(screen.getByRole("button", { name: "Close debug drawer" }));
    await waitFor(() => expect(view.container.querySelector("[data-debug-drawer]")).toBeNull());
  });

  it("arrête le long-poll au démontage", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await waitFor(() => expect(fake!.calls.some((call) => call.url.includes("/emu/state?after="))).toBe(true));
    const before = fake!.calls.filter((call) => call.url.includes("/emu/state")).length;
    view.unmount();
    await new Promise((resolve) => window.setTimeout(resolve, 60));
    const after = fake!.calls.filter((call) => call.url.includes("/emu/state")).length;
    expect(after).toBe(before);
  });
});
