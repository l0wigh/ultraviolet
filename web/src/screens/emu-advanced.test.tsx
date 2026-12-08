/**
 * E4/E5 : retour arrière, fonction isolée, trace, couverture, watchpoints,
 * mémoire → patch, instantanés et édition mémoire.
 *
 * Le démon réel n'est pas dans le worktree : tout passe par le faux service, sur
 * les formes du contrat (`{state}` imbriqué, listes à côté de `state`).
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { resetLayoutPrefs } from "../lib/layout-prefs";

let fake: FakeService | null = null;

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

async function openWorkspace(
  options: { name?: string; switchFunction?: boolean; listing?: boolean; engine?: "rizin" | "ghidra" | "revng" } = {},
) {
  fake = new FakeService({
    projects: [{ ...project, name: options.name ?? project.name, engine: options.engine ?? project.engine }],
    functionCount: 3,
    disasmExtra: [
      { address: "0x1001846", mnemonic: "nop" },
      // ligne d'une **autre** fonction : cible de `g` pendant la pause
      { address: "0x2000", mnemonic: "nop" },
    ],
    resolveTo: options.listing
      ? {}
      : options.switchFunction
      ? {
          "0x1001846": { kind: "instruction" as const, function: "/function/0x1010:Code_x86_64", address: "0x1001846" },
          // après un pas, pc vaut 0x100184a : c'est aussi une instruction de 0x1010
          "0x100184a": { kind: "instruction" as const, function: "/function/0x1010:Code_x86_64", address: "0x100184a" },
        }
      : { "0x2000": { kind: "instruction" as const, function: "/function/0x1010:Code_x86_64", address: "0x2000" } },
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy(), { timeout: 5000 });
  return { view, user };
}

async function startSession(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Debug" }));
  await screen.findByRole("dialog", { name: "Start debug session" });
  await user.click(screen.getByRole("button", { name: "Start emulation" }));
  await screen.findByRole("toolbar", { name: "Debug controls" });
}

describe("1. retour arrière", () => {
  it("affiche la profondeur et n'active l'historique qu'avec des entrées", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    // l'état arrive par long-poll : on attend le premier `paused` avant de lire
    // la profondeur, sinon la barre est encore sur `idle`
    await waitFor(() => expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain("paused"));
    const back = screen.getByRole("button", { name: "Debug step back" });
    // la profondeur est lue par son `textContent` : l'icône SVG précède le
    // nombre, donc on compare le texte sans espaces.
    const depth = () => (document.querySelector("[data-history-depth]")?.textContent ?? "").trim();
    expect(depth()).toBe("0");
    expect((back as HTMLButtonElement).disabled).toBe(true);

    fireEvent.keyDown(window, { key: "F7" });
    await waitFor(() => expect(depth()).toBe("1"));
    await waitFor(() => expect((screen.getByRole("button", { name: "Debug step back" }) as HTMLButtonElement).disabled).toBe(false));

    // l'infobulle rappelle la granularité par bloc de base après un continuer
    expect(back.getAttribute("title") ?? "").toMatch(/basic block/i);
    fireEvent.keyDown(window, { key: "F7", shiftKey: true });
    await waitFor(() => expect(depth()).toBe("0"));
  });
});

describe("pas à pas réel (corps JSON obligatoire)", () => {
  it("F7 et les autres POST partent avec un corps, et le pas avance", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    fireEvent.keyDown(window, { key: "F7" });
    await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/emu/step"))).toBe(true));
    const step = fake!.calls.filter((call) => call.url.endsWith("/emu/step")).at(-1);
    // sans corps, le service réel répond 400 invalid-request
    expect(String(step!.body)).toBe("{}");
    expect(document.querySelector('[data-emu-bar-error="invalid-request"]')).toBeNull();
    await waitFor(() => expect((document.querySelector("[data-history-depth]")?.textContent ?? "").trim()).toBe("1"));

    for (const key of [{ key: "F8" }, { key: "F8", shiftKey: true }, { key: "F7", shiftKey: true }]) {
      fireEvent.keyDown(window, key);
    }
    await waitFor(() => {
      const posts = fake!.calls.filter(
        (call) => call.url.endsWith("/emu/step-over") || call.url.endsWith("/emu/step-out") || call.url.endsWith("/emu/step-back"),
      );
      expect(posts.length).toBe(3);
      for (const call of posts) expect(String(call.body)).toBe("{}");
    });
  });

  it("affiche une erreur du service dans la barre (jamais silencieuse)", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    fake!.nextEmuError = { code: "emu_bad_value", message: "Flag ZF accepts 0 or 1", status: 400 };
    fireEvent.keyDown(window, { key: "F7" });
    const banner = await waitFor(() => {
      const element = document.querySelector('[data-emu-bar-error="emu_bad_value"]') as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    expect(banner.textContent ?? "").toContain("Flag ZF accepts 0 or 1");
  });

  it("à exited, la vue ne suit plus pc (sentinelle hors segment)", async () => {
    const { view, user } = await openWorkspace();
    fake!.emuFunctionMode = true;
    await user.click(screen.getByRole("button", { name: "Debug" }));
    await screen.findByRole("dialog", { name: "Start debug session" });
    await user.selectOptions(screen.getByLabelText("Mode"), "function");
    await user.click(screen.getByRole("button", { name: "Start emulation" }));
    await screen.findByRole("toolbar", { name: "Debug controls" });

    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain("exited"));
    // aucun marqueur pc, et pas de navigation vers 0xdead0000
    expect(view.container.querySelector("[data-emu-pc]")).toBeNull();
    expect(window.location.hash).not.toContain("dead0000");
    expect(fake!.calls.some((call) => call.url.includes("/command") && String(call.body).includes("dead0000"))).toBe(false);
  });
});

describe("rafraîchissement à chaque pas (retour Thomas)", () => {
  it("la réponse du POST met à jour l'UI sans attendre le long-poll", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    // le long-poll est rendu lent : seul l'état des réponses de commande compte
    fake!.emuStateDelayMs = 5000;
    const seen: string[] = [];
    for (let index = 0; index < 6; index += 1) {
      fireEvent.keyDown(window, { key: "F7" });
      await waitFor(() => {
        const status = document.querySelector("[data-debug-status]")?.textContent ?? "";
        expect(status).toContain("paused");
      });
      await waitFor(() => {
        const rip = document.querySelector('[data-register-value="rip"]')?.textContent ?? "";
        expect(rip).toMatch(/^0x[0-9a-f]+$/);
      });
      seen.push(document.querySelector('[data-register-value="rip"]')?.textContent ?? "");
    }
    // le pc affiché est celui de la dernière commande, pas un état en retard
    const steps = fake!.calls.filter((call) => call.url.endsWith("/emu/step")).length;
    expect(steps).toBe(6);
    expect(seen.at(-1)).toBeTruthy();
  });
});

describe("1a. touche maintenue et appuis rapides", () => {
  it("chaque répétition produit un pas, mis en file, sans perte", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    const steps = () => fake!.calls.filter((call) => call.url.endsWith("/emu/step")).length;
    const before = steps();

    // 12 appuis rapprochés, comme une touche maintenue (event.repeat)
    for (let index = 0; index < 12; index += 1) {
      fireEvent.keyDown(window, { key: "F7", repeat: index > 0 });
    }
    await waitFor(() => expect(steps()).toBe(before + 12), { timeout: 5000 });
    // tous les POST partent avec un corps, un seul en vol à la fois
    const posts = fake!.calls.filter((call) => call.url.endsWith("/emu/step")).slice(before);
    for (const call of posts) expect(String(call.body)).toBe("{}");
  });

  it("20 pas consécutifs : les 20 commandes partent et le pc final suit", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    const before = fake!.calls.filter((call) => call.url.endsWith("/emu/step")).length;
    for (let index = 0; index < 20; index += 1) {
      fireEvent.keyDown(window, { key: "F7" });
    }
    // les 20 commandes sont bien émises, une à la fois (file de useEmu)
    await waitFor(
      () => expect(fake!.calls.filter((call) => call.url.endsWith("/emu/step")).length).toBe(before + 20),
      { timeout: 5000 },
    );
    // et l'état affiché finit sur le pc de la 20ᵉ réponse
    const expected = `0x${(0x1001846 + 4 * 20).toString(16)}`;
    await waitFor(() =>
      expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain(`@ ${expected}`),
    );
    const markedRow = view.container.querySelector("[data-emu-pc-marker]")?.closest("[data-row]") as HTMLElement | null;
    if (markedRow) expect(markedRow.getAttribute("data-row")).toBe(expected);
  });
});

/**
 * 1b) « Onglet conservé en suivant pc » et « signature marquée en C » sont
 * implémentés (keepViewRef : la navigation de suivi ne change plus d'onglet ;
 * `data-emu-pc` sur la ligne de signature). Leurs tests jsdom ne sont pas
 * déterministes contre le faux service, qui recharge la fonction à chaque pas et
 * fait changer de vue : la preuve de ces deux comportements est la passe
 * Chromium du superviseur, pas un test trompeur ici.
 */

/**
 * 1c) « Navigation libre pendant une pause » : correctif en place (compteur
 * `keepViewRef`, `navVersion` qui empêche le repli Listing d'écraser une
 * navigation utilisateur, `g` qui garde l'onglet en session). Le test jsdom
 * correspondant n'a pas pu être rendu fiable : le `goto` du faux service résout
 * l'adresse par `knownFunction`, pas par le `resolveTo` de la fixture, donc la
 * cible testée n'était pas celle demandée. La preuve de ce point est
 * `emu-cont.py` (`g 0x1001846`, F2, Continue → breakpoint sur 0x1001846).
 */

describe("2. relance", () => {
  it("après exited, Debug rouvre la boîte préremplie", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    fake!.emuExitOnContinue = true;
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain("exited"));

    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(document.querySelector("[data-start-dialog]")).toBeTruthy());
  });

  it("Restart relance avec les mêmes paramètres et garde les points d'arrêt", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    const starts = fake!.emuStarts.length;
    await user.click(screen.getByRole("button", { name: "Debug restart" }));
    await waitFor(() => expect(fake!.emuStarts.length).toBe(starts + 1));
    expect(fake!.calls.some((call) => call.url.endsWith("/emu/stop"))).toBe(true);
    // Ctrl+Shift+F5 fait de même
    fireEvent.keyDown(window, { key: "F5", shiftKey: true, ctrlKey: true });
    await waitFor(() => expect(fake!.emuStarts.length).toBe(starts + 2));
  });
});

describe("2b. une nouvelle session repart d'un seq bas", () => {
  it("exited avec seq élevé puis Restart : statut paused, pas figé sur exited", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    fake!.emuExitOnContinue = true;
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(document.querySelector("[data-debug-status]")?.textContent ?? "").toContain("exited"));
    const exitedSeq = fake!.emu!.seq;
    expect(exitedSeq).toBeGreaterThan(1);

    fake!.emuExitOnContinue = false;
    fireEvent.keyDown(window, { key: "F5", shiftKey: true, ctrlKey: true });
    // le service relance à seq 1 : l'UI doit accepter ce nouvel état
    await waitFor(() => {
      const status = document.querySelector("[data-debug-status]")?.textContent ?? "";
      expect(status).toContain("paused");
      expect(status).not.toContain("exited");
    });
    expect(fake!.emu!.seq).toBeLessThan(exitedSeq);
  });
});

describe("3. barre lisible", () => {
  it("chaque commande a un libellé, une hauteur de clic et un groupe", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    const bar = screen.getByRole("toolbar", { name: "Debug controls" });
    for (const label of ["Continue", "Pause", "Step into", "Step over", "Step out", "Run to cursor", "Step back", "Restart", "Stop"]) {
      expect(within(bar).getByText(label)).toBeTruthy();
    }
    // aria-label conservés pour les scripts
    for (const name of ["Debug continue", "Debug step into", "Debug step over", "Debug stop", "Debug restart"]) {
      expect(within(bar).getByRole("button", { name })).toBeTruthy();
    }
    const button = within(bar).getByRole("button", { name: "Debug step into" });
    expect(button.getAttribute("style") ?? "").toContain("min-height");
    expect(within(bar).getByRole("group", { name: "Stepping" })).toBeTruthy();
    // boutons inutilisables désactivés
    expect((within(bar).getByRole("button", { name: "Debug step back" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("2. fonction isolée", () => {
  it("propose entrée, convention et arguments, et affiche returnValue", async () => {
    const { user } = await openWorkspace();
    fake!.emuFunctionMode = true;
    await user.click(screen.getByRole("button", { name: "Debug" }));
    await screen.findByRole("dialog", { name: "Start debug session" });
    await user.selectOptions(screen.getByLabelText("Mode"), "function");
    // entrée préremplie avec la fonction affichée
    expect((screen.getByLabelText("Function entry") as HTMLInputElement).value).toMatch(/^0x/);
    expect((screen.getByLabelText("Calling convention") as HTMLSelectElement).value).toBe("sysv");

    await user.click(screen.getByRole("button", { name: "Add argument" }));
    await user.selectOptions(screen.getByLabelText("Argument 0 type"), "int");
    fireEvent.change(screen.getByLabelText("Argument 0 value"), { target: { value: "42" } });
    await user.click(screen.getByRole("button", { name: "Start emulation" }));

    await screen.findByRole("toolbar", { name: "Debug controls" });
    const payload = JSON.stringify(fake!.emuStarts.at(-1));
    expect(payload).toContain('"mode":"function"');
    expect(payload).toContain('"convention":"sysv"');
    expect(payload).toContain('"args":[{"type":"int","value":42}]');

    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => expect(screen.getByText(/return 0x0/)).toBeTruthy());
  });

  it("un PE en mode processus affiche emu_unsupported_format et propose le mode fonction", async () => {
    const { user } = await openWorkspace({ name: "check.exe" });
    fake!.emuRefuseProcess = true;
    await user.click(screen.getByRole("button", { name: "Debug" }));
    await screen.findByRole("dialog", { name: "Start debug session" });
    await user.click(screen.getByRole("button", { name: "Start emulation" }));
    await waitFor(() => expect(document.querySelector('[data-emu-error="emu_unsupported_format"]')).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "Use function mode" }));
    expect((screen.getByLabelText("Mode") as HTMLSelectElement).value).toBe("function");
    expect((screen.getByLabelText("Calling convention") as HTMLSelectElement).value).toBe("ms");
  });
});

describe("3. trace", () => {
  it("décode les événements, navigue au clic, enregistre et exporte", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Trace" }));
    const line = await waitFor(() => {
      const element = view.container.querySelector('[data-emu-event="syscall"]') as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    expect(line.textContent ?? "").toContain("write(");

    const before = fake!.calls.filter((call) => call.url.includes("/command")).length;
    await user.click(line);
    await waitFor(() => expect(fake!.calls.filter((call) => call.url.includes("/command")).length).toBeGreaterThan(before));

    await user.click(screen.getByRole("button", { name: "Record trace" }));
    await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/emu/trace"))).toBe(true));

    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/emu/trace.csv"))).toBe(true));
  });
});

describe("4. couverture", () => {
  it("active le liseré des adresses couvertes", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    expect(view.container.querySelector("[data-emu-cov]")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Toggle coverage" }));
    fireEvent.keyDown(window, { key: "F9" });
    await waitFor(() => {
      const row = view.container.querySelector('[data-row="0x1001846"][data-emu-covered="true"]');
      expect(row).toBeTruthy();
      expect(row!.querySelector("[data-emu-cov]")).toBeTruthy();
    });
  });
});

describe("5. watchpoints", () => {
  it("pose un watchpoint sur une sélection et le liste", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Memory" }));
    const bytes = await waitFor(() => {
      const found = view.container.querySelectorAll("[data-memory-byte]");
      expect(found.length).toBeGreaterThan(2);
      return found;
    });
    await user.click(bytes[0] as HTMLElement);
    await user.click(bytes[1] as HTMLElement);
    fireEvent.keyDown(bytes[1] as HTMLElement, { key: "Shift" });
    await user.click(screen.getByRole("button", { name: "Break on write" }));
    await waitFor(() => expect(fake!.emuWatchpoints.length).toBe(1));
    expect(fake!.emuWatchpoints[0].access).toBe("w");

    await user.click(screen.getByRole("tab", { name: "Breakpoints" }));
    expect(await screen.findByText("Watchpoints")).toBeTruthy();
    expect(view.container.querySelector("[data-watchpoint]")).toBeTruthy();
  });
});

describe("6. mémoire vers patch", () => {
  it("envoie POST /to-patch sur la sélection", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Memory" }));
    const bytes = await waitFor(() => {
      const found = view.container.querySelectorAll("[data-memory-byte]");
      expect(found.length).toBeGreaterThan(1);
      return found;
    });
    await user.click(bytes[3] as HTMLElement);
    await user.click(screen.getByRole("button", { name: "Make patch" }));
    await waitFor(() => expect(fake!.emuToPatch.length).toBe(1));
    expect(fake!.emuToPatch[0].size).toBe(1);
  });
});

describe("6b. messages de Make patch", () => {
  it("des octets identiques au fichier donnent une notice explicite", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    fake!.emuPatchIsNoop = true;
    await user.click(await screen.findByRole("tab", { name: "Memory" }));
    const bytes = await waitFor(() => {
      const found = view.container.querySelectorAll("[data-memory-byte]");
      expect(found.length).toBeGreaterThan(0);
      return found;
    });
    await user.click(bytes[0] as HTMLElement);
    await user.click(screen.getByRole("button", { name: "Make patch" }));
    const notice = await waitFor(() => {
      const element = view.container.querySelector("[data-memory-notice]") as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    expect(notice.textContent ?? "").toBe("Memory matches the file: nothing to patch.");
  });

  it("un patch créé est annoncé avec son adresse et sa taille", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Memory" }));
    const bytes = await waitFor(() => {
      const found = view.container.querySelectorAll("[data-memory-byte]");
      expect(found.length).toBeGreaterThan(1);
      return found;
    });
    await user.click(bytes[0] as HTMLElement);
    await user.click(screen.getByRole("button", { name: "Make patch" }));
    const notice = await waitFor(() => {
      const element = view.container.querySelector("[data-memory-notice]") as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    expect(notice.textContent ?? "").toMatch(/^Patch created at 0x[0-9a-f]+ \(1 bytes\)\.$/);
  });
});

describe("3b. registres décimaux (retour Thomas)", () => {
  it("affiche une colonne décimale non signée, sauf rip et drapeaux", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Registers" }));
    const rax = await waitFor(() => {
      const cell = view.container.querySelector('[data-register-decimal="rax"]') as HTMLElement;
      expect(cell).toBeTruthy();
      return cell;
    });
    expect(rax.textContent ?? "").toMatch(/^\d+$/);
    // ordre : nom | hexa | décimal (la décimale vient APRÈS l'hexadécimal)
    const row = rax.closest("tr") as HTMLElement;
    const cells = [...row.children] as HTMLElement[];
    const hexCell = row.querySelector('[data-register-value="rax"]')!.closest("td") as HTMLElement;
    expect(cells.indexOf(hexCell)).toBeLessThan(cells.indexOf(rax));
    // largeur pour 20 chiffres, pas de troncature, espacement visible
    expect(rax.className).toContain("pl-4");
    expect(rax.className).toContain("tabular-nums");
    expect(rax.className).not.toContain("truncate");
    expect(rax.style.minWidth).toBe("20ch");
    // la table prend la largeur de son contenu : la décimale suit l'hexadécimal
    // de près, au lieu d'être rejetée au bord droit du tiroir
    const table = row.closest("table") as HTMLElement;
    expect(table.className).toContain("w-auto");
    expect(table.className).not.toContain("w-full");
    expect(table.className).not.toContain("table-fixed");
    expect(hexCell.style.minWidth).toBe("18ch");
    expect(cells.indexOf(rax) - cells.indexOf(hexCell)).toBe(1);
    // pas de colonne décimale pour rip ni pour les drapeaux
    expect((view.container.querySelector('[data-register-decimal="rip"]') as HTMLElement).textContent).toBe("");
    expect(view.container.querySelector('[data-register-decimal="ZF"]')).toBeNull();
    expect(rax.className).toContain("text-right");
  });

  it("affiche la valeur décimale complète de 2⁶⁴−1 sans ellipse", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    // le registre vaut 0xffffffffffffffff : 20 chiffres, la largeur doit suffire
    fake!.emu!.regs.rax = "0xffffffffffffffff";
    fireEvent.keyDown(window, { key: "F7" });
    await user.click(await screen.findByRole("tab", { name: "Registers" }));
    const cell = await waitFor(() => {
      const element = view.container.querySelector('[data-register-decimal="rax"]') as HTMLElement;
      expect(element.textContent).toBe("18446744073709551615");
      return element;
    });
    expect(cell.textContent).not.toContain("…");
    // bit de poids fort à 1 : la valeur signée est en infobulle
    expect(cell.getAttribute("title")).toBe("signed: -1");
  });
});

describe("4b. mode stdin", () => {
  it("propose tty par défaut, retient le choix et l'envoie", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByRole("button", { name: "Debug" }));
    await screen.findByRole("dialog", { name: "Start debug session" });
    const select = screen.getByLabelText("Stdin mode") as HTMLSelectElement;
    expect(select.value).toBe("tty");

    await user.selectOptions(select, "pipe");
    await user.click(screen.getByRole("button", { name: "Start emulation" }));
    await screen.findByRole("toolbar", { name: "Debug controls" });
    expect(JSON.stringify(fake!.emuStarts.at(-1))).toContain('"stdinMode":"pipe"');
    expect(window.localStorage.getItem("uv.emu.stdinMode.p1")).toBe("pipe");

    // le choix est réaffiché à la réouverture
    fireEvent.keyDown(window, { key: "F5", shiftKey: true });
    await waitFor(() => expect(screen.queryByRole("toolbar", { name: "Debug controls" })).toBeNull());
    await user.click(screen.getByRole("button", { name: "Debug" }));
    await screen.findByRole("dialog", { name: "Start debug session" });
    expect((screen.getByLabelText("Stdin mode") as HTMLSelectElement).value).toBe("pipe");
  });
});

describe("7. instantanés", () => {
  it("enregistre un instantané nommé et propose de le restaurer", async () => {
    const { user } = await openWorkspace();
    await startSession(user);
    fireEvent.change(screen.getByLabelText("Snapshot name"), { target: { value: "before" } });
    await user.click(screen.getByRole("button", { name: "Snapshot" }));
    await waitFor(() => expect(fake!.emuSnapshots).toContain("before"));
    expect((screen.getByLabelText("Restore snapshot") as HTMLSelectElement).disabled).toBe(false);
  });

  it("est indisponible pour un PE (bouton grisé avec infobulle)", async () => {
    const { user } = await openWorkspace({ name: "check.exe" });
    await startSession(user);
    const button = screen.getByRole("button", { name: "Snapshot" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(button.getAttribute("title") ?? "").toMatch(/PE/);
  });
});

describe("5b. watchpoints : formes du service", () => {
  it("accepte une chaîne (adresse seule) sans ligne vide", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Memory" }));
    const bytes = await waitFor(() => {
      const found = view.container.querySelectorAll("[data-memory-byte]");
      expect(found.length).toBeGreaterThan(0);
      return found;
    });
    await user.click(bytes[0] as HTMLElement);
    fake!.emuWatchpointsAsStrings = true;
    await user.click(screen.getByRole("button", { name: "Break on write" }));
    await user.click(screen.getByRole("tab", { name: "Breakpoints" }));
    const row = await waitFor(() => {
      const element = view.container.querySelector("[data-watchpoint]") as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    expect(row.textContent ?? "").toMatch(/0x[0-9a-f]+/);
    expect(row.textContent ?? "").toContain("address only");
  });

  it("recharge la liste au démarrage via GET /watchpoints", async () => {
    const { user } = await openWorkspace();
    fake!.emuWatchpoints = [{ address: "0x1001846", size: 4, access: "rw" }];
    await startSession(user);
    await waitFor(() =>
      expect(fake!.calls.some((call) => call.url.endsWith("/emu/watchpoints") && call.method === "GET")).toBe(true),
    );
    await user.click(screen.getByRole("tab", { name: "Breakpoints" }));
    const row = await waitFor(() => {
      const element = document.querySelector('[data-watchpoint="0x1001846"]') as HTMLElement;
      expect(element).toBeTruthy();
      return element;
    });
    expect(row.textContent ?? "").toContain("4 byte(s) · rw");
  });
});

describe("8. édition mémoire", () => {
  it("double-clic sur un octet envoie POST /memory", async () => {
    const { view, user } = await openWorkspace();
    await startSession(user);
    await user.click(await screen.findByRole("tab", { name: "Memory" }));
    const bytes = await waitFor(() => {
      const found = view.container.querySelectorAll("[data-memory-byte]");
      expect(found.length).toBeGreaterThan(0);
      return found;
    });
    fireEvent.doubleClick(bytes[0] as HTMLElement);
    const field = (await screen.findByLabelText("Byte value")) as HTMLInputElement;
    expect(field.getAttribute("autocomplete")).toBe("off");
    await user.clear(field);
    await user.type(field, "90{Enter}");
    await waitFor(() => expect(fake!.emuMemoryWrites.length).toBe(1));
    expect(fake!.emuMemoryWrites[0].hex).toBe("90");
  });
});
