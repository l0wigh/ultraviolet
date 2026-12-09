/**
 * La barre Debug doit être **entièrement fixe** : aucun bouton ne bouge quand
 * l'état avance (le compteur `↩ N` ou `N steps` change de largeur et poussait les
 * boutons suivants — mesuré dans Chromium : `Debug restart` x 704 → 711).
 *
 * On rend la barre seule, dans plusieurs états, et on compare la liste ordonnée
 * des boutons (aria-label + classes de largeur) : elle doit être identique. Les
 * zones variables, elles, portent une largeur réservée en `ch`.
 */
import { render, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { DebugBar } from "./DebugBar";
import type { EmuState } from "../lib/emu-api";

const base: EmuState = {
  seq: 1,
  status: "paused",
  reason: "breakpoint",
  pc: "0x401020",
  regs: { rax: "0x0", rip: "0x401020" },
  flags: { CF: 0, PF: 0, AF: 0, ZF: 0, SF: 0, TF: 0, IF: 1, DF: 0, OF: 0 },
  changed: [],
  exitCode: null,
  fault: null,
  steps: 91976,
  historyDepth: 9,
};

const renderBar = (state: EmuState | null, extra: { canStepBack?: boolean; queued?: number } = {}) =>
  render(
    <DebugBar
      state={state}
      canStepBack={extra.canStepBack ?? (state?.historyDepth ?? 0) > 0}
      onContinue={() => undefined}
      onPause={() => undefined}
      onStep={() => undefined}
      onStepOver={() => undefined}
      onStepOut={() => undefined}
      onStepBack={() => undefined}
      onStop={() => undefined}
      onRestart={() => undefined}
      onRunTo={() => undefined}
      onOpenDrawer={() => undefined}
      onToggleCoverage={() => undefined}
      onSnapshot={() => undefined}
      onRestore={() => undefined}
      drawerOpen={false}
      queued={extra.queued ?? 0}
    />,
  );

/** Signature de la barre : boutons dans l'ordre, avec leurs classes. */
const signature = (container: HTMLElement): string[] =>
  [...container.querySelectorAll("button[aria-label^='Debug'], button[aria-label='Close debug drawer'], button[aria-label='Open debug drawer']")].map(
    (element) => `${element.getAttribute("aria-label")}|${element.className}|${element.getAttribute("disabled") ?? ""}`,
  );

describe("barre Debug à positions fixes", () => {
  const states: [string, EmuState | null, { canStepBack?: boolean; queued?: number }][] = [
    ["paused depth 0", { ...base, historyDepth: 0 }, {}],
    ["running", { ...base, status: "running", reason: null, historyDepth: 9 }, {}],
    ["paused depth 9", { ...base, historyDepth: 9 }, {}],
    ["paused depth 10", { ...base, historyDepth: 10 }, {}],
    ["paused depth 123456", { ...base, historyDepth: 123456, steps: 123456789 }, {}],
    ["exited", { ...base, status: "exited", reason: "exit", historyDepth: 0, returnValue: "0x0" }, {}],
    ["faulted", { ...base, status: "faulted", reason: "fault", historyDepth: 12, fault: { kind: "other", address: "0x0", pc: "0x401020" } }, {}],
    ["file en attente", { ...base, historyDepth: 10 }, { queued: 12 }],
  ];

  it("a exactement les mêmes boutons, dans le même ordre, dans tous les états", () => {
    const reference = (() => {
      const view = renderBar(states[0][1], states[0][2]);
      const value = signature(view.container);
      view.unmount();
      return value;
    })();
    expect(reference.length).toBeGreaterThan(8);

    for (const [label, state, extra] of states.slice(1)) {
      const view = renderBar(state, extra);
      expect(signature(view.container), label).toEqual(reference);
      view.unmount();
    }
  });

  it("réserve la largeur de chaque zone variable, après les boutons", () => {
    for (const [label, state, extra] of states) {
      const view = renderBar(state, extra);
      const zone = view.container.querySelector("[data-debug-variable-zone]") as HTMLElement;
      expect(zone, label).toBeTruthy();
      // la zone variable vient après le dernier bouton
      const lastButton = [...view.container.querySelectorAll("button")].at(-1) as HTMLElement;
      expect(lastButton.compareDocumentPosition(zone) & Node.DOCUMENT_POSITION_FOLLOWING, label).toBeTruthy();

      const status = within(zone).getByText(/.+/, { selector: "[data-debug-status]" }) as HTMLElement;
      expect(status.className, label).toContain("w-[34ch]");
      expect(status.className, label).toContain("tabular-nums");
      expect(status.className, label).toContain("truncate");

      const depth = zone.querySelector("[data-history-depth]") as HTMLElement;
      expect(depth.className, label).toContain("w-[9ch]");
      expect(depth.className, label).toContain("tabular-nums");

      const ret = zone.querySelector("[data-return-value]") as HTMLElement;
      expect(ret.className, label).toContain("w-[18ch]");
      view.unmount();
    }
  });

  it("tient sur une seule ligne : conteneur flex-nowrap, zone sans retour à la ligne", () => {
    const view = renderBar({ ...base, historyDepth: 123456 });
    const bar = view.container.querySelector("[data-debug-bar]") as HTMLElement;
    expect(bar.className).toContain("flex-nowrap");
    expect(bar.className).not.toContain("flex-wrap");

    const zone = view.container.querySelector("[data-debug-variable-zone]") as HTMLElement;
    // la zone est dans le **même** conteneur que les boutons, et ne peut pas
    // passer à la ligne ni prendre toute la largeur
    expect(zone.parentElement).toBe(bar);
    expect(zone.className).not.toContain("basis-full");
    expect(zone.className).not.toContain("w-full");
    expect(zone.className).not.toContain("flex-wrap");
    expect(zone.className).toContain("ml-auto");

    // le statut est la seule valeur qui peut rétrécir (puis se tronquer)
    const status = zone.querySelector("[data-debug-status]") as HTMLElement;
    expect(status.className).toContain("truncate");
    expect(status.className).toContain("shrink");
    for (const selector of ["[data-history-depth]", "[data-return-value]"]) {
      expect((zone.querySelector(selector) as HTMLElement).className).toContain("shrink-0");
    }
    view.unmount();
  });

  it("à 1280 px : statut rétrécissable avec min-w, compteurs intacts", () => {
    const view = renderBar({ ...base, status: "exited", reason: "exit", historyDepth: 94402, steps: 94402 });
    const zone = view.container.querySelector("[data-debug-variable-zone]") as HTMLElement;
    const status = zone.querySelector("[data-debug-status]") as HTMLElement;
    // largeur minimale lisible + troncature avec infobulle
    expect(status.className).toContain("min-w-[16ch]");
    expect(status.className).toContain("truncate");
    expect(status.getAttribute("title") ?? "").toContain("exited");
    // le statut est le dernier de la zone : c'est lui qui cède la place
    expect(zone.lastElementChild).toBe(status);

    // les compteurs gardent leur largeur et ne sont jamais rognés
    for (const selector of ["[data-history-depth]", "[data-return-value]"]) {
      const element = zone.querySelector(selector) as HTMLElement;
      expect(element.className).toContain("shrink-0");
      expect(element.className).not.toContain("overflow-hidden");
    }
    // le conteneur lui-même ne rogne plus les compteurs
    const bar = view.container.querySelector("[data-debug-bar]") as HTMLElement;
    expect(bar.className).not.toContain("overflow-hidden");

    // les libellés secondaires se compactent avant le statut
    const coverage = view.container.querySelector('button[aria-label="Toggle coverage"]') as HTMLElement;
    // le libellé se compacte au profit de l'icône avant que le statut ne cède
    expect(coverage.innerHTML).toContain("min-[1500px]:inline");
    view.unmount();
  });

  it("chaque commande a une icône SVG, sans glyphe Unicode dans la barre", () => {
    const view = renderBar({ ...base, historyDepth: 9 });
    const bar = view.container.querySelector("[data-debug-bar]") as HTMLElement;
    const buttons = [...bar.querySelectorAll("button[aria-label]")];
    expect(buttons).toHaveLength(12);
    for (const button of buttons) {
      expect(button.querySelector("svg"), button.getAttribute("aria-label") ?? "").toBeTruthy();
    }
    expect(bar.textContent ?? "").not.toMatch(/[▶⏸⤵⤼⤴⇥↩⟲⏹▤◍◉]/);
    view.unmount();
  });

  it("boutons sans contour, panneaux sans texte et coverage aligné", () => {
    const view = renderBar(base);
    const bar = view.container.querySelector("[data-debug-bar]") as HTMLElement;
    const buttons = [...bar.querySelectorAll("button")];

    // 1. plus aucun contour sur les boutons (les groupes gardent le leur)
    for (const button of buttons) {
      const outlined = [...button.classList].filter((name) => name === "border" || name.startsWith("border-"));
      expect(outlined, button.getAttribute("aria-label") ?? "").toEqual([]);
    }

    // 2. panneaux : icône seule, aria-label et title conservés
    const panels = bar.querySelector('button[aria-label="Open debug drawer"]') as HTMLElement;
    expect(panels.textContent?.trim()).toBe("");
    expect(panels.getAttribute("title")).toBe("Toggle panels");

    // 3. coverage suit la même règle de taille que les autres boutons
    const coverage = bar.querySelector('button[aria-label="Toggle coverage"]') as HTMLElement;
    const stop = bar.querySelector('button[aria-label="Debug stop"]') as HTMLElement;
    expect(coverage.getAttribute("style")).toBe(stop.getAttribute("style"));
    expect(coverage.className).not.toContain("max-[1499px]");
    expect(coverage.className).not.toContain("border");
    view.unmount();
  });

  it("garde le même libellé de bouton quelle que soit la valeur affichée", () => {
    const labels = (container: HTMLElement) =>
      [...container.querySelectorAll("button")].map((element) => element.textContent?.trim() ?? "");
    const nine = renderBar({ ...base, historyDepth: 9 });
    const many = renderBar({ ...base, historyDepth: 123456 });
    expect(labels(many.container)).toEqual(labels(nine.container));
    nine.unmount();
    many.unmount();
  });
});
