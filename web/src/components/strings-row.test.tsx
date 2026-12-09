/**
 * Ligne de l'onglet Strings : la valeur reste lisible, la taille affichée est
 * la longueur réelle de la chaîne, et le mode démo n'offre pas de références
 * (aucun service derrière, donc aucun 404 au clic).
 */
import { render, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { SidePanel } from "./SidePanel";
import { inertIndex } from "../test/inert-index";
import type { NavSource } from "../api/nav";
import type { StringEntry } from "../api/types";

const nav: NavSource = {
  xrefsFrom: async (functionId) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
  callGraph: async (functionId) => ({
    epoch: 0,
    root: { target: functionId, name: "root", kind: "function" },
  }),
  names: async () => ({ epoch: 0, names: [] }),
  exports: async () => ({ epoch: 0, exports: [] }),
  segments: async () => ({ epoch: 0, segments: [] }),
};

const entry: StringEntry = {
  address: "0x4120a8",
  fileOffset: 73_768,
  section: ".rodata",
  encoding: "ascii",
  value: "total %d",
  length: 8,
  refs: 2,
};

const index = {
  ...inertIndex,
  strings: async () => ({ ready: true as const, epoch: 0, value: [entry] }),
};

function renderPanel(demo: boolean) {
  return render(
    <SidePanel
      demo={demo}
      functions={[]}
      selectedId={null}
      onSelect={() => {}}
      index={index}
      epochToken="p1:0"
      onCopyString={() => {}}
      onShowInHex={() => {}}
      nav={nav}
      onOpenName={() => {}}
      onOpenSegment={() => {}}
      loadingFunctions={false}
      errorFunctions={null}
    />,
  );
}

async function openStrings(container: HTMLElement) {
  const user = userEvent.setup();
  await user.click(within(container).getByRole("button", { name: /^strings/i }));
  await waitFor(() => expect(container.querySelector("[data-string-row]")).toBeTruthy());
  return user;
}

describe("ligne de chaîne", () => {
  it("affiche la valeur, la longueur réelle et les deux actions", async () => {
    const { container } = renderPanel(false);
    await openStrings(container);
    const row = container.querySelector("[data-string-row]") as HTMLElement;
    const text = row.textContent ?? "";
    expect(text).toContain("total %d");
    expect(text).toContain("0x4120a8");
    expect(text).toContain("8 B");
    expect(text).not.toContain("72");
    expect(within(row).getByRole("button", { name: "Show in hex" })).toBeTruthy();
    expect(within(row).getByRole("button", { name: "Copy string" })).toBeTruthy();
    expect(within(row).getByRole("button", { name: "2 refs" })).toBeTruthy();
  });

  it("en démo, pas de bouton refs (donc pas de 404)", async () => {
    const { container } = renderPanel(true);
    await openStrings(container);
    const row = container.querySelector("[data-string-row]") as HTMLElement;
    expect(container.querySelector("[data-string-refs]")).toBeNull();
    expect(within(row).getByRole("button", { name: "Show in hex" })).toBeTruthy();
    expect(within(row).getByRole("button", { name: "Copy string" })).toBeTruthy();
  });
});
