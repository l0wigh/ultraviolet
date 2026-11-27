/**
 * En split, la vue C doit surligner la ligne suivie **sans toucher au DOM**.
 *
 * Le PTML n'a pas d'élément par ligne (div imbriqués en `display: contents`,
 * retours à la ligne dans les nœuds de texte) : le marqueur posé sur « le plus
 * petit élément contenant la ligne » tombait sur une boîte de hauteur nulle,
 * donc aucun surlignage et aucun suivi.
 *
 * Désormais `PtmlView` construit un `Range` sur les nœuds de texte existants et
 * le surligne par l'API CSS Custom Highlight. Ces tests vérifient la plage
 * surlignée, l'absence de marqueur DOM et l'invariance du contenu.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, waitFor } from "@testing-library/react";
import { beforeEach, expect, it } from "vitest";
import { PtmlView } from "./PtmlView";
import { sanitizePtml } from "../lib/sanitize";
import { SYNC_HIGHLIGHT, clearSyncHighlight } from "../lib/highlight";
import { containerText } from "../lib/c-line";

const C_FIXTURE = readFileSync(resolve(__dirname, "../../public/samples/c/0x404000.html"), "utf8");

function highlightedRange(): Range | null {
  const registry = (CSS as unknown as { highlights: Map<string, { ranges: Range[] }> }).highlights;
  const highlight = registry.get(SYNC_HIGHLIGHT);
  return highlight?.ranges[0] ?? null;
}

beforeEach(() => {
  clearSyncHighlight();
});

it("surligne exactement la ligne visée, sans marqueur dans le DOM", async () => {
  const sanitized = sanitizePtml(C_FIXTURE);
  const { container } = render(<PtmlView html={sanitized.html} onNavigate={() => {}} syncLine={3} />);

  const range = await waitFor(() => {
    const current = highlightedRange();
    expect(current).toBeTruthy();
    return current!;
  });

  const host = container.querySelector(".ptml") as HTMLElement;
  const lines = containerText(host).split("\n");
  // le texte surligné est celui de la ligne 3, et rien d'autre
  expect(range.toString()).toBe(lines[2] ?? "");
  expect(range.toString().length).toBeGreaterThan(0);

  // le mécanisme précédent posait des attributs : ils ne doivent plus exister
  expect(container.querySelector("[data-sync-line]")).toBeNull();
  expect(container.querySelector("[data-sync-line-line]")).toBeNull();
});

it("ne modifie pas le contenu du PTML et suit le changement de ligne", async () => {
  const sanitized = sanitizePtml(C_FIXTURE);
  const { container, rerender } = render(<PtmlView html={sanitized.html} onNavigate={() => {}} syncLine={3} />);
  const host = container.querySelector(".ptml") as HTMLElement;
  const before = host.innerHTML;
  const lines = containerText(host).split("\n");

  await waitFor(() => expect(highlightedRange()?.toString()).toBe(lines[2] ?? ""));
  rerender(<PtmlView html={sanitized.html} onNavigate={() => {}} syncLine={5} />);
  await waitFor(() => expect(highlightedRange()?.toString()).toBe(lines[4] ?? ""));

  expect(host.innerHTML).toBe(before);
});

it("se retire au démontage", async () => {
  const sanitized = sanitizePtml(C_FIXTURE);
  const view = render(<PtmlView html={sanitized.html} onNavigate={() => {}} syncLine={2} />);
  await waitFor(() => expect(highlightedRange()).toBeTruthy());
  view.unmount();
  await waitFor(() => expect(highlightedRange()).toBeNull());
});
