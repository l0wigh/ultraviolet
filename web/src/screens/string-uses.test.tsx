/**
 * Utilisations des chaînes : même composant que pour les imports (« Used by »
 * contre « Called by »), saut à la ligne avec curseur « 1/N », copie par bouton
 * dédié.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
import { setIndexPollMsForTests } from "../lib/useIndex";

let fake: FakeService | null = null;

afterEach(() => {
  setIndexPollMsForTests(null);
  fake?.uninstall();
  fake = null;
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const STRINGS = [
  { address: "0x4120a8", fileOffset: 73768, section: ".rodata", encoding: "ascii" as const, value: "total %d", length: 8 },
  { address: "0x4120c8", fileOffset: 73800, section: ".rodata", encoding: "ascii" as const, value: "orphan", length: 6 },
];

async function openStrings(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "ls",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    index: { strings: STRINGS, ...options.index },
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: /strings/ }));
  await waitFor(() => expect(screen.getByText("total %d")).toBeTruthy());
  return { service: fake, view, user };
}

function stringRow(value: string): HTMLElement {
  return screen.getByText(value).closest('[role="option"]') as HTMLElement;
}

it("un clic sur une chaîne affiche ses utilisations sous le titre « Used by »", async () => {
  const { service, user } = await openStrings({
    index: {
      strings: STRINGS,
      xrefs: {
        "/string/0x4120a8": [{ function: "/function/0x1000:Code_x86_64", name: "demo_entry", count: 2, lines: [3] }],
      },
    },
  });

  await user.click(stringRow("total %d"));

  const section = (await screen.findByRole("button", { name: /Used by/ })).closest("section") as HTMLElement;
  await waitFor(() => expect(within(section).getByText("demo_entry")).toBeTruthy());
  expect(within(section).getByText("2×")).toBeTruthy();
  expect(service.calls.some((call) => call.url.includes("/api/uv/xrefs?target=%2Fstring%2F0x4120a8"))).toBe(true);
});

it("ouvre la fonction à la ligne et la surligne", async () => {
  const { view, user } = await openStrings({
    index: {
      strings: STRINGS,
      xrefs: {
        // le C du faux service tient sur une ligne : la ligne 1 est la seule
        // dont le texte existe réellement, donc la seule réellement surlignée
        "/string/0x4120a8": [{ function: "/function/0x1020:Code_x86_64", name: "demo_tail", count: 1, lines: [1] }],
      },
    },
  });

  await user.click(stringRow("total %d"));
  const section = (await screen.findByRole("button", { name: /Used by/ })).closest("section") as HTMLElement;
  await waitFor(() => expect(within(section).getByText("demo_tail")).toBeTruthy());

  await user.click(within(section).getByText("demo_tail"));

  await waitFor(() => expect(view.container.querySelector("header")?.textContent).toContain("demo_tail"));
  await waitFor(() => expect(view.container.querySelector("[data-focus-line]")?.getAttribute("data-focus-line")).toBe("1"));
  // la ligne visée est encadrée par un surlignage
  await waitFor(() => expect(view.container.querySelector("[data-search-hit]")).toBeTruthy());
});

it("navigue entre plusieurs lignes avec 1/N et précédent / suivant", async () => {
  const { view, user } = await openStrings({
    index: {
      strings: STRINGS,
      xrefs: {
        "/string/0x4120a8": [
          { function: "/function/0x1000:Code_x86_64", name: "demo_entry", count: 3, lines: [1, 4, 6] },
        ],
      },
    },
  });

  await user.click(stringRow("total %d"));
  const section = (await screen.findByRole("button", { name: /Used by/ })).closest("section") as HTMLElement;
  await waitFor(() => expect(within(section).getByText("demo_entry")).toBeTruthy());
  expect(within(section).getByText("1/3")).toBeTruthy();
  expect((within(section).getByRole("button", { name: /Previous line/ }) as HTMLButtonElement).disabled).toBe(true);

  await user.click(within(section).getByRole("button", { name: /Next line/ }));
  await waitFor(() => expect(within(section).getByText("2/3")).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector("[data-focus-line]")?.getAttribute("data-focus-line")).toBe("4"));

  await user.click(within(section).getByRole("button", { name: /Next line/ }));
  await waitFor(() => expect(within(section).getByText("3/3")).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector("[data-focus-line]")?.getAttribute("data-focus-line")).toBe("6"));
  expect((within(section).getByRole("button", { name: /Next line/ }) as HTMLButtonElement).disabled).toBe(true);

  await user.click(within(section).getByRole("button", { name: /Previous line/ }));
  await waitFor(() => expect(view.container.querySelector("[data-focus-line]")?.getAttribute("data-focus-line")).toBe("4"));
});

it("affiche « No known use » quand le service ne connaît aucune utilisation", async () => {
  const { user } = await openStrings({
    index: { strings: STRINGS, xrefs: { "/string/0x4120c8": [] } },
  });

  await user.click(stringRow("orphan"));

  const section = (await screen.findByRole("button", { name: /Used by/ })).closest("section") as HTMLElement;
  await waitFor(() => expect(within(section).getByText("No known use.")).toBeTruthy());
});

it("le bouton dédié copie la chaîne sans ouvrir les utilisations", async () => {
  const { service, user } = await openStrings({
    index: { strings: STRINGS, xrefs: { "/string/0x4120c8": [] } },
  });

  await user.click(within(stringRow("orphan")).getByRole("button", { name: "Copy string" }));

  await waitFor(async () => expect(await navigator.clipboard.readText()).toBe("orphan"));
  // le clic sur l'icône ne doit pas déclencher la requête d'utilisations
  expect(service.calls.some((call) => call.url.includes("/api/uv/xrefs?target=%2Fstring%2F0x4120c8"))).toBe(false);
  expect(screen.queryByRole("button", { name: /Used by/ })).toBeNull();
});

it("sans `lines`, l'utilisation ouvre simplement la fonction", async () => {
  const { view, user } = await openStrings({
    index: {
      strings: STRINGS,
      xrefs: {
        "/string/0x4120a8": [{ function: "/function/0x1020:Code_x86_64", name: "demo_tail", count: 1 }],
      },
    },
  });

  await user.click(stringRow("total %d"));
  const section = (await screen.findByRole("button", { name: /Used by/ })).closest("section") as HTMLElement;
  await waitFor(() => expect(within(section).getByText("demo_tail")).toBeTruthy());
  expect(within(section).queryByText(/\d\/\d/)).toBeNull();

  await user.click(within(section).getByText("demo_tail"));
  await waitFor(() => expect(view.container.querySelector("header")?.textContent).toContain("demo_tail"));
  expect(view.container.querySelector("[data-focus-line]")).toBeNull();
});

it("importer une utilisation d'import applique le même saut à la ligne", async () => {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "ls",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    index: {
      imports: [{ id: "/dynamic-function/strlen", name: "strlen", library: "libc" }],
      xrefs: {
        "/dynamic-function/strlen": [{ function: "/function/0x1000:Code_x86_64", name: "demo_entry", count: 2, lines: [1, 2] }],
      },
    },
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });

  await user.click(screen.getByRole("button", { name: /imports/ }));
  await waitFor(() => expect(screen.getByText("strlen")).toBeTruthy());
  await user.click(screen.getByText("strlen").closest('[role="option"]') as HTMLElement);

  const section = (await screen.findByRole("button", { name: /Called by/ })).closest("section") as HTMLElement;
  await waitFor(() => expect(within(section).getByText("demo_entry")).toBeTruthy());
  expect(within(section).getByText("1/2")).toBeTruthy();

  await user.click(within(section).getByText("demo_entry"));
  await waitFor(() => expect(view.container.querySelector("[data-focus-line]")?.getAttribute("data-focus-line")).toBe("1"));
});
