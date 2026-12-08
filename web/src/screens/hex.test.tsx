/**
 * Hex viewer : rendu des octets, sélection synchronisée, « Aller à », sections,
 * liens vers les fonctions et les chaînes, et discipline de lecture (une seule
 * requête `bytes` en vol, pages visibles et voisines seulement).
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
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

function project(id = "p1", name = "ls") {
  return {
    id,
    name,
    size: 1000,
    sha256: "a".repeat(64),
    status: "ready" as const,
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 10,
  };
}

/** Octet lisible : l'offset lui-même, pour des assertions simples. */
const content = (offset: number) => offset & 0xff;

async function openHex(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project()],
    functionCount: 3,
    artifactDelayMs: 0,
    binary: { size: 4096, content, ...options.binary },
    ...options,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "Hex" }));
  const dump = (await screen.findByLabelText("Hex dump")) as HTMLElement;
  // une ligne au moins est rendue (octets de la page en cours de lecture)
  await waitFor(() => expect(dump.textContent).toMatch(/[0-9a-f]{8}/));
  return { service: fake, view, user, dump };
}

function row(dump: HTMLElement, offset: number): HTMLElement {
  const byte = dump.querySelector(`[data-byte="${offset}"]`);
  expect(byte).toBeTruthy();
  return byte!.closest("div") as HTMLElement;
}

it("affiche la page et le contenu exact des octets", async () => {
  const { dump } = await openHex();

  await waitFor(() => expect(dump.textContent).toContain("000102030405060708090a0b0c0d0e0f"));
  const first = row(dump, 0);
  expect(first.textContent).toContain("00000000");
  expect(first.textContent).toContain("0x401000");
  // ASCII synchronisé : 0x41 = "A"
  const printableOffset = 0x41;
  const ascii = dump.querySelector(`[data-ascii="${printableOffset}"]`);
  expect(ascii?.textContent).toBe("A");
});

it("sélectionne dans l'ASCII et étend avec Shift, valeurs little-endian", async () => {
  const { view, dump, user } = await openHex();

  await waitFor(() => expect(dump.querySelector('[data-byte="4"]')?.textContent).toBe("04"));
  fireEvent.mouseDown(dump.querySelector('[data-ascii="4"]')!);
  fireEvent.mouseUp(dump.querySelector('[data-ascii="4"]')!);

  const footer = view.container.querySelector("footer") as HTMLElement;
  await waitFor(() => expect(footer.textContent).toContain("length"));
  expect(footer.textContent).toContain("00000004");
  expect(footer.textContent).toContain("u8 4 (0x4)");
  expect(footer.textContent).toContain("u16 1284 (0x504)");
  expect(footer.textContent).toContain("u32 117835012 (0x7060504)");

  // Shift+clic sur l'octet 7 : la sélection s'étend de 4 à 7
  fireEvent.mouseDown(dump.querySelector('[data-byte="7"]')!, { shiftKey: true });
  await waitFor(() => expect(footer.textContent).toContain("length 4"));

  await user.click(within(footer as HTMLElement).getByRole("button", { name: "Copy hex" }));
  await waitFor(async () => expect(await navigator.clipboard.readText()).toBe("04 05 06 07"));

  await user.click(within(footer as HTMLElement).getByRole("button", { name: "Copy text" }));
  const text = await navigator.clipboard.readText();
  expect(text).toHaveLength(4);
});

it("va à une adresse, à un offset décimal et à +n, et refuse une adresse non adossée", async () => {
  const { dump, view, user } = await openHex();

  fireEvent.keyDown(window, { key: "g", ctrlKey: true });
  const input = (await screen.findByLabelText("Go to address or offset")) as HTMLInputElement;

  await user.type(input, "0x401010{Enter}");
  await waitFor(() => expect(dump.querySelector('[data-byte="16"]')).toBeTruthy());

  fireEvent.keyDown(window, { key: "g", ctrlKey: true });
  const again = (await screen.findByLabelText("Go to address or offset")) as HTMLInputElement;
  await user.clear(again);
  await user.type(again, "32{Enter}");
  await waitFor(() => expect((view.container.querySelector('[aria-label="Hex dump"]') as HTMLElement).textContent).toContain("00000020"));

  fireEvent.keyDown(window, { key: "g", ctrlKey: true });
  const third = (await screen.findByLabelText("Go to address or offset")) as HTMLInputElement;
  await user.clear(third);
  await user.type(third, "+64{Enter}");
  await waitFor(() => expect((view.container.querySelector('[aria-label="Hex dump"]') as HTMLElement).textContent).toContain("00000040"));

  // adresse en .bss : aucun octet dans le fichier
  fireEvent.keyDown(window, { key: "g", ctrlKey: true });
  const last = (await screen.findByLabelText("Go to address or offset")) as HTMLInputElement;
  await user.clear(last);
  await user.type(last, "0x403000{Enter}");
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("is not backed by any byte of the file");
});

it("saute à une section et affiche la section courante", async () => {
  const { dump, view, user } = await openHex();

  const header = view.container.querySelector("[data-hex-header]") as HTMLElement;
  expect(header.textContent).toContain(".text");

  await user.click(screen.getByRole("button", { name: /\.rodata/ }));

  await waitFor(() => expect(dump.textContent).toContain("00000800"));
  await waitFor(() => expect((view.container.querySelector("[data-hex-header]") as HTMLElement).textContent).toContain(".rodata"));
});

it("ouvre la fonction et les utilisations d'une chaîne depuis le menu contextuel", async () => {
  const { service, dump, user } = await openHex({
    index: {
      strings: [
        { address: "0x401204", fileOffset: 0x204, section: ".text", encoding: "ascii", value: "hello", length: 5 },
      ],
    },
    binary: {
      size: 4096,
      content,
      functions: [{ start: 0x100, end: 0x180, id: "/function/0x401100:Code_x86_64", name: "demo_entry" }],
    },
  });

  // clic droit sur un octet de la fonction
  fireEvent.contextMenu(dump.querySelector('[data-byte="256"]')!);
  const item = await screen.findByRole("menuitem", { name: /Open function demo_entry/ });
  await user.click(item);
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x401100")));
  expect(service.calls.some((call) => call.url.includes("/api/uv/binary/locate?offset=256"))).toBe(true);

  // clic droit sur un octet d'une chaîne
  await user.click(screen.getByRole("button", { name: "Hex" }));
  await waitFor(() => expect(screen.getByLabelText("Hex dump")).toBeTruthy());
  fireEvent.contextMenu((await screen.findByLabelText("Hex dump")).querySelector('[data-byte="516"]')!);
  const uses = await screen.findByRole("menuitem", { name: /Show string uses/ });
  await user.click(uses);
  await waitFor(() => expect(screen.getByRole("button", { name: /Used by/ })).toBeTruthy());
});

it("ferme le menu contextuel au clic extérieur", async () => {
  const { dump } = await openHex();

  fireEvent.contextMenu(dump.querySelector('[data-byte="8"]')!);
  await screen.findByRole("menu");

  fireEvent.pointerDown(document.body);
  await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
});

it("« Show in hex » depuis l'onglet Strings ouvre la vue sur l'octet", async () => {
  const { view, user } = await openHex({
    index: {
      strings: [
        { address: "0x401250", fileOffset: 0x250, section: ".text", encoding: "ascii", value: "needle", length: 6 },
      ],
    },
  });

  await user.click(screen.getByRole("button", { name: /strings/ }));
  await waitFor(() => expect(screen.getByText("needle")).toBeTruthy());

  const line = screen.getByText("needle").closest('[role="option"]') as HTMLElement;
  await user.click(within(line).getByRole("button", { name: "Show in hex" }));

  const dump = await screen.findByLabelText("Hex dump");
  await waitFor(() => expect(dump.textContent).toContain("00000250"));
  expect(view.container.querySelector("header")?.textContent).toBeTruthy();
});

it("ne garde qu'une requête bytes en vol pendant un défilement rapide", async () => {
  const { service, dump } = await openHex({
    binaryDelayMs: 20,
    binary: { size: 200 * 1024 * 1024, content },
  });

  for (const top of [0, 200_000, 400_000, 800_000, 1_600_000, 3_200_000]) {
    await act(async () => {
      dump.scrollTop = top;
      dump.dispatchEvent(new Event("scroll"));
      await new Promise((resolve) => setTimeout(resolve, 5));
    });
  }

  await waitFor(() => expect(service.binaryCalls).toBeGreaterThan(0));
  expect(service.maxBinaryInFlight).toBe(1);
  const perScroll = service.binaryCalls;
  // quelques pages seulement, pas tout le fichier
  expect(perScroll).toBeLessThan(14);
  console.log(`[hex] défilement : ${perScroll} requêtes bytes, max en vol ${service.maxBinaryInFlight}`);
});

it("200 Mo : un saut ne charge que les pages visibles et voisines", async () => {
  const { service, view, dump } = await openHex({
    binary: { size: 200 * 1024 * 1024, content },
  });

  const before = service.binaryCalls;
  fireEvent.keyDown(window, { key: "g", ctrlKey: true });
  const user = userEvent.setup();
  const input = (await screen.findByLabelText("Go to address or offset")) as HTMLInputElement;
  await user.type(input, `${100 * 1024 * 1024}{Enter}`);

  await waitFor(() => expect((view.container.querySelector('[aria-label="Hex dump"]') as HTMLElement).textContent).toContain("06400000"));
  await waitFor(() => expect(service.binaryCalls).toBeGreaterThan(before));

  const total = service.binaryCalls;
  console.log(`[hex] fichier 200 Mo : ${total} requêtes bytes au total, max en vol ${service.maxBinaryInFlight}`);
  expect(service.maxBinaryInFlight).toBe(1);
  // page visible + une voisine, jamais le fichier entier
  expect(total).toBeLessThanOrEqual(8);
  expect(dump.textContent).toContain("06400000");
});

it("isole la vue hexadécimale par projet", async () => {
  fake = new FakeService({
    projects: [project("pA", "alpha.bin"), project("pB", "beta.bin")],
    functionCount: 2,
    artifactDelayMs: 0,
    binary: {
      size: 4096,
      content,
      sections: [{ name: ".alpha", fileOffset: 0, fileSize: 4096, address: "0x401000", flags: "r-x" }],
    },
    projectContent: {
      pB: { prefix: "beta_", epoch: 5 },
    },
  }).install();
  window.location.hash = "#/project/pA";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  await user.click(screen.getByRole("button", { name: "Hex" }));
  const dumpA = await screen.findByLabelText("Hex dump");
  await waitFor(() => expect(dumpA.textContent).toContain("00000000"));

  // retour à l'accueil puis ouverture du projet B
  await user.click(screen.getByRole("button", { name: /← Projects/ }));
  await waitFor(() => expect(screen.getByText("beta.bin")).toBeTruthy());
  await user.click(within(screen.getByText("beta.bin").closest("li") as HTMLElement).getByRole("button", { name: "Open" }));

  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Hex" }));
  const dumpB = await screen.findByLabelText("Hex dump");
  await waitFor(() => expect(dumpB.textContent).toContain("00000000"));
  expect(fake.calls.some((call) => call.url.includes("/api/uv/binary/info"))).toBe(true);
});

it("se place sur l'adresse de la fonction courante à l'ouverture", async () => {
  const { dump, view, user } = await openHex({
    binary: {
      size: 4096,
      content,
      segments: [{ address: "0x1000", memorySize: 4096, fileOffset: 0x200, fileSize: 4096, flags: "r-x" }],
      sections: [{ name: ".text", fileOffset: 0x200, fileSize: 4096, address: "0x1000", flags: "r-x" }],
    },
  });

  // fonction courante : la première de la liste (adresse 0x1000 côté faux service)
  await waitFor(() => expect(view.container.querySelector("header")?.textContent).toContain("demo_entry"));
  await user.click(screen.getByRole("button", { name: "C" }));
  await user.click(screen.getByRole("button", { name: "Hex" }));

  await waitFor(() => expect(dump.textContent).toContain("00000200"));
  await waitFor(() =>
    expect(fake?.calls.some((call) => call.url.includes("/api/uv/binary/locate?address=0x1000"))).toBe(true),
  );
});
