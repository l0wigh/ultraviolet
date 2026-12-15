/** G14 : écran Compare — tableau des correspondances, suivi asynchrone, transfert, point d'entrée. */
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DiffResult } from "../api/ghidra-diff";
import type { Project } from "../api/types";
import { CompareMatchesTable } from "../components/CompareMatchesTable";
import { appliedNameChanges, buildRows, countRows, withDestinationNames } from "../lib/compare-rows";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";
import type { FakeDiffOptions } from "../test/fake-diff";
import { CompareScreen, RUNNING_TEXT, whatLabel } from "./CompareScreen";
import App from "../App";
import type { Capabilities } from "../lib/capabilities";
import { Home } from "./Home";

let fake: FakeService | null = null;

afterEach(() => {
  cleanup();
  window.location.hash = "#/";
  fake?.uninstall();
  fake = null;
  vi.useRealTimers();
});

const project = (id: string, name: string): Project => ({
  id,
  name,
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready",
  engine: "ghidra",
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 1800000,
  elapsedMs: 10,
});

const RESULT: DiffResult = {
  matches: [
    { sourceFunction: "compute", sourceAddress: "0x401136", destinationFunction: "compute", destinationAddress: "0x401136", score: 0.83, status: "changed" },
    { sourceFunction: "helper", sourceAddress: "0x401200", destinationFunction: "helper", destinationAddress: "0x401210", score: 1, status: "identical" },
    { sourceFunction: "parse", sourceAddress: "0x401300", destinationFunction: "parse_v2", destinationAddress: "0x401320", score: 0.61, status: "changed" },
  ],
  unmatched: [
    { side: "source", function: "old_fn", address: "0x401500" },
    { side: "destination", function: "new_fn", address: "0x401600" },
  ],
  counts: { identical: 1, changed: 2, unmatched: 2 },
};

const C_SOURCE = "int compute(int a) {\n  int x = a + 1;\n  return x;\n}";
const C_DESTINATION = "int compute(int a) {\n  int x = a + 2;\n  return x;\n}";

function setup(options: FakeDiffOptions = {}) {
  fake = new FakeService({ projects: [project("p1", "app-v1"), project("p2", "app-v2")] }).install();
  fake.configureDiff({
    result: RESULT,
    functions: {
      "p1:0x401136": { name: "compute", c: C_SOURCE },
      "p2:0x401136": { name: "compute", c: C_DESTINATION },
    },
    ...options,
  });
  return fake;
}

async function renderScreen(props: Partial<React.ComponentProps<typeof CompareScreen>> = {}) {
  const onClose = vi.fn();
  render(<CompareScreen onClose={onClose} pollIntervalMs={15} {...props} />);
  await waitFor(() => expect((screen.getByLabelText("Source") as HTMLSelectElement).value).toBe("p1"));
  return { onClose, user: userEvent.setup() };
}

async function compare() {
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Compare" }));
  await screen.findByRole("table", { name: "Matches" });
  await waitFor(() => expect(screen.getAllByRole("row").length).toBeGreaterThan(1), { timeout: 3000 });
  return user;
}

const table = () => screen.getByRole("table", { name: "Matches" });
const bodyRows = () => within(table()).getAllByRole("row").slice(1);
const rowTexts = () => bodyRows().map((row) => row.textContent ?? "");
const segment = (prefix: string) => screen.getByRole("button", { name: new RegExp(`^${prefix}`) });

describe("lib/compare-rows", () => {
  it("une ligne par paire puis les unmatched (source, destination) et les comptes", () => {
    const rows = buildRows(RESULT);
    expect(rows.map((row) => row.status)).toEqual(["changed", "identical", "changed", "unmatched", "unmatched"]);
    expect(rows[3].side).toBe("source");
    expect(rows[4].side).toBe("destination");
    expect(countRows(rows)).toEqual({ all: 5, changed: 2, identical: 1, unmatched: 2 });
    expect(buildRows(null)).toEqual([]);
  });

  it("appliedNameChanges : noms source non par défaut, hors skipped de nom ; null si le compte ne tombe pas juste", () => {
    const rows = buildRows(RESULT);
    const changes = appliedNameChanges(rows.slice(0, 3), { counts: { names: 1 }, skipped: [] });
    expect([...changes!]).toEqual([["0x401320", "parse"]]);
    expect(appliedNameChanges(rows.slice(0, 3), { counts: { names: 0 }, skipped: [{ address: "0x401320", reason: "Name already used." }] })!.size).toBe(0);
    // une raison sans rapport avec le nom ne bloque pas le nom
    expect(appliedNameChanges(rows.slice(0, 3), { counts: { names: 1 }, skipped: [{ address: "0x401320", reason: "Signature could not be applied." }] })!.size).toBe(1);
    expect(appliedNameChanges(rows.slice(0, 3), { counts: { names: 2 }, skipped: [] })).toBeNull();
    expect(appliedNameChanges(rows.slice(0, 3), { skipped: [] })).toBeNull();
    const fun = buildRows({ matches: [{ ...RESULT.matches[2], sourceFunction: "FUN_00401300" }], unmatched: [] });
    expect(appliedNameChanges(fun, { counts: { names: 0 } })!.size).toBe(0);
  });

  it("withDestinationNames : change les noms destination, rétablit l'ancien avec l'inverse (undo), ne touche ni adresses ni comptes", () => {
    const renamed = withDestinationNames(RESULT, new Map([["0x401320", "parse"]]));
    expect(renamed.matches.map((match) => match.destinationFunction)).toEqual(["compute", "helper", "parse"]);
    expect(renamed.matches.map((match) => match.destinationAddress)).toEqual(RESULT.matches.map((match) => match.destinationAddress));
    expect(countRows(buildRows(renamed))).toEqual(countRows(buildRows(RESULT)));
    expect(withDestinationNames(renamed, new Map([["0x401320", "parse_v2"]]))).toEqual(RESULT);
    expect(withDestinationNames(RESULT, new Map())).toBe(RESULT);
  });

  it("whatLabel", () => {
    expect(whatLabel(["names"])).toBe("names");
    expect(whatLabel(["names", "comments"])).toBe("names and comments");
    expect(whatLabel(["names", "signatures", "types"])).toBe("names, signatures and types");
  });
});

describe("Compare — suivi de la comparaison", () => {
  it("POST /diff, bandeau « Analyzing » avec le texte de la SPEC et la progression, puis le résultat", async () => {
    setup({ readsBeforeDone: 3 });
    await renderScreen();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Compare" }));
    const banner = await screen.findByRole("status");
    expect(banner.textContent).toContain(RUNNING_TEXT);
    expect(RUNNING_TEXT).toBe("Running Version Tracking (Exact Function Bytes, Instructions, Symbol Name, Function Reference, BSim)… This may take a few minutes.");
    // les contrôles sont désactivés pendant l'analyse
    expect((screen.getByLabelText("Source") as HTMLSelectElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Swap" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByLabelText("Filter functions") as HTMLInputElement).disabled).toBe(true);
    await waitFor(() => expect(screen.getByRole("status").textContent).toMatch(/Step \d of 7: /));
    const post = fake!.calls.find((call) => call.method === "POST" && call.url === "/api/uv/diff");
    expect(JSON.parse(String(post!.body))).toEqual({ source: "p1", destination: "p2" });
    await waitFor(() => expect(bodyRows()).toHaveLength(5), { timeout: 3000 });
    expect(screen.queryByText(RUNNING_TEXT)).toBeNull();
    expect(fake!.diff.runs[0].reads).toBeGreaterThanOrEqual(4);
  });

  it("le suivi s'arrête à la fin : plus de GET /diff/<id> ensuite", async () => {
    setup({ readsBeforeDone: 1 });
    await renderScreen();
    await compare();
    const reads = fake!.diff.runs[0].reads;
    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(fake!.diff.runs[0].reads).toBe(reads);
  });

  it("Cancel : POST /diff/<id>/cancel, le suivi s'arrête et les contrôles se réactivent", async () => {
    setup({ readsBeforeDone: Number.POSITIVE_INFINITY });
    await renderScreen();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Compare" }));
    await screen.findByRole("status");
    await waitFor(() => expect(fake!.diff.runs).toHaveLength(1));
    await user.click(await screen.findByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(fake!.diff.cancels).toEqual(["d1"]));
    await waitFor(() => expect(screen.queryByRole("status")).toBeNull());
    expect((screen.getByLabelText("Source") as HTMLSelectElement).disabled).toBe(false);
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
    const reads = fake!.diff.runs[0].reads;
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(fake!.diff.runs[0].reads).toBe(reads);
  });

  it("fermer l'écran en cours d'analyse annule le run et arrête le suivi", async () => {
    setup({ readsBeforeDone: Number.POSITIVE_INFINITY });
    await renderScreen();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Compare" }));
    await waitFor(() => expect(fake!.diff.runs[0]?.reads).toBeGreaterThan(0));
    cleanup();
    await waitFor(() => expect(fake!.diff.cancels).toEqual(["d1"]));
    const reads = fake!.diff.runs[0].reads;
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(fake!.diff.runs[0].reads).toBe(reads);
  });

  it("échec du run : le message du service dans le bandeau d'erreur de la SPEC", async () => {
    setup({
      readsBeforeDone: 1,
      failWith: { code: "incompatible-programs", message: "Comparison failed: incompatible architectures between app-v1 and app-v2." },
    });
    await renderScreen();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Compare" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Comparison failed: incompatible architectures between app-v1 and app-v2.");
    expect(alert.className).toContain("border-danger-line");
    expect(alert.className).toContain("bg-danger-tint/16");
    expect(alert.className).toContain("text-danger");
    expect(screen.queryByRole("status")).toBeNull();
    expect((screen.getByRole("button", { name: "Compare" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("refus du POST (422) : message du service tel quel", async () => {
    setup({ startError: { status: 422, code: "unsupported-for-engine", message: "Version diff needs the Ghidra engine." } });
    await renderScreen();
    await userEvent.setup().click(screen.getByRole("button", { name: "Compare" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Version diff needs the Ghidra engine.");
  });

  it("Swap échange source et destination ; Échap ferme", async () => {
    setup();
    const { user, onClose } = await renderScreen();
    await user.click(screen.getByRole("button", { name: "Swap" }));
    expect((screen.getByLabelText("Source") as HTMLSelectElement).value).toBe("p2");
    expect((screen.getByLabelText("Destination") as HTMLSelectElement).value).toBe("p1");
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("Compare — tableau des correspondances", () => {
  it("colonnes, comptes dans les segments, lignes, scores et couleurs de statut", async () => {
    setup();
    await renderScreen();
    await compare();
    expect(within(table()).getAllByRole("columnheader").map((cell) => cell.textContent)).toEqual(["", "Source function", "Destination function", "Score", "Status"]);
    expect(segment("All").textContent).toBe("All (5)");
    expect(segment("Changed").textContent).toBe("Changed (2)");
    expect(segment("Identical").textContent).toBe("Identical (1)");
    expect(segment("Unmatched").textContent).toBe("Unmatched (2)");
    const first = bodyRows()[0];
    expect(first.textContent).toContain("compute 0x401136compute 0x4011360.83changed");
    const cells = within(first).getAllByRole("cell");
    expect(cells[3].className).toContain("font-mono");
    expect(cells[3].className).toContain("tabular-nums");
    expect(cells[4].className).toContain("text-amber");
    expect(within(bodyRows()[1]).getAllByRole("cell")[4].className).toContain("text-mint");
    const unmatched = bodyRows()[3];
    expect(within(unmatched).getAllByRole("cell")[4].className).toContain("text-t3");
    expect(within(unmatched).getAllByRole("cell")[3].textContent).toBe("—");
    expect(within(bodyRows()[1]).getAllByRole("cell")[3].textContent).toBe("1.00");
  });

  it("segments : filtrent par statut, comptes inchangés ; filtre texte sur nom ou adresse", async () => {
    setup();
    await renderScreen();
    const user = await compare();
    await user.click(segment("Changed"));
    expect(bodyRows()).toHaveLength(2);
    await user.click(segment("Unmatched"));
    expect(rowTexts().join("|")).toContain("old_fn");
    expect(rowTexts().join("|")).toContain("new_fn");
    expect(segment("All").textContent).toBe("All (5)");
    await user.click(segment("All"));
    await user.type(screen.getByLabelText("Filter functions"), "parse_v2");
    expect(bodyRows()).toHaveLength(1);
    await user.clear(screen.getByLabelText("Filter functions"));
    await user.type(screen.getByLabelText("Filter functions"), "0x401200");
    expect(rowTexts()).toEqual([expect.stringContaining("helper")]);
    await user.clear(screen.getByLabelText("Filter functions"));
    await user.type(screen.getByLabelText("Filter functions"), "zzz");
    expect(await screen.findByText("No functions match the current filter.")).toBeTruthy();
  });

  it("aucune correspondance : « No matches found between <source> and <destination>. »", async () => {
    setup({ result: { matches: [], unmatched: [] } });
    await renderScreen();
    await userEvent.setup().click(screen.getByRole("button", { name: "Compare" }));
    expect(await screen.findByText("No matches found between app-v1 and app-v2.")).toBeTruthy();
  });

  it("à la fin : première paire changed sélectionnée, paires changed cochées, identical et unmatched non", async () => {
    setup();
    await renderScreen();
    await compare();
    expect(bodyRows()[0].getAttribute("data-selected")).toBe("true");
    expect(bodyRows()[1].getAttribute("data-selected")).toBe("false");
    const boxes = within(table()).getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes.map((box) => box.checked)).toEqual([true, false, true]);
    // pas de case sur les unmatched
    expect(within(bodyRows()[3]).queryByRole("checkbox")).toBeNull();
    expect(screen.getByText(/2 selected for transfer/)).toBeTruthy();
  });

  it("un clic sélectionne la paire et affiche son C ; ↑/↓ changent de paire, Espace coche, une seule ligne tabulable", async () => {
    setup();
    await renderScreen();
    const user = await compare();
    await waitFor(() => expect(screen.getByRole("region", { name: "Source C" }).textContent).toContain("a + 1"));
    expect(screen.getByRole("region", { name: "Destination C" }).textContent).toContain("a + 2");
    expect(bodyRows().map((row) => row.tabIndex)).toEqual([0, -1, -1, -1, -1]);

    bodyRows()[0].focus();
    await user.keyboard("{ArrowDown}");
    expect(bodyRows()[1].getAttribute("data-selected")).toBe("true");
    expect(document.activeElement).toBe(bodyRows()[1]);
    expect(bodyRows().map((row) => row.tabIndex)).toEqual([-1, 0, -1, -1, -1]);
    await user.keyboard("{ArrowDown}{ArrowDown}");
    expect(bodyRows()[3].getAttribute("data-selected")).toBe("true");
    await user.keyboard("{ArrowUp}");
    expect(bodyRows()[2].getAttribute("data-selected")).toBe("true");

    // Espace : coche / décoche la paire courante (parse : cochée par défaut)
    const parseBox = within(bodyRows()[2]).getByRole("checkbox") as HTMLInputElement;
    expect(parseBox.checked).toBe(true);
    await user.keyboard(" ");
    expect(parseBox.checked).toBe(false);
    await user.keyboard(" ");
    expect(parseBox.checked).toBe(true);
    // Espace sur un unmatched : sans effet
    await user.keyboard("{ArrowDown}");
    await user.keyboard(" ");
    expect(screen.getByText(/2 selected for transfer/)).toBeTruthy();
  });

  it("unmatched : le côté absent affiche le message de la SPEC", async () => {
    setup();
    await renderScreen();
    const user = await compare();
    await user.click(segment("Unmatched"));
    await user.click(bodyRows()[0]); // old_fn : côté source seulement
    expect(await screen.findByText("No matching function in destination.")).toBeTruthy();
    await user.click(bodyRows()[1]); // new_fn : côté destination seulement
    expect(await screen.findByText("No matching function in source.")).toBeTruthy();
  });
});

describe("Compare — C côte à côte", () => {
  it("texte brut avec numéros de ligne ; seules les lignes modifiées sont surlignées", async () => {
    setup();
    await renderScreen();
    await compare();
    const source = await screen.findByRole("region", { name: "Source C" });
    const destination = screen.getByRole("region", { name: "Destination C" });
    await waitFor(() => expect(source.querySelectorAll("[data-line]")).toHaveLength(4));
    expect(destination.querySelectorAll("[data-line]")).toHaveLength(4);
    expect([...source.querySelectorAll("[data-diff]")].map((line) => line.getAttribute("data-line"))).toEqual(["2"]);
    expect([...destination.querySelectorAll("[data-diff]")].map((line) => line.getAttribute("data-diff"))).toEqual(["added"]);
    expect(source.querySelector("[data-diff]")!.getAttribute("data-diff")).toBe("removed");
    expect(source.querySelector("[data-diff]")!.className).toContain("bg-danger-tint");
    expect(destination.querySelector("[data-diff]")!.className).toContain("bg-mint");
    expect(source.querySelector("pre")!.className).toContain("uv-code");
    // la paire active est dans l'en-tête de l'îlot
    expect(screen.getByLabelText("Decompiled C island").textContent).toContain("compute <-> compute");
  });
});

describe("Compare — transfert", () => {
  async function ready(options: FakeDiffOptions = {}, active: string | null = "p2") {
    setup(options);
    // le journal d'annulation est celui du projet actif : ici la destination (comme depuis son workspace)
    if (active) await fetch(`/api/uv/projects/${active}/open`, { method: "POST" });
    const view = await renderScreen();
    await compare();
    return view.user;
  }

  it("quatre cases Names / Signatures / Comments / Types : classe de l'app, Names seule cochée", async () => {
    await ready();
    for (const name of ["Names", "Signatures", "Comments", "Types"]) {
      const box = screen.getByRole("checkbox", { name }) as HTMLInputElement;
      expect(box.className).toBe("h-3 w-3 accent-[var(--color-uv-solid)]");
      expect(box.checked).toBe(name === "Names");
    }
    // les cases du tableau ont la même classe
    for (const box of within(table()).getAllByRole("checkbox")) expect(box.className).toBe("h-3 w-3 accent-[var(--color-uv-solid)]");
  });

  it("Apply names : envoie source, destination, paires cochées et what=[names] ; message avec le `applied` du service", async () => {
    const user = await ready({ applied: 1 });
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    expect((await screen.findByText("Applied names for 1 match(es) to app-v2.")).textContent).toBe("Applied names for 1 match(es) to app-v2.");
    expect(fake!.diff.applyBodies).toEqual([
      {
        source: "p1",
        destination: "p2",
        matches: [
          { sourceAddress: "0x401136", destinationAddress: "0x401136" },
          { sourceAddress: "0x401300", destinationAddress: "0x401320" },
        ],
        what: ["names"],
      },
    ]);
  });

  const diffPosts = () => fake!.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/diff").length;

  it("Apply names : le tableau montre le nom appliqué dès la réponse, sans nouveau POST /diff ; compteurs, filtre, coches et sélection inchangés", async () => {
    const user = await ready();
    expect(rowTexts()[2]).toContain("parse_v2");
    await user.click(screen.getByRole("button", { name: /^Changed/ }));
    await user.click(bodyRows()[1]); // paire parse, sélectionnée
    const before = { all: segment("All").textContent, changed: segment("Changed").textContent, identical: segment("Identical").textContent, unmatched: segment("Unmatched").textContent };
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    await screen.findByText("Applied names for 2 match(es) to app-v2.");
    await waitFor(() => expect(rowTexts()[1]).not.toContain("parse_v2"));
    expect(rowTexts()[1]).toContain("parse");
    expect(diffPosts()).toBe(1);
    expect(fake!.diff.runs).toHaveLength(1);
    expect({ all: segment("All").textContent, changed: segment("Changed").textContent, identical: segment("Identical").textContent, unmatched: segment("Unmatched").textContent }).toEqual(before);
    expect(screen.getByLabelText("Decompiled C island").textContent).toContain("parse <-> parse");
    expect(bodyRows()[1].getAttribute("data-selected")).toBe("true");
    expect((within(bodyRows()[0]).getByRole("checkbox") as HTMLInputElement).checked).toBe(true);
    // le filtre texte suit le nouveau nom
    await user.type(screen.getByLabelText("Filter functions"), "parse_v2");
    expect(screen.getByText("No functions match the current filter.")).toBeTruthy();
  });

  it("Undo transfer : le tableau reprend l'ancien nom destination, Redo transfer le nouveau, sans nouveau POST /diff ; le projet suit", async () => {
    const onApplied = vi.fn();
    setup();
    await fetch("/api/uv/projects/p2/open", { method: "POST" });
    const view = await renderScreen({ onApplied });
    await compare();
    const user = view.user;
    expect(screen.queryByRole("button", { name: /transfer$/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    await waitFor(() => expect(rowTexts()[2]).not.toContain("parse_v2"));
    await user.click(await screen.findByRole("button", { name: "Undo transfer" }));
    await waitFor(() => expect(rowTexts()[2]).toContain("parse_v2"));
    expect(fake!.engineEditLabels()).toEqual([]);
    expect(screen.getByRole("status").textContent).toContain("Undid the transfer to app-v2.");
    await user.click(await screen.findByRole("button", { name: "Redo transfer" }));
    await waitFor(() => expect(rowTexts()[2]).not.toContain("parse_v2"));
    expect(fake!.engineEditLabels()).toEqual(["Applied names from app-v1"]);
    expect(diffPosts()).toBe(1);
    expect(onApplied).toHaveBeenCalledTimes(3);
    expect(onApplied).toHaveBeenLastCalledWith("p2");
  });

  it("Undo transfer : pas de bouton quand la destination n'est pas le projet actif (le journal n'est pas le sien) ; le tableau reste mis à jour", async () => {
    const user = await ready({}, null);
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    await waitFor(() => expect(rowTexts()[2]).not.toContain("parse_v2"));
    expect(screen.queryByRole("button", { name: /transfer$/ })).toBeNull();
  });

  it("Undo transfer : un nouveau Compare retire le bouton", async () => {
    const user = await ready();
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    await screen.findByRole("button", { name: "Undo transfer" });
    await user.click(screen.getByRole("button", { name: "Compare" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Undo transfer" })).toBeNull());
  });

  it("Apply names : une adresse signalée « Name already used. » garde son nom ; pas d'avertissement", async () => {
    const user = await ready({ skipped: [{ address: "0x401320", reason: "Name already used." }] });
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    await screen.findByText(/^Applied names for/);
    expect(rowTexts()[2]).toContain("parse_v2");
    expect(screen.getByRole("status").textContent).not.toContain("compare again");
    expect(diffPosts()).toBe(1);
  });

  it("Apply names : un compte de noms incohérent laisse le tableau tel quel et le dit", async () => {
    const user = await ready({ appliedNames: 5 });
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    expect((await screen.findByText(/compare again to refresh it\.$/)).textContent).toContain("The table may still show the previous names");
    expect(rowTexts()[2]).toContain("parse_v2");
  });

  it("Apply sans names (commentaires seuls) : les noms du tableau ne changent pas", async () => {
    const user = await ready();
    await user.click(screen.getByRole("checkbox", { name: "Names" }));
    await user.click(screen.getByRole("checkbox", { name: "Comments" }));
    await user.click(screen.getByRole("button", { name: "Apply selected" }));
    await screen.findByText("Applied comments for 2 match(es) to app-v2.");
    expect(rowTexts()[2]).toContain("parse_v2");
  });

  it("autres éléments cochés : bouton « Apply selected », what dans l'ordre Names, Signatures, Comments, Types", async () => {
    const user = await ready();
    await user.click(screen.getByRole("checkbox", { name: "Comments" }));
    await user.click(screen.getByRole("checkbox", { name: "Signatures" }));
    await user.click(screen.getByRole("button", { name: "Apply selected" }));
    expect(await screen.findByText("Applied names, signatures and comments for 2 match(es) to app-v2.")).toBeTruthy();
    expect((fake!.diff.applyBodies[0] as { what: string[] }).what).toEqual(["names", "signatures", "comments"]);
  });

  it("désactivé sans paire cochée ou sans élément coché", async () => {
    const user = await ready();
    const button = () => screen.getByRole("button", { name: "Apply names" }) as HTMLButtonElement;
    expect(button().disabled).toBe(false);
    await user.click(screen.getByRole("checkbox", { name: "Names" }));
    expect((screen.getByRole("button", { name: "Apply selected" }) as HTMLButtonElement).disabled).toBe(true);
    await user.click(screen.getByRole("checkbox", { name: "Names" }));
    for (const box of within(table()).getAllByRole("checkbox") as HTMLInputElement[]) if (box.checked) await user.click(box);
    expect(button().disabled).toBe(true);
    await user.click(button());
    expect(fake!.diff.applyBodies).toHaveLength(0);
  });

  it("erreur du transfert : message du service tel quel", async () => {
    const user = await ready({ applyError: { status: 409, code: "analysis-running", message: "An analysis is running." } });
    await user.click(screen.getByRole("button", { name: "Apply names" }));
    expect((await screen.findByRole("alert")).textContent).toBe("An analysis is running.");
  });

  it("sans diff.apply : ni cases, ni bouton de transfert, ni colonne de coches", async () => {
    setup();
    const gate = { can: (family: string, action: string) => family === "diff" && action === "compare", unsupported: () => undefined };
    render(<CompareScreen onClose={() => {}} pollIntervalMs={15} capabilities={gate as never} />);
    await waitFor(() => expect((screen.getByLabelText("Source") as HTMLSelectElement).value).toBe("p1"));
    await userEvent.setup().click(screen.getByRole("button", { name: "Compare" }));
    await waitFor(() => expect(bodyRows()).toHaveLength(5), { timeout: 3000 });
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("button", { name: /^Apply/ })).toBeNull();
    expect(within(table()).getAllByRole("columnheader")).toHaveLength(4);
  });
});

describe("CompareMatchesTable (isolé)", () => {
  it("attente : pas de lignes, tableau marqué occupé", () => {
    render(<CompareMatchesTable rows={buildRows(RESULT)} selectedKey={null} checked={new Set()} canTransfer pending empty={null} onSelect={() => {}} onToggle={() => {}} />);
    expect(within(table()).queryAllByRole("row")).toHaveLength(1);
    expect(table().parentElement!.getAttribute("aria-busy")).toBe("true");
  });
});

describe("Point d'entrée — accueil", () => {
  it("le bouton Compare de la barre du haut ouvre l'écran, Close le ferme", async () => {
    fake = new FakeService({ projects: [project("p1", "app-v1"), project("p2", "app-v2")] }).install();
    render(<Home onOpen={() => {}} />);
    const button = await screen.findByRole("button", { name: "Compare" });
    expect(button.closest("header")).toBeTruthy();
    expect(button.className).toContain("border-border bg-elevated");
    await userEvent.setup().click(button);
    expect(await screen.findByRole("dialog", { name: "Compare" })).toBeTruthy();
    await userEvent.setup().click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Compare" })).toBeNull());
  });

  it("table Ghidra : bouton présent", async () => {
    fake = new FakeService({ projects: [] }).install();
    render(<Home onOpen={() => {}} capabilities={CAPABILITIES_FIXTURE.ghidra} />);
    expect(await screen.findByRole("button", { name: "Compare" })).toBeTruthy();
  });
});

describe("Point d'entrée — workspace", () => {
  async function openWorkspace(capabilities?: Capabilities) {
    fake = new FakeService({
      projects: [project("p1", "app-v1"), project("p2", "app-v2")],
      functionCount: 3,
      ...(capabilities ? { capabilities } : {}),
    }).install();
    window.location.hash = "#/project/p1";
    const view = render(<App />);
    await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
    await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/capabilities"))).toBe(true));
  }

  it("Ghidra : bouton Compare dans la barre du haut ; il ouvre l'écran avec le projet courant en source", async () => {
    await openWorkspace();
    const button = await screen.findByRole("button", { name: "Compare" });
    expect(button.closest("[data-topbar-block]")).toBeTruthy();
    await userEvent.setup().click(button);
    const dialog = await screen.findByRole("dialog", { name: "Compare" });
    await waitFor(() => expect((within(dialog).getByLabelText("Source") as HTMLSelectElement).value).toBe("p1"));
    expect((within(dialog).getByLabelText("Destination") as HTMLSelectElement).value).toBe("p2");
  });

  it("capacité diff.compare retirée : pas de bouton Compare", async () => {
    await openWorkspace({ engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, diff: ["apply"] } });
    await screen.findByRole("button", { name: "Analysis" });
    expect(screen.queryByRole("button", { name: "Compare" })).toBeNull();
  });
});
