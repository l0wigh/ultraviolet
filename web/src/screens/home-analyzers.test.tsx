/**
 * G11 : section « Advanced » de l'import — liste des analyseurs du catalogue, case « Full analysis » synchronisée
 * avec les 3 analyseurs du préréglage, surcharges envoyées dans le champ multipart `analyzers`.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { FULL_PRESET_ANALYZERS, ghidraAnalysis, type AnalyzerList } from "../api/ghidra-analysis";
import { FakeService } from "../test/fake-service";
import { Home } from "./Home";

const CATALOG: AnalyzerList = {
  engine: "ghidra",
  source: "catalog",
  analyzers: [
    { name: "Aggressive Instruction Finder", enabled: false, defaultEnabled: false, description: "Finds code in undefined areas." },
    { name: "ASCII Strings", enabled: true, defaultEnabled: true, description: "Finds ASCII strings." },
    { name: "Condense Filler Bytes", enabled: false, defaultEnabled: false, description: "Merges runs of filler bytes." },
    { name: "Decompiler Parameter ID", enabled: false, defaultEnabled: false, description: "Names parameters." },
    { name: "DWARF", enabled: true, defaultEnabled: true, description: "Reads DWARF sections." },
  ],
};

let fake: FakeService | null = null;
let options: MockInstance<typeof ghidraAnalysis.options>;

beforeEach(() => {
  options = vi.spyOn(ghidraAnalysis, "options").mockResolvedValue(CATALOG);
});

afterEach(() => {
  cleanup();
  fake?.uninstall();
  fake = null;
  vi.restoreAllMocks();
});

const file = () => new File(["\u0000\u0001"], "firmware.bin", { type: "application/octet-stream" });
const box = (name: string) => screen.getByRole("checkbox", { name }) as HTMLInputElement;

async function openAdvanced(engine: "Ghidra" | "Rizin + rz-ghidra" = "Ghidra") {
  fake = new FakeService().install();
  const user = userEvent.setup();
  render(<Home onOpen={() => {}} />);
  await screen.findByText(/No projects yet/i);
  await user.click(within(screen.getByRole("group", { name: "Analysis engine" })).getByRole("button", { name: engine }));
  if (engine === "Ghidra") await user.click(screen.getByRole("button", { name: /Advanced/ }));
  return { user, service: fake };
}

describe("Import — liste des analyseurs (Advanced, Ghidra)", () => {
  it("demande le catalogue à la première ouverture d'Advanced seulement", async () => {
    fake = new FakeService().install();
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    await user.click(within(screen.getByRole("group", { name: "Analysis engine" })).getByRole("button", { name: "Ghidra" }));
    expect(options).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: /Advanced/ }));
    await screen.findByRole("list", { name: "Analyzers" });
    expect(options).toHaveBeenCalledTimes(1);
    expect(options).toHaveBeenCalledWith(true);
    await user.click(screen.getByRole("button", { name: /Advanced/ }));
    await user.click(screen.getByRole("button", { name: /Advanced/ }));
    expect(options).toHaveBeenCalledTimes(1);
  });

  it("affiche nom et description de chaque analyseur du catalogue", async () => {
    await openAdvanced();
    const list = await screen.findByRole("list", { name: "Analyzers" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(5);
    expect(within(list).getByText("Condense Filler Bytes")).toBeTruthy();
    expect(within(list).getByText("Finds ASCII strings.")).toBeTruthy();
    expect(box("ASCII Strings").checked).toBe(true);
  });

  it("le filtre restreint la liste", async () => {
    await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter analyzers" }), { target: { value: "filler" } });
    expect(screen.getAllByRole("listitem").map((item) => item.getAttribute("data-analyzer"))).toEqual(["Condense Filler Bytes"]);
  });

  it("garde le défilement interne de la section et borne la liste", async () => {
    await openAdvanced();
    const list = await screen.findByRole("list", { name: "Analyzers" });
    expect(list.className).toContain("overflow-y-auto");
    const section = screen.getByRole("region", { name: "Import a binary" });
    expect(section.querySelector(".overflow-y-auto.min-h-0.flex-1")).toBeTruthy();
  });

  it("signale un catalogue indisponible sans bloquer l'import", async () => {
    options.mockRejectedValue(new Error("Not found"));
    await openAdvanced();
    expect(await screen.findByText("The analyzer list is not available.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Import a binary…" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("Rizin : ni liste ni requête de catalogue", async () => {
    await openAdvanced("Rizin + rz-ghidra");
    expect(screen.queryByRole("button", { name: /Advanced/ })).toBeNull();
    expect(options).not.toHaveBeenCalled();
  });
});

describe("Import — « Full analysis » et la liste", () => {
  it("cochée par défaut : les 3 analyseurs du préréglage sont cochés dans la liste", async () => {
    await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    expect(box("Full analysis").checked).toBe(true);
    for (const name of FULL_PRESET_ANALYZERS) expect(box(name).checked, name).toBe(true);
    expect(box("ASCII Strings").checked).toBe(true);
  });

  it("la décocher décoche les 3 analyseurs, la recocher les recoche ; le reste ne bouge pas", async () => {
    const { user } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.click(box("Full analysis"));
    for (const name of FULL_PRESET_ANALYZERS) expect(box(name).checked, name).toBe(false);
    expect(box("DWARF").checked).toBe(true);
    await user.click(box("Full analysis"));
    for (const name of FULL_PRESET_ANALYZERS) expect(box(name).checked, name).toBe(true);
  });

  it("décocher un des 3 décoche « Full analysis » et laisse les deux autres cochés", async () => {
    const { user } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.click(box("Condense Filler Bytes"));
    expect(box("Full analysis").checked).toBe(false);
    expect(box("Aggressive Instruction Finder").checked).toBe(true);
    expect(box("Decompiler Parameter ID").checked).toBe(true);
    // les recocher tous rend la main au préréglage
    await user.click(box("Condense Filler Bytes"));
    expect(box("Full analysis").checked).toBe(true);
  });
});

describe("Import — surcharges envoyées", () => {
  it("sans modification : `analysis: full` et pas de champ `analyzers`", async () => {
    const { user, service } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ engine: "ghidra", analysis: "full" });
    expect(service.uploadFields[0]).not.toHaveProperty("analyzers");
  });

  it("n'envoie que ce qui diffère du défaut du catalogue (JSON)", async () => {
    const { user, service } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.click(box("ASCII Strings")); // défaut true → false
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(JSON.parse(service.uploadFields[0]!.analyzers as string)).toEqual({ "ASCII Strings": false });
    expect(service.uploadFields[0]).toMatchObject({ analysis: "full" });
  });

  it("une case remise à son défaut n'est plus une surcharge", async () => {
    const { user, service } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.click(box("DWARF"));
    await user.click(box("DWARF"));
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).not.toHaveProperty("analyzers");
  });

  it("préréglage décoché : `analysis: default` ; un des 3 recoché seul devient une surcharge", async () => {
    const { user, service } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.click(box("Full analysis"));
    await user.click(box("Decompiler Parameter ID"));
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ analysis: "default" });
    expect(JSON.parse(service.uploadFields[0]!.analyzers as string)).toEqual({ "Decompiler Parameter ID": true });
  });

  it("un des 3 décoché avec le préréglage `full` ailleurs : les deux autres partent en surcharge `true`", async () => {
    const { user, service } = await openAdvanced();
    await screen.findByRole("list", { name: "Analyzers" });
    await user.click(box("Condense Filler Bytes"));
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ analysis: "default" });
    expect(JSON.parse(service.uploadFields[0]!.analyzers as string)).toEqual({ "Aggressive Instruction Finder": true, "Decompiler Parameter ID": true });
  });

  it("Rizin : le champ `analyzers` n'est jamais envoyé", async () => {
    const { user, service } = await openAdvanced("Rizin + rz-ghidra");
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toEqual({ engine: "rizin" });
  });
});
