/** Tiroir Analysis (G11) contre des `fetch` simulés : listes, options, run, progression, FID, debug info, journal, capacités. */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import {
  AnalysisApiError,
  ghidraAnalysis,
  type AnalysisLog,
  type AnalysisStatus,
  type AnalyzerList,
  type AnalyzerOption,
  type FidResult,
} from "../api/ghidra-analysis";
import { CapabilityStore, createCapabilityGate, type Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE } from "../test/fake-service";
import { AnalysisDrawer } from "./AnalysisDrawer";

const PROGRAM: AnalyzerOption[] = [
  { name: "ASCII Strings", enabled: true, defaultEnabled: true, description: "Finds ASCII strings." },
  { name: "Decompiler Parameter ID", enabled: false, defaultEnabled: false, description: "Names parameters." },
  { name: "DWARF", enabled: true, defaultEnabled: true, description: "Reads DWARF sections." },
];
const listOf = (analyzers: AnalyzerOption[] = PROGRAM): AnalyzerList => ({ engine: "ghidra", source: "program", analyzers });

const LOG: AnalysisLog = {
  entries: [
    { source: "analysis", level: "info", message: "Analysis finished in 4s" },
    { source: "analysis", level: "warning", message: "Could not resolve switch table", address: "0x401234" },
    { source: "bookmark", level: "error", message: "Bad instruction at entry", address: "0x401000" },
    { source: "fid", level: "warning", message: "Two databases matched" },
  ],
  counts: { total: 4, warnings: 2, errors: 1 },
  truncated: false,
};

const status = (state: AnalysisStatus["state"], extra: Partial<AnalysisStatus> = {}): AnalysisStatus => ({
  state,
  message: state === "running" ? "Running ASCII Strings" : "",
  elapsedMs: 3000,
  startedAt: "2026-12-14T10:00:00.000Z",
  ...extra,
});

let options: MockInstance<typeof ghidraAnalysis.options>;
let setOptions: MockInstance<typeof ghidraAnalysis.setOptions>;
let run: MockInstance<typeof ghidraAnalysis.run>;
let cancel: MockInstance<typeof ghidraAnalysis.cancel>;
let fid: MockInstance<typeof ghidraAnalysis.fid>;
let log: MockInstance<typeof ghidraAnalysis.log>;
let debugInfo: MockInstance<typeof ghidraAnalysis.debugInfo>;
let statusCall: MockInstance<typeof ghidraAnalysis.status>;

/** Chaque test a son propre `startedAt` : un run déjà signalé au workspace (mémoire du module) ne rejoue pas. */
let runCounter = 0;
const nextStart = () => `2026-12-14T10:00:${String(++runCounter).padStart(2, "0")}.000Z`;

beforeEach(() => {
  options = vi.spyOn(ghidraAnalysis, "options").mockResolvedValue(listOf());
  setOptions = vi.spyOn(ghidraAnalysis, "setOptions").mockResolvedValue(listOf());
  run = vi.spyOn(ghidraAnalysis, "run").mockResolvedValue({ state: "running", startedAt: nextStart() });
  cancel = vi.spyOn(ghidraAnalysis, "cancel").mockResolvedValue({ cancelled: true });
  fid = vi.spyOn(ghidraAnalysis, "fid").mockResolvedValue({ renamed: 0, scanned: 10, databases: [], functions: [] });
  log = vi.spyOn(ghidraAnalysis, "log").mockResolvedValue(LOG);
  debugInfo = vi.spyOn(ghidraAnalysis, "debugInfo").mockResolvedValue({ kind: "dwarf", applied: { functions: 0, types: 0 } });
  statusCall = vi.spyOn(ghidraAnalysis, "status").mockResolvedValue(status("idle"));
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function mount(props: Partial<React.ComponentProps<typeof AnalysisDrawer>> = {}) {
  const handlers = { onClose: vi.fn(), onGotoAddress: vi.fn(), onChanged: vi.fn() };
  render(<AnalysisDrawer projectId="p1" {...handlers} {...props} />);
  return handlers;
}

/** Le tiroir monté et la liste du programme affichée. */
async function ready(props: Partial<React.ComponentProps<typeof AnalysisDrawer>> = {}) {
  const handlers = mount(props);
  await screen.findByRole("list", { name: "Analyzers" });
  return handlers;
}

const box = (name: string) => screen.getByRole("checkbox", { name }) as HTMLInputElement;
const button = (name: string | RegExp) => screen.getByRole("button", { name }) as HTMLButtonElement;
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

/** Rend la main aux promesses en attente (les `fetch` simulés résolus). */
const flush = async () => {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
};
const tick = async (ms: number) => {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
};

function gate(table: Capabilities) {
  return createCapabilityGate(table, new CapabilityStore());
}
const without = (...actions: string[]): Capabilities => ({
  engine: "ghidra",
  actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, analysis: CAPABILITIES_FIXTURE.ghidra.actions.analysis!.filter((entry) => !actions.includes(entry)) },
});

describe("Analyzers — liste du programme", () => {
  it("charge la liste du programme (pas le catalogue) et l'affiche telle quelle", async () => {
    await ready();
    expect(options).toHaveBeenCalledWith();
    const list = screen.getByRole("list", { name: "Analyzers" });
    expect(within(list).getByText("Decompiler Parameter ID")).toBeTruthy();
    expect(box("ASCII Strings").checked).toBe(true);
    expect(box("Decompiler Parameter ID").checked).toBe(false);
  });

  it("le filtre restreint la liste", async () => {
    await ready();
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter analyzers" }), { target: { value: "dwarf" } });
    expect(screen.getAllByRole("listitem").map((item) => item.getAttribute("data-analyzer"))).toEqual(["DWARF"]);
  });

  it("affiche l'erreur de chargement", async () => {
    options.mockRejectedValue(new AnalysisApiError("no-active-project", "No project is open", 409));
    mount();
    expect((await screen.findByRole("alert")).textContent).toBe("No project is open");
  });

  it("Save options est désactivé tant que rien n'a changé, puis envoie seulement les changements", async () => {
    await ready();
    expect(button("Save options").disabled).toBe(true);
    fireEvent.click(box("Decompiler Parameter ID"));
    fireEvent.click(box("DWARF"));
    expect(button("Save options").disabled).toBe(false);
    setOptions.mockResolvedValue(
      listOf(PROGRAM.map((entry) => (entry.name === "Decompiler Parameter ID" ? { ...entry, enabled: true } : entry.name === "DWARF" ? { ...entry, enabled: false } : entry))),
    );
    fireEvent.click(button("Save options"));
    await waitFor(() => expect(setOptions).toHaveBeenCalledWith({ "Decompiler Parameter ID": true, DWARF: false }));
    expect((await screen.findByText("Options saved")).textContent).toBe("Options saved");
    expect(button("Save options").disabled).toBe(true);
    expect(box("DWARF").checked).toBe(false);
  });

  it("recocher une case modifiée annule la modification", async () => {
    await ready();
    fireEvent.click(box("DWARF"));
    expect(button("Save options").disabled).toBe(false);
    fireEvent.click(box("DWARF"));
    expect(button("Save options").disabled).toBe(true);
  });

  it("affiche l'erreur d'enregistrement du service et garde les modifications", async () => {
    await ready();
    fireEvent.click(box("DWARF"));
    setOptions.mockRejectedValue(new AnalysisApiError("analysis-running", "An analysis is already running", 409));
    fireEvent.click(button("Save options"));
    expect((await screen.findByText("An analysis is already running")).getAttribute("role")).toBe("alert");
    expect(box("DWARF").checked).toBe(false);
  });
});

describe("Analyzers — Run analysis", () => {
  it("lance sans plage ni sélection : corps vide", async () => {
    await ready();
    fireEvent.click(button("Run analysis"));
    await waitFor(() => expect(run).toHaveBeenCalledTimes(1));
    expect(run).toHaveBeenCalledWith({});
  });

  it("envoie la plage start / end", async () => {
    await ready();
    type("Start address", "0x401000");
    type("End address", "0x401fff");
    fireEvent.click(button("Run analysis"));
    await waitFor(() => expect(run).toHaveBeenCalledWith({ range: { start: "0x401000", end: "0x401fff" } }));
  });

  it("refuse une plage incomplète ou non hexadécimale", async () => {
    await ready();
    type("Start address", "0x401000");
    expect(screen.getByRole("alert").textContent).toBe("Enter both a start and an end address.");
    expect(button("Run analysis").disabled).toBe(true);
    type("End address", "main");
    expect(screen.getByRole("alert").textContent).toBe("Invalid hex address.");
    expect(button("Run analysis").disabled).toBe(true);
    type("End address", "0x401fff");
    expect(button("Run analysis").disabled).toBe(false);
  });

  it("« Selected analyzers only » envoie les analyseurs cochés, y compris ceux qu'on vient de cocher", async () => {
    await ready();
    fireEvent.click(box("Selected analyzers only"));
    fireEvent.click(box("Decompiler Parameter ID"));
    fireEvent.click(box("ASCII Strings"));
    fireEvent.click(button("Run analysis"));
    await waitFor(() => expect(run).toHaveBeenCalledWith({ analyzers: ["Decompiler Parameter ID", "DWARF"] }));
  });

  it("« Selected analyzers only » sans aucune case cochée : Run analysis est désactivé", async () => {
    await ready();
    fireEvent.click(box("Selected analyzers only"));
    fireEvent.click(box("ASCII Strings"));
    fireEvent.click(box("DWARF"));
    expect(button("Run analysis").disabled).toBe(true);
    expect(screen.getByText("Select at least one analyzer.")).toBeTruthy();
  });

  it("signale que des modifications non enregistrées ne comptent pas", async () => {
    await ready();
    fireEvent.click(box("DWARF"));
    expect(screen.getByText(/Unsaved changes are not used/)).toBeTruthy();
  });

  it("affiche l'erreur d'un run refusé (409) sans passer en progression", async () => {
    run.mockRejectedValue(new AnalysisApiError("analysis-running", "An analysis is already running", 409));
    await ready();
    fireEvent.click(button("Run analysis"));
    expect((await screen.findByText("An analysis is already running")).getAttribute("role")).toBe("alert");
    expect(screen.queryByRole("progressbar")).toBeNull();
  });
});

describe("Analyzers — progression", () => {
  it("interroge l'état toutes les secondes tant que le run tourne, puis s'arrête à done et rafraîchit une fois", async () => {
    vi.useFakeTimers();
    const startedAt = nextStart();
    run.mockResolvedValue({ state: "running", startedAt });
    const onChanged = vi.fn();
    render(<AnalysisDrawer projectId="p1" onClose={vi.fn()} onChanged={onChanged} />);
    await flush();
    fireEvent.click(button("Run analysis"));
    await flush();
    expect(screen.getByRole("progressbar", { name: "Analysis progress" })).toBeTruthy();
    expect(button("Run analysis").disabled).toBe(true);
    const before = statusCall.mock.calls.length;

    statusCall.mockResolvedValueOnce(status("running", { startedAt, message: "Running ASCII Strings", task: "ASCII Strings" }));
    await tick(1000);
    expect(statusCall.mock.calls.length).toBe(before + 1);
    expect(screen.getByText("Running ASCII Strings")).toBeTruthy();
    expect(screen.getByText("ASCII Strings", { selector: "span.font-mono" })).toBeTruthy();

    statusCall.mockResolvedValueOnce(status("exporting", { startedAt, message: "Updating the model" }));
    await tick(1000);
    expect(screen.getByText("Updating the model")).toBeTruthy();
    expect(onChanged).not.toHaveBeenCalled();

    statusCall.mockResolvedValueOnce(status("done", { startedAt, result: { functionsBefore: 12, functionsAfter: 31 } }));
    await tick(1000);
    expect(screen.getByText("Analysis finished.")).toBeTruthy();
    expect(screen.getByText("31 functions found (12 before)")).toBeTruthy();
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(onChanged).toHaveBeenCalledTimes(1);

    const after = statusCall.mock.calls.length;
    await tick(5000);
    expect(statusCall.mock.calls.length).toBe(after);
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it("reprend un run déjà en cours à l'ouverture du tiroir", async () => {
    statusCall.mockResolvedValue(status("running", { startedAt: nextStart(), task: "DWARF", message: "Running DWARF" }));
    mount();
    expect(await screen.findByRole("progressbar")).toBeTruthy();
    expect(screen.getByText("Running DWARF")).toBeTruthy();
    expect(button("Cancel")).toBeTruthy();
    expect(button("Save options").disabled).toBe(true);
  });

  it("failed : message lisible, plus d'interrogation, aucun rafraîchissement", async () => {
    vi.useFakeTimers();
    const startedAt = nextStart();
    statusCall.mockResolvedValue(status("running", { startedAt }));
    const onChanged = vi.fn();
    render(<AnalysisDrawer projectId="p1" onClose={vi.fn()} onChanged={onChanged} />);
    await flush();
    statusCall.mockResolvedValue(status("failed", { startedAt, error: "The analysis ran out of memory" }));
    await tick(1000);
    expect(screen.getByText("The analysis ran out of memory").getAttribute("role")).toBe("alert");
    const calls = statusCall.mock.calls.length;
    await tick(4000);
    expect(statusCall.mock.calls.length).toBe(calls);
    expect(onChanged).not.toHaveBeenCalled();
  });

  it("Cancel appelle le service puis l'état cancelled garde les fonctions trouvées", async () => {
    vi.useFakeTimers();
    const startedAt = nextStart();
    statusCall.mockResolvedValue(status("running", { startedAt }));
    const onChanged = vi.fn();
    render(<AnalysisDrawer projectId="p1" onClose={vi.fn()} onChanged={onChanged} />);
    await flush();
    fireEvent.click(button("Cancel"));
    await flush();
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(screen.getByText("Cancelling…")).toBeTruthy();
    expect(button("Cancel").disabled).toBe(true);
    statusCall.mockResolvedValue(status("cancelled", { startedAt, result: { functionsBefore: 12, functionsAfter: 20 } }));
    await tick(1000);
    expect(screen.getByText("Analysis cancelled.")).toBeTruthy();
    expect(screen.getByText("20 functions found (12 before)")).toBeTruthy();
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it("n'annonce pas deux fois la fin d'un même run quand le tiroir est rouvert", async () => {
    const done = status("done", { startedAt: nextStart(), result: { functionsBefore: 1, functionsAfter: 2 } });
    statusCall.mockResolvedValue(done);
    const first = mount();
    await screen.findByText("2 functions found (1 before)");
    expect(first.onChanged).toHaveBeenCalledTimes(1);
    cleanup();
    const second = mount();
    await screen.findByText("2 functions found (1 before)");
    expect(second.onChanged).not.toHaveBeenCalled();
  });
});

describe("Analyzers — Function ID", () => {
  const renamed = (count: number): FidResult => ({
    renamed: count,
    scanned: 200,
    databases: [{ name: "vs2019_x64", source: "shipped", matches: count }],
    functions: Array.from({ length: Math.min(count, 200) }, (_, index) => ({ address: `0x40${index}000`, before: `FUN_40${index}`, after: `memcpy_${index}` })),
  });

  it("affiche « N functions renamed » et les 5 premières before → after, puis rafraîchit", async () => {
    fid.mockResolvedValue(renamed(8));
    const { onChanged } = await ready();
    fireEvent.click(button("Apply function ID"));
    expect(await screen.findByText("8 functions renamed")).toBeTruthy();
    const rows = document.querySelectorAll("[data-fid-result] li");
    expect(rows).toHaveLength(5);
    expect(rows[0]!.textContent).toBe("FUN_400 → memcpy_0");
    expect(screen.getByText("and 3 more")).toBeTruthy();
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it("un clic sur une fonction renommée y mène", async () => {
    fid.mockResolvedValue(renamed(2));
    const { onGotoAddress } = await ready();
    fireEvent.click(button("Apply function ID"));
    fireEvent.click(await screen.findByRole("button", { name: "FUN_401 → memcpy_1" }));
    expect(onGotoAddress).toHaveBeenCalledWith("0x401000");
  });

  it("une seule fonction : singulier", async () => {
    fid.mockResolvedValue(renamed(1));
    await ready();
    fireEvent.click(button("Apply function ID"));
    expect(await screen.findByText("1 function renamed")).toBeTruthy();
  });

  it("aucune base applicable : le message du service, sans rafraîchir", async () => {
    fid.mockResolvedValue({ renamed: 0, scanned: 0, databases: [], functions: [], message: "No function ID database applies to this program" });
    const { onChanged } = await ready();
    fireEvent.click(button("Apply function ID"));
    expect(await screen.findByText("No function ID database applies to this program")).toBeTruthy();
    expect(onChanged).not.toHaveBeenCalled();
  });

  it("affiche l'erreur du service", async () => {
    fid.mockRejectedValue(new AnalysisApiError("analysis-running", "An analysis is already running", 409));
    await ready();
    fireEvent.click(button("Apply function ID"));
    expect((await screen.findByText("An analysis is already running")).getAttribute("role")).toBe("alert");
  });
});

describe("Analyzers — Debug info", () => {
  const file = () => new File(["\u007fELF"], "app.debug");

  it("annonce que PDB n'est pas pris en charge ; le bouton attend un fichier", async () => {
    await ready();
    expect(screen.getByText(/PDB is not supported yet/)).toBeTruthy();
    expect(button("Apply debug info").disabled).toBe(true);
  });

  it("envoie le fichier choisi et affiche « Applied N functions and M types »", async () => {
    debugInfo.mockResolvedValue({ kind: "dwarf", applied: { functions: 12, types: 3 } });
    const { onChanged } = await ready();
    const chosen = file();
    fireEvent.change(screen.getByLabelText("Debug file"), { target: { files: [chosen] } });
    fireEvent.click(button("Apply debug info"));
    expect(await screen.findByText("Applied 12 functions and 3 types")).toBeTruthy();
    expect(debugInfo).toHaveBeenCalledWith("p1", chosen);
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it("affiche le refus du service (PDB, fichier sans rapport)", async () => {
    debugInfo.mockRejectedValue(new AnalysisApiError("debug-format-not-implemented", "PDB debug information is not supported yet", 422));
    const { onChanged } = await ready();
    fireEvent.change(screen.getByLabelText("Debug file"), { target: { files: [file()] } });
    fireEvent.click(button("Apply debug info"));
    expect((await screen.findByText("PDB debug information is not supported yet")).getAttribute("role")).toBe("alert");
    expect(onChanged).not.toHaveBeenCalled();
  });
});

describe("Log", () => {
  async function openLog(props: Partial<React.ComponentProps<typeof AnalysisDrawer>> = {}) {
    const handlers = await ready(props);
    fireEvent.click(button("Log"));
    await screen.findByRole("list", { name: "Analysis messages" });
    return handlers;
  }
  const rows = () => within(screen.getByRole("list", { name: "Analysis messages" })).getAllByRole("listitem");

  it("ne lit le journal qu'à l'ouverture de l'onglet, avec niveau, message et adresse", async () => {
    await ready();
    expect(log).not.toHaveBeenCalled();
    fireEvent.click(button("Log"));
    await screen.findByRole("list", { name: "Analysis messages" });
    expect(log).toHaveBeenCalledTimes(1);
    expect(rows()).toHaveLength(4);
    const warning = rows()[1]!;
    expect(within(warning).getByText("Warning")).toBeTruthy();
    expect(within(warning).getByText("Could not resolve switch table")).toBeTruthy();
    expect(within(warning).getByText("0x401234")).toBeTruthy();
  });

  it("affiche les compteurs du journal complet", async () => {
    await openLog();
    expect(document.querySelector("[data-log-counts]")!.textContent).toBe("4 entries · 2 warnings · 1 error");
  });

  it("les filtres Warnings et Errors restreignent la liste, All la rend", async () => {
    await openLog();
    fireEvent.click(button("Warnings"));
    expect(rows().map((row) => row.getAttribute("data-log-level"))).toEqual(["warning", "warning"]);
    fireEvent.click(button("Errors"));
    expect(rows().map((row) => row.textContent)).toEqual([expect.stringContaining("Bad instruction at entry")]);
    fireEvent.click(button("All"));
    expect(rows()).toHaveLength(4);
    // le compteur reste celui de la liste non filtrée
    expect(document.querySelector("[data-log-counts]")!.textContent).toContain("4 entries");
  });

  it("un clic sur une entrée avec adresse y mène ; une entrée sans adresse n'est pas cliquable", async () => {
    const { onGotoAddress } = await openLog();
    fireEvent.click(within(rows()[2]!).getByRole("button"));
    expect(onGotoAddress).toHaveBeenCalledWith("0x401000");
    expect(within(rows()[0]!).queryByRole("button")).toBeNull();
    expect(within(rows()[3]!).queryByRole("button")).toBeNull();
  });

  it("journal vide : « No messages »", async () => {
    log.mockResolvedValue({ entries: [], counts: { total: 0, warnings: 0, errors: 0 }, truncated: false });
    await ready();
    fireEvent.click(button("Log"));
    expect(await screen.findByText("No messages")).toBeTruthy();
  });

  it("un filtre sans résultat affiche aussi « No messages »", async () => {
    log.mockResolvedValue({ ...LOG, entries: [LOG.entries[0]!] });
    await ready();
    fireEvent.click(button("Log"));
    await screen.findByText("Analysis finished in 4s");
    fireEvent.click(button("Errors"));
    expect(screen.getByText("No messages")).toBeTruthy();
  });

  it("affiche l'erreur de lecture et Refresh relit", async () => {
    log.mockRejectedValueOnce(new AnalysisApiError("no-active-project", "No project is open", 409));
    await ready();
    fireEvent.click(button("Log"));
    expect((await screen.findByText("No project is open")).getAttribute("role")).toBe("alert");
    fireEvent.click(button("Refresh"));
    await screen.findByRole("list", { name: "Analysis messages" });
    expect(log).toHaveBeenCalledTimes(2);
  });

  it("relit le journal quand un FID vient de s'appliquer", async () => {
    fid.mockResolvedValue({ renamed: 1, scanned: 3, databases: [], functions: [{ address: "0x401000", before: "a", after: "b" }] });
    await ready();
    fireEvent.click(button("Log"));
    await screen.findByRole("list", { name: "Analysis messages" });
    fireEvent.click(button("Analyzers"));
    fireEvent.click(button("Apply function ID"));
    await screen.findByText("1 function renamed");
    fireEvent.click(button("Log"));
    await waitFor(() => expect(log).toHaveBeenCalledTimes(2));
  });
});

describe("Tiroir — clavier, capacités", () => {
  it("Échap et Close ferment le tiroir", async () => {
    const { onClose } = await ready();
    fireEvent.keyDown(screen.getByRole("dialog", { name: "Analysis" }), { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    fireEvent.click(button("Close"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("table complète : tous les blocs et les deux onglets", async () => {
    await ready({ capabilities: gate(CAPABILITIES_FIXTURE.ghidra) });
    for (const name of ["Analyzers", "Log", "Save options", "Run analysis", "Apply function ID", "Apply debug info"]) expect(button(name)).toBeTruthy();
  });

  it("sans `fid` : pas de bloc Function ID", async () => {
    await ready({ capabilities: gate(without("fid")) });
    expect(screen.queryByRole("button", { name: "Apply function ID" })).toBeNull();
    expect(button("Run analysis")).toBeTruthy();
  });

  it("sans `debug-info` : pas de bloc Debug info", async () => {
    await ready({ capabilities: gate(without("debug-info")) });
    expect(screen.queryByLabelText("Debug file")).toBeNull();
  });

  it("sans `run` : ni Run analysis ni Cancel", async () => {
    statusCall.mockResolvedValue(status("running", { startedAt: nextStart() }));
    await ready({ capabilities: gate(without("run")) });
    expect(screen.queryByRole("button", { name: "Run analysis" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
  });

  it("sans `set-options` : la liste reste, pas de Save options", async () => {
    await ready({ capabilities: gate(without("set-options")) });
    expect(screen.queryByRole("button", { name: "Save options" })).toBeNull();
  });

  it("sans `log` : pas d'onglets, la liste seule", async () => {
    await ready({ capabilities: gate(without("log")) });
    expect(screen.queryByRole("button", { name: "Log" })).toBeNull();
    expect(screen.queryByRole("group", { name: "Analysis section" })).toBeNull();
  });

  it("journal seul : le tiroir s'ouvre sur le journal", async () => {
    mount({ capabilities: gate(without("options", "set-options", "run", "cancel", "fid", "debug-info")) });
    await screen.findByRole("list", { name: "Analysis messages" });
    expect(screen.queryByRole("list", { name: "Analyzers" })).toBeNull();
    expect(options).not.toHaveBeenCalled();
  });
});
