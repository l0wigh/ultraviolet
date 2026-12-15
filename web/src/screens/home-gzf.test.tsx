/** G13 : l'accueil accepte une archive `.gzf` (options avancées masquées, texte d'aide). */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { FakeService } from "../test/fake-service";
import { GZF_HELP, Home, isGzf } from "./Home";

let fake: FakeService | null = null;

afterEach(() => {
  cleanup();
  fake?.uninstall();
  fake = null;
});

const archive = (name = "prog.gzf") => new File(["\u0000gzf"], name, { type: "application/octet-stream" });
const uploads = () => fake!.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/projects");

async function start() {
  fake = new FakeService().install();
  const user = userEvent.setup();
  render(<Home onOpen={() => {}} />);
  await screen.findByText(/No projects yet/i);
  return user;
}

describe("Accueil — archive Ghidra (.gzf)", () => {
  it("isGzf : suffixe .gzf, sans tenir compte de la casse", () => {
    expect(isGzf(archive("a.gzf"))).toBe(true);
    expect(isGzf(archive("A.GZF"))).toBe(true);
    expect(isGzf(archive("a.gzf.bin"))).toBe(false);
    expect(isGzf(archive("gzf"))).toBe(false);
  });

  it("le sélecteur n'impose aucun filtre (tous fichiers, .gzf compris) et reste caché", async () => {
    await start();
    const input = screen.getByLabelText("Binary file") as HTMLInputElement;
    // pas de `accept` : la boîte native s'ouvre sur « Tous les fichiers » (un `.gzf` explicite y créait un filtre « GZF » par défaut)
    expect(input.getAttribute("accept")).toBeNull();
    expect(input.className).toBe("sr-only");
  });

  it("un .gzf choisi : options avancées masquées, texte d'aide", async () => {
    const user = await start();
    await user.upload(screen.getByLabelText("Binary file"), archive());
    expect(screen.getByText(GZF_HELP)).toBeTruthy();
    expect(GZF_HELP).toBe("Ghidra archive: names, comments and types are restored without a new analysis.");
    expect(screen.queryByRole("button", { name: /Advanced/ })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Full analysis" })).toBeNull();
    expect(screen.getByText("prog.gzf")).toBeTruthy();
    // rien n'est envoyé avant « Import archive »
    expect(uploads()).toHaveLength(0);
  });

  it("Import archive : un seul champ file + engine=ghidra, ni analyse ni options", async () => {
    const user = await start();
    await user.upload(screen.getByLabelText("Binary file"), archive());
    await user.click(screen.getByRole("button", { name: "Import archive" }));
    await waitFor(() => expect(uploads()).toHaveLength(1));
    // seuls `engine` (+ le fichier, non listé ici) partent : ni analyse, ni analyseurs, ni langage, ni loader
    expect(fake!.uploadFields).toEqual([{ engine: "ghidra" }]);
    const sent = (uploads()[0].body as FormData).get("file") as File;
    expect(sent.name).toBe("prog.gzf");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Import archive" })).toBeNull());
  });

  it("Remove retire l'archive : l'accueil retrouve ses options Ghidra", async () => {
    const user = await start();
    await user.upload(screen.getByLabelText("Binary file"), archive());
    await user.click(screen.getByRole("button", { name: "Remove" }));
    expect(screen.queryByText(GZF_HELP)).toBeNull();
    expect(screen.getByRole("button", { name: /Advanced/ })).toBeTruthy();
    expect(screen.getByRole("checkbox", { name: "Full analysis" })).toBeTruthy();
  });

  it("un binaire ordinaire garde l'envoi immédiat", async () => {
    const user = await start();
    await user.upload(screen.getByLabelText("Binary file"), new File(["\u0000"], "firmware.bin", { type: "application/octet-stream" }));
    await waitFor(() => expect(uploads()).toHaveLength(1));
    expect(screen.queryByText(GZF_HELP)).toBeNull();
  });
});
