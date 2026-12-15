/** Import sélectionné (clic dans l'onglet Imports) : appelants, état vide, erreur — jamais un « Loading… » sans fin. */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { IndexSource } from "../api/indexSource";
import { ImportView } from "./ImportView";

afterEach(cleanup);

const ready = <T,>(value: T) => Promise.resolve({ ready: true as const, epoch: 1, value });

const source = (xrefs: IndexSource["xrefs"]): IndexSource =>
  ({
    xrefs,
    imports: () => ready([{ id: "/dynamic-function/printf", name: "printf", library: "<EXTERNAL>" }]),
  }) as unknown as IndexSource;

describe("ImportView", () => {
  it("liste les appelants de l'import ; un clic ouvre la fonction", async () => {
    const xrefs = vi.fn(() =>
      ready([
        { function: "/function/0x401239:ram", name: "main", count: 3 },
        { function: "/function/0x4011e0:ram", name: "helper", count: 1 },
      ]),
    );
    const onOpenFunction = vi.fn();
    render(<ImportView target="/dynamic-function/printf" index={source(xrefs)} epochToken="p:1:0" onOpenFunction={onOpenFunction} />);
    const list = await screen.findByRole("list", { name: "Callers" });
    expect(xrefs).toHaveBeenCalledWith("/dynamic-function/printf", expect.anything());
    expect(list.textContent).toContain("main");
    expect(list.textContent).toContain("3 calls");
    expect(list.textContent).toContain("1 call");
    expect(await screen.findByText("printf — <EXTERNAL>")).toBeTruthy();
    await userEvent.setup().click(screen.getByRole("button", { name: /main/ }));
    expect(onOpenFunction).toHaveBeenCalledWith("/function/0x401239:ram");
  });

  it("aucun appelant : le dit, sans rester en chargement", async () => {
    render(<ImportView target="/dynamic-function/exit" index={source(() => ready([]))} epochToken="p:1:0" onOpenFunction={() => undefined} />);
    expect(await screen.findByText("No call from a defined function.")).toBeTruthy();
    expect(screen.queryByText("Loading…")).toBeNull();
  });

  it("lecture en échec : message d'erreur, pas de chargement infini", async () => {
    render(
      <ImportView
        target="/dynamic-function/printf"
        index={source(() => Promise.reject(new Error("boom")))}
        epochToken="p:1:0"
        onOpenFunction={() => undefined}
      />,
    );
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("boom"));
    expect(screen.queryByText("Loading…")).toBeNull();
  });
});
