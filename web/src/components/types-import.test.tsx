/** Import d'un `.h` : aperçu `dryRun`, erreur localisée, import (SPEC § 1.4). */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { onTypesChanged } from "../api/ghidra-types";
import { HeaderImportModal } from "./HeaderImportModal";
import { detail, entry, json, mockService } from "./types-fixtures";

const A = detail(entry({ name: "point_t", size: 8 }));
const B = detail(entry({ name: "color_e", kind: "enum", size: 4 }));

afterEach(() => vi.unstubAllGlobals());

function paste(text: string) {
  fireEvent.change(screen.getByLabelText("C declarations"), { target: { value: text } });
}

describe("HeaderImportModal", () => {
  it("vide : zone de dépôt, bouton Import désactivé", () => {
    mockService();
    render(<HeaderImportModal onClose={() => {}} />);
    expect(screen.getByRole("dialog", { name: "Import C Header (.h)" })).toBeTruthy();
    expect(screen.getByPlaceholderText("Drop .h here or paste C declarations")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Import 0 types" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("colle du C : aperçu dryRun puis import qui prévient l'arbre", async () => {
    const { calls } = mockService({
      handler: ({ url, method }) => {
        if (method === "POST" && url.includes("parse-header?dryRun=true")) return json({ dryRun: true, count: 2, types: [A, B] });
        if (method === "POST" && url.endsWith("/types/parse-header")) {
          return json({ dryRun: false, count: 2, types: [A, B], replaced: [], epoch: 5 });
        }
        return undefined;
      },
    });
    const changed = vi.fn();
    const off = onTypesChanged(changed);
    const onClose = vi.fn();
    const onImported = vi.fn();
    render(<HeaderImportModal onClose={onClose} onImported={onImported} />);
    paste("struct point_t { int x; int y; }; enum color_e { RED };");
    expect(await screen.findByText("Detected (2 types ready to import):")).toBeTruthy();
    expect(screen.getByText("point_t")).toBeTruthy();
    expect(screen.getByText("color_e")).toBeTruthy();
    const preview = calls.find((call) => call.url.includes("dryRun=true"));
    expect(preview?.body).toEqual({ source: "struct point_t { int x; int y; }; enum color_e { RED };" });

    fireEvent.click(screen.getByRole("button", { name: "Import 2 types" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(onImported).toHaveBeenCalledWith(2);
    expect(changed).toHaveBeenCalledTimes(1);
    expect(calls.filter((call) => call.method === "POST" && !call.url.includes("dryRun"))).toHaveLength(1);
    off();
  });

  it("erreur de parse : ligne et colonne, import désactivé", async () => {
    mockService({
      handler: ({ method }) =>
        method === "POST"
          ? json({ error: { code: "invalid-declaration", message: "unexpected token ';'", line: 3, column: 14 } }, 400)
          : undefined,
    });
    render(<HeaderImportModal onClose={() => {}} />);
    paste("struct {");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Line 3, col 14: CParser error — unexpected token ';'");
    expect((screen.getByRole("button", { name: "Import 0 types" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("sans position (0) : message seul", async () => {
    mockService({
      handler: ({ method }) =>
        method === "POST" ? json({ error: { code: "invalid-declaration", message: "bad", line: 0, column: 0 } }, 400) : undefined,
    });
    render(<HeaderImportModal onClose={() => {}} />);
    paste("zzz");
    expect((await screen.findByRole("alert")).textContent).toBe("CParser error — bad");
  });

  it("fichier .h choisi : envoi multipart", async () => {
    const { calls } = mockService({
      handler: ({ method }) => (method === "POST" ? json({ dryRun: true, count: 1, types: [A] }) : undefined),
    });
    render(<HeaderImportModal onClose={() => {}} />);
    const file = new File(["struct point_t { int x; };"], "point.h", { type: "text/x-chdr" });
    fireEvent.change(screen.getByLabelText("Header file"), { target: { files: [file] } });
    expect(await screen.findByText("Detected (1 types ready to import):")).toBeTruthy();
    expect(screen.getByText("point.h")).toBeTruthy();
    expect(calls.find((call) => call.url.includes("dryRun"))?.body).toEqual({ file: "point.h" });
    expect(screen.getByRole("button", { name: "Import 1 types" })).toBeTruthy();
  });

  it("dépôt d'un fichier sur la zone", async () => {
    const { calls } = mockService({
      handler: ({ method }) => (method === "POST" ? json({ dryRun: true, count: 1, types: [A] }) : undefined),
    });
    render(<HeaderImportModal onClose={() => {}} />);
    const zone = screen.getByTestId("header-dropzone");
    const file = new File(["struct a { int x; };"], "a.h");
    act(() => {
      fireEvent.drop(zone, { dataTransfer: { files: [file], types: ["Files"] } });
    });
    await screen.findByText("Detected (1 types ready to import):");
    expect(calls.find((call) => call.url.includes("dryRun"))?.body).toEqual({ file: "a.h" });
  });

  it("Cancel et Échap ferment", () => {
    mockService();
    const onClose = vi.fn();
    render(<HeaderImportModal onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
  });
});
