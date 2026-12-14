/** Panneau de l'onglet Types : chargement, recherche, touche `/`, suppression, archives, import. */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { notifyTypesChanged, onTypesChanged } from "../api/ghidra-types";
import { PERMISSIVE_GATE, createCapabilityGate, CapabilityStore } from "../lib/capabilities";
import { TypesPanel } from "./TypesPanel";
import { TYPES, json, mockService } from "./types-fixtures";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderPanel(props: Partial<React.ComponentProps<typeof TypesPanel>> = {}) {
  const onOpenType = vi.fn();
  const onCount = vi.fn();
  const view = render(
    <TypesPanel epochToken="p1:1:0" capabilities={PERMISSIVE_GATE} onOpenType={onOpenType} onCount={onCount} {...props} />,
  );
  return { ...view, onOpenType, onCount };
}

const listCalls = (calls: { method: string; url: string }[]) =>
  calls.filter((call) => call.method === "GET" && /^\/api\/uv\/types(\?|$)/.test(call.url));

const row = (path: string) => document.querySelector<HTMLElement>(`[data-type-path="${path}"]`);

describe("TypesPanel", () => {
  it("charge l'arbre, annonce le compteur et passe en `Loading` d'abord", async () => {
    mockService();
    const { onCount } = renderPanel();
    expect(screen.getByText("Loading types…")).toBeTruthy();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    expect(onCount).toHaveBeenLastCalledWith(TYPES.length);
    expect(screen.getByPlaceholderText("Fuzzy filter types… (/)")).toBeTruthy();
  });

  it("erreur de chargement : bannière avec réessai", async () => {
    let fail = true;
    const { calls } = mockService({
      handler: ({ method, url }) =>
        fail && method === "GET" && url === "/api/uv/types"
          ? json({ error: { code: "engine-down", message: "engine not ready" } }, 503)
          : undefined,
    });
    renderPanel();
    const banner = await screen.findByRole("alert");
    expect(banner.textContent).toContain("engine not ready");
    fail = false;
    fireEvent.click(within(banner).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    expect(listCalls(calls)).toHaveLength(2);
  });

  it("recherche floue : filtre l'arbre, état vide avec la requête", async () => {
    mockService();
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    const input = screen.getByPlaceholderText("Fuzzy filter types… (/)");
    fireEvent.change(input, { target: { value: "cxt" } });
    expect(row("/auto/ctx_t")).toBeTruthy();
    expect(row("/mode_t")).toBeNull();
    fireEvent.change(input, { target: { value: "qqqq" } });
    expect(screen.getByText('No types match "qqqq"')).toBeTruthy();
    fireEvent.keyDown(input, { key: "Escape" });
    expect((input as HTMLInputElement).value).toBe("");
  });

  it("touche `/` : focus sur le filtre hors champ de saisie, sans effet dans un champ", async () => {
    mockService();
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    const input = screen.getByPlaceholderText("Fuzzy filter types… (/)");
    expect(document.activeElement).not.toBe(input);
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).toBe(input);

    const other = document.createElement("textarea");
    document.body.appendChild(other);
    other.focus();
    const event = new KeyboardEvent("keydown", { key: "/", bubbles: true, cancelable: true });
    other.dispatchEvent(event);
    expect(event.defaultPrevented).toBe(false);
    expect(document.activeElement).toBe(other);
    other.remove();
  });

  it("`+` ouvre l'éditeur sur une nouvelle struct ; double-clic ouvre le type", async () => {
    mockService();
    const { onOpenType } = renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "New struct" }));
    expect(onOpenType).toHaveBeenLastCalledWith(null);
    fireEvent.doubleClick(row("/auto/ctx_t")!);
    expect(onOpenType).toHaveBeenLastCalledWith("/auto/ctx_t");
  });

  it("recharge sur `onTypesChanged` et au changement d'epoch", async () => {
    const { calls } = mockService();
    const { rerender, onOpenType } = renderPanel();
    await waitFor(() => expect(listCalls(calls)).toHaveLength(1));
    act(() => notifyTypesChanged({ paths: ["/auto/ctx_t"] }));
    await waitFor(() => expect(listCalls(calls)).toHaveLength(2));
    rerender(<TypesPanel epochToken="p1:2:0" capabilities={PERMISSIVE_GATE} onOpenType={onOpenType} />);
    await waitFor(() => expect(listCalls(calls)).toHaveLength(3));
  });

  it("supprime un type libre : DELETE puis notification", async () => {
    const { calls } = mockService({
      handler: ({ method }) => (method === "DELETE" ? json({ deleted: "/auto/ctx_t", epoch: 2 }) : undefined),
    });
    const changed = vi.fn();
    const off = onTypesChanged(changed);
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Delete ctx_t" }));
    await waitFor(() => expect(changed).toHaveBeenCalledTimes(1));
    expect(calls.find((call) => call.method === "DELETE")?.url).toBe("/api/uv/types/auto/ctx_t");
    await waitFor(() => expect(listCalls(calls)).toHaveLength(2));
    off();
  });

  it("type utilisé : dialogue SPEC puis « Delete anyway » → force=true", async () => {
    const { calls } = mockService({
      handler: ({ method, url }) => {
        if (method !== "DELETE") return undefined;
        if (url.endsWith("force=true")) return json({ deleted: "/auto/ctx_t", epoch: 3 });
        return json(
          {
            error: {
              code: "type-in-use",
              message: "in use",
              usageCount: 2,
              usages: [
                { address: "0x401136", function: "main", kind: "local" },
                { address: "0x401200", function: "parse", kind: "param" },
              ],
            },
          },
          409,
        );
      },
    });
    const changed = vi.fn();
    const off = onTypesChanged(changed);
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Delete ctx_t" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete ctx_t?" });
    expect(dialog.textContent).toContain("Referenced in 2 places (main (local), parse (param)). Deleting it reverts those to undefined *.");
    expect(changed).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete anyway" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(calls.filter((call) => call.method === "DELETE").map((call) => call.url)).toEqual([
      "/api/uv/types/auto/ctx_t",
      "/api/uv/types/auto/ctx_t?force=true",
    ]);
    expect(changed).toHaveBeenCalledTimes(1);
    off();
  });

  it("type utilisé : Cancel ne supprime rien", async () => {
    const { calls } = mockService({
      handler: ({ method }) =>
        method === "DELETE" ? json({ error: { code: "type-in-use", message: "in use", usageCount: 1, usages: [] } }, 409) : undefined,
    });
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Delete ctx_t" }));
    const dialog = await screen.findByRole("alertdialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(calls.filter((call) => call.method === "DELETE")).toHaveLength(1);
  });

  it("archives : liste, état appliqué, application puis rechargement", async () => {
    const archives = [
      { name: "generic_clib", applied: false, typeCount: 1342 },
      { name: "win32", applied: true, typeCount: 90 },
    ];
    const { calls, state } = mockService({
      archives,
      handler: ({ method, url }) => {
        if (method === "POST" && url === "/api/uv/types/archives/apply") {
          state.archives = state.archives.map((a) => ({ ...a, applied: true }));
          return json({ name: "generic_clib", imported: 1342, epoch: 4 });
        }
        return undefined;
      },
    });
    const changed = vi.fn();
    const off = onTypesChanged(changed);
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Archives" }));
    const list = await screen.findByRole("list", { name: "Type archives" });
    expect(within(list).getByText("generic_clib")).toBeTruthy();
    expect(within(list).getByText("1342 types")).toBeTruthy();
    expect(within(list).getByText("Applied")).toBeTruthy();
    fireEvent.click(within(list).getByRole("button", { name: "Apply generic_clib" }));
    await waitFor(() => expect(changed).toHaveBeenCalledTimes(1));
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({ name: "generic_clib" });
    await waitFor(() => expect(within(list).getAllByText("Applied")).toHaveLength(2));
    expect(within(list).queryByRole("button", { name: /Apply/ })).toBeNull();
    off();
  });

  it("archives : erreur d'application affichée", async () => {
    mockService({
      archives: [{ name: "generic_clib", applied: false, typeCount: 3 }],
      handler: ({ method, url }) =>
        method === "POST" && url.endsWith("/archives/apply")
          ? json({ error: { code: "archive-not-found", message: "no such archive" } }, 404)
          : undefined,
    });
    renderPanel();
    fireEvent.click(await screen.findByRole("button", { name: "Archives" }));
    fireEvent.click(await screen.findByRole("button", { name: "Apply generic_clib" }));
    expect((await screen.findByText("no such archive")).getAttribute("role")).toBe("alert");
  });

  it("bouton Import .h : ouvre la modale", async () => {
    mockService();
    renderPanel();
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Import .h" }));
    expect(screen.getByRole("dialog", { name: "Import C Header (.h)" })).toBeTruthy();
  });

  it("capacités : sans create-type/import-header/archives/delete-type, les actions disparaissent", async () => {
    mockService();
    const gate = createCapabilityGate({ engine: "ghidra", actions: { type: ["list", "get"] } }, new CapabilityStore());
    renderPanel({ capabilities: gate });
    await waitFor(() => expect(row("/auto/ctx_t")).toBeTruthy());
    expect(screen.queryByRole("button", { name: "New struct" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Import .h" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Archives" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete ctx_t" })).toBeNull();
  });
});
