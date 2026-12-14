/** Arbre des types : groupes par archive/catégorie, recherche floue, sélection, glisser-déposer. */
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { TYPE_DRAG_MIME } from "../api/ghidra-types";
import { TypesTree, buildTypeRows } from "./TypesTree";
import { TYPES, entry } from "./types-fixtures";

function renderTree(props: Partial<React.ComponentProps<typeof TypesTree>> = {}) {
  const handlers = { onSelect: vi.fn(), onOpen: vi.fn(), onDelete: vi.fn() };
  const view = render(<TypesTree types={TYPES} query="" selectedPath={null} {...handlers} {...props} />);
  return { ...view, ...handlers };
}

const group = (id: string) => document.querySelector<HTMLElement>(`[data-type-group="${id}"]`)!;

describe("buildTypeRows", () => {
  it("ordonne Program, archives appliquées, puis Built-ins ; archives et built-ins repliés", () => {
    const rows = buildTypeRows(TYPES, "", {}, {});
    const heads = rows.filter((row) => row.kind === "group").map((row) => (row.kind === "group" ? row.label : ""));
    expect(heads).toEqual(["Program", "generic_clib", "Built-ins"]);
    // Program ouvert : catégorie racine puis /auto ; les autres groupes n'ont aucune ligne
    const names = rows.filter((row) => row.kind === "row").map((row) => (row.kind === "row" ? row.entry.name : ""));
    expect(names).toEqual(["handle_t", "mode_t", "u_val", "astruct", "ctx_t"]);
  });

  it("recherche : tout s'ouvre, classé par score, groupes sans résultat omis", () => {
    const rows = buildTypeRows(TYPES, "ct", {}, {});
    const names = rows.filter((row) => row.kind === "row").map((row) => (row.kind === "row" ? row.entry.name : ""));
    expect(names).toContain("ctx_t");
    expect(names).not.toContain("int");
    expect(rows.filter((row) => row.kind === "group")).toHaveLength(1);
  });

  it("plafonne les lignes d'une section et propose d'en montrer plus", () => {
    const many = Array.from({ length: 450 }, (_, index) => entry({ name: `t${String(index).padStart(3, "0")}` }));
    const rows = buildTypeRows(many, "", {}, {});
    expect(rows.filter((row) => row.kind === "row")).toHaveLength(200);
    const more = rows.find((row) => row.kind === "more");
    expect(more).toMatchObject({ hidden: 250 });
    const next = buildTypeRows(many, "", {}, { program: 400 });
    expect(next.filter((row) => row.kind === "row")).toHaveLength(400);
  });
});

describe("TypesTree", () => {
  it("affiche les groupes, les catégories, les badges, les noms et les tailles", () => {
    renderTree();
    expect(screen.getByRole("tree", { name: "Types" })).toBeTruthy();
    expect(group("program")).toBeTruthy();
    expect(group("archive:generic_clib").getAttribute("aria-expanded")).toBe("false");
    expect(group("builtin").getAttribute("aria-expanded")).toBe("false");
    expect(screen.getByRole("button", { name: /\/auto/ })).toBeTruthy();
    const row = document.querySelector<HTMLElement>('[data-type-path="/auto/ctx_t"]')!;
    expect(within(row).getByText("struct")).toBeTruthy();
    expect(within(row).getByText("ctx_t")).toBeTruthy();
    expect(within(row).getByText("40 B")).toBeTruthy();
    expect(screen.queryByText("size_t")).toBeNull();
  });

  it("déplie un groupe replié et replie la catégorie", () => {
    renderTree();
    fireEvent.click(group("archive:generic_clib"));
    expect(screen.getByText("size_t")).toBeTruthy();
    fireEvent.click(group("builtin"));
    expect(screen.getByText("int")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /\/auto/ }));
    expect(screen.queryByText("ctx_t")).toBeNull();
  });

  it("sélection simple au clic ; double-clic et Entrée ouvrent struct/enum/typedef/union", () => {
    const { onSelect, onOpen } = renderTree({ selectedPath: "/auto/ctx_t" });
    const row = document.querySelector<HTMLElement>('[data-type-path="/auto/ctx_t"]')!;
    expect(row.getAttribute("aria-selected")).toBe("true");
    const other = document.querySelector<HTMLElement>('[data-type-path="/mode_t"]')!;
    fireEvent.click(other);
    expect(onSelect).toHaveBeenCalledWith("/mode_t");
    fireEvent.doubleClick(other);
    expect(onOpen).toHaveBeenCalledWith(expect.objectContaining({ path: "/mode_t", kind: "enum" }));
    fireEvent.keyDown(row, { key: "Enter" });
    expect(onOpen).toHaveBeenLastCalledWith(expect.objectContaining({ path: "/auto/ctx_t" }));
  });

  it("n'ouvre pas un primitif", () => {
    const { onOpen } = renderTree();
    fireEvent.click(group("builtin"));
    fireEvent.doubleClick(document.querySelector<HTMLElement>('[data-type-path="/int"]')!);
    expect(onOpen).not.toHaveBeenCalled();
  });

  it("flèches : déplace la sélection d'une ligne à l'autre", () => {
    const { onSelect } = renderTree();
    const first = document.querySelector<HTMLElement>("[data-type-row]")!;
    first.focus();
    fireEvent.keyDown(first, { key: "ArrowDown" });
    const rows = [...document.querySelectorAll<HTMLElement>("[data-type-row]")];
    expect(onSelect).toHaveBeenCalledWith(rows[1].dataset.typePath);
    expect(document.activeElement).toBe(rows[1]);
  });

  it("poignée de glisser-déposer : MIME du type + nom en texte", () => {
    renderTree();
    const row = document.querySelector<HTMLElement>('[data-type-path="/auto/ctx_t"]')!;
    expect(row.getAttribute("draggable")).toBe("true");
    expect(within(row).getByText("⋮⋮")).toBeTruthy();
    const setData = vi.fn();
    fireEvent.dragStart(row, { dataTransfer: { setData, effectAllowed: "" } });
    expect(setData).toHaveBeenCalledWith(TYPE_DRAG_MIME, "/auto/ctx_t");
    expect(setData).toHaveBeenCalledWith("text/plain", "ctx_t");
  });

  it("suppression : bouton et touche Suppr sur les types du programme seulement", () => {
    const { onDelete } = renderTree();
    const row = document.querySelector<HTMLElement>('[data-type-path="/auto/ctx_t"]')!;
    fireEvent.click(within(row).getByRole("button", { name: "Delete ctx_t" }));
    expect(onDelete).toHaveBeenCalledWith(expect.objectContaining({ path: "/auto/ctx_t" }));
    fireEvent.keyDown(row, { key: "Delete" });
    expect(onDelete).toHaveBeenCalledTimes(2);
    fireEvent.click(group("archive:generic_clib"));
    const archived = document.querySelector<HTMLElement>('[data-type-path="/generic_clib/size_t"]')!;
    expect(within(archived).queryByRole("button", { name: /Delete/ })).toBeNull();
    fireEvent.keyDown(archived, { key: "Delete" });
    expect(onDelete).toHaveBeenCalledTimes(2);
  });

  it("recherche floue : filtre et état vide", () => {
    const { rerender } = renderTree({ query: "ctx" });
    expect(document.querySelector('[data-type-path="/auto/ctx_t"]')?.textContent).toContain("ctx_t");
    expect(document.querySelector('[data-type-path="/mode_t"]')).toBeNull();
    // les caractères retenus par la recherche sont mis en valeur, en un seul bloc
    expect(document.querySelector('[data-type-path="/auto/ctx_t"] .text-iris-bright')?.textContent).toBe("ctx");
    rerender(<TypesTree types={TYPES} query="zzzq" selectedPath={null} onSelect={() => {}} onOpen={() => {}} />);
    expect(screen.getByText('No types match "zzzq"')).toBeTruthy();
    rerender(<TypesTree types={[]} query="" selectedPath={null} onSelect={() => {}} onOpen={() => {}} />);
    expect(screen.getByText("No types defined")).toBeTruthy();
  });

  it("« Show more » révèle les lignes au-delà du plafond", () => {
    const many = Array.from({ length: 230 }, (_, index) => entry({ name: `t${String(index).padStart(3, "0")}` }));
    renderTree({ types: many });
    expect(document.querySelectorAll("[data-type-row]")).toHaveLength(200);
    fireEvent.click(screen.getByRole("button", { name: "Show 30 more" }));
    expect(document.querySelectorAll("[data-type-row]")).toHaveLength(230);
  });
});
