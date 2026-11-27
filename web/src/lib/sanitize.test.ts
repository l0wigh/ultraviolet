import { describe, expect, it } from "vitest";
import { sanitizePtml } from "./sanitize";

const HOSTILE = [
  '<div><span data-token="comment">ok</span></div>',
  "<script>alert('xss')</script>",
  '<img src=x onerror="alert(1)">',
  '<span data-token="c.function" data-action-context-location="javascript:alert(1)" data-allowed-actions="rename">piege</span>',
  '<span data-token="c.function" data-action-context-location="/function/0x404870:Code_x86_64" data-allowed-actions="rename,destroyUniverse">main</span>',
  '<span data-token="c.type" data-location-references="/type-definition/431-TypedefDefinition">size_t</span>',
  '<span data-token="c.type" data-location-references="javascript:alert(2)">piege2</span>',
  '<iframe src="https://example.invalid"></iframe>',
].join("\n");

describe("sanitizePtml", () => {
  it("removes anything that can execute", () => {
    const { html } = sanitizePtml(HOSTILE);
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<iframe");
    expect(html).not.toContain("onerror");
    expect(html).not.toContain("javascript:");
    // le contenu légitime reste
    expect(html).toContain('data-token="comment"');
  });

  it("keeps only known targets and actions", () => {
    const report = sanitizePtml(HOSTILE);
    expect(report.locations).toBe(1);
    expect(report.dropped).toBe(2); // javascript: sur une action ET sur une référence
    expect(report.html).toContain('data-action-context-location="/function/0x404870:Code_x86_64"');
    expect(report.html).toContain('data-location-references="/type-definition/431-TypedefDefinition"');
    // une action inconnue est retirée de la liste
    expect(report.html).toContain('data-allowed-actions="rename"');
    expect(report.html).not.toContain("destroyUniverse");
    expect(report.actionNames).toEqual(["rename"]);
  });
});
