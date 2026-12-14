/**
 * Nettoyage de tout ce qui vient du binaire analysé.
 *
 * Le PTML produit par le moteur décrit un exécutable inconnu : entrée
 * non fiable. Rien n'est jamais injecté brut.
 *
 * Formes réelles (relevées dans spike/samples, binaire `ls`) :
 *   <div data-scope="c.function">
 *   <span data-token="c.type" data-location-references="/type-definition/431-TypedefDefinition"
 *         data-action-context-location="/function/0x404870:Code_x86_64"
 *         data-allowed-actions="rename,editType">
 *
 * Les cibles sont des CHEMINS (`/function/…`, `/macro/…`, `/type-definition/…`) :
 * un filtre « identifiant simple » les aurait toutes supprimées. On accepte donc
 * un chemin interne (commence par `/`) et on jette tout le reste, en particulier
 * `javascript:`.
 */
import DOMPurify from "dompurify";

const ALLOWED_TAGS = ["span", "div", "br", "p", "b", "i", "em", "strong", "u", "s", "sub", "sup", "code", "pre"];
const ALLOWED_ATTR = [
  "class",
  "title",
  "data-token",
  "data-scope",
  "data-action-context-location",
  "data-location-references",
  "data-location-definition",
  "data-allowed-actions",
];

/** Cible interne du PTML : `/function/0x404870:Code_x86_64` ou `:ram`, `/macro/_ALWAYS_INLINE`, … */
const SAFE_LOCATION = /^\/[A-Za-z][\w./:@<>~$-]*$/;

/** Actions PTML réellement déclarées par le service (toutes inactives au bloc 0). */
export const KNOWN_ACTIONS = ["rename", "comment", "codeSwitch", "editType"] as const;

export interface SanitizedPtml {
  html: string;
  /** Références navigables conservées. */
  locations: number;
  /** Cibles écartées (charge hostile ou forme inconnue). */
  dropped: number;
  /** Actions conservées, toutes affichées inactives. */
  actions: number;
  /** Noms d'actions distincts trouvés dans le document (`rename`, `editType`, …). */
  actionNames: string[];
}

function keepLocation(value: string | null): string | null {
  if (value === null) return null;
  return SAFE_LOCATION.test(value) ? value : null;
}

export function sanitizePtml(raw: string): SanitizedPtml {
  const clean = DOMPurify.sanitize(raw, {
    ALLOWED_TAGS,
    ALLOWED_ATTR,
    FORBID_TAGS: ["script", "style", "img", "iframe", "object", "embed", "link", "meta", "svg", "math", "form", "input"],
    ALLOWED_URI_REGEXP: /^(?:(?:https?|mailto):|[^a-z]|[a-z+.-]+(?:[^a-z+.-:]|$))/i,
    KEEP_CONTENT: true,
    RETURN_TRUSTED_TYPE: false,
  }) as string;

  const host = document.createElement("template");
  host.innerHTML = clean;

  let dropped = 0;
  let locations = 0;
  let actions = 0;
  const actionNames = new Set<string>();
  const targets = host.content.querySelectorAll<HTMLElement>(
    "[data-action-context-location], [data-location-references], [data-location-definition], [data-allowed-actions]",
  );
  for (const element of targets) {
    for (const attribute of ["data-action-context-location", "data-location-references", "data-location-definition"]) {
      const rawValue = element.getAttribute(attribute);
      if (rawValue === null) continue;
      const safe = keepLocation(rawValue);
      if (safe === null) {
        element.removeAttribute(attribute);
        dropped += 1;
      } else if (attribute === "data-action-context-location") {
        locations += 1;
      }
    }
    if (element.hasAttribute("data-allowed-actions")) {
      const declared = (element.getAttribute("data-allowed-actions") ?? "")
        .split(",")
        .map((value) => value.trim())
        .filter((value) => (KNOWN_ACTIONS as readonly string[]).includes(value));
      actions += declared.length;
      for (const name of declared) actionNames.add(name);
      element.setAttribute("data-allowed-actions", declared.join(","));
      const location = element.getAttribute("data-action-context-location");
      if (location) element.setAttribute("title", `${location} — ${declared.join(", ") || "no actions"}`);
    }
  }

  return { html: host.innerHTML, locations, dropped, actions, actionNames: [...actionNames].sort() };
}

/** Inventaire des `data-token` d'un document PTML (diagnostic de la barre d'état). */
export function tokenInventory(raw: string): Record<string, number> {
  const host = document.createElement("template");
  host.innerHTML = raw;
  const counts: Record<string, number> = {};
  for (const element of host.content.querySelectorAll<HTMLElement>("[data-token]")) {
    const token = element.getAttribute("data-token") ?? "";
    for (const part of token.split(/\s+/).filter(Boolean)) counts[part] = (counts[part] ?? 0) + 1;
  }
  return counts;
}
