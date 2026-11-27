/**
 * Source « échantillons » : des fichiers statiques servis par Vite.
 *
 * Arborescence attendue (celle dans laquelle dev-backend déposera ses sorties de
 * `spike/samples/`, recopiées ici le jour où elles existent) :
 *
 *   samples/manifest.json          { functions: FunctionSummary[] }
 *   samples/c/<id>.html            PTML de `revng emit-c`
 *   samples/disassembly/<id>.html  PTML de `revng disassemble`
 *
 * Tant que le backend n'a rien produit, `public/samples/` contient des fixtures
 * écrites à la main (voir `web/public/samples/README.md`).
 */
import type {
  FunctionSummary,
  ImportEntry,
  Indexed,
  ProjectSource,
  PtmlKind,
  PtmlPage,
  SearchHit,
  SourceStatus,
  StringEntry,
  XrefEntry,
} from "./types";
import type { SearchPayload } from "./reads";

const BASE = `${import.meta.env.BASE_URL}samples/`;

interface Manifest {
  generatedBy?: string;
  /** Nom court du binaire analysé (`ls`). */
  binary?: string;
  epoch?: number;
  origin?: string;
  functions: FunctionSummary[];
}

let cachedManifest: Manifest | null = null;

async function manifest(signal?: AbortSignal): Promise<Manifest> {
  if (cachedManifest) return cachedManifest;
  const response = await fetch(`${BASE}manifest.json`, { signal });
  if (!response.ok) throw new Error(`manifest.json : HTTP ${response.status}`);
  const data = (await response.json()) as Manifest;
  if (!Array.isArray(data.functions)) throw new Error("manifest.json : champ `functions` absent");
  cachedManifest = data;
  return data;
}

/** Un `id` sans fixture dédiée retombe sur le contenu générique du dossier. */
async function textOrFallback(folder: string, id: string, extension: string, signal?: AbortSignal): Promise<string> {
  const response = await fetch(`${BASE}${folder}/${encodeURIComponent(id)}.${extension}`, { signal });
  if (response.ok) return response.text();
  if (response.status !== 404) throw new Error(`${folder}/${id}.${extension} : HTTP ${response.status}`);
  const fallback = await fetch(`${BASE}${folder}/_fallback.${extension}`, { signal });
  if (!fallback.ok) throw new Error(`${folder}/_fallback.${extension} : HTTP ${fallback.status}`);
  return fallback.text();
}

/** `/function/0x404870:Code_x86_64` → `0x404870` (nom de fichier sûr). */
export function safeFile(id: string): string {
  const tail = id.split("/").pop() ?? id;
  return tail.split(":")[0].replace(/[^0-9a-zA-Z_]/g, "_");
}

export function createSamplesSource(options: { note?: string } = {}): ProjectSource {
  const note = options.note;
  const status: SourceStatus = {
    kind: "samples",
    label: "Bundled samples",
    detail: note ?? "bundled artefacts (public/samples)",
    ok: true,
  };

  return {
    status,
    async listFunctions(signal) {
      const data = await manifest(signal);
      status.detail = note ?? (data.binary ? `${data.binary} · bundled samples` : "bundled samples");
      if (data.binary) status.binary = data.binary;
      if (typeof data.epoch === "number") status.epoch = data.epoch;
      return data.functions;
    },
    async getPtml(id: string, kind: PtmlKind, signal): Promise<PtmlPage> {
      const folder = kind === "c" ? "c" : "disassembly";
      return { kind, html: await textOrFallback(folder, safeFile(id), "html", signal) };
    },

  };
}

/**
 * Index de démonstration : les échantillons sont figés, donc tout est « prêt »
 * (jamais de `202`). Les imports et les chaînes viennent de petits fichiers
 * JSON ; la recherche scanne le C embarqué des fonctions qui ont un fichier.
 */
function createSamplesIndex() {
  const ready = <T,>(value: T): Indexed<T> => ({ ready: true, epoch: 0, value });

  const loadJson = async <T,>(name: string, signal?: AbortSignal): Promise<T> => {
    const response = await fetch(`${BASE}index/${name}.json`, { signal });
    if (!response.ok) throw new Error(`index/${name}.json : HTTP ${response.status}`);
    return (await response.json()) as T;
  };

  return {
    async functions(signal?: AbortSignal): Promise<Indexed<FunctionSummary[]>> {
      const data = await manifest(signal);
      return ready(data.functions);
    },
    async imports(signal?: AbortSignal): Promise<Indexed<ImportEntry[]>> {
      return ready(await loadJson<ImportEntry[]>("imports", signal));
    },
    async strings(signal?: AbortSignal): Promise<Indexed<StringEntry[]>> {
      return ready(await loadJson<StringEntry[]>("strings", signal));
    },
    async xrefs(): Promise<Indexed<XrefEntry[]>> {
      return ready([]);
    },
    async search(query: string, limit: number, signal?: AbortSignal): Promise<Indexed<SearchPayload>> {
      const needle = query.toLowerCase();
      const data = await manifest(signal);
      const hits: SearchHit[] = [];
      let truncated = false;

      // Seules les fonctions qui ont un fichier C embarqué sont fouillées.
      for (const fn of data.functions) {
        if (!fn.fileId) continue;
        const html = await textOrFallback("c", fn.fileId, "html", signal);
        const text = html.replace(/<[^>]+>/g, "");
        text.split("\n").forEach((line, index) => {
          if (hits.length >= limit) {
            truncated = true;
            return;
          }
          if (line.toLowerCase().includes(needle)) {
            hits.push({ function: fn.id, name: fn.name, line: index + 1, text: line.slice(0, 300) });
          }
        });
        if (hits.length >= limit) {
          truncated = true;
          break;
        }
      }
      return ready({ results: hits, truncated });
    },
  };
}

export type SamplesIndex = ReturnType<typeof createSamplesIndex>;

/** Index de démonstration, exporté pour le mode `?demo=1`. */
export const samplesIndex = createSamplesIndex();
