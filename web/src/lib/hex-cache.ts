/**
 * Chargeur de pages du binaire : cache borné et **une seule requête en vol**.
 *
 * Le défilement rapide peut demander beaucoup de pages ; on ne garde que les
 * dernières (LRU) et on ne lance jamais plus d'une lecture `bytes` à la fois.
 * Quand la fenêtre visible change, les pages devenues inutiles sont retirées de
 * la file, et la lecture en vol est annulée si elle ne sert plus.
 */
import { MAX_PAGES, PAGE_BYTES } from "./hex";

export interface PageLoaderOptions {
  load: (offset: number, length: number, signal?: AbortSignal) => Promise<ArrayBuffer>;
  fileSize: number;
  pageBytes?: number;
  maxPages?: number;
  /** Appelé après chaque page arrivée (pour redessiner). */
  onChange?: () => void;
}

export class HexPageLoader {
  private readonly load: PageLoaderOptions["load"];
  private readonly fileSize: number;
  private readonly pageBytes: number;
  private readonly maxPages: number;
  private onChange: (() => void) | undefined;

  /** Pages prêtes, dans l'ordre d'utilisation (le plus ancien en tête). */
  private readonly pages = new Map<number, Uint8Array>();
  /** Pages demandées, par ordre de priorité. */
  private queue: number[] = [];
  /** Pages utiles à la fenêtre courante. */
  private needed = new Set<number>();
  private controller: AbortController | null = null;
  private inFlightPage: number | null = null;

  /** Statistiques observables par les tests. */
  requests = 0;
  maxInFlight = 0;
  private inFlight = 0;

  constructor(options: PageLoaderOptions) {
    this.load = options.load;
    this.fileSize = options.fileSize;
    this.pageBytes = options.pageBytes ?? PAGE_BYTES;
    this.maxPages = options.maxPages ?? MAX_PAGES;
    this.onChange = options.onChange;
  }

  pageCount(): number {
    return Math.max(1, Math.ceil(this.fileSize / this.pageBytes));
  }

  /** Octets de la page, ou `null` si elle n'est pas encore chargée. */
  get(page: number): Uint8Array | null {
    const value = this.pages.get(page);
    if (!value) return null;
    // remise en tête : la page vient d'être utilisée
    this.pages.delete(page);
    this.pages.set(page, value);
    return value;
  }

  /**
   * Déclare les pages utiles (visible d'abord, puis les voisines). Les demandes
   * devenues inutiles sont oubliées, la lecture en vol est annulée si elle ne
   * sert plus, et les pages manquantes partent dans l'ordre donné.
   */
  need(pages: number[]): void {
    this.needed = new Set(pages);
    this.queue = pages.filter((page) => !this.pages.has(page));

    if (this.inFlightPage !== null && !this.needed.has(this.inFlightPage)) {
      this.controller?.abort();
    }
    this.pump();
  }

  /** Annule tout (changement de projet, démontage). */
  dispose(): void {
    this.controller?.abort();
    this.controller = null;
    this.inFlightPage = null;
    this.queue = [];
    this.pages.clear();
    this.needed.clear();
  }

  private pump(): void {
    if (this.inFlight > 0) return;
    const page = this.queue.shift();
    if (page === undefined) return;

    const start = page * this.pageBytes;
    const length = Math.min(this.pageBytes, this.fileSize - start);
    if (length <= 0) return;

    const controller = new AbortController();
    this.controller = controller;
    this.inFlightPage = page;
    this.inFlight += 1;
    this.requests += 1;
    this.maxInFlight = Math.max(this.maxInFlight, this.inFlight);

    this.load(start, length, controller.signal)
      .then((buffer) => {
        if (controller.signal.aborted) return;
        this.pages.set(page, new Uint8Array(buffer));
        // cache borné : on jette la page la moins récemment utilisée
        while (this.pages.size > this.maxPages) {
          const oldest = this.pages.keys().next().value;
          if (oldest === undefined) break;
          this.pages.delete(oldest);
        }
        this.onChange?.();
      })
      .catch(() => {
        // annulation ou erreur réseau : la page sera redemandée au besoin
      })
      .finally(() => {
        this.inFlight -= 1;
        if (this.inFlightPage === page) {
          this.inFlightPage = null;
          this.controller = null;
        }
        // on enchaîne avec la suite de la file
        this.pump();
      });
  }
}
