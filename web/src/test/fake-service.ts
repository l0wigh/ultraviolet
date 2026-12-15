/**
 * Faux service local pour les tests : implémente le contrat du bloc 1
 * (`briefs/ultraviolet-bloc1-contract.md`) derrière un
 * `fetch` simulé. Aucun réseau : tout est en mémoire.
 *
 * Ce n'est pas un mock d'interface : il répond aux mêmes routes, avec les mêmes
 * codes, les mêmes corps d'erreur (`{error:{code,message}}`) et les mêmes
 * transitions d'état (queued → analyzing → ready|failed|cancelled).
 */
import capabilitiesFixture from "./capabilities.fixture.json";
import { FakeDiff, type FakeDiffOptions } from "./fake-diff";
import { FakeScripts } from "./fake-scripts";
import type { Capabilities } from "../lib/capabilities";
import type {
  AddressXrefs,
  BinaryInfo,
  CalleeEntry,
  CallGraph,
  CallNode,
  CurrentValue,
  DisasmLines,
  Edit,
  ExportEntry,
  NameEntry,
  SegmentEntry,
  EditAction,
  LinearLine,
  Patch,
  EditState,
  ImportEntry,
  IndexStatus,
  Location,
  Project,
  Section,
  Segment,
  ResolveResult,
  TypeEntry,
  TypesPayload,
  UvLanguage,
  SearchHit,
  StringEntry,
  XrefEntry,
} from "../api/types";

/** Tables du service, copiées dans `capabilities.fixture.json` (comparées à `CAPABILITIES` côté service). */
export const CAPABILITIES_FIXTURE = capabilitiesFixture as { rizin: Capabilities; ghidra: Capabilities };

export interface FakeServiceOptions {
  /** Limite d'import, en octets (200 Mo par défaut comme le contrat). */
  maxUploadBytes?: number;
  /** Limite d'analyse appliquée aux nouveaux projets. */
  analysisTimeoutMs?: number;
  /** Projets présents au démarrage. */
  projects?: Project[];
  /** Le relais moteur répond-il une 500 (traceback texte) ? */
  engineFails?: boolean;
  /** Latence simulée des artefacts, pour rendre le recouvrement observable. */
  artifactDelayMs?: number;
  /** Délai du désassemblage rizin/ghidra (ms). */
  rzDisasmDelayMs?: number;
  /** Instructions servies par `/rz/disasm` (remplace la liste par défaut). */
  rzInstructions?: {
    address: string;
    bytes?: string;
    mnemonic?: string;
    operands?: string;
    kind?: "call" | "jump" | "cjump" | "ret" | "other";
    target?: string;
    comment?: string;
  }[];
  /** Erreur à renvoyer pour `rz/comment` ou `rz/rename` (code HTTP + message). */
  rzError?: { status: number; code: string; message: string };
  /** Latence des artefacts par objet (`/function/…`), pour des réponses désordonnées. */
  artifactDelays?: Record<string, number>;
  /** Latence des lectures `binary/bytes` (rend le recouvrement observable). */
  binaryDelayMs?: number;
  /** Statut d'échec des prochains artefacts (502 ou 503). */
  artifactFailureStatus?: 502 | 503;
  /** Nombre d'artefacts à faire échouer avant de réussir (Infinity = jamais). */
  artifactFailuresLeft?: number;
  /** Nombre de fonctions dans le modèle par défaut. */
  functionCount?: number;
  /**
   * Table renvoyée par `GET /api/uv/capabilities`. Absente : la table du moteur du projet actif
   * (`capabilities.fixture.json`, comparée à `service/src/capabilities.ts` par les tests du
   * service). `null` : service sans la route (404), rien n'est masqué.
   */
  capabilities?: Capabilities | null;
  /**
   * Réponse de `GET /api/uv/languages` (G5). Absent : trois langages d'exemple ; `null` : service
   * sans la route (404).
   */
  languages?: UvLanguage[] | null;
  /**
   * `decompiled` renvoyé par `/api/uv/index/status` (ghidra). Une liste est
   * servie appel après appel, la dernière valeur se répétant. Absent par défaut.
   */
  decompiled?: { done: number; total: number } | { done: number; total: number }[];
  /** Historique d'édition initial (persistant côté service dans la réalité). */
  edits?: { undo?: Edit[]; redo?: Edit[] };
  /** Binaire simulé servi par `/api/uv/binary/*`. */
  binary?: {
    size?: number;
    /** Octet à l'offset donné ; par défaut un motif déterministe. */
    content?: (offset: number) => number;
    format?: string;
    sections?: Section[];
    segments?: Segment[];
    /** Étendues de fonctions connues (adresse de localisation → nom). */
    functions?: { start: number; end: number; id: string; name: string }[];
    /** Adresses sans octet dans le fichier (.bss…). */
    unmapped?: string[];
  };

  /** Appelés de la fonction courante (`/api/uv/xrefs/from`). */
  callees?: CalleeEntry[];
  /** Relais PLT exposés par `index/functions` et `index/names`. */
  relays?: { address: string; name: string; relayOf: string; renamed?: boolean }[];
  /** Noms indexés (`/api/uv/index/names`). */
  names?: NameEntry[];
  /** Exports (`/api/uv/index/exports`) ; vide par défaut, comme `ls`. */
  exports?: ExportEntry[];
  /** Segments (`/api/uv/index/segments`). */
  segmentsIndex?: SegmentEntry[];
  /** Patchs d'octets déjà présents dans le projet. */
  patches?: Patch[];
  /** Instructions supplémentaires du désassemblage simulé (adresses réelles). */
  disasmExtra?: {
    address: string;
    mnemonic?: string;
    kind?: "call" | "jump" | "cjump" | "ret" | "other";
    target?: string;
    targetFunction?: string;
    ref?: { kind: "string" | "data" | "function"; address: string; text: string };
  }[];
  /** Nombre d'instructions du désassembleur simulé (40 par défaut). */
  disasmLines?: number;
  /** Adresse de retour de `resolve` pour une requête donnée. */
  resolveTo?: Record<string, { function?: string; address?: string; kind?: "function" | "instruction" | "data" | "none" }>;
  /** Xrefs par adresse (sinon une entrée pour 0x2000). */
  addressRefs?: Record<string, { kind: "call" | "jump" | "data"; function: string; address: string; text: string }[]>;
  /** Fait échouer `/api/uv/xrefs/address` (500). */
  addressRefsFail?: boolean;

  /** Types proposés par `GET /api/uv/types` (autocomplétion de « Change type… »). */
  types?: TypeEntry[];
  /** Valeur courante (nom, type) par cible, pour `/edits/current`. */
  currentValues?: Record<string, { name?: string; type?: string; comment?: string }>;
  /** Familles de cibles refusées par le service (`422 unsupported-target`). */
  unsupportedTargets?: string[];
  /** Expressions de type que le service refuse en `409 type-conflict`. */
  retypeConflicts?: string[];
  /**
   * Cibles dont l'emplacement est partagé avec d'autres variables : le service
   * refuse en `409 shared-location` (une seule cible est modifiée).
   */
  sharedLocations?: string[];
  /** Nombre de variables qui partagent l'emplacement refusé (2 par défaut). */
  sharedWith?: number;

  /** Réglages de l'index (bloc Lecture) : contenus et nombre de `202` avant prêt. */
  index?: {
    imports?: ImportEntry[];
    strings?: StringEntry[];
    xrefs?: Record<string, XrefEntry[]>;
    stringsPendingPolls?: number;
    xrefsPendingPolls?: number;
    searchPendingPolls?: number;
    truncated?: boolean;
  };
  /**
   * Contenu propre à chaque projet. Deux binaires peuvent partager le même epoch
   * et les mêmes adresses de fonctions : seul le contenu les distingue.
   */
  projectContent?: Record<string, FakeProjectContent>;
}

/** Contenu simulé d'un projet : sert à reproduire deux binaires différents. */
export interface FakeProjectContent {
  /** Préfixe des noms de fonctions et du code renvoyé (`alpha_`). */
  prefix?: string;
  functionCount?: number;
  /** Latence des artefacts propre à ce projet (permet une réponse tardive). */
  artifactDelayMs?: number;
  /** Epoch initial du projet. */
  epoch?: number;
  /** Historique d'édition propre à ce projet. */
  edits?: { undo?: Edit[]; redo?: Edit[] };
}

/** Moteur d'un projet : modèle, renommages et historique d'édition. */
interface Engine {
  epoch: number;
  prefix: string;
  functionCount: number;
  artifactDelayMs: number;
  renames: Map<string, string>;
  /** Types appliqués par `retype` (cible → expression). */
  types: Map<string, string>;
  /** Commentaires de ligne par adresse (`/instruction/…` → texte). */
  comments: Map<string, string>;
  undo: Edit[];
  redo: Edit[];
  /** Fonctions créées par `p <addr>` (l'undo les supprime). */
  created: string[];
  /** Fonctions supprimées : absentes de `index/functions`. */
  deleted: Set<string>;
}

export interface RecordedCall {
  method: string;
  url: string;
  body?: unknown;
}

const DEFAULT_PREFIX = "demo_";
const BASE_NAMES = ["entry", "helper", "tail"];

function addressOf(index: number): string {
  return `0x${(0x1000 + index * 0x10).toString(16)}`;
}

/** Nom de la i-ème fonction d'un projet (`demo_entry`, `alpha_helper`, …). */
function nameOf(engine: Engine, index: number): string {
  return `${engine.prefix}${BASE_NAMES[index] ?? `fn_${index}`}`;
}

/** Nom par défaut d'une cible `/function/0x1000:Code_x86_64` pour ce projet. */
function defaultNameFor(engine: Engine, objectPath: string): string {
  const match = /^\/function\/(0x[0-9a-f]+):/.exec(objectPath);
  const address = match?.[1] ?? "0x1000";
  const index = Math.max(0, Math.round((Number.parseInt(address, 16) - 0x1000) / 0x10));
  return nameOf(engine, index);
}

function modelYaml(engine: Engine): string {
  const rows = Array.from({ length: engine.functionCount }, (_, index) => {
    const address = addressOf(index);
    const target = `/function/${address}:Code_x86_64`;
    const name = engine.renames.get(target) ?? nameOf(engine, index);
    return `  - Entry: "${address}:Code_x86_64"\n    Name: ${name}\n`;
  }).join("");
  return `---\nVersion: 15\nArchitecture: x86_64\nFunctions:\n${rows}`;
}

/** Validation du contrat : identifiant C, 1 à 128 caractères. */
const VALID_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

/** Langages d'exemple de `GET /api/uv/languages` : un testé, deux qui ne le sont pas. */
export const DEFAULT_LANGUAGES: UvLanguage[] = [
  { id: "x86:LE:32:default", processor: "x86", endian: "LE", size: 32, variant: "default", description: "Intel/AMD 32-bit x86", compilers: [{ id: "default", name: "Visual Studio" }, { id: "gcc", name: "GCC" }], tested: true },
  { id: "x86:LE:64:default", processor: "x86", endian: "LE", size: 64, variant: "default", description: "Intel/AMD 64-bit x86", compilers: [{ id: "gcc", name: "GCC" }, { id: "clang", name: "clang" }], tested: true },
  { id: "ARM:LE:32:v8", processor: "ARM", endian: "LE", size: 32, variant: "v8", description: "ARM v8 32-bit little endian", compilers: [{ id: "default", name: "default" }], tested: true },
  { id: "AARCH64:LE:64:v8A", processor: "AARCH64", endian: "LE", size: 64, variant: "v8A", description: "AARCH64 v8A little endian", compilers: [{ id: "default", name: "default" }], tested: true },
  { id: "MIPS:BE:32:default", processor: "MIPS", endian: "BE", size: 32, variant: "default", description: "MIPS 32-bit big endian", compilers: [{ id: "default", name: "default" }], tested: false },
  { id: "PowerPC:BE:64:default", processor: "PowerPC", endian: "BE", size: 64, variant: "default", description: "PowerPC 64-bit big endian", compilers: [{ id: "default", name: "default" }], tested: false },
  { id: "RISCV:LE:64:RV64GC", processor: "RISCV", endian: "LE", size: 64, variant: "RV64GC", description: "RISC-V 64 little endian", compilers: [{ id: "default", name: "default" }, { id: "gcc", name: "GCC" }], tested: false },
];

/** Options du décompilateur Ghidra par défaut (`Options` du contrat G8). */
const FAKE_DECOMPILER_DEFAULTS: Record<string, string | number | boolean> = {
  simplification: "decompile",
  showCasts: true,
  eliminateUnreachable: true,
  respectReadonly: false,
  maxInstructions: 100000,
  commentStyle: "cpp",
};

export class FakeService {
  projects: Project[];
  calls: RecordedCall[] = [];
  activeProjectId: string | null = null;
  engineFails: boolean;
  /** Suivi de la concurrence des artefacts : le test lit ces deux compteurs. */
  artifactInFlight = 0;
  maxArtifactConcurrency = 0;
  artifactCalls = 0;
  artifactDelayMs: number;
  artifactFailureStatus: 502 | 503;
  artifactFailuresLeft: number;
  /** Horloge virtuelle, avancée par `tick()` dans les tests. */
  clock = 0;
  /** Moteurs par projet (mémoire du service, comme `/data/projects/<id>`). */
  private readonly engines = new Map<string, Engine>();
  private readonly projectContent: Record<string, FakeProjectContent>;
  private readonly initialEdits: { undo: Edit[]; redo: Edit[] };
  /** Prochaine erreur d'édition à renvoyer (consommée une fois). */
  nextEditError: { status: number; code: string; message: string } | null = null;

  /** Erreur unique sur le prochain `POST /projects` (formulaire d'import). */
  nextUploadError: { status: number; code: string; message: string } | null = null;
  /** Champs texte de chaque `POST /projects` reçu (options d'import G5 : language, loader…). */
  uploadFields: Record<string, string>[] = [];
  /** Prochaine erreur d'undo/redo à renvoyer (consommée une fois). */
  nextHistoryError: { status: number; code: string; message: string } | null = null;
  /** Scripts Ghidra (G12) : bibliothèque et exécutions simulées (`/api/uv/scripts*`). */
  readonly scripts: FakeScripts = new FakeScripts({
    engine: () => this.projects.find((project) => project.id === this.activeProjectId)?.engine ?? null,
    recordModification: (runId, label) => {
      const engine = this.activeEngine() ?? this.engineFor("__none__");
      engine.undo.push({
        id: `e${this.nextEditId++}`,
        action: "script-run",
        target: `/script/${runId}`,
        label,
        before: `script:${runId}`,
        after: `script:${runId}`,
      } as Edit);
      engine.redo = [];
      engine.epoch += 1;
      return engine.epoch;
    },
    json: (body, status) => this.json(body, status),
    error: (code, message, status) => this.error(code, message, status),
  });
  /** Diff de versions (G14) : comparaison scriptable (`/api/uv/diff*`), configurée par `diffOptions`. */
  diff: FakeDiff = new FakeDiff({}, { json: (body, status) => this.json(body, status), error: (code, message, status) => this.error(code, message, status) });
  /** Remplace le scénario du diff (résultat, échec, durée…). */
  configureDiff(options: FakeDiffOptions): FakeDiff {
    this.diff = new FakeDiff(options, { json: (body, status) => this.json(body, status), error: (code, message, status) => this.error(code, message, status) });
    return this.diff;
  }
  private nextEditId = 1;
  private readonly indexOptions: NonNullable<FakeServiceOptions["index"]>;
  private stringsCalls = 0;
  private binaryOptions: NonNullable<FakeServiceOptions["binary"]>;
  private readonly typeList: TypeEntry[];
  private readonly currentValues: Record<string, { name?: string; type?: string; comment?: string }>;
  private readonly unsupportedTargets: string[];
  private readonly retypeConflicts: string[];
  private readonly disasmLineCount: number;
  private readonly calleeList: CalleeEntry[];
  private readonly nameList: NameEntry[];
  private readonly relayList: NonNullable<FakeServiceOptions["relays"]>;
  private readonly exportList: ExportEntry[];
  private readonly segmentList: SegmentEntry[];
  private displayFormats = new Map<string, string>();
  private readonly resolveTo: NonNullable<FakeServiceOptions["resolveTo"]>;
  private readonly addressRefs: NonNullable<FakeServiceOptions["addressRefs"]>;
  private readonly addressRefsFail: boolean;
  private readonly sharedLocations: string[];
  private readonly sharedWith: number;
  /** Compteurs des lectures binaires (preuve « une seule en vol »). */
  binaryCalls = 0;
  binaryInFlight = 0;
  maxBinaryInFlight = 0;
  private readonly binaryDelayMs: number;
  private readonly artifactDelays: Record<string, number>;
  private readonly rzError: FakeServiceOptions["rzError"];
  private xrefsCalls = 0;
  private searchCalls = 0;

  /** Début d'analyse sur l'horloge virtuelle, par identifiant de projet. */
  private readonly startClock = new Map<string, number>();
  private readonly functionCount: number;
  private readonly capabilities: Capabilities | null | undefined;
  private readonly languages: UvLanguage[] | null | undefined;
  private readonly decompiledSequence: { done: number; total: number }[];
  private statusCalls = 0;
  private readonly maxUploadBytes: number;
  private readonly analysisTimeoutMs: number;
  private readonly originalFetch: typeof fetch | null = null;
  private nextId = 1;

  constructor(options: FakeServiceOptions = {}) {
    this.maxUploadBytes = options.maxUploadBytes ?? 200 * 1024 * 1024;
    this.analysisTimeoutMs = options.analysisTimeoutMs ?? 30 * 60 * 1000;
    this.projects = [...(options.projects ?? [])];
    this.engineFails = options.engineFails ?? false;
    this.artifactDelayMs = options.artifactDelayMs ?? 0;
    this.rzDisasmDelayMs = options.rzDisasmDelayMs ?? 0;
    this.rzInstructions = options.rzInstructions;
    this.artifactFailureStatus = options.artifactFailureStatus ?? 502;
    this.artifactFailuresLeft = options.artifactFailuresLeft ?? 0;
    this.functionCount = options.functionCount ?? 1;
    this.capabilities = options.capabilities;
    this.languages = options.languages;
    this.decompiledSequence = Array.isArray(options.decompiled) ? options.decompiled : options.decompiled ? [options.decompiled] : [];
    this.patchList = [...(options.patches ?? [])];
    this.disasmExtra = [...(options.disasmExtra ?? [])];
    this.projectContent = options.projectContent ?? {};
    this.indexOptions = options.index ?? {};
    this.binaryOptions = options.binary ?? {};
    this.typeList =
      options.types ??
      [
        { name: "int8_t", kind: "primitive", size: 1 },
        { name: "uint8_t", kind: "primitive", size: 1 },
        { name: "int16_t", kind: "primitive", size: 2 },
        { name: "uint16_t", kind: "primitive", size: 2 },
        { name: "int32_t", kind: "primitive", size: 4 },
        { name: "uint32_t", kind: "primitive", size: 4 },
        { name: "int64_t", kind: "primitive", size: 8 },
        { name: "uint64_t", kind: "primitive", size: 8 },
        { name: "generic64_t", kind: "primitive", size: 8 },
        { name: "char", kind: "primitive", size: 1 },
        { name: "bool", kind: "primitive", size: 1 },
        { name: "float", kind: "primitive", size: 4 },
        { name: "double", kind: "primitive", size: 8 },
        { name: "void", kind: "primitive", size: 0 },
        { name: "size_t", kind: "typedef", size: 8 },
        { name: "struct_767", kind: "struct", size: 24 },
      ];
    this.currentValues = options.currentValues ?? {};
    this.unsupportedTargets = options.unsupportedTargets ?? [];
    this.retypeConflicts = options.retypeConflicts ?? [];
    this.sharedLocations = options.sharedLocations ?? [];
    this.sharedWith = options.sharedWith ?? 2;
    this.disasmLineCount = options.disasmLines ?? 40;
    this.calleeList =
      options.callees ??
      [
        {
          target: "/function/0x1010:Code_x86_64",
          name: `${this.prefixOf(options)}helper`,
          kind: "function",
          count: 2,
          sites: ["0x5004", "0x5014"],
        },
        {
          target: "/dynamic-function/strlen",
          name: "strlen",
          kind: "import",
          count: 1,
          sites: ["0x5008"],
        },
      ];
    this.nameList =
      options.names ??
      [
        { name: `${this.prefixOf(options)}entry`, address: "0x1000", kind: "function", target: "/function/0x1000:Code_x86_64", renamed: true },
        { name: "strlen", address: "0x0", kind: "import", target: "/dynamic-function/strlen", renamed: false },
        { name: "total %d", address: "0x4120a8", kind: "string", target: "/string/0x4120a8", renamed: false },
        { name: "counter", address: "0x5000", kind: "global", target: "/segment/0x5000", renamed: true },
      ];
    this.relayList = options.relays ?? [];
    this.exportList = options.exports ?? [];
    this.segmentList =
      options.segmentsIndex ??
      [
        { name: ".text", start: "0x401000", end: "0x402000", fileOffset: 0, fileSize: 4096, virtualSize: 4096, perms: "r-x", functions: 3 },
        { name: ".rodata", start: "0x402000", end: "0x403000", fileOffset: 4096, fileSize: 4096, virtualSize: 4096, perms: "r--", functions: 0 },
        { name: ".data", start: "0x403000", end: "0x404000", fileOffset: 8192, fileSize: 4096, virtualSize: 4096, perms: "rw-", functions: 0 },
      ];
    this.resolveTo = options.resolveTo ?? {};
    this.addressRefs = options.addressRefs ?? {};
    this.addressRefsFail = options.addressRefsFail ?? false;
    this.binaryDelayMs = options.binaryDelayMs ?? 0;
    this.artifactDelays = options.artifactDelays ?? {};
    this.rzError = options.rzError;
    this.initialEdits = { undo: [...(options.edits?.undo ?? [])], redo: [...(options.edits?.redo ?? [])] };
  }

  /** Moteur d'un projet : contenus, epoch et historique sont cloisonnés. */
  private engineFor(projectId: string): Engine {
    const existing = this.engines.get(projectId);
    if (existing) return existing;
    const content = this.projectContent[projectId] ?? {};
    const engine: Engine = {
      epoch: content.epoch ?? 1,
      prefix: content.prefix ?? DEFAULT_PREFIX,
      functionCount: content.functionCount ?? this.functionCount,
      artifactDelayMs: content.artifactDelayMs ?? this.artifactDelayMs,
      renames: new Map(),
      created: [],
      deleted: new Set<string>(),
      types: new Map(),
      comments: new Map(),
      undo: [...(content.edits?.undo ?? this.initialEdits.undo)],
      redo: [...(content.edits?.redo ?? this.initialEdits.redo)],
    };
    this.engines.set(projectId, engine);
    return engine;
  }

  /**
   * Signatures canoniques par cible de fonction (ghidra). Une entrée ici est
   * renvoyée par `GET /edits/current` ; à défaut le service n'en donne pas et
   * l'UI reprend la ligne du C.
   */
  signatures = new Map<string, string>();

  /** Suspend les POST `/edits` jusqu'à `releaseEdits()` (double soumission). */
  deferEdits = false;

  /** Lignes du listing linéaire ; à défaut, un listing déterministe autour de l'adresse. */
  linearLines: LinearLine[] | null = null;
  /** Suspend les POST `/command` jusqu'à `releaseCommands()`. */
  deferCommands = false;
  /**
   * Réponse `.../edits/undo` d'une action structurelle, telle que le service
   * ghidra la renvoie réellement : `{action:"restore", value, code, canUndo,
   * canRedo}`, **sans** `undo`/`redo`/`epoch`.
   */
  structuralUndo = false;

  /** Délai (ms) avant de répondre à `/disasm/linear`, comme un vrai listing. */
  linearDelayMs = 0;

  /** Délai (ms) avant de répondre au désassemblage rizin/ghidra. */
  rzDisasmDelayMs = 0;
  /** Instructions personnalisées de `/rz/disasm` (tests de la vue ASM). */
  rzInstructions: FakeServiceOptions["rzInstructions"];

  /** Effets forcés de la prochaine commande (simule un service plus ancien). */
  /** `output` de la prochaine réponse `nextCommandEffects` (identifiant interne, par ex.). */
  nextCommandOutput: string | null = null;
  nextCommandEffects: { reload: boolean; functionsChanged: boolean; navigate: string | null; navigateAddress?: string | null } | null =
    null;

  /** Erreur unique sur le prochain `POST /command`. */
  nextCommandError: { status: number; code: string; message: string } | null = null;

  private pendingCommands: (() => void)[] = [];
  /** Fonctions retirées par un undo, rendues par le redo. */
  private deletedInHistory: string[] = [];

  /** Libère les POST `/command` suspendus par `deferCommands`. */
  releaseCommands(): void {
    const waiters = this.pendingCommands;
    this.pendingCommands = [];
    for (const resolve of waiters) resolve();
  }

  private pendingEdits: (() => void)[] = [];

  /** Libère les POST `/edits` suspendus par `deferEdits`. */
  releaseEdits(): void {
    const waiters = this.pendingEdits;
    this.pendingEdits = [];
    for (const resolve of waiters) resolve();
  }

  /** Moteur du projet actif (le relais et `/edits` n'existent que pour lui). */
  private activeEngine(): Engine | null {
    return this.activeProjectId ? this.engineFor(this.activeProjectId) : null;
  }

  install(): this {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (this as any).originalFetch = globalThis.fetch;
    globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => this.handle(input, init);
    return this;
  }

  uninstall(): void {
    if (this.originalFetch) globalThis.fetch = this.originalFetch;
  }

  /** Avance l'horloge virtuelle : les analyses en cours progressent. */
  tick(ms: number): void {
    this.clock += ms;
  }

  private nowIso(): string {
    return new Date(Date.UTC(2026, 0, 1) + this.clock).toISOString();
  }

  /** Applique les transitions d'état avant toute lecture. */
  private advance(): void {
    for (const project of this.projects) {
      if (project.status !== "queued" && project.status !== "analyzing") continue;
      if (project.status === "queued") {
        project.status = "analyzing";
        project.startedAt = this.nowIso();
        this.startClock.set(project.id, this.clock);
      }
      project.elapsedMs = this.clock - (this.startClock.get(project.id) ?? this.clock);
      if (project.elapsedMs >= project.timeoutMs) {
        project.status = "failed";
        project.finishedAt = this.nowIso();
        project.error = `Analysis timed out after ${Math.round(project.timeoutMs / 60000)} min`;
      }
    }
  }

  private makeProject(name: string, size: number): Project {
    const id = `p${this.nextId++}`;
    return {
      id,
      name,
      size,
      sha256: "0".repeat(64),
      status: "queued",
      createdAt: this.nowIso(),
      timeoutMs: this.analysisTimeoutMs,
    };
  }

  /** État d'émulation factice, créé au premier appel `/emu/*`. */
  emu: null | {
    seq: number;
    status: string;
    reason: string | null;
    pc: string;
    regs: Record<string, string>;
    flags: Record<string, number>;
    changed: string[];
    exitCode: number | null;
    fault: unknown;
    steps: number;
    historyDepth: number;
    returnValue?: string | null;
    args?: { address: string }[];
  } = null;
  emuStarts: unknown[] = [];
  /** Le prochain `/continue` termine la session (`exited`). */
  emuExitOnContinue = false;
  /** Délai du prochain long-poll `/state` (0 = immédiat). */
  emuStateDelayMs = 0;
  /** `pc` de départ d'une session (défaut 0x1001846). */
  emuStartPc = "0x1001846";
  /** Erreur d'émulation à renvoyer une fois (code, message, statut). */
  nextEmuError: { code: string; message: string; status: number } | null = null;
  /** Mode `function` : la fonction revient à la sentinelle. */
  emuFunctionMode = false;
  /** PE : le mode `process` est refusé. */
  emuRefuseProcess = false;
  emuRegisters: { name: string; value: string }[] = [];
  emuBreakpoints: { address: string }[] = [];
  emuStdin: string[] = [];
  emuOutput: { fd: 1 | 2; b64: string; seq: number }[] = [];
  emuWatchpoints: { address: string; size: number; access: "r" | "w" | "rw" }[] = [];
  emuCoverage: string[] = ["0x1001846", "0x10017e8"];
  emuTrace = false;
  emuToPatch: { address: string; size: number }[] = [];
  /** `to-patch` sans effet : les octets sont identiques au fichier. */
  emuPatchIsNoop = false;
  /** Le service rend les watchpoints sous forme de chaînes (ancienne forme). */
  emuWatchpointsAsStrings = false;
  emuSnapshots: string[] = [];
  emuMemoryWrites: { address: string; hex: string }[] = [];

  private json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }

  private error(code: string, message: string, status: number): Response {
    return this.json({ error: { code, message } }, status);
  }

  private async handle(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = typeof input === "string" ? input : input.toString();
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push({ method, url, body: init?.body });
    this.advance();

    const path = url.replace(/^https?:\/\/[^/]+/, "");

    if (path === "/api/uv/health") return this.json({ ok: true, version: "0.1.0", engine: "aaafb2bc" });

    // ---- diff de versions (G14) : docs/CONTRACT-diff.md ----
    if (path.startsWith("/api/uv/diff")) {
      const response = this.diff.handle(method, path, init?.body ? JSON.parse(String(init.body)) : {});
      if (response) return response;
    }

    // ---- scripts Ghidra (G12) : docs/CONTRACT-scripts.md ----
    if (path.startsWith("/api/uv/scripts")) {
      const response = this.scripts.handle(method, path, init?.body ? JSON.parse(String(init.body)) : {});
      if (response) return response;
    }
    // garde d'écriture : pendant un run, undo/redo et les éditions sont refusés (comme `analysis-running`)
    if (
      this.scripts.running() &&
      method === "POST" &&
      (path === "/api/uv/edits" || path === "/api/uv/edits/undo" || path === "/api/uv/edits/redo")
    ) {
      return this.error("script-running", "A script is running.", 409);
    }

    // ---- émulation (mode Debug) : contrat docs/CONTRACT-emu.md ----
    if (path.startsWith("/api/uv/emu")) {
      // le service réel refuse un POST sans objet JSON (400 invalid-request)
      if (method === "POST" && !(init?.body && String(init.body).trim().length > 1)) {
        return this.error("invalid-request", "The body must be a JSON object.", 400);
      }
      this.emu ||= {
        seq: 0,
        status: "idle",
        reason: null,
        pc: "0x10017c0",
        regs: { rax: "0x0", rbx: "0x0", rcx: "0xd", rdx: "0x0", rip: "0x10017c0", rsp: "0x7ffffff0" },
        flags: { CF: 0, PF: 1, AF: 0, ZF: 0, SF: 0, TF: 0, IF: 1, DF: 0, OF: 0 },
        changed: [],
        exitCode: null,
        fault: null,
        steps: 0,
        historyDepth: 0,
      };
      const state = this.emu;
      // le service réel enveloppe l'état : {"state": {...}} (constaté en recette)
      const bump = (patch: Partial<typeof state>) => {
        Object.assign(state, patch);
        state.seq += 1;
        return this.json({ state });
      };
      const rest = path.replace("/api/uv/emu", "");
      if (this.nextEmuError) {
        const failure = this.nextEmuError;
        this.nextEmuError = null;
        return this.error(failure.code, failure.message, failure.status);
      }
      if (rest.startsWith("/state")) {
        // long-poll : immédiat, sauf si un test veut le rendre lent (ou bloqué)
        if (this.emuStateDelayMs > 0) {
          const delay = this.emuStateDelayMs;
          this.emuStateDelayMs = 0;
          await new Promise((resolve) => setTimeout(resolve, delay));
        }
        return this.json({ state });
      }
      if (rest === "/start" && method === "POST") {
        const input = JSON.parse(String(init?.body ?? "{}")) as { mode?: string };
        if (this.emuRefuseProcess && input.mode !== "function") {
          return this.error("emu_unsupported_format", 'A PE image needs its Windows DLLs; use mode "function"', 409);
        }
        this.emuStarts.push(input);
        // une nouvelle session repart d'un `seq` bas, comme le service réel
        state.seq = 0;
        return bump({ status: "paused", reason: "user", pc: this.emuStartPc });
      }
      if (rest === "/stop") {
        this.emu = null;
        return this.json({ ok: true });
      }
      if (rest === "/step") {
        // chaque pas avance de 4 octets : le `pc` change réellement, comme sur le
        // démon (0x1001846, 0x100184a, …)
        const next = 0x1001846 + 4 * (state.steps + 1);
        return bump({
          status: "paused",
          reason: "step",
          pc: `0x${next.toString(16)}`,
          steps: state.steps + 1,
          historyDepth: state.historyDepth + 1,
          changed: ["rip"],
        });
      }
      if (rest === "/step-over") return bump({ status: "paused", reason: "step", pc: "0x1001846", steps: state.steps + 1, changed: ["rip"] });
      if (rest === "/step-out") return bump({ status: "paused", reason: "step", pc: "0x1001846", steps: state.steps + 2 });
      if (rest === "/step-back") {
        if (state.historyDepth <= 0) return this.error("emu_no_history", "No history", 409);
        return bump({ status: "paused", reason: "step", pc: "0x10017c0", historyDepth: state.historyDepth - 1, changed: ["rip"] });
      }
      if (rest === "/continue") {
        if (this.emuFunctionMode) {
          return bump({ status: "exited", reason: "exit", exitCode: 0, pc: "0xdead0000", steps: state.steps + 3, returnValue: "0x0" });
        }
        if (this.emuExitOnContinue) {
          // une sortie arrive **juste avant** `exited` : l'UI doit la relire
          this.emuOutput.push({ fd: 1, b64: btoa("Correct! flag{jump_table_in_the_ghost}\n"), seq: 3 });
          return bump({ status: "exited", reason: "exit", exitCode: 0, steps: state.steps + 12 });
        }
        return bump({ status: "paused", reason: "breakpoint", pc: "0x1001846", steps: state.steps + 12, changed: ["rip", "rcx"] });
      }
      if (rest === "/pause") return bump({ status: "paused", reason: "user" });
      if (rest === "/run-to") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { address?: string };
        return bump({ status: "paused", reason: "breakpoint", pc: body.address ?? state.pc, changed: ["rip"] });
      }
      if (rest === "/registers" && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { name: string; value: string };
        this.emuRegisters.push(body);
        if (body.name in state.flags) {
          state.flags[body.name] = Number(BigInt(body.value)) as 0 | 1;
        } else {
          state.regs[body.name] = `0x${BigInt(body.value).toString(16)}`;
        }
        state.changed = [body.name];
        return bump({});
      }
      if (rest === "/breakpoints") {
        if (method === "POST") {
          const body = JSON.parse(String(init?.body ?? "{}")) as { address: string };
          this.emuBreakpoints.push({ address: body.address.toLowerCase() });
          return this.json(this.emuBreakpoints.at(-1), 201);
        }
        return this.json(this.emuBreakpoints);
      }
      if (rest.startsWith("/breakpoints/") && method === "DELETE") {
        const address = decodeURIComponent(rest.replace("/breakpoints/", ""));
        this.emuBreakpoints = this.emuBreakpoints.filter((bp) => bp.address !== address);
        return new Response(null, { status: 204 });
      }
      if (rest.startsWith("/stack")) {
        return this.json({
          sp: state.regs.rsp,
          entries: [
            { address: state.regs.rsp, value: "0x1001846" },
            { address: "0x7ffffff8", value: "0x0" },
          ],
        });
      }
      if (rest.startsWith("/memory")) {
        if (method === "POST") {
          this.emuMemoryWrites.push(JSON.parse(String(init?.body ?? "{}")));
          return this.json({ state });
        }
        return this.json({ address: "0x10017c0", hex: "4889e5e8f0ffffff", bytes: "" });
      }
      if (rest === "/watchpoints" && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { address: string; size: number; access: "r" | "w" | "rw" };
        this.emuWatchpoints.push(body);
        return this.json({
          watchpoints: this.emuWatchpointsAsStrings
            ? this.emuWatchpoints.map((watch) => watch.address)
            : this.emuWatchpoints,
          state,
        });
      }
      if (rest === "/watchpoints" && method === "GET") {
        // le service peut rendre des chaînes (ancienne forme) ou des objets
        return this.json({
          watchpoints: this.emuWatchpointsAsStrings
            ? this.emuWatchpoints.map((watch) => watch.address)
            : this.emuWatchpoints,
        });
      }
      if (rest.startsWith("/watchpoints/") && method === "DELETE") {
        const address = decodeURIComponent(rest.replace("/watchpoints/", ""));
        this.emuWatchpoints = this.emuWatchpoints.filter((watch) => watch.address !== address);
        return this.json({ watchpoints: this.emuWatchpoints, state });
      }
      if (rest === "/coverage") {
        return this.json({ addresses: this.emuCoverage, limit: 200000, truncated: false });
      }
      if (rest === "/trace" && method === "POST") {
        this.emuTrace = Boolean(JSON.parse(String(init?.body ?? "{}")).on);
        return this.json({ on: this.emuTrace, lines: this.emuTrace ? 2 : 0, limit: 1000000 });
      }
      if (rest === "/trace.csv") {
        return new Response("address,instruction,changed\n0x1001846,jne 0x1001895,eflags\n", {
          headers: { "content-type": "text/csv" },
        });
      }
      if (rest === "/to-patch" && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { address: string; size: number };
        this.emuToPatch.push(body);
        // les octets modifiés donnent un patch ; identiques au fichier, aucun
        if (this.emuPatchIsNoop) return this.json({ patch: null, patches: [] });
        return this.json({ patch: { id: "emu-1", address: body.address }, patches: [{ id: "emu-1" }] });
      }
      if (rest === "/snapshots" && method === "POST") {
        const name = String(JSON.parse(String(init?.body ?? "{}")).name ?? "");
        this.emuSnapshots.push(name);
        return this.json({ ok: true, snapshot: name });
      }
      if (/^\/snapshots\/.+\/restore$/.test(rest) && method === "POST") {
        return this.json({ ok: true, state });
      }
      if (rest.startsWith("/output")) {
        return this.json({ chunks: this.emuOutput.slice(0) });
      }
      if (rest.startsWith("/events")) {
        return this.json({ events: [{ seq: 1, kind: "syscall", pc: state.pc, text: "write(1, ...)" }] });
      }
      if (rest === "/stdin") {
        this.emuStdin.push(JSON.parse(String(init?.body ?? "{}")).text ?? "");
        return this.json({ ok: true });
      }
      return this.error("emu_not_running", "No session", 409);
    }

    if (path === "/api/uv/languages" && method === "GET") {
      if (this.languages === null) return this.error("not-found", "Not found", 404);
      return this.json(this.languages ?? DEFAULT_LANGUAGES);
    }

    if (path === "/api/uv/projects" && method === "GET") {
      return this.json([...this.projects].sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
    }

    if (path === "/api/uv/projects" && method === "POST") {
      if (this.nextUploadError) {
        const failure = this.nextUploadError;
        this.nextUploadError = null;
        return this.error(failure.code, failure.message, failure.status);
      }
      const form = init?.body;
      if (!(form instanceof FormData)) return this.error("malformed-request", "Expected multipart form data", 400);
      this.uploadFields.push(
        Object.fromEntries([...form.entries()].filter((entry): entry is [string, string] => typeof entry[1] === "string")),
      );
      const file = form.get("file");
      if (!(file instanceof File)) return this.error("missing-file", "Missing `file` field", 400);
      if (file.size > this.maxUploadBytes) {
        const limitMb = Math.round((this.maxUploadBytes / (1024 * 1024)) * 10) / 10;
        return this.error("payload-too-large", `File exceeds the ${limitMb} MB limit`, 413);
      }
      const project = this.makeProject(file.name, file.size);
      // moteur demandé à l'import (`default` ou `rizin`)
      const requested = form.get("engine");
      // le service réel refuse tout moteur hors contrat
      if (requested !== "rizin" && requested !== "ghidra") {
        return this.error("invalid-engine", 'engine must be "rizin" or "ghidra"', 400);
      }
      project.engine = requested;
      // `analysis` : ghidra seulement, `default` par défaut ; une valeur
      // inconnue est refusée comme par le vrai service
      const analysis = form.get("analysis");
      if (analysis !== null && analysis !== "default" && analysis !== "full") {
        return this.error("invalid-analysis", 'analysis must be "default" or "full"', 400);
      }
      project.analysis = requested === "ghidra" && analysis === "full" ? "full" : "default";
      // options d'import G5 : le service les renvoie dans la vue projet
      const language = form.get("language");
      if (typeof language === "string" && language) project.language = language;
      const compiler = form.get("compiler");
      if (typeof compiler === "string" && compiler) project.compiler = compiler;
      this.projects.unshift(project);
      return this.json(project, 201);
    }

    const match = /^\/api\/uv\/projects\/([^/]+)(\/[a-z]+)?$/.exec(path);
    if (match) {
      const [, rawId, action] = match;
      const project = this.projects.find((item) => item.id === decodeURIComponent(rawId));
      if (!project) return this.error("project-not-found", "Project not found", 404);

      if (!action && method === "GET") return this.json(project);

      if (!action && method === "DELETE") {
        this.projects = this.projects.filter((item) => item.id !== project.id);
        if (this.activeProjectId === project.id) this.activeProjectId = null;
        return new Response(null, { status: 204 });
      }

      if (action === "/cancel" && method === "POST") {
        if (project.status === "queued" || project.status === "analyzing") {
          project.status = "cancelled";
          project.finishedAt = this.nowIso();
        }
        return this.json(project);
      }

      if (action === "/open" && method === "POST") {
        if (project.status !== "ready") return this.error("project-not-ready", "Project is not ready", 409);
        this.activeProjectId = project.id;
        return this.json({ engineBase: "/api/uv/engine" });
      }
    }

      if (path.startsWith("/api/uv/disasm/linear")) {
        const query = new URLSearchParams(path.split("?")[1] ?? "");
        const address = query.get("address") ?? "0x10017c0";
        const after = Math.min(Number(query.get("after") ?? 20) || 20, 2000);
        const before = Math.min(Number(query.get("before") ?? 0) || 0, 200);
        const payload = this.linear(address, before, after);
        // `linearDelayMs` simule un listing qui arrive après le changement d'onglet
        if (this.linearDelayMs > 0) {
          await new Promise((resolve) => window.setTimeout(resolve, this.linearDelayMs));
        }
        return this.json(payload);
      }

      if (path.startsWith("/api/uv/patches")) {
        if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
        const engine = this.projects.find((project) => project.id === this.activeProjectId)?.engine ?? "rizin";

        if (path.startsWith("/api/uv/patches/export")) {
          if (path.includes("format=dif")) {
            return new Response(
              "This difference file has been created by Ultraviolet\nrevchall\n00000846: 0F 84\n",
              { status: 200, headers: { "content-type": "text/plain" } },
            );
          }
          return new Response(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), {
            status: 200,
            headers: {
              "content-type": "application/octet-stream",
              "content-disposition": 'attachment; filename="revchall.patched"',
            },
          });
        }

        if (path === "/api/uv/patches/fork" && method === "POST") {
          const body = JSON.parse(String(init?.body ?? "{}")) as { name?: string };
          const fork = this.makeProject(body.name ?? "revchall.patched", 4);
          fork.engine = engine;
          this.projects.unshift(fork);
          return this.json({ id: fork.id, name: fork.name, engine: fork.engine }, 201);
        }

        if (path === "/api/uv/patches" && method === "GET") {
          return this.json({ patches: [...this.patchList].sort((a, b) => a.offset - b.offset), engineSync: this.engineSyncFor(engine) });
        }

        if (path === "/api/uv/patches" && method === "DELETE") {
          this.patchList = [];
          this.bumpPatchEpoch();
          return this.json({ patches: [], engineSync: this.engineSyncFor(engine), effects: { reload: true, functionsChanged: false } });
        }

        if (path.startsWith("/api/uv/patches/") && method === "DELETE") {
          const id = decodeURIComponent(path.slice("/api/uv/patches/".length));
          const found = this.patchList.find((entry) => entry.id === id);
          if (!found) return this.error("patch-not-found", "No such patch", 404);
          this.patchList = this.patchList.filter((entry) => entry.id !== id);
          this.bumpPatchEpoch();
          return this.json({
            patch: found,
            patches: this.patchList,
            engineSync: this.engineSyncFor(engine),
            effects: { reload: true, functionsChanged: false },
          });
        }

        if (path === "/api/uv/patches" && method === "POST") {
          const body = JSON.parse(String(init?.body ?? "{}")) as {
            kind?: string;
            address?: string;
            bytes?: string;
            asm?: string;
            count?: number;
            dryRun?: boolean;
          };
          return this.applyPatch(body, engine);
        }
      }

      if (path.startsWith("/api/uv/command/complete")) {
        if (this.completeFails) return this.error("engine-down", "Completion unavailable", 503);
        const query = new URLSearchParams(path.split("?")[1] ?? "");
        const line = query.get("line") ?? "";
        const mode = query.get("mode") ?? "uv";
        return this.json(this.completion(line, mode));
      }

      if (path === "/api/uv/command/help") {
        return this.json({
          commands: [
            { name: "help", aliases: ["?"], usage: "help [cmd]", engines: ["rizin", "ghidra"] },
            { name: "goto", aliases: ["g"], usage: "g <addr|name>", engines: ["rizin", "ghidra"] },
            { name: "func", aliases: ["p"], usage: "p <addr> [name]", engines: ["rizin", "ghidra"] },
            { name: "delfunc", aliases: [], usage: "delfunc <addr>", engines: ["rizin", "ghidra"] },
            { name: "code", aliases: ["c"], usage: "c <addr>", engines: ["rizin", "ghidra"] },
            { name: "undef", aliases: ["u"], usage: "u <addr>", engines: ["rizin", "ghidra"] },
            { name: "data", aliases: ["d"], usage: "d <addr> <type>", engines: ["rizin", "ghidra"] },
            { name: "str", aliases: ["a"], usage: "a <addr>", engines: ["rizin", "ghidra"] },
            { name: "xrefs", aliases: ["x"], usage: "x <addr|name>", engines: ["rizin", "ghidra"] },
            { name: "rz", aliases: [], usage: "rz <commande rizin>", engines: ["rizin"] },
            {
              name: "script",
              aliases: [],
              usage: "script <name> [args]",
              engines: ["ghidra"],
              description: "Run a Ghidra or user script in the active session",
              example: "script RenameMain main entry_main",
            },
          ],
          rizin: [
            { name: "afl", usage: "afl", description: "List functions" },
            { name: "px", usage: "px [len] [@ <addr|name>]", description: "Hexdump" },
            { name: "pd", usage: "pd [n] [@ <addr|name>]", description: "Disassemble n instructions" },
          ],
        });
      }

      if (path === "/api/uv/command" && method === "POST") {
        if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
        const body = JSON.parse(String(init?.body ?? "{}")) as { line?: string; mode?: string };
        if (this.deferCommands) await new Promise<void>((resolve) => this.pendingCommands.push(resolve));
        if (this.nextCommandEffects) {
          const effects = this.nextCommandEffects;
          this.nextCommandEffects = null;
          const output = this.nextCommandOutput ?? "";
          this.nextCommandOutput = null;
          return this.json({ ok: true, command: "goto", output, effects });
        }
        if (this.nextCommandError) {
          const failure = this.nextCommandError;
          this.nextCommandError = null;
          return this.error(failure.code, failure.message, failure.status);
        }
        if (body.mode === "rz") {
          // même refus que le service : tout ce qui n'est pas une lecture simple
          const line = String(body.line ?? "").trim();
          if (/[;|!><`$~]/.test(line) || !/^(afl|afi|px|pxw|pd|pdf|ps|axt|axf|iz|izz|ii|ie|is|iS|i)(\s|$)/.test(line)) {
            return this.error("forbidden-command", `Command "${line.split(/\s/)[0]}" is not allowed in rz> (read-only).`, 403);
          }
          return this.json({
            ok: true,
            command: "native",
            output: `0x00401000  ${line}\n0x00401010  second line`,
            truncated: false,
            effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
          });
        }
        return this.commandResult(String(body.line ?? ""));
      }

    /* --- Moteur Rizin (rz-ghidra) --- */
    if (path.startsWith("/api/uv/rz/")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const params = new URLSearchParams(path.split("?")[1] ?? "");
      const functionId = decodeURIComponent(params.get("function") ?? "");

      if (path.startsWith("/api/uv/rz/disasm")) {
        if (this.rzDisasmDelayMs > 0) {
          await new Promise((resolve) => window.setTimeout(resolve, this.rzDisasmDelayMs));
        }
        const engineNow = this.projects.find((project) => project.id === this.activeProjectId)?.engine;
        // jeu d'instructions explicite : il sert quel que soit le moteur
        if (this.rzInstructions) return this.json(this.rzDisasm(functionId));
        return this.json(engineNow === "ghidra" ? this.ghidraDisasm(functionId) : this.rzDisasm(functionId));
      }
      if (path.startsWith("/api/uv/rz/decompile")) {
        const engine = this.projects.find((project) => project.id === this.activeProjectId)?.engine;
        return this.json(engine === "ghidra" ? this.ghidraDecompile(functionId) : this.rzDecompile(functionId));
      }
      if (path.startsWith("/api/uv/rz/rename")) {
        if (this.rzError) return this.error(this.rzError.code, this.rzError.message, this.rzError.status);
        const body = JSON.parse(String(init?.body ?? "{}")) as { function?: string; name?: string };
        if (!body.name || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(body.name)) {
          return this.error("invalid-name", "Not a valid C identifier", 400);
        }
        const taken = [...this.currentNames().entries()].some(([id, name]) => id !== body.function && name === body.name);
        if (taken) return this.error("name-taken", `"${body.name}" is already used`, 409);
        const engine = this.engineFor(this.activeProjectId);
        if (body.function && body.name) engine.renames.set(body.function, body.name);
        return this.json({ function: body.function ?? "", name: body.name ?? "" });
      }
      if (path.startsWith("/api/uv/rz/comment")) {
        if (this.rzError) return this.error(this.rzError.code, this.rzError.message, this.rzError.status);
        const body = JSON.parse(String(init?.body ?? "{}")) as { address?: string; text?: string };
        const address = (body.address ?? "").toLowerCase();
        if (!/^0x[0-9a-f]+$/.test(address)) return this.error("invalid-address", "Invalid address", 400);
        const engine = this.engineFor(this.activeProjectId);
        if ((body.text ?? "").length > 0) engine.comments.set(address, body.text as string);
        else engine.comments.delete(address);
        return this.json({ address, text: body.text ?? "" });
      }
    }

    /* --- Navigation : appels sortants, arbre, noms, exports, segments --- */
    if (path.startsWith("/api/uv/xrefs/from") || path.startsWith("/api/uv/callgraph")
        || path === "/api/uv/index/names" || path === "/api/uv/index/exports" || path === "/api/uv/index/segments") {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const engine = this.engineFor(this.activeProjectId);
      const functionId = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("function") ?? "");

      if (path.startsWith("/api/uv/xrefs/from")) {
        return this.json({
          epoch: engine.epoch,
          function: functionId,
          callees: this.calleeList,
          data: [{ address: "0x4120a8", name: "total %d", kind: "string" as const, sites: ["0x5000"] }],
        });
      }

      if (path.startsWith("/api/uv/callgraph")) {
        const params = new URLSearchParams(path.split("?")[1] ?? "");
        const direction = params.get("direction") === "callers" ? "callers" : "callees";
        const depth = Math.max(1, Math.min(3, Number(params.get("depth") ?? 1)));
        return this.json({ epoch: engine.epoch, root: this.callNode(functionId, direction, depth, []) } satisfies CallGraph);
      }

      if (path === "/api/uv/index/names") {
        const names = [
          ...this.nameList,
          ...this.relayList.map((relay) => ({
            name: relay.name,
            address: relay.address,
            kind: "function" as const,
            target: `/function/${relay.address}:Code_x86_64`,
            renamed: Boolean(relay.renamed),
            relayOf: relay.relayOf,
          })),
        ];
        return this.json({ epoch: engine.epoch, names });
      }
      if (path === "/api/uv/index/exports") return this.json({ epoch: engine.epoch, exports: this.exportList });
      return this.json({ epoch: engine.epoch, segments: this.segmentList });
    }

    /* --- Désassembleur façon IDA --- */
    if (path.startsWith("/api/uv/disasm/") || path.startsWith("/api/uv/resolve") || path.startsWith("/api/uv/xrefs/address")
        || path === "/api/uv/display") {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const engine = this.engineFor(this.activeProjectId);

      if (path.startsWith("/api/uv/disasm/lines")) {
        const functionId = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("function") ?? "");
        return this.json({
          epoch: engine.epoch,
          function: functionId,
          lines: this.disasmInstructions().map((instruction) => ({
            address: instruction.address,
            section: ".text",
            bytes: instruction.bytes,
            ...(engine.comments.get(instruction.address)
              ? { comment: engine.comments.get(instruction.address) }
              : {}),
          })),
        } satisfies DisasmLines);
      }

      if (path.startsWith("/api/uv/resolve")) {
        const q = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("q") ?? "");
        return this.json(this.resolveQuery(q) satisfies ResolveResult);
      }

      if (path.startsWith("/api/uv/xrefs/address")) {
        if (this.addressRefsFail) return this.error("internal", "References unavailable", 500);
        const address = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("address") ?? "");
        const configured = this.addressRefs[address] ?? this.addressRefs[address.toLowerCase()];
        return this.json({
          epoch: engine.epoch,
          address,
          refs:
            configured ??
            [
              {
                kind: "call" as const,
                function: "/function/0x1010:Code_x86_64",
                address: "0x5004",
                text: `call ${address}`,
              },
            ],
        } satisfies AddressXrefs);
      }

      if (path === "/api/uv/display") {
        if (method === "PUT") {
          const body = JSON.parse(String(init?.body ?? "{}")) as { key?: string; format?: string | null };
          if (body.key) {
            if (body.format === null || body.format === undefined) this.displayFormats.delete(body.key);
            else this.displayFormats.set(body.key, body.format);
          }
        }
        return this.json({ operands: Object.fromEntries(this.displayFormats) });
      }
    }

    /* --- Capacités du moteur du projet actif (G3) --- */
    if (path === "/api/uv/capabilities") {
      if (method !== "GET") return this.error("method-not-allowed", "Method not allowed", 405);
      if (!this.activeProjectId) return this.error("no-active-project", "No project is open. Open a project first.", 409);
      // `capabilities: null` : un service sans la route (ancien), l'interface ne masque rien
      if (this.capabilities === null) return this.error("not-found", "Not found", 404);
      if (this.capabilities) return this.json(this.capabilities);
      const engine = this.projects.find((project) => project.id === this.activeProjectId)?.engine ?? "rizin";
      return this.json(CAPABILITIES_FIXTURE[engine === "ghidra" ? "ghidra" : "rizin"]);
    }

    /* --- Lecture avancée : /api/uv/index/*, xrefs, search --- */
    if (path.startsWith("/api/uv/index/") || path.startsWith("/api/uv/xrefs") || path.startsWith("/api/uv/search")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const engine = this.engineFor(this.activeProjectId);

      if (path === "/api/uv/index/status") {
        const sequence = this.decompiledSequence;
        const decompiled = sequence.length > 0 ? sequence[Math.min(this.statusCalls++, sequence.length - 1)] : undefined;
        return this.json({
          epoch: engine.epoch,
          state: "ready",
          done: engine.functionCount,
          total: engine.functionCount,
          ...(decompiled ? { decompiled } : {}),
        } satisfies IndexStatus);
      }

      if (path === "/api/uv/index/functions") {
        const names = this.currentNames();
        const functions: { id: string; address: string; name: string; size: number; relayOf?: string }[] = Array.from(
          names.entries(),
        )
          .filter(([id]) => !engine.deleted.has(id))
          .map(([id, name]) => ({
            id,
            address: id.replace("/function/", "").split(":")[0],
            name,
            size: 32,
          }));
        // fonctions créées par `p <addr>` : elles apparaissent dans la liste
        for (const id of engine.created) {
          if (engine.deleted.has(id)) continue;
          functions.push({
            id,
            address: id.replace("/function/", "").split(":")[0],
            name: engine.renames.get(id) ?? "FUN_created",
            size: 64,
          });
        }
        for (const relay of this.relayList) {
          functions.push({
            id: `/function/${relay.address}:Code_x86_64`,
            address: relay.address,
            name: engine.renames.get(`/function/${relay.address}:Code_x86_64`) ?? relay.name,
            size: 16,
            relayOf: relay.relayOf,
          });
        }
        return this.json({ epoch: engine.epoch, functions });
      }

      if (path === "/api/uv/index/imports") {
        const imports =
          this.indexOptions.imports ??
          [
            { id: "/dynamic-function/strlen", name: "strlen", library: "libc" },
            { id: "/dynamic-function/memcpy", name: "memcpy", library: "libc" },
            { id: "/dynamic-function/free", name: "free", library: "libc" },
          ];
        return this.json({ epoch: engine.epoch, imports });
      }

      if (path === "/api/uv/index/strings") {
        this.stringsCalls += 1;
        const pending = this.indexOptions.stringsPendingPolls ?? 0;
        if (this.stringsCalls <= pending) {
          return this.json(
            {
              status: {
                epoch: engine.epoch,
                state: "building",
                done: Math.min(engine.functionCount, this.stringsCalls),
                total: engine.functionCount,
              },
            },
            202,
          );
        }
        const strings =
          this.indexOptions.strings ??
          [
            { address: "0x4120a8", fileOffset: 73768, section: ".rodata", encoding: "ascii", value: "total %d", length: 8 },
            { address: "0x4120c8", fileOffset: 73800, section: ".rodata", encoding: "ascii", value: "invalid argument", length: 16 },
          ];
        return this.json({ epoch: engine.epoch, strings });
      }

      if (path.startsWith("/api/uv/xrefs")) {
        this.xrefsCalls += 1;
        const pending = this.indexOptions.xrefsPendingPolls ?? 0;
        if (this.xrefsCalls <= pending) {
          return this.json(
            { status: { epoch: engine.epoch, state: "building", done: 1, total: engine.functionCount } },
            202,
          );
        }
        const target = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("target") ?? "");
        const callers =
          this.indexOptions.xrefs?.[target] ??
          (target.startsWith("/function/")
            ? [{ function: "/function/0x1010:Code_x86_64", name: `${engine.prefix}helper`, count: 2, lines: [2] }]
            : target.startsWith("/string/")
              ? [{ function: "/function/0x1000:Code_x86_64", name: `${engine.prefix}entry`, count: 1, lines: [1] }]
              : []);
        return this.json({ epoch: engine.epoch, target, callers });
      }

      if (path.startsWith("/api/uv/search")) {
        this.searchCalls += 1;
        const pending = this.indexOptions.searchPendingPolls ?? 0;
        if (this.searchCalls <= pending) {
          return this.json(
            { status: { epoch: engine.epoch, state: "building", done: 2, total: engine.functionCount } },
            202,
          );
        }
        const params = new URLSearchParams(path.split("?")[1] ?? "");
        const query = params.get("q") ?? "";
        const limit = Number(params.get("limit") ?? 200);
        if (query.length < 2) return this.error("query-too-short", "Query must be at least 2 characters", 400);
        const needle = query.toLowerCase();
        const results: SearchHit[] = [];
        const names = this.currentNames();
        for (const [id, name] of names.entries()) {
          const text = `int ${name}(void) {`;
          if (name.toLowerCase().includes(needle) || text.toLowerCase().includes(needle)) {
            results.push({ function: id, name, line: 1, text });
          }
        }
        const truncated = Boolean(this.indexOptions.truncated) || results.length > limit;
        return this.json({ epoch: engine.epoch, query, results: results.slice(0, limit), truncated });
      }
    }

    /* --- Hex viewer : informations, octets, localisation --- */
    if (path.startsWith("/api/uv/binary/")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const size = this.binaryOptions.size ?? 4096;

      if (path === "/api/uv/binary/info") {
        return this.json(this.binaryInfo(size) satisfies BinaryInfo);
      }

      if (path.startsWith("/api/uv/binary/bytes")) {
        const params = new URLSearchParams(path.split("?")[1] ?? "");
        const offset = Number(params.get("offset") ?? 0);
        const length = Number(params.get("length") ?? 0);
        if (!Number.isFinite(offset) || offset < 0 || offset >= size || length < 0) {
          return this.error("invalid-range", "Requested range is outside the file", 400);
        }
        const asked = Math.min(length, 65_536);
        const count = Math.max(0, Math.min(asked, size - offset));
        const buffer = new Uint8Array(count);
        for (let index = 0; index < count; index += 1) {
          buffer[index] = this.binaryByte(offset + index);
        }
        this.binaryCalls += 1;
        this.binaryInFlight += 1;
        this.maxBinaryInFlight = Math.max(this.maxBinaryInFlight, this.binaryInFlight);
        try {
          if (this.binaryDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, this.binaryDelayMs));
          return new Response(buffer, { status: 200, headers: { "content-type": "application/octet-stream" } });
        } finally {
          this.binaryInFlight -= 1;
        }
      }

      if (path.startsWith("/api/uv/binary/locate")) {
        const params = new URLSearchParams(path.split("?")[1] ?? "");
        return this.locate(size, params);
      }
    }

    if (path === "/api/uv/types") {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const engine = this.engineFor(this.activeProjectId);
      return this.json({ epoch: engine.epoch, types: this.typeList } satisfies TypesPayload);
    }

    if (path.startsWith("/api/uv/rizin/function")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const target = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("target") ?? "");
      const address = /0x[0-9a-f]+/i.exec(target)?.[0]?.toLowerCase() ?? target;
      const isFunction = target.startsWith("/function/") || /^0x10[0-9a-f]{2}$/.test(address);
      const name = this.currentNames().get(target) ?? (isFunction ? "main" : null);
      const global = this.rzGlobals.get(address);
      const flag = this.rzFlags.get(address);
      return this.json({
        address,
        isFunction,
        name,
        cc: this.rzCc.get(address) ?? (isFunction ? "amd64" : null),
        ccList: this.rzCcList,
        noreturn: this.rzNoreturn.has(address),
        signature: isFunction ? `${name}(void);` : null,
        globalKind: global ? "global" : flag ? "flag" : "none",
        globalName: global?.name ?? (flag ? flag.replace(/^(obj|data|str)\./, "") : null),
        globalType: global?.type ?? null,
        flagName: flag ?? null,
        varType: null,
      });
    }

    if (path === "/api/uv/rizin/options") {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const specs = [
        { key: "ghidra.cmt.cpp", type: "boolean" as const, default: true, label: "C++ comments" },
        { key: "ghidra.rawptr", type: "boolean" as const, default: true, label: "Raw pointers" },
        { key: "ghidra.verbose", type: "boolean" as const, default: true, label: "rz-ghidra warnings" },
        { key: "ghidra.ropropagate", type: "boolean" as const, default: true, label: "Read-only propagation" },
        { key: "ghidra.indent", type: "integer" as const, min: 1, max: 16, default: 4, label: "Indentation" },
        { key: "ghidra.linelen", type: "integer" as const, min: 20, max: 400, default: 100, label: "Line length" },
        { key: "ghidra.cmt.indent", type: "integer" as const, min: 0, max: 16, default: 0, label: "Comment indentation" },
        { key: "ghidra.maximplref", type: "integer" as const, min: 0, max: 1000, default: 10, label: "Max implicit refs" },
        { key: "ghidra.nl.brace.fcn", type: "boolean" as const, default: false, label: "Newline before function brace" },
        { key: "ghidra.nl.brace.ifelse", type: "boolean" as const, default: false, label: "Newline before if/else brace" },
        { key: "ghidra.nl.brace.loop", type: "boolean" as const, default: false, label: "Newline before loop brace" },
        { key: "ghidra.nl.brace.switch", type: "boolean" as const, default: false, label: "Newline before switch brace" },
        { key: "ghidra.nl.else", type: "boolean" as const, default: false, label: "Newline before else" },
      ];
      if (method === "PUT") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { key?: string; value?: unknown };
        const spec = specs.find((entry) => entry.key === body.key);
        if (!spec) return this.error("invalid-option", `Unknown decompiler option "${String(body.key)}".`, 400);
        this.rzOptions.set(spec.key, body.value as boolean | number);
      }
      return this.json({
        options: specs.map((spec) => ({ ...spec, value: this.rzOptions.get(spec.key) ?? spec.default })),
      });
    }

    if (path.startsWith("/api/uv/rizin/type")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const name = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("name") ?? "");
      const type = this.rzTypes.get(name);
      return this.json({
        name,
        kind: type?.kind ?? "",
        exists: Boolean(type),
        declaration: type?.declaration ?? null,
        usages: type?.usages ?? [],
      });
    }

    if (path.startsWith("/api/uv/edits/current")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const target = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("target") ?? "");
      return this.json(this.currentValue(target) satisfies CurrentValue);
    }

    if (path === "/api/uv/edits" && method === "GET") {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      return this.json(this.editState()) as Response;
    }

    if (path === "/api/uv/edits" && method === "POST") {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      const body = JSON.parse(String(init?.body ?? "{}")) as { action?: EditAction; target?: string; value?: string };
      if (this.deferEdits) {
        await new Promise<void>((resolve) => this.pendingEdits.push(resolve));
      }
      if (body.action === ("convert" as EditAction) || body.action === ("equate" as EditAction)) {
        return this.applyConstantEdit(body as unknown as { action: "convert" | "equate"; target?: string; value?: string; constant?: string });
      }
      return this.applyEdit(body);
    }

    if (path === "/api/uv/decompiler/options") return this.decompilerOptions(method, init);

    if (path === "/api/uv/edits/undo" && method === "POST") return this.step("undo");
    if (path === "/api/uv/edits/redo" && method === "POST") return this.step("redo");

    if (path.startsWith("/api/uv/engine/")) {
      if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
      if (this.engineFails) {
        if (path === "/api/uv/engine/api/artifact") this.artifactCalls += 1;
        return new Response("Traceback (most recent call last):\n  ...\nRuntimeError: boom\n", {
          status: 500,
          headers: { "content-type": "text/plain" },
        });
      }
      const engine = this.engineFor(this.activeProjectId);
      if (path === "/api/uv/engine/api/epoch") return this.json({ epoch: engine.epoch });
      if (path === "/api/uv/engine/api/model") return this.json({ epoch: engine.epoch, model: modelYaml(engine) });
      if (path === "/api/uv/engine/api/artifact") {
        this.artifactCalls += 1;
        this.artifactInFlight += 1;
        this.maxArtifactConcurrency = Math.max(this.maxArtifactConcurrency, this.artifactInFlight);
        try {
          if (engine.artifactDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, engine.artifactDelayMs));
          if (this.artifactFailuresLeft > 0) {
            this.artifactFailuresLeft -= 1;
            return this.error("engine-error", "Engine internal error", this.artifactFailureStatus);
          }
          const body = JSON.parse(String(init?.body ?? "{}")) as { objects?: string[]; artifact?: string };
          const objectPath = body.objects?.[0] ?? "/function/0x1000:Code_x86_64";
          const delay = this.artifactDelays[objectPath] ?? 0;
          if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
          const name = engine.renames.get(objectPath) ?? defaultNameFor(engine, objectPath);
          // `artifactProject` est capturé avant l'attente : une réponse tardive
          // reste celle du projet demandé, même si un autre a été ouvert depuis.
          // PTML minimal mais conforme : cible éditable pour le C, adresse pour l'asm.
          // PTML minimal mais conforme : cible éditable pour le C (fonction et
          // variable locale), adresse pour l'asm.
          const suffix = objectPath.split("/").pop() ?? "";
          const cHtml =
            `<div data-scope="c.function">` +
            `<span data-token="c.function" data-action-context-location="${objectPath}" data-allowed-actions="rename,editType,comment">${name}</span>` +
            `(void) {\n` +
            `<div data-scope="c.variable"><span data-token="c.variable" data-action-context-location="/local-variable/${suffix}/3" data-allowed-actions="rename,editType">var_3</span></div>\n` +
            `<div data-scope="c.variable"><span data-token="c.variable" data-action-context-location="/local-variable/${suffix}/4" data-allowed-actions="rename,editType">var_4</span></div>\n` +
            `}`;
          const asmHtml = this.asmMarkup(objectPath);
          const html = body.artifact === "emit-c" ? cHtml : asmHtml;
          return this.json({ [objectPath]: html });
        } finally {
          this.artifactInFlight -= 1;
        }
      }
    }

    return this.error("not-found", `No route for ${method} ${path}`, 404);
  }

  /** Octet du binaire simulé : motif déterministe, surchargeable. */
  private binaryByte(offset: number): number {
    if (this.binaryOptions.content) return this.binaryOptions.content(offset) & 0xff;
    return (offset * 7 + 11) & 0xff;
  }

  private binaryInfo(size: number): BinaryInfo {
    const engine = this.activeEngine() ?? this.engineFor("__none__");
    const sections: Section[] =
      this.binaryOptions.sections ??
      [
        { name: ".text", fileOffset: 0, fileSize: Math.min(0x800, size), address: "0x401000", flags: "r-x" },
        {
          name: ".rodata",
          fileOffset: 0x800,
          fileSize: Math.max(0, Math.min(0x400, size - 0x800)),
          address: "0x402000",
          flags: "r--",
        },
        { name: ".bss", fileOffset: size, fileSize: 0, address: "0x403000", flags: "rw-" },
      ];
    const segments: Segment[] =
      this.binaryOptions.segments ??
      [
        { address: "0x401000", memorySize: 0x800, fileOffset: 0, fileSize: Math.min(0x800, size), flags: "r-x" },
        {
          address: "0x402000",
          memorySize: 0x400,
          fileOffset: 0x800,
          fileSize: Math.max(0, Math.min(0x400, size - 0x800)),
          flags: "r--",
        },
      ];
    return {
      name: `${engine.prefix}binary`,
      size,
      sha256: "b".repeat(64),
      format: this.binaryOptions.format ?? "ELF64",
      sections,
      segments,
    };
  }

  /** `locate` par adresse ou par offset, avec les erreurs du contrat. */
  private locate(size: number, params: URLSearchParams): Response {
    const info = this.binaryInfo(size);
    const rawAddress = params.get("address");
    const rawOffset = params.get("offset");

    const sectionOf = (offset: number | null): string | null => {
      if (offset === null) return null;
      const found = info.sections.find(
        (section) => section.fileSize > 0 && offset >= section.fileOffset && offset < section.fileOffset + section.fileSize,
      );
      return found?.name ?? null;
    };

    const stringOf = (offset: number | null): Location["string"] => {
      if (offset === null) return null;
      const found = (this.indexOptions.strings ?? []).find(
        (entry) => offset >= entry.fileOffset && offset < entry.fileOffset + entry.length,
      );
      return found ? { address: found.address, value: found.value } : null;
    };

    const functionOf = (offset: number | null): Location["function"] => {
      if (offset === null) return null;
      const engine = this.activeEngine() ?? this.engineFor("__none__");
      const ranges =
        this.binaryOptions.functions ??
        [
          { start: 0x100, end: 0x180, id: "/function/0x401100:Code_x86_64", name: `${engine.prefix}entry` },
          { start: 0x200, end: 0x280, id: "/function/0x401200:Code_x86_64", name: `${engine.prefix}helper` },
        ];
      const found = ranges.find((range) => offset >= range.start && offset < range.end);
      return found ? { id: found.id, name: found.name } : null;
    };

    if (rawAddress !== null) {
      const parsed = /^0x[0-9a-f]+$/i.test(rawAddress) ? Number.parseInt(rawAddress.slice(2), 16) : Number.NaN;
      const unmapped = this.binaryOptions.unmapped ?? ["0x403000"];
      if (!Number.isFinite(parsed) || unmapped.some((address) => Number.parseInt(address, 16) === parsed)) {
        return this.error("unmapped-address", `Address ${rawAddress} is not backed by any byte of the file`, 404);
      }
      const segment = info.segments.find(
        (entry) =>
          parsed >= Number.parseInt(entry.address, 16) &&
          parsed < Number.parseInt(entry.address, 16) + entry.fileSize,
      );
      if (!segment) {
        return this.error("unmapped-address", `Address ${rawAddress} is not backed by any byte of the file`, 404);
      }
      const offset = segment.fileOffset + (parsed - Number.parseInt(segment.address, 16));
      return this.json({
        offset,
        address: rawAddress.toLowerCase(),
        section: sectionOf(offset),
        function: functionOf(offset),
        string: stringOf(offset),
      } satisfies Location);
    }

    const offset = Number(rawOffset ?? 0);
    if (!Number.isFinite(offset) || offset < 0 || offset > size) {
      return this.error("invalid-range", "Requested offset is outside the file", 400);
    }
    const loaded = info.segments.find(
      (segment) => offset >= segment.fileOffset && offset < segment.fileOffset + segment.fileSize,
    );
    const address = loaded
      ? `0x${(Number.parseInt(loaded.address, 16) + (offset - loaded.fileOffset)).toString(16)}`
      : null;
    return this.json({
      offset,
      address,
      section: sectionOf(offset),
      function: functionOf(offset),
      string: stringOf(offset),
    } satisfies Location);
  }

  /**
   * PTML de désassemblage simulé : une instruction par adresse de
   * `disasmInstructions()`, une sur sept réduite à du blanc (ligne sans
   * instruction), et un appel vers `demo_helper` à l'adresse 0x1014.
   */
  private asmMarkup(objectPath = "/function/0x1000:Code_x86_64"): string {
    const body = this.disasmInstructions()
      .map((instruction, index) => {
        const location = `/instruction/${objectPath.split("/").pop()}/${objectPath.split("/").pop()}/${instruction.address}:Code_x86_64`;
        if (instruction.empty) {
          return `<div data-scope="asm.instruction" data-action-context-location="${location}"><span data-token="indentation">  </span></div>`;
        }
        const immediate = `<span data-token="asm.immediate-value">0x41</span>`;
        const operands =
          index === 3
            ? // instruction volontairement longue : elle dépasse la colonne des commentaires
              `<span data-token="asm.register">rax</span>, <span data-token="asm.memory-operand">[rbp-0x1234567890]</span>, ${immediate}, ${immediate}, ${immediate}`
            : `<span data-token="asm.register">rax</span>, ${immediate}`;
        const extra = this.disasmExtra.find((entry) => entry.address === instruction.address);
        // saut supplémentaire : la référence est portée par **l'opérande**,
        // afin de produire une vraie référence (c'est ce que corrige instructionReference)
        const jump = extra && (extra.kind === "cjump" || extra.kind === "jump") && extra.target ? extra : null;
        const reference =
          index === 5
            ? ` data-location-references="/function/0x1010:Code_x86_64"`
            : "";
        const target = jump
          ? `${jump.target}`
          : null;
        return (
          `<div data-scope="asm.instruction" data-action-context-location="${location}"${reference}>` +
          `<span data-token="indentation">  </span>` +
          `<span data-token="asm.instruction-address">${instruction.address.slice(2)}</span>` +
          `<span data-token="asm.instruction-address">:</span>` +
          `<span data-token="indentation">  </span>` +
          `<span data-token="asm.helper">fn_${objectPath.split("/").pop()?.split(":")[0] ?? "?"}</span> ` +
          `<span data-token="asm.mnemonic">${jump ? (jump.mnemonic ?? "jne") : index % 5 === 0 ? "call" : "mov"}</span> ` +
          (jump && target
            ? `<span data-location-references="/instruction/${objectPath.split("/").pop()}/${target}:Code_x86_64/${target}:Code_x86_64"><span data-token="asm.immediate-value">${target}</span></span>`
            : operands) +
          `</div>`
        );
      })
      .join("");
    return `<div data-scope="asm.function">${body}</div>`;
  }

  /** Désassemblage Rizin simulé : trois instructions dont un appel. */
  private rzDisasm(functionId: string) {
    const name = (this.currentNames().get(functionId) ?? "main").replace("demo_", "");
    const engine = this.activeEngine() ?? this.engineFor("__none__");
    if (this.rzInstructions) {
      return {
        function: functionId,
        name,
        instructions: this.rzInstructions.map((instruction) => ({
          bytes: "90",
          operands: "",
          kind: "other" as const,
          ...instruction,
        })),
      };
    }
    const withComments = (instruction: { address: string; comment?: string }) => {
      const comment = engine.comments.get(instruction.address.toLowerCase());
      return comment ? { ...instruction, comment } : instruction;
    };
    return {
      function: functionId,
      name,
      instructions: [
        { address: "0x1000", bytes: "f30f1efa", mnemonic: "endbr64", operands: "", kind: "other" as const },
        {
          address: "0x1004",
          bytes: "4157",
          mnemonic: "push",
          operands: "r15",
          kind: "other" as const,
          tokens: [
            { text: "push", token: "asm.mnemonic" },
            { text: " ", token: "asm.whitespace" },
            { text: "r15", token: "asm.register" },
          ],
        },
        {
          address: "0x1008",
          bytes: "e8d0f9ffff",
          mnemonic: "call",
          operands: "helper",
          kind: "call" as const,
          target: "0x1010",
          targetFunction: "/function/0x1010:Code_x86_64",
        },
        {
          address: "0x100c",
          bytes: "c3",
          mnemonic: "ret",
          operands: "",
          kind: "ret" as const,
        },
        {
          address: "0x1010",
          bytes: "ebee",
          mnemonic: "jmp",
          operands: "bb_0x1000",
          kind: "jump" as const,
          label: "bb_0x1000",
          tokens: [
            { text: "jmp", token: "asm.mnemonic" },
            { text: " ", token: "" },
            { text: "bb_0x1000", token: "asm.label" },
          ],
        },
        // instructions de test (sauts internes, chaînes référencées…)
        ...this.disasmExtra.map((extra) => ({
          address: extra.address,
          bytes: "9090",
          mnemonic: extra.mnemonic ?? "nop",
          operands: extra.target ?? "",
          kind: (extra.kind ?? "other") as "call" | "jump" | "cjump" | "ret" | "other",
          ...(extra.target ? { target: extra.target } : {}),
          ...(extra.targetFunction ? { targetFunction: extra.targetFunction } : {}),
          ...(extra.ref ? { ref: extra.ref } : {}),
        })),
      ].map(withComments),
    };
  }

  /** Listing linéaire : `before` lignes avant, `after` à partir de l'adresse. */
  private linear(address: string, before: number, after: number) {
    const engine = this.projects.find((project) => project.id === this.activeProjectId)?.engine ?? "ghidra";
    const start = Number.parseInt(address, 16);
    const base = Number.isFinite(start) ? start : 0x10017c0;
    const lines: LinearLine[] =
      this.linearLines ??
      Array.from({ length: before + after }, (_, index) => {
        const offset = index - before;
        const at = `0x${(base + offset * 4).toString(16)}`;
        // les 3 premières lignes appartiennent à une fonction, le reste est nu
        const inFunction = offset >= 0 && offset < 3;
        return {
          address: at,
          section: ".text",
          bytes: offset < 0 ? "90" : "554889e5",
          disasm: offset < 0 ? "nop" : offset === 0 ? "push rbp" : `mov eax, ${offset}`,
          function: inFunction ? "/function/0x10017c0:Code_x86_64" : null,
          kind: offset < 0 ? ("undefined" as const) : ("code" as const),
        };
      });
    return { epoch: 1, engine, address: `0x${base.toString(16)}`, lines };
  }

  /**
   * `GET /command/complete` : suggestions de la ligne en cours. Le faux service
   * reprend les commandes rizin du bloc B4 (`af`, `afn`, `af-`…) pour que les
   * tests aient un popup réaliste à piloter.
   */
  private completion(line: string, mode: string) {
    const text = line.replace(/\s+$/, "");
    const segment = mode === "rizin" ? text.split(";").pop() ?? "" : text;
    const tokens = segment.trim().split(/\s+/).filter(Boolean);
    const head = tokens[0] ?? "";
    const items = (entries: { insert: string; usage: string; description: string }[]) =>
      entries.map((entry) => ({ ...entry, allowed: true }));

    if (head === "script" && (tokens.length === 2 || (tokens.length === 1 && /\s$/.test(line)))) {
      const typed = tokens[1] ?? "";
      return {
        items: this.scripts.names(typed).map((name) => ({
          insert: `script ${name} `,
          usage: `script ${name} [args]`,
          description: "Run a Ghidra or user script in the active session",
          allowed: true,
        })),
        current: { usage: "script <name> [args]", description: "Run a Ghidra or user script in the active session", example: "script RenameMain" },
      };
    }
    if (tokens.length <= 1) {
      const catalogue = items([
        { insert: "af ", usage: "af @ <addr>", description: "Analyze function at address" },
        { insert: "afn ", usage: "afn <new name> @ <addr>", description: "Rename function at current seek" },
        { insert: "af- ", usage: "af- @ <addr>", description: "Delete function at address" },
        { insert: "pdg ", usage: "pdg @ <addr>", description: "Decompile function to C" },
        { insert: "p ", usage: "p <addr> [name]", description: "Create a function" },
      ]);
      const matching = catalogue.filter((entry) => entry.insert.startsWith(head));
      return {
        items: matching.length > 0 ? matching : catalogue,
        current: { usage: "af @ <addr>", description: "Analyze function at address", example: "af @ 0x10019a0" },
      };
    }
    return {
      items: [],
      current: { usage: "afn <new name> @ <addr>", description: "Rename function at current seek", example: "afn op_add @ 0x10019a0" },
    };
  }

  /** Conventions simulées (T3) : état courant et liste de `afclj`. */
  rzCc = new Map<string, string>();
  rzNoreturn = new Set<string>();
  readonly rzCcList = ["amd64", "amd64syscall", "ms", "reg"];
  /** Globales/flags simulés (T4), par adresse `0x…`. */
  rzGlobals = new Map<string, { name: string; type: string }>();
  rzFlags = new Map<string, string>();
  rzTypes = new Map<string, { kind: string; declaration: string; usages: string[] }>();
  rzOptions = new Map<string, boolean | number>();

  /** Instructions ajoutées au désassemblage simulé (adresses réelles du binaire). */
  disasmExtra: {    address: string;
    mnemonic?: string;
    kind?: "call" | "jump" | "cjump" | "ret" | "other";
    target?: string;
    targetFunction?: string;
    ref?: { kind: "string" | "data" | "function"; address: string; text: string };
  }[] = [];

  /** Patchs en mémoire (source de vérité simulée). */
  patchList: Patch[] = [];
  /** Force la valeur `engineSync` renvoyée par `/patches` (tests historiques). */
  patchSync: "live" | "stale" | null = null;
  /** Panne simulée de `/patches` (dryRun). */
  patchDryRunError: { status: number; code: string; message: string } | null = null;

  private engineSyncFor(_engine: string): "live" | "stale" {
    return this.patchSync ?? "live";
  }

  /** Une écriture invalide l'index, comme le service. */
  private bumpPatchEpoch(): void {
    const engine = this.activeEngine();
    if (engine) engine.epoch += 1;
  }

  private applyPatch(
    body: { kind?: string; address?: string; bytes?: string; asm?: string; count?: number; dryRun?: boolean },
    engine: string,
  ): Response {
    if (this.patchDryRunError) {
      const failure = this.patchDryRunError;
      this.patchDryRunError = null;
      return this.error(failure.code, failure.message, failure.status);
    }
    const address = body.address ?? "0x1001846";
    const kind = body.kind ?? "bytes";
    const originalHex = kind === "invert" ? "0f85" : kind === "bytes" ? (body.bytes ?? "").replace(/\s+/g, "") : "0f8523010000";
    const patchedHex =
      kind === "invert" ? "0f84" : kind === "nop" ? "90" : kind === "asm" ? "31c0c3" : originalHex;
    const base = Number.parseInt(address, 16);
    if (body.dryRun) {
      return this.json({
        preview: {
          address,
          original: originalHex,
          patched: patchedHex,
          size: patchedHex.length / 2,
          // complément NOP fréquent : `pa` encode au plus court
          overwritten: kind === "asm" ? ["jne 0x1001830", "mov eax, 1"] : ["jne 0x1001830"],
        },
      });
    }
    const patch: Patch = {
      id: `p_${(this.patchList.length + 1).toString(16).padStart(12, "0")}`,
      address,
      offset: base & 0xffffff,
      original: originalHex,
      patched: patchedHex,
      kind: kind as Patch["kind"],
      source: kind === "asm" ? (body.asm ?? "") : kind,
      at: this.nowIso(),
    };
    this.patchList = [...this.patchList.filter((entry) => entry.address !== address), patch];
    this.bumpPatchEpoch();
    return this.json({
      patch,
      patches: this.patchList,
      engineSync: this.engineSyncFor(engine),
      effects: { reload: true, functionsChanged: false },
    });
  }

  /** Panne simulée de `/command/complete` (le popup doit rester muet). */
  completeFails = false;

  /** Id de fonction qui contient (ou commence à) cette adresse, si connue. */
  private knownFunction(address: string): string | null {
    const wanted = Number.parseInt(address, 16);
    if (!Number.isFinite(wanted)) return null;
    const created = this.activeEngine()?.created ?? [];
    for (const id of created) {
      if (Number.parseInt(id.match(/0x[0-9a-f]+/i)?.[0] ?? "", 16) === wanted) return id;
    }
    for (const [id] of this.currentNames()) {
      if (Number.parseInt(id.match(/0x[0-9a-f]+/i)?.[0] ?? "", 16) === wanted) return id;
    }
    return null;
  }

  /** Réponse de `POST /command` : effet par commande, comme le service. */
  private commandResult(line: string) {
    const [verb, ...rest] = line.trim().split(/\s+/);
    const address = rest[0] ?? "0x10017c0";
    switch (verb) {
      case "script": {
        const started = this.scripts.start(rest[0] ?? "", rest.slice(1));
        if (started instanceof Response) return started;
        const name = (rest[0] ?? "").endsWith(".java") ? rest[0] : `${rest[0]}.java`;
        return this.json({
          ok: true,
          command: "script",
          output: `Started ${name}`,
          runId: started.runId,
          effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
        });
      }
      case "p": {
        // fonction réellement créée : elle entre dans l'index et undoing la
        // supprime (cas de l'écran noir quand elle était affichée)
        const engine = this.activeEngine() ?? this.engineFor("__none__");
        const id = `/function/${address}:Code_x86_64`;
        if (!engine.created.includes(id)) engine.created.push(id);
        engine.deleted.delete(id);
        return this.json({
          ok: true,
          command: "create-function",
          output: `create-function at ${address}`,
          effects: {
            reload: true,
            functionsChanged: true,
            navigate: id,
            edit: this.editState(),
          },
        });
      }
      case "delfunc":
      case "u": {
        // la fonction visée sort de l'index (cas delfunc sur la fonction affichée)
        const engine = this.activeEngine() ?? this.engineFor("__none__");
        const id = `/function/${address}:Code_x86_64`;
        engine.deleted.add(id);
        const at = engine.created.indexOf(id);
        if (at >= 0) engine.created.splice(at, 1);
        engine.epoch += 1;
        return this.json({
          ok: true,
          command: verb === "u" ? "undefine" : "delete-function",
          output: "",
          effects: { reload: true, functionsChanged: true, navigate: null, edit: this.editState() },
        });
      }
      case "c":
        return this.json({
          ok: true,
          command: "disassemble",
          output: "",
          effects: { reload: true, functionsChanged: false, navigate: null },
        });
      case "d":
        return this.json({
          ok: true,
          command: "define-data",
          output: "",
          effects: { reload: true, functionsChanged: false, navigate: null },
        });
      case "a":
        return this.json({
          ok: true,
          command: "define-string",
          output: "",
          effects: { reload: true, functionsChanged: false, navigate: null },
        });
      case "undo":
      case "redo": {
        const engine = this.activeEngine() ?? this.engineFor("__none__");
        if (verb === "undo" && engine.created.length > 0) {
          const removed = engine.created.pop() as string;
          engine.deleted.add(removed);
          this.deletedInHistory.push(removed);
          engine.epoch += 1;
        } else if (verb === "redo" && this.deletedInHistory.length > 0) {
          const restored = this.deletedInHistory.pop() as string;
          engine.deleted.delete(restored);
          engine.created.push(restored);
          engine.epoch += 1;
        }
        return this.json({
          ok: true,
          command: verb,
          output: "",
          effects: {
            reload: true,
            functionsChanged: true,
            navigate: null,
            // même forme réelle que `POST /edits/undo` en ghidra
            edit: this.structuralUndo
              ? ({ action: "restore", value: "code", code: null, canUndo: true, canRedo: true } as unknown as EditState)
              : this.editState(),
          },
        });
      }
      case "g":
        // `goto` : `navigate` = fonction (ou listing), `navigateAddress` = l'adresse
        // d'instruction, comme le champ supplémentaire du contrat
        return this.json({
          ok: true,
          command: "goto",
          output: "",
          effects: {
            reload: false,
            functionsChanged: false,
            // une adresse résolue par `resolveTo` appartient à sa fonction
            navigate:
              this.resolveTo?.[address.toLowerCase()]?.function ??
              this.resolveTo?.[address]?.function ??
              this.knownFunction(address) ??
              `/address/${address}`,
            navigateAddress: address.toLowerCase(),
          },
        });
      default:
        return this.error("invalid-command", `Unknown command "${verb}".`, 400);
    }
  }

  /** Décompilation Ghidra simulée : paramètre et locale portent leur cible. */
  private ghidraDecompile(functionId: string) {
    const address = /0x[0-9a-f]+/i.exec(functionId)?.[0] ?? "0x1000";
    const code = [
      `void main(int argc, char **argv)`,
      `{`,
      `    int32_t var_4 = 0x28;`,
      `    helper();`,
      `    stdout = 0x28;`,
      `}`,
    ].join("\n");
    return {
      function: functionId,
      code,
      lines: [
        { addresses: [address] },
        { addresses: [] },
        { addresses: [] },
        { addresses: ["0x1008"] },
        { addresses: [] },
        { addresses: ["0x100c"] },
        { addresses: [] },
      ],
      spans: [
        // type de retour (`void`) : cible `/function/0x…/return`
        // forme réelle du service : id de fonction **avec** suffixe d'architecture
        { line: 0, start: 0, end: 4, token: "c.type" as const, target: `${functionId}/return` },
        { line: 0, start: 5, end: 9, token: "c.function" as const, target: functionId },
        { line: 0, start: 14, end: 18, token: "c.function_parameter" as const, target: `/function/${address}/param/0` },
        { line: 0, start: 26, end: 30, token: "c.function_parameter" as const, target: `/function/${address}/param/1` },
        { line: 2, start: 4, end: 11, token: "c.type" as const },
        { line: 2, start: 12, end: 17, token: "c.variable" as const, target: `/function/${address}/local/var_4` },
        { line: 2, start: 20, end: 24, token: "c.constant" as const },
        // globale ghidra : la cible porte l'adresse de la donnée
        { line: 4, start: 4, end: 10, token: "c.variable" as const, target: "/global/0x427288" },
      ],
    };
  }

  /** Désassemblage Ghidra simulé : un opérande immédiat `0x28` à formater. */
  private ghidraDisasm(functionId: string) {
    const extra = this.disasmExtra.map((entry) => ({
      address: entry.address,
      bytes: "9090",
      mnemonic: entry.mnemonic ?? "nop",
      operands: entry.target ?? "",
      kind: (entry.kind ?? "other") as "call" | "jump" | "cjump" | "ret" | "other",
      ...(entry.target ? { target: entry.target } : {}),
      ...(entry.targetFunction ? { targetFunction: entry.targetFunction } : {}),
      ...(entry.ref ? { ref: entry.ref } : {}),
    }));
    return {
      function: functionId,
      name: "main",
      instructions: [
        ...extra,
        { address: "0x1000", bytes: "f30f1efa", mnemonic: "endbr64", operands: "", kind: "other" as const },
        {
          address: "0x1004",
          bytes: "bf28000000",
          mnemonic: "mov",
          operands: "edi, 0x28",
          kind: "other" as const,
          tokens: [
            { text: "mov", token: "asm.mnemonic" },
            { text: " ", token: "" },
            { text: "edi", token: "asm.register" },
            { text: ", ", token: "" },
            { text: "0x28", token: "asm.immediate-value" },
          ],
        },
        { address: "0x1008", bytes: "c3", mnemonic: "ret", operands: "", kind: "ret" as const },
      ],
    };
  }

  /** Décompilation Rizin simulée : une entrée `lines` par ligne de code. */
  private rzDecompile(functionId: string) {
    const name = (this.currentNames().get(functionId) ?? "main").replace("demo_", "");
    const code = `void ${name}(void)\n{\n    helper();\n}`;
    return {
      function: functionId,
      code,
      lines: [{ addresses: ["0x1000", "0x1004"] }, { addresses: [] }, { addresses: ["0x1008"] }, { addresses: [] }],
      warnings: ["[rz-ghidra] Function helper has no calling convention"],
      spans: [
        { line: 0, start: 0, end: 4, token: "c.type" as const, target: "/type/Pair" },
        { line: 0, start: 5, end: 5 + name.length, token: "c.function" as const, target: functionId },
        { line: 2, start: 4, end: 10, token: "c.keyword" as const, target: "/function/0x1010:Code_x86_64" },
        { line: 0, start: 12, end: 16, token: "c.variable" as const, target: "/rz-var/0x1000/iVar9" },
        { line: 2, start: 11, end: 12, token: "c.constant" as const },
      ],
    };
  }

  /** Préfixe des noms du projet simulé (démo : `demo_`). */
  private prefixOf(_options: FakeServiceOptions): string {
    return "demo_";
  }

  /**
   * Nœud d'arbre d'appels : les appelés sont les `callees` configurés, les
   * appelants un nœud unique. Un nœud déjà présent dans `seen` est un cycle.
   */
  private callNode(target: string, direction: "callers" | "callees", depth: number, seen: string[]): CallNode {
    const node: CallNode = {
      target,
      name: target.split("/").pop()?.split(":")[0] ?? target,
      kind: target.startsWith("/dynamic-function/") ? "import" : "function",
    };
    if (seen.includes(target)) return { ...node, cycle: true };
    if (depth <= 1) {
      if (direction === "callees" && this.calleeList.length > 0) node.truncated = true;
      return node;
    }
    if (direction === "callees") {
      node.children = this.calleeList.map((callee) =>
        this.callNode(callee.target, direction, depth - 1, [...seen, target]),
      );
      // cycle simulé : le dernier appelé rappelle la racine
      if (node.children.length > 0) {
        const last = node.children[node.children.length - 1];
        last.children = [{ ...this.callNode(target, direction, 1, []), cycle: true }];
      }
    } else {
      node.children = [this.callNode("/function/0x1020:Code_x86_64", direction, depth - 1, [...seen, target])];
    }
    return node;
  }

  /** Instructions simulées du désassemblage (une sur sept sans instruction). */
  private disasmInstructions(): { address: string; bytes: string; empty: boolean }[] {
    const out: { address: string; bytes: string; empty: boolean }[] = [];
    for (let index = 0; index < this.disasmLineCount; index += 1) {
      out.push({
        address: `0x${(0x5000 + index * 4).toString(16)}`,
        bytes: index % 5 === 0 ? "e8000000" : "4889e5",
        empty: index % 7 === 6,
      });
    }
    return out;
  }

  /** `resolve` : nom de fonction, adresse dans une fonction, ou rien. */
  private resolveQuery(q: string): ResolveResult {
    const override = this.resolveTo?.[q];
    if (override) return { q, kind: override.kind ?? "instruction", ...override };
    const names = this.currentNames();
    for (const [id, name] of names.entries()) {
      if (name === q) {
        return { q, kind: "function", function: id, address: id.replace("/function/", "").split(":")[0] };
      }
    }
    if (/^(0x)?[0-9a-f]+$/i.test(q)) {
      const value = q.startsWith("0x") ? Number.parseInt(q.slice(2), 16) : Number.parseInt(q, 16);
      if (Number.isFinite(value)) {
        // dans la fonction courante : une instruction du désassemblage simulé
        const found = this.disasmInstructions().find(
          (instruction) => Number.parseInt(instruction.address, 16) === value,
        );
        if (found) {
          return { q, kind: "instruction", function: "/function/0x1000:Code_x86_64", address: found.address };
        }
        // 0x1010 : la fonction suivante du projet simulé (demo_helper)
        if (value === 0x1010) {
          return { q, kind: "function", function: "/function/0x1010:Code_x86_64", address: "0x1010" };
        }
      }
    }
    return { q, kind: "none" };
  }

  /** Adresse d'un commentaire de ligne, depuis sa location `/instruction/…`. */
  private commentAddress(target: string): string | null {
    const matches = [...target.matchAll(/0x[0-9a-f]+/gi)];
    const last = matches[matches.length - 1];
    return last ? last[0].toLowerCase() : null;
  }

  /** Nom et type courants d'une cible (types appliqués compris). */
  private currentValue(target: string): CurrentValue {
    const engine = this.activeEngine() ?? this.engineFor("__none__");
    const configured = this.currentValues[target];
    const name = configured?.name ?? this.defaultName(target);
    const type = engine.types.get(target) ?? configured?.type ?? this.defaultType(target);
    const comment = configured?.comment ?? engine.comments.get(target.toLowerCase());
    const signature = this.signatureFor(target);
    return {
      target,
      ...(name === undefined ? {} : { name }),
      ...(type === undefined ? {} : { type }),
      ...(comment === undefined ? {} : { comment }),
      ...(signature === undefined ? {} : { signature }),
    };
  }

  /** Nom par défaut d'une cible de variable (var_0, var_1…). */
  /**
   * Signature canonique d'une fonction : seulement si le test en a déclaré une
   * (`signatures`). Sinon le service n'en donne pas, et l'UI reprend la ligne
   * de signature affichée dans le C — c'est le cas par défaut.
   */
  private signatureFor(target: string): string | undefined {
    if (!/^\/function\/[^/]+$/.test(target)) return undefined;
    return this.signatures.get(target);
  }

  private defaultName(target: string): string | undefined {
    // cibles ghidra : `/function/0x…/local/<nom>` et `…/param/<n>`
    const ghidra = /^\/function\/[^/]+\/(?:local|param)\/([^/]+)$/.exec(target);
    if (ghidra) return ghidra[1];
    if (!/^\/(local|stack-frame)-variable\//.test(target)) return undefined;
    const last = target.split("/").filter(Boolean).pop() ?? "";
    return /^\d+$/.test(last) ? `var_${last}` : last;
  }

  /** Type par défaut d'une cible, quand le service en connaît un. */
  private defaultType(target: string): string | undefined {
    // type de retour d'une fonction ghidra
    if (/^\/function\/[^/]+\/return$/.test(target)) return "void";
    // ghidra nomme ses variables locales et paramètres ainsi
    if (/^\/function\/[^/]+\/(?:local|param)\//.test(target)) return "undefined8";
    if (/^\/(local|stack-frame)-variable\//.test(target)) return "generic64_t";
    if (target.startsWith("/segment/")) return "uint8_t";
    if (target.startsWith("/struct-field/")) return "generic64_t";
    return undefined;
  }

  /** Expression de type du contrat : `<nom> [const] [*…] [ [N] ]`. */
  private validateType(value: string): { error: "invalid-type" | "unknown-type"; message: string } | null {
    const text = value.trim();
    if (text.length === 0) return { error: "invalid-type", message: "Type expression is empty" };
    if (!/^(?:const\s+)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\*)*(?:\s*\[\s*\d+\s*\])?$/.test(text)) {
      return { error: "invalid-type", message: `Cannot parse type expression “${text}”` };
    }
    const base = /^(?:const\s+)?([A-Za-z_][A-Za-z0-9_]*)/.exec(text)?.[1] ?? "";
    const known = this.typeList.some((entry) => entry.name === base);
    if (!known) return { error: "unknown-type", message: `Unknown type “${base}”` };
    if (base === "void" && !/\*/.test(text)) {
      return { error: "invalid-type", message: "void is only allowed as a return type" };
    }
    return null;
  }

  /** État d'édition exposé par `GET /api/uv/edits`. */
  editState(): EditState {
    const engine = this.activeEngine() ?? this.engineFor("__none__");
    return {
      epoch: engine.epoch,
      undo: [...engine.undo],
      redo: [...engine.redo],
      canUndo: engine.undo.length > 0,
      canRedo: engine.redo.length > 0,
    };
  }

  /** Noms actuellement portés par les fonctions (renommages compris). */
  private currentNames(): Map<string, string> {
    const engine = this.activeEngine() ?? this.engineFor("__none__");
    const names = new Map<string, string>();
    for (let index = 0; index < engine.functionCount; index += 1) {
      const address = addressOf(index);
      const target = `/function/${address}:Code_x86_64`;
      names.set(target, engine.renames.get(target) ?? nameOf(engine, index));
    }
    return names;
  }

  /**
   * Édition de signature : prototype complet en une ligne. Le service simulé
   * garde la signature, applique le nom (le C et l'index le reflètent) et
   * journalise une entrée d'historique `before`/`after`.
   */
  private applySignatureEdit(target: string, value: string): Response {
    if (!/^\/function\//.test(target)) {
      return this.error("unsupported-target", "This target has no signature", 422);
    }
    const prototype = value.trim();
    if (!prototype.includes("(") || !prototype.endsWith(")")) {
      return this.error("invalid-signature", 'Expected ")" at end of prototype.', 400);
    }
    // le nom est l'identifiant juste avant la première parenthèse
    const functionName = /([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(prototype)?.[1] ?? "";
    if (functionName === "" || /^(int|void|char|long|short|unsigned|signed|const|struct)$/.test(functionName)) {
      return this.error("invalid-name", `"${functionName}" is not a valid function name.`, 400);
    }
    const before =
      this.signatureFor(target) ??
      `void ${this.currentNames().get(target) ?? "FUN_00000000"}(int argc, char **argv)`;
    if (before === prototype) return this.json({ engine: this.activeProjectId ? (this.projects.find((entry) => entry.id === this.activeProjectId)?.engine ?? "ghidra") : "ghidra", target, before, after: prototype, unchanged: true });

    // nom déjà porté par une autre fonction
    for (const [other, current] of this.currentNames()) {
      if (other === target) continue;
      if (current === functionName) {
        return this.error("name-conflict", `This name is already used by ${other}.`, 409);
      }
    }

    const engine = this.activeEngine() ?? this.engineFor("__none__");
    this.signatures.set(target, prototype);
    engine.renames.set(target, functionName);
    return this.json({
      engine: this.activeProjectId ? (this.projects.find((entry) => entry.id === this.activeProjectId)?.engine ?? "ghidra") : "ghidra",
      target,
      before,
      after: prototype,
      history: true,
    }) as Response;
  }

  private applyEdit(body: { action?: EditAction; target?: string; value?: string }): Response {
    if (this.nextEditError) {
      const failure = this.nextEditError;
      this.nextEditError = null;
      return this.error(failure.code, failure.message, failure.status);
    }

    const target = body.target ?? "";
    const value = body.value ?? "";
    const action = body.action;
    if (action === "set-cc" || action === "noreturn" || action === "clear-noreturn") {
      if (this.activeProjectId ? this.projects.find((entry) => entry.id === this.activeProjectId)?.engine !== "rizin" : true) {
        return this.error("unsupported-for-engine", "Function attributes are only available for rizin projects.", 422);
      }
      const address = /0x[0-9a-f]+/i.exec(target)?.[0] ?? target;
      if (action === "set-cc") {
        if (!this.rzCcList.includes(value)) {
          return this.error("invalid-cc", `"${value}" is not a calling convention of this engine.`, 400);
        }
        this.rzCc.set(address, value);
      } else if (action === "noreturn") {
        this.rzNoreturn.add(address);
      } else {
        this.rzNoreturn.delete(address);
      }
      return this.json({
        engine: "rizin",
        target,
        before: null,
        after: action === "set-cc" ? `cc:${value}` : `noreturn:${action === "noreturn"}`,
      }) as Response;
    }
    if (
      action === "create-global" ||
      action === "convert-global" ||
      action === "rename-global" ||
      action === "retype-global" ||
      action === "delete-global" ||
      action === "rename-flag"
    ) {
      const address = /0x[0-9a-f]+/i.exec(target)?.[0]?.toLowerCase() ?? target;
      const existing = this.rzGlobals.get(address);
      const flag = this.rzFlags.get(address);
      if (action === "create-global") {
        const body = JSON.parse(value) as { name: string; type: string };
        this.rzGlobals.set(address, body);
      } else if (action === "convert-global") {
        this.rzGlobals.set(address, { name: (flag ?? "g").replace(/^(obj|data|str)\./, ""), type: value });
      } else if (action === "rename-global") {
        this.rzGlobals.set(address, { name: value, type: existing?.type ?? "int" });
      } else if (action === "retype-global") {
        this.rzGlobals.set(address, { name: existing?.name ?? "g", type: value });
      } else if (action === "delete-global") {
        this.rzGlobals.delete(address);
      } else {
        this.rzFlags.set(address, value);
      }
      return this.json({ engine: "rizin", target, before: null, after: "ok" }) as Response;
    }
    if (action === "create-type" || action === "edit-type" || action === "delete-type") {
      const name = /^\/type\/([A-Za-z_][A-Za-z0-9_]*)$/.exec(target)?.[1] ?? "";
      if (action === "delete-type") {
        const existing = this.rzTypes.get(name);
        if (existing && existing.usages.length > 0) {
          return this.error("type-in-use", `Type "${name}" is used by ${existing.usages.join(", ")}.`, 409);
        }
        this.rzTypes.delete(name);
      } else {
        const kind = /\b(struct|union|enum)\s+[A-Za-z_]/.exec(value)?.[1] ?? (value.trim().startsWith("typedef") ? "typedef" : "struct");
        const existing = this.rzTypes.get(name);
        this.rzTypes.set(name, { kind, declaration: value, usages: existing?.usages ?? [] });
      }
      return this.json({ engine: "rizin", target, before: null, after: "ok" }) as Response;
    }
    if (action === "create-function" || action === "delete-function") {
      const address = /0x[0-9a-f]+/i.exec(target)?.[0] ?? target;
      if (action === "delete-function") {
        // la fonction sort de l'index, comme `delfunc` par la barre de commandes
        const engine = this.activeEngine() ?? this.engineFor("__none__");
        const id = `/function/${address}:Code_x86_64`;
        engine.deleted.add(id);
        const at = engine.created.indexOf(id);
        if (at >= 0) engine.created.splice(at, 1);
        engine.epoch += 1;
      }
      return this.json({
        engine: "rizin",
        target,
        before: null,
        after: action === "create-function" ? `function:${value || `fcn.${address}`}` : null,
      }) as Response;
    }
    if (action === "signature") {
      return this.applySignatureEdit(target, value);
    }
    if (action !== "rename" && action !== "comment" && action !== "retype") {
      return this.error("unsupported-target", "This action is not supported yet", 422);
    }
    if (!target.startsWith("/")) {
      return this.error("unsupported-target", "Unknown target", 422);
    }

    // Familles que le service n'a pas encore prouvées sur ce binaire.
    const family = /^\/([a-z0-9-]+)\//i.exec(target)?.[1]?.toLowerCase() ?? "";
    if (this.unsupportedTargets.includes(family)) {
      return this.error(
        "unsupported-target",
        `This build does not keep ${family.replace(/-/g, " ")} edits yet (nothing to write in the model)`,
        422,
      );
    }

    // Emplacement partagé : refus propre à CETTE variable, pas à sa famille.
    if ((action === "rename" || action === "retype") && this.sharedLocations.includes(target)) {
      return this.error(
        "shared-location",
        `This variable shares its location with ${this.sharedWith} other variables; the change would apply to all of them.`,
        409,
      );
    }

    const names = this.currentNames();
    if (!names.has(target) && action === "rename" && !this.currentValue(target).name) {
      return this.error("unsupported-target", "This target cannot be renamed", 422);
    }

    if (action === "retype") {
      const failure = this.validateType(value);
      if (failure) return this.error(failure.error, failure.message, 400);
      if (this.retypeConflicts.includes(value.trim())) {
        return this.error("type-conflict", `The new type does not fit this target: ${value.trim()}`, 409);
      }
    }

    if (action === "rename") {
      if (!VALID_NAME.test(value)) {
        return this.error("invalid-name", "Not a valid C identifier", 400);
      }
      const taken = [...names.entries()].some(([other, name]) => other !== target && name === value);
      if (taken) return this.error("name-conflict", `"${value}" is already used`, 409);
    } else if (value.length > 2000) {
      return this.error("invalid-comment", "Comments are limited to 2000 characters", 400);
    }

    const engineBefore = this.activeEngine() ?? this.engineFor("__none__");
    const before =
      action === "rename"
        ? (names.get(target) ?? null)
        : action === "retype"
          ? (engineBefore.types.get(target) ?? this.currentValue(target).type ?? null)
          : null;
    const after = value === "" ? null : value;
    if ((action === "rename" || action === "retype") && before === after) {
      return this.json(this.editState()) as Response;
    }

    const shortName = this.currentValue(target).name ?? target.split("/").pop() ?? target;
    const edit: Edit = {
      id: `e${this.nextEditId++}`,
      action,
      target,
      label:
        action === "rename"
          ? `Rename ${before} → ${after}`
          : action === "retype"
            ? `Retype ${shortName}: ${before ?? "?"} → ${after ?? "?"}`
            : `Comment on ${target.split("/").pop()}`,
      before,
      after,
      at: this.nowIso(),
    };

    const engine = this.activeEngine() ?? this.engineFor("__none__");
    if (action === "rename") {
      if (after === null) engine.renames.delete(target);
      else engine.renames.set(target, after);
    }
    if (action === "retype") {
      if (after === null) engine.types.delete(target);
      else engine.types.set(target, after);
    }
    if (action === "comment") {
      const address = this.commentAddress(target);
      if (address) {
        if (after === null) engine.comments.delete(address);
        else engine.comments.set(address, after);
      }
    }
    engine.undo.push(edit);
    engine.redo = [];
    engine.epoch += 1;
    return this.json(this.editState()) as Response;
  }

  private step(direction: "undo" | "redo"): Response {
    if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
    if (this.nextHistoryError) {
      const failure = this.nextHistoryError;
      this.nextHistoryError = null;
      return this.error(failure.code, failure.message, failure.status);
    }
    const engine = this.activeEngine() ?? this.engineFor("__none__");
    // une fonction créée par `p` est supprimée par l'undo (et rendue par le redo)
    if (direction === "undo" && engine.created.length > 0) {
      const removed = engine.created.pop() as string;
      engine.deleted.add(removed);
      engine.epoch += 1;
      this.deletedInHistory.push(removed);
      if (this.structuralUndo) {
        return this.json({ action: "restore", value: "code", code: null, canUndo: true, canRedo: true }) as Response;
      }
      return this.json(this.editState()) as Response;
    }
    if (direction === "redo" && this.deletedInHistory.length > 0) {
      const restored = this.deletedInHistory.pop() as string;
      engine.deleted.delete(restored);
      engine.created.push(restored);
      engine.epoch += 1;
      return this.json(this.editState()) as Response;
    }
    const from = direction === "undo" ? engine.undo : engine.redo;
    const to = direction === "undo" ? engine.redo : engine.undo;
    if (from.length === 0) {
      return direction === "undo"
        ? this.error("nothing-to-undo", "Nothing to undo", 409)
        : this.error("nothing-to-redo", "Nothing to redo", 409);
    }
    const edit = from.pop() as Edit;
    const value = direction === "undo" ? edit.before : edit.after;
    if (edit.action === "rename") {
      if (value === null) engine.renames.delete(edit.target);
      else engine.renames.set(edit.target, value);
    }
    if (edit.action === "retype") {
      if (value === null) engine.types.delete(edit.target);
      else engine.types.set(edit.target, value);
    }
    if (edit.action === "comment") {
      const address = this.commentAddress(edit.target);
      if (address) {
        if (value === null) engine.comments.delete(address);
        else engine.comments.set(address, value);
      }
    }
    to.push(edit);
    engine.epoch += 1;
    return this.json(this.editState()) as Response;
  }

  /** Marque un projet comme prêt, comme le ferait une analyse terminée. */
  finish(id: string, status: "ready" | "failed" = "ready", error?: string, code?: string): void {
    const project = this.projects.find((item) => item.id === id);
    if (!project) return;
    project.status = status;
    if (project.status === "ready" && project.startedAt === undefined) project.startedAt = this.nowIso();
    project.finishedAt = this.nowIso();
    project.elapsedMs = this.clock - (this.startClock.get(project.id) ?? this.clock);
    if (error) project.error = error;
    if (code) project.code = code;
  }

  /* --- G8 : décompileur avancé (options, convert, equate) ---------------------------------- */

  /** Options du décompilateur Ghidra (`docs/CONTRACT-decompiler-advanced.md` § 2.1), en mémoire par service. */
  private decompilerOptionState: Record<string, string | number | boolean> = { ...FAKE_DECOMPILER_DEFAULTS };
  /** Equates posés par `convert` / `equate` : `<adresse>#<opérande>` → texte. */
  readonly constantEdits = new Map<string, string>();

  private decompilerBody(): Response {
    return this.json({
      options: this.decompilerOptionState,
      defaults: FAKE_DECOMPILER_DEFAULTS,
      limits: { maxInstructions: { min: 1, max: 10_000_000 } },
    }) as Response;
  }

  private decompilerOptions(method: string, init?: RequestInit): Response {
    if (!this.activeProjectId) return this.error("no-active-project", "No active project", 409);
    if (this.projects.find((entry) => entry.id === this.activeProjectId)?.engine !== "ghidra") {
      return this.error("unsupported-for-engine", "Decompiler options are only available for ghidra projects.", 422);
    }
    if (method === "PUT") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { options?: Record<string, unknown>; reset?: boolean };
      if (body.reset) {
        this.decompilerOptionState = { ...FAKE_DECOMPILER_DEFAULTS };
        return this.decompilerBody();
      }
      const next = { ...this.decompilerOptionState };
      for (const [key, value] of Object.entries(body.options ?? {})) {
        if (!(key in FAKE_DECOMPILER_DEFAULTS)) return this.error("invalid-option", `Unknown decompiler option "${key}".`, 400);
        if (key === "simplification" && !["decompile", "normalize", "register", "param-id", "firstpass"].includes(String(value))) {
          return this.error("invalid-option", `simplification: "${String(value)}" is not a simplification style.`, 400);
        }
        if (key === "maxInstructions" && !(Number.isInteger(value) && Number(value) >= 1 && Number(value) <= 10_000_000)) {
          return this.error("invalid-option", "maxInstructions must be between 1 and 10000000.", 400);
        }
        if (key === "commentStyle" && value !== "cpp" && value !== "c") {
          return this.error("invalid-option", `commentStyle: "${String(value)}" is not a comment style.`, 400);
        }
        next[key] = value as string | number | boolean;
      }
      this.decompilerOptionState = next;
    }
    return this.decompilerBody();
  }

  private applyConstantEdit(body: { action: "convert" | "equate"; target?: string; value?: string; constant?: string }): Response {
    if (this.projects.find((entry) => entry.id === this.activeProjectId)?.engine !== "ghidra") {
      return this.error("unsupported-for-engine", "Constant conversions are only available for ghidra projects.", 422);
    }
    const target = body.target ?? "";
    const match = /^\/address\/(0x[0-9a-f]+)\/operand\/(-?\d+)$/i.exec(target);
    if (!match) return this.error("unsupported-target", `Cannot convert a constant at ${target}.`, 422);
    const value = body.value ?? "";
    if (body.action === "convert") {
      const formats = ["hex", "dec", "oct", "bin", "char", "default"];
      if (!formats.includes(value) && !value.startsWith("enum:")) {
        return this.error("invalid-format", `"${value}" is not a constant format.`, 400);
      }
      if (value.startsWith("enum:") && !this.typeList.some((type) => type.name === value.slice(5))) {
        return this.error("enum-not-found", `Enumeration ${value.slice(5)} does not exist.`, 404);
      }
    } else if (value !== "" && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value)) {
      return this.error("invalid-name", `"${value}" is not a valid equate name.`, 400);
    }
    const key = `${match[1]!.toLowerCase()}#${match[2]}`;
    const before = this.constantEdits.get(key) ?? "";
    const after = value === "default" || value === "" ? "" : value;
    if (after === "") this.constantEdits.delete(key);
    else this.constantEdits.set(key, after);
    this.engineFor(this.activeProjectId ?? "__none__").epoch += 1;
    return this.json({
      engine: "ghidra",
      action: body.action,
      target,
      before,
      after,
      ...this.editState(),
    }) as Response;
  }
}
