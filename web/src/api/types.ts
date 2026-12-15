/**
 * Contrat de données de l'interface — un seul endroit à changer si le daemon
 * bouge (risque n°1 du PREPLAN : API non stabilisée).
 *
 * Les deux sources (`samples` et `daemon`) implémentent `ProjectSource` et
 * renvoient exactement ces formes. Les documents PTML sont rendus tels
 * quels par la couche API : c'est le rendu qui les nettoie, jamais la source.
 */

import type { LineComments, RepeatedFrom } from "./ghidra-symbols";

/** `index` : statut porté par l'index du service (rizin et Ghidra). */
export type SourceKind = "index" | "daemon";

/** Une entrée de la liste des fonctions. */
export interface FunctionSummary {
  /** Identifiant stable : sert d'URL et de cible aux `data-action-context-location`. */
  id: string;
  /** Nom affiché (l'ancien moteur : `0x404000` sans nom, `spike_renamed_strlen`, `free_2`…). */
  name: string;
  /** Adresse telle que l'ancien moteur l'imprime, en hexadécimal. */
  address: string;
  /** Taille en octets (0 si inconnue). */
  size: number;
  kind: "function" | "thunk" | "imported";
  /**
   * Nom de fichier sûr pour la source « échantillons » (l'adresse seule :
   * `0x404870`). Absent quand aucun fichier n'est embarqué pour cette fonction.
   * L'`id` reste le chemin l'ancien moteur complet, `:` et `/` compris.
   */
  fileId?: string;
  /**
   * Relais PLT : quand la fonction ne fait que relayer un import, le service
   * donne la cible (`/dynamic-function/free`). Ces entrées sont masquées par
   * défaut dans l'interface (sauf renommage de l'utilisateur).
   */
  relayOf?: string;
}

export type PtmlKind = "c" | "disassembly";

/** Document PTML brut (non nettoyé). */
export interface PtmlPage {
  kind: PtmlKind;
  html: string;
}

/** Inventaire des `data-token` vus dans un document (diagnostic de la barre d'état). */
export type TokenInventory = Record<string, number>;

/** État de la source, affiché dans la barre d'état. */
export interface SourceStatus {
  kind: SourceKind;
  label: string;
  /** Texte court : version du projet, chemin des fixtures, erreur… */
  detail: string;
  ok: boolean;
  /** Nom court du binaire analysé (`ls`). */
  binary?: string;
  /** Epoch du modèle au moment de la lecture. */
  epoch?: number;
}

export interface ProjectSource {
  readonly status: SourceStatus;
  listFunctions(signal?: AbortSignal): Promise<FunctionSummary[]>;
  getPtml(id: string, kind: PtmlKind, signal?: AbortSignal): Promise<PtmlPage>;
}

/* ------------------------------------------------------------------ *
 * Contrat du service local (bloc 1) — /api/uv/*
 * ------------------------------------------------------------------ */

/** Statut d'un projet importé, tel que le service le publie. */
export type ProjectStatus = "queued" | "analyzing" | "ready" | "failed" | "cancelled";

/**
 * Un projet = un binaire importé et son analyse. Miroir exact du contrat
 * `Project` de `briefs/ultraviolet-bloc1-contract.md`.
 */
export interface Project {
  /** Court, sûr pour une URL (`#/project/<id>`). */
  id: string;
  /** Nom du fichier importé. */
  name: string;
  /** Taille en octets. */
  size: number;
  sha256: string;
  status: ProjectStatus;
  /** Moteur d'analyse choisi à l'import (`ancien moteur` si absent). */
  engine?: Engine;
  /**
   * Profondeur d'analyse (ghidra seulement) : `full` active Decompiler
   * Parameter ID, Aggressive Instruction Finder et Condense Filler Bytes.
   * Le service renvoie toujours le champ ; `default` sinon.
   */
  analysis?: "default" | "full";
  /** ISO 8601. */
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  /** Durée écoulée (en cours) ou totale. */
  elapsedMs?: number;
  /** Limite d'analyse appliquée, en millisecondes. */
  timeoutMs: number;
  /** Message anglais quand `status === "failed"`. */
  error?: string;
  /**
   * Code stable de l'échec (`status === "failed"`). `"unknown-format"` : le loader `auto` de
   * Ghidra n'a reconnu aucun format ; l'interface bascule alors sur `Raw binary` (G5).
   */
  code?: string;
  /** Langage Ghidra du projet (`ARM:LE:32:v8`) ; absent tant que le service ne le donne pas. */
  language?: string;
  /** Compilateur Ghidra du projet (`default`, `gcc`…). */
  compiler?: string;
  /** `gzf` : projet créé depuis une archive Ghidra (G13) ; absent pour un binaire importé. */
  source?: "gzf";
}

/** Code porté par un projet (ou une réponse d'import) dont le loader `auto` a échoué. */
export const UNKNOWN_FORMAT_CODE = "unknown-format";

/** Loader d'import Ghidra : `auto` (reconnu par l'en-tête) ou `raw` (BinaryLoader). */
export type ImportLoader = "auto" | "raw";

/** Un compilateur proposé pour un langage Ghidra. */
export interface UvLanguageCompiler {
  id: string;
  name: string;
}

/** Une entrée de `GET /api/uv/languages` (lue dans les `.ldefs` de l'installation Ghidra). */
export interface UvLanguage {
  /** Identifiant Ghidra, ex. `ARM:LE:32:v8`. */
  id: string;
  processor: string;
  endian: "LE" | "BE";
  size: number;
  variant: string;
  description: string;
  compilers: UvLanguageCompiler[];
  /** `false` : sélectionnable mais jamais testé (affiché « untested »). */
  tested: boolean;
}

/** Corps d'erreur uniforme du service : `{ "error": { code, message } }`. */
export interface ServiceErrorBody {
  error: { code: string; message: string };
}

/* ------------------------------------------------------------------ *
 * Contrat Listing linéaire — /api/uv/disasm/linear
 * ------------------------------------------------------------------ */

/** Une ligne du listing linéaire (désassemblée hors fonction). */
export interface LinearLine {
  address: string;
  section: string;
  bytes: string;
  /** Texte rendu par rizin (jamais du HTML). */
  disasm: string;
  /** Identifiant de la fonction qui contient la ligne, `null` si aucune. */
  function: string | null;
  kind: "code" | "data" | "undefined";
  comment?: string;
  /** G9 : les cinq commentaires distincts de la ligne (absent si aucun). */
  comments?: LineComments;
  /** G9 : commentaires repeatable des adresses référencées par la ligne. */
  repeatedFrom?: RepeatedFrom[];
}

export interface LinearListing {
  epoch: number;
  engine: Engine;
  address: string;
  lines: LinearLine[];
}

/* ------------------------------------------------------------------ *
 * Contrat Commandes — /api/uv/command
 * ------------------------------------------------------------------ */

/**
 * Modes d'exécution : `uv` (portable), `rizin` (natif, avec mutations d'analyse)
 * ou `rz` (prompt `rz>` du dock : commande rizin brute en lecture seule).
 */
export type CommandMode = "uv" | "rizin" | "rz";

export interface CommandEffects {
  reload: boolean;
  functionsChanged: boolean;
  /** État d'historique renvoyé par `/edits` : met Undo/Redo à jour sans second appel. */
  edit?: EditState;
  /** `true` : identifiant de fonction ; sinon `/address/0x…` (listing linéaire). */
  navigate: string | null;
  /**
   * Adresse d'instruction résolue par `goto` (`0x…` minuscules), quand le
   * service la connaît. Champ **supplémentaire** : absent ou `null` sur un
   * service plus ancien, et `navigate` ne change pas.
   */
  navigateAddress?: string | null;
}

/** Une entrée de `GET /api/uv/command/help`. */
export interface CommandHelpEntry {
  name: string;
  aliases: string[];
  usage: string;
  engines: Engine[];
  description?: string;
  example?: string;
}

/** Une commande rizin de la liste blanche `rz>` (lecture seule). */
export interface RzHelpEntry {
  name: string;
  usage: string;
  description: string;
}

export interface CommandHelp {
  commands: CommandHelpEntry[];
  /** Liste blanche `rz>` (service du lot design v3/3). */
  rizin?: RzHelpEntry[];
}

/* ------------------------------------------------------------------ *
 * Contrat Patching — /api/uv/patches
 * ------------------------------------------------------------------ */

/** Un patch d'octets, tel que le service le décrit. */
export interface Patch {
  id: string;
  /** Début du patch, espace du service (`0x10017e5`). */
  address: string;
  /** Offset de fichier correspondant. */
  offset: number;
  /** Hex des octets d'origine du **fichier**. */
  original: string;
  /** Hex des octets écrits, même longueur que `original`. */
  patched: string;
  kind: "bytes" | "asm" | "nop" | "invert" | "merged";
  /** Texte saisi : hex, assembleur, `nop`, `invert`. */
  source: string;
  at: string;
}

export interface PatchList {
  patches: Patch[];
}

/** Aperçu d'un patch `dryRun` (éditeur d'assembleur). */
export interface PatchPreview {
  address: string;
  original: string;
  patched: string;
  size: number;
  /** Instructions d'origine recouvertes, au moins partiellement. */
  overwritten: string[];
}

export interface PatchEffects {
  reload: boolean;
  functionsChanged: boolean;
}

export interface PatchMutation {
  patch: Patch;
  patches: Patch[];
  effects: PatchEffects;
}

export interface PatchForkResult {
  id: string;
  name: string;
  engine: Engine;
}

/** Corps accepté par `POST /api/uv/patches`. */
export type PatchRequest =
  | { kind: "bytes"; address: string; bytes: string; dryRun?: boolean }
  | { kind: "asm"; address: string; asm: string; dryRun?: boolean }
  | { kind: "nop"; address: string; count?: number; dryRun?: boolean }
  | { kind: "invert"; address: string; dryRun?: boolean };

/** Une suggestion de `GET /api/uv/command/complete`. */
export interface CommandCompletionItem {
  /** Texte à insérer dans la ligne (`"afn "`), jamais exécuté tel quel. */
  insert: string;
  usage: string;
  description: string;
  /** Faux : la commande existe mais n'est pas permise sur ce moteur/mode. */
  allowed: boolean;
}

export interface CommandCompletion {
  items: CommandCompletionItem[];
  /** Aide de la commande en cours de frappe (usage, description, exemple). */
  current: { usage: string; description: string; example?: string } | null;
}

export interface CommandResult {
  ok: true;
  command: string;
  output: string;
  /** `script <nom>` : identifiant du run lancé (G12), suivi par `GET /scripts/run/<id>/output`. */
  runId?: string;
  /** `rz>` : la sortie a été coupée à 256 Kio. */
  truncated?: boolean;
  effects: CommandEffects;
}

/* ------------------------------------------------------------------ *
 * Contrat Édition — /api/uv/edits
 * ------------------------------------------------------------------ */

/** Actions d'édition de ce bloc : `editType` et `codeSwitch` restent inactifs. */
export type EditAction =
	| "rename"
	| "comment"
	| "retype"
	| "signature"
	| "set-cc"
	| "noreturn"
	| "clear-noreturn"
	| "create-function"
	| "delete-function"
	| "create-global"
	| "convert-global"
	| "rename-global"
	| "retype-global"
	| "delete-global"
	| "rename-flag"
	| "create-type"
	| "edit-type"
	| "delete-type"
	// G9 : labels, signets et références manuelles (moteur Ghidra)
	| "create-name"
	| "delete-name"
	| "bookmark-add"
	| "bookmark-delete"
	| "reference-add"
	| "reference-delete"
	// G12 : une exécution de script qui a modifié le programme (une seule entrée de journal)
	| "script-run";

/** État d'une fonction rizin pour le menu contextuel (T3). */
export interface RzFunctionInfo {
	address: string;
	isFunction: boolean;
	name: string | null;
	cc: string | null;
	ccList: string[];
	noreturn: boolean;
	signature: string | null;
	globalKind: "global" | "flag" | "none";
	globalName: string | null;
	globalType: string | null;
	flagName: string | null;
	varType: string | null;
}

/** `GET /api/uv/rizin/type?name=…` — définition et usages (T5). */
export interface RzTypeInfo {
	name: string;
	kind: string;
	exists: boolean;
	declaration: string | null;
	usages: string[];
}

/** Option du décompilateur rz-ghidra (T6), allowlist service. */
export interface RzOption {
	key: string;
	type: "boolean" | "integer";
	min?: number;
	max?: number;
	default: boolean | number;
	label: string;
	value: boolean | number;
}

export interface RzOptionsPayload {
	options: RzOption[];
}

/** Une opération appliquée (ou annulée), telle que le service la décrit. */
export interface Edit {
  id: string;
  action: EditAction;
  /** Location PTML brute (`data-action-context-location`). */
  target: string;
  /** Libellé humain anglais, ex. `Rename strlen_2 → my_strlen`. */
  label: string;
  /** Ancienne valeur (`null` = absente). */
  before: string | null;
  /** Nouvelle valeur (`null` = absente). */
  after: string | null;
  /** ISO 8601. */
  at: string;
}

/** Type proposé à l'autocomplétion (`GET /api/uv/types`). */
export interface TypeEntry {
  name: string;
  kind: "primitive" | "struct" | "union" | "enum" | "typedef" | "function";
  /** Taille en octets, si le service la connaît. */
  size?: number;
}

/** Réponse de `GET /api/uv/types`. */
export interface TypesPayload {
  epoch: number;
  types: TypeEntry[];
}

/** Valeur courante d'une cible, pour préremplir un champ (`GET /api/uv/edits/current`). */
export interface CurrentValue {
  target: string;
  /** Nom courant, si la cible en a un. */
  name?: string;
  /** Expression de type courante, si la cible en a une. */
  type?: string;
  /** Commentaire courant, si la cible en a un (`""` s'il n'y en a pas). */
  comment?: string;
  /**
   * Signature canonique actuelle d'une fonction (ghidra), ex.
   * `void FUN_00106e80(void)` — préremplissage de « Edit signature… ».
   */
  signature?: string;
}

/** Historique du projet et epoch du moteur après la dernière opération. */
export interface EditState {
  epoch: number;
  /** Appliquées, la plus récente en dernier. */
  undo: Edit[];
  /** Annulées et rétablissables, la prochaine en dernier. */
  redo: Edit[];
  canUndo: boolean;
  canRedo: boolean;
}

/* ------------------------------------------------------------------ *
 * Contrat Lecture avancée — /api/uv/index/*, xrefs, search
 * ------------------------------------------------------------------ */

export type IndexState = "idle" | "building" | "ready" | "failed";

/** État de construction de l'index pour l'epoch courante. */
export interface IndexStatus {
  epoch: number;
  state: IndexState;
  /** Fonctions déjà traitées. */
  done: number;
  /** Fonctions à traiter. */
  total: number;
  /** Décompilation à la demande (ghidra) ; absent pour rizin et les anciens modèles. */
  decompiled?: { done: number; total: number };
  error?: string;
}

export interface FunctionEntry {
  /** Location PTML, ex. `/function/0x404870:Code_x86_64` (Rizin) ou `/function/0x404870:ram` (Ghidra) : l'espace est celui du langage. */
  id: string;
  address: string;
  /** Renseigné si l'entrée est un relais PLT vers cet import. */
  relayOf?: string;
  /** Nom courant (renommages inclus). */
  name: string;
  size?: number;
}

export interface ImportEntry {
  id: string;
  name: string;
  library?: string;
}

export interface StringEntry {
  address: string;
  /** Offset dans le fichier (servira au hex viewer). */
  fileOffset: number;
  section?: string;
  encoding: "ascii" | "utf-16le";
  value: string;
  length: number;
  /** Nombre de références vers la chaîne ; absent quand le moteur ne le calcule pas. */
  refs?: number;
}

export interface XrefEntry {
  /** Location de la fonction utilisatrice (ou appelante). */
  function: string;
  name: string;
  count: number;
  /**
   * Lignes du C de la fonction où la cible apparaît (1 = première ligne).
   * Facultatif : le service ne le renseigne que s'il sait situer la référence.
   */
  lines?: number[];
}

export interface SearchHit {
  /** Location de la fonction. */
  function: string;
  name: string;
  /** 1 = première ligne du C de la fonction. */
  line: number;
  text: string;
}

/** Réponse d'index : prête, ou en construction (`202`). */
export type Indexed<T> =
  | { ready: true; epoch: number; value: T }
  | { ready: false; status: IndexStatus };

/* --- Hex viewer : binaire, sections, localisation --- */

export interface Section {
  name: string;
  fileOffset: number;
  fileSize: number;
  /** Adresse virtuelle de chargement, `null` si la section n'est pas chargée. */
  address: string | null;
  /** Droits, par exemple "r-x". */
  flags: string;
}

export interface Segment {
  address: string;
  memorySize: number;
  fileOffset: number;
  fileSize: number;
  flags: string;
}

export interface BinaryInfo {
  name: string;
  size: number;
  sha256: string;
  format: string;
  /** Triées par offset ; vide si le service ne sait pas lire les en-têtes. */
  sections: Section[];
  segments: Segment[];
}

export interface Location {
  /** `null` si l'adresse n'a aucun octet dans le fichier. */
  offset: number | null;
  address: string | null;
  section: string | null;
  function: { id: string; name: string } | null;
  string: { address: string; value: string } | null;
}

/* --- Désassembleur : lignes, résolution, xrefs d'adresse, affichage, marque-pages --- */

export interface DisasmLine {
  /** "0x404870" */
  address: string;
  /** ".text" (ou nom de segment) */
  section: string;
  /** Octets réels de l'instruction, en hexadécimal : "4889e5". */
  bytes: string;
  /** Commentaire utilisateur courant. */
  comment?: string;
  /** G9 : les cinq commentaires distincts de la ligne (absent si aucun). */
  comments?: LineComments;
  /** G9 : commentaires repeatable des adresses référencées par la ligne. */
  repeatedFrom?: RepeatedFrom[];
}

export interface DisasmLines {
  epoch: number;
  function: string;
  lines: DisasmLine[];
}

export interface AddressRef {
  kind: "call" | "jump" | "data";
  function: string;
  address: string;
  text: string;
  /** G9 : `manual` = référence posée par l'utilisateur (supprimable). Absent : `auto`. */
  source?: "auto" | "manual";
  /** G9 : opérande de la référence (`-1` ou absent : aucun). */
  operandIndex?: number;
  /** G9 : commentaire repeatable de l'adresse demandée. */
  comment?: string;
}

export interface AddressXrefs {
  epoch: number;
  address: string;
  refs: AddressRef[];
}

export type ResolveKind = "function" | "instruction" | "data" | "none";

export interface ResolveResult {
  q: string;
  kind: ResolveKind;
  function?: string;
  address?: string;
  segment?: string;
  name?: string;
}

export type OperandFormat = "hex" | "dec" | "char";

export interface DisplayState {
  /** Clé `<adresse instruction>#<index opérande>` → format. */
  operands: Record<string, OperandFormat>;
}


/* --- Navigation : appels sortants, arbre d'appels, noms, exports, segments --- */

export interface CalleeEntry {
  /** "/function/0x409fa0:<espace>" (`Code_x86_64` Rizin, `ram` Ghidra…) ou "/dynamic-function/getenv" */
  target: string;
  name: string;
  kind: "function" | "import";
  /** Nombre de sites d'appel. */
  count: number;
  /** Adresses des instructions d'appel ("0x405596"). */
  sites: string[];
  /** Appel via pointeur, si c'est prouvé. */
  indirect?: boolean;
}

export interface DataRefEntry {
  address: string;
  name?: string;
  kind: "string" | "data";
  sites: string[];
}

export interface XrefsFrom {
  epoch: number;
  function: string;
  callees: CalleeEntry[];
  data: DataRefEntry[];
}

export interface CallNode {
  target: string;
  name: string;
  kind: "function" | "import";
  children?: CallNode[];
  /** Cycle détecté : nœud marqué ↻ et non déplié. */
  cycle?: true;
  /** Profondeur maximale atteinte. */
  truncated?: true;
}

export interface CallGraph {
  epoch: number;
  root: CallNode;
}

export interface NameEntry {
  name: string;
  address: string;
  kind: "function" | "import" | "string" | "global" | "label";
  target: string;
  /** Nom donné par l'utilisateur (renommage). */
  renamed: boolean;
  /** Renseigné si le nom désigne un relais PLT. */
  relayOf?: string;
}

export interface ExportEntry {
  name: string;
  address: string;
  target?: string;
}

export interface SegmentEntry {
  name: string;
  /** Adresses virtuelles, `end` exclu. */
  start: string;
  end: string;
  fileOffset?: number;
  fileSize: number;
  virtualSize: number;
  /** Permissions réelles, "r-x"… */
  perms: string;
  /** Nombre de fonctions qui commencent dans le segment. */
  functions: number;
}

export interface NamesPayload {
  epoch: number;
  names: NameEntry[];
}

export interface ExportsPayload {
  epoch: number;
  exports: ExportEntry[];
}

export interface SegmentsPayload {
  epoch: number;
  segments: SegmentEntry[];
}

/* --- Moteur Rizin (rz-ghidra) --- */

export type Engine = "rizin" | "ghidra";

/** Libellé affiché d'un moteur (badge, sélecteur d'import). */
export const ENGINE_LABEL: Record<Engine, string> = {
  rizin: "Rizin",
  ghidra: "Ghidra",
};

/** Libellé complet de l'option d'import. */
export const ENGINE_OPTION_LABEL: Record<Engine, string> = {
  rizin: "Rizin (Ghidra decompiler)",
  ghidra: "Ghidra",
};

/**
 * Référence en ligne d'une instruction (V5) : chaîne ou donnée pointée par un
 * opérande. Champ **facultatif** : absent d'un service plus ancien, et de
 * l'ancien moteur quand son modèle n'a pas de table.
 */
export interface InstructionRef {
  kind: "string" | "data" | "function";
  /** Adresse de la donnée (`0x…` minuscules, espace Ultraviolet). */
  address: string;
  /** Chaîne (sans guillemets, 64 caractères au plus) ou nom du symbole. */
  text: string;
}

export interface RzInstruction {
  address: string;
  bytes: string;
  mnemonic: string;
  operands: string;
  kind?: "call" | "jump" | "cjump" | "ret" | "other";
  /** Adresse visée (espace Ultraviolet). */
  target?: string;
  /** Fonction visée, si `target` est le début d'une fonction connue. */
  targetFunction?: string;
  /** Jetons colorés fournis par le service (`asm.*`), texte brut sinon. */
  tokens?: { text: string; token: string }[];
  /** Commentaire utilisateur. */
  comment?: string;
  /** G9 : les cinq commentaires distincts de la ligne (absent si aucun). */
  comments?: LineComments;
  /** G9 : commentaires repeatable des adresses référencées par la ligne. */
  repeatedFrom?: RepeatedFrom[];
  /** Nom de bloc si l'adresse est une cible de saut. */
  label?: string;
  /** Chaîne ou donnée pointée par un opérande (V5, facultatif). */
  ref?: InstructionRef;
}

export interface RzDisasm {
  function: string;
  name: string;
  instructions: RzInstruction[];
}

export interface RzSpan {
  /** Ghidra (G8) : identifiant de jeton `t<index>` (contrat G8 § 0), repris par `data-token-id`. */
  id?: string;
  line: number;
  start: number;
  end: number;
  /** Nom du jeton PTML (`c.keyword`, `c.type`, …) : mêmes couleurs que l'ancien moteur. */
  token?: string;
  kind?: "keyword" | "type" | "function" | "variable" | "constant" | "comment";
  target?: string;
}

export interface RzDecompile {
  function: string;
  code: string;
  /** Une entrée par ligne de `code`, adresses liées (triées, sans doublon). */
  lines: { addresses: string[] }[];
  /** Avertissements de décompilation (facultatif) : « N warnings » au-dessus du C. */
  warnings?: string[];
  /** Jetons du C (`c.*`), à défaut `spans`. */
  tokens?: { text: string; token: string }[];
  spans?: RzSpan[];
}

/* ------------------------------------------------------------------ *
 * Contrat Scripts Ghidra (G12) — /api/uv/scripts
 * ------------------------------------------------------------------ */

export interface ScriptInfo {
  /** `path` : stable et unique. */
  id: string;
  /** Nom de fichier sans dossier (`RenameMain.java`). */
  name: string;
  /** `scripts/<Nom>.java` (user) ou `ghidra_scripts/<Feature>/….java` (builtin). */
  path: string;
  category: string;
  origin: "user" | "builtin";
  description: string;
  readOnly: boolean;
}

export interface ScriptSource {
  path: string;
  source: string;
  readOnly: boolean;
}

export interface ScriptRunStarted {
  runId: string;
  startedAt: string;
}

export interface ScriptChunk {
  seq: number;
  /** 1 = stdout du script, 2 = stderr / trace. */
  fd: 1 | 2;
  /** UTF-8 encodé en base64. */
  b64: string;
}

export type ScriptRunState = "running" | "done" | "failed" | "stopped";

export interface ScriptOutput {
  chunks: ScriptChunk[];
  state: ScriptRunState;
  done: boolean;
  exitCode?: number;
  durationMs?: number;
  programModified?: boolean;
  epoch?: number;
  undoable?: boolean;
  error?: string;
}
