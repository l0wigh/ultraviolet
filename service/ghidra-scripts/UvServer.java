// Session Ghidra persistante : une requête JSON par ligne sur stdin, une réponse
// `UVRPC {json}` par ligne sur stdout (docs/CONTRACT-ghidra-session.md).
//
// Lancement (service/src/engines/ghidra-engine.ts) :
//   analyzeHeadless <gprDir> uv -process <binaire> -noanalysis \
//     -scriptPath "<scripts>" -postScript UvServer.java
//   avec stdin en pipe, et un `cwd` sans aucun `.java` (voir docs/GHIDRA-SESSION.md).
//
// Transactions (prouvé au G0) : le mode headless ouvre une transaction autour du
// script, et `currentProgram.save` échoue tant qu'elle est ouverte. Chaque `apply`
// est donc encadré : la transaction du script est fermée, l'édition a la sienne
// (une édition = une étape d'annulation), puis elle est validée et sauvegardée —
// durable même après `kill -9` — et la transaction du script est rouverte.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.assembler.sleigh.AbstractSleighAssembler;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class UvServer extends GhidraScript {
    private static final String TAG = "UVRPC ";
    // serializeNulls : `new Gson()` omet `"id": null`, donc la ligne `ready` serait méconnaissable.
    // disableHtmlEscaping : `<`, `>`, `&`, `=` ne doivent pas devenir des échappements unicode (ApplyEdit ne les décode pas).
    private final Gson gson = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();
    private boolean txOpen = true;
    /**
     * Décompilateur gardé ouvert entre deux `decompile` (comme l'export complet : une seule instance
     * pour toutes les fonctions). Il est refermé dès que le programme change (`apply`, `save`) :
     * le prochain `decompile` en ouvre un neuf, donc le C reflète toujours la base.
     */
    private DecompInterface decompiler;
    // G11 (docs/CONTRACT-analysis.md §6) : analyseurs, relance (thread), FunctionID, infos de debug.
    private final UvAnalysis analysis = new UvAnalysis(this);
    private final UvFid fid = new UvFid(this);
    private final UvDebugInfo debugInfo = new UvDebugInfo(this);
    // G12 (docs/CONTRACT-scripts.md §5) : scripts Ghidra utilisateur (thread), sortie en flux, annulation en bloc.
    private final UvScripts scripts = new UvScripts(this);
    // G13 (docs/CONTRACT-interop.md §4) : archive .gzf, annotations SARIF, source C.
    private final UvInterop interop = new UvInterop(this);
    // G14 (docs/CONTRACT-diff.md §6) : lecture et transfert d'annotations entre deux versions.
    private final UvDiff diff = new UvDiff(this);
    /** Le vrai stdout, gardé avant tout run : le protocole (`UVRPC`) n'écrit que sur lui, même quand `System.out` est redirigé. */
    private final PrintStream protocolOut = System.out;
    /** Ops de lecture, servies pendant qu'une analyse tourne (toute autre op répond `analysis-running`). */
    private static final java.util.Set<String> READ_ONLY_OPS = java.util.Set.of(
        "ping", "decompile", "listing", "mapped", "assemble", "read-bytes", "types.list", "types.get", "function.info",
        "function.frame", "symbols.tree", "symbols.comments", "symbols.bookmarks", "decompiler.slice",
        "search.bytes", "search.instruction", "search.scalar", "search.strings", "search.text", "scripts.output", "scripts.stop", "diff.read", "quit");
    /** Ops `analysis.*` de lecture ou d'annulation, servies pendant un script (`analysis.run` / `setOptions` répondent `script-running`). */
    private static final java.util.Set<String> ANALYSIS_SAFE_OPS = java.util.Set.of(
        "analysis.options", "analysis.status", "analysis.cancel", "analysis.log");

    // Points d'accès pour UvAnalysis / UvFid / UvDebugInfo (même paquet) : le script garde seul la transaction ouverte.
    void hostSave() throws Exception { save(); }
    void hostCloseTx(boolean commit) { closeTx(commit); }
    void hostOpenTx() { openTx(); }
    void hostCloseDecompiler() { closeDecompiler(); }

    @Override
    public void run() throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        UvSearch.prewarm(currentProgram); // G10 : la grammaire de l'assembleur à jokers se construit en arrière-plan (≈ 60 s sur x86)
        JsonObject ready = new JsonObject();
        ready.addProperty("ready", true);
        ready.addProperty("pid", ProcessHandle.current().pid());
        reply(null, true, ready);
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) continue;
            String id = null;
            try {
                JsonObject req = JsonParser.parseString(line).getAsJsonObject();
                id = req.has("id") && !req.get("id").isJsonNull() ? req.get("id").getAsString() : null;
                String op = req.has("op") ? req.get("op").getAsString() : "";
                analysis.reconcile(); // une analyse terminée : on rouvre la transaction du script
                scripts.reconcile(); // idem pour un script utilisateur terminé (G12) : sauvegarde puis transaction rouverte
                if (scripts.running() && !READ_ONLY_OPS.contains(op) && !ANALYSIS_SAFE_OPS.contains(op)) {
                    reply(id, false, error("script-running", "A script is running; try again when it has finished."));
                    continue;
                }
                if (analysis.running() && !op.startsWith("analysis.") && !READ_ONLY_OPS.contains(op)) {
                    reply(id, false, error("analysis-running", "An analysis is running; try again when it has finished."));
                    continue;
                }
                switch (op) {
                    case "ping": reply(id, true, prop("pong", true)); break;
                    case "apply": reply(id, true, apply(req)); break;
                    case "decompile": reply(id, true, decompile(req)); break;
                    case "listing": reply(id, true, listing(req)); break;
                    case "mapped": reply(id, true, mapped(req)); break;
                    case "assemble": reply(id, true, assemble(req)); break;
                    case "read-bytes": reply(id, true, readBytes(req)); break;
                    case "write-bytes": reply(id, true, writeBytes(req)); break;
                    case "types.list": case "types.get": case "types.define": case "types.delete": case "types.apply":
                    case "types.autoStruct": case "types.parseHeader": case "types.archive":
                        reply(id, true, types(op, req)); break;
                    case "function.info": case "function.set": case "function.frame": case "function.frameEdit": case "types.targetType":
                        reply(id, true, function(op, req)); break;
                    case "save": save(); reply(id, true, prop("saved", true)); break;
                    case "decompiler.options": closeDecompiler(); reply(id, true, UvDecompiler.options(currentProgram, req)); break;
                    case "decompiler.convert": case "decompiler.equate": case "decompiler.splitVar": case "decompiler.mergeVars":
                    case "decompiler.callOverride": case "decompiler.restore": case "decompiler.slice":
                        reply(id, true, decompilerOp(op, req)); break;
                    case "symbols.tree": case "symbols.labelCreate": case "symbols.labelRename": case "symbols.labelDelete":
                    case "symbols.comment": case "symbols.comments": case "symbols.bookmarks": case "symbols.bookmarkAdd":
                    case "symbols.bookmarkDelete": case "symbols.refAdd": case "symbols.refDelete": case "symbols.restore":
                        reply(id, true, symbolsOp(op, req)); break;
                    case "search.bytes": case "search.instruction": case "search.scalar": case "search.strings": case "search.text":
                        reply(id, true, new UvSearch(currentProgram, monitor).run(op, req)); break; // lecture seule (G10) : pas de transaction
                    case "analysis.options": case "analysis.setOptions": case "analysis.run": case "analysis.status":
                    case "analysis.cancel": case "analysis.log":
                        reply(id, true, analysis.run(op, req)); break;
                    case "scripts.run": case "scripts.output": case "scripts.stop": case "scripts.undo": case "scripts.redo":
                        reply(id, true, scripts.run(op, req)); break;
                    case "fid.apply": case "fid.populate": reply(id, true, fid.run(op, req)); break;
                    case "interop.exportGzf": case "interop.exportSarif": case "interop.importSarif": case "interop.exportC":
                        reply(id, true, interop.run(op, req)); break;
                    case "diff.read": case "diff.apply": reply(id, true, diff.run(op, req)); break;
                    case "debuginfo.dwarf": reply(id, true, debugInfo.run(op, req)); break;
                    case "quit": scripts.shutdown(); /* G12 : annule, attend et sauvegarde un script en cours */ analysis.shutdown(); /* G11 : annule et attend un run en cours, sauvegarde */ closeDecompiler(); reply(id, true, prop("bye", true)); return;
                    default: reply(id, false, error("unknown-op", op));
                }
            } catch (UnknownFunction e) {
                reply(id, false, error("unknown-function", e.getMessage()));
            } catch (UvTypes.Fail e) {
                reply(id, false, e.body());
            } catch (JsonParseException | IllegalStateException | ClassCastException e) {
                reply(id, false, error("bad-request", String.valueOf(e)));
            } catch (Throwable e) {
                reply(id, false, error("exception", String.valueOf(e)));
            }
        }
    }

    private static final class UnknownFunction extends Exception {
        UnknownFunction(String message) { super(message); }
    }

    /**
     * `{address}` (entrée de la fonction, `00104020` ou `0x104020`) → l'instantané de la fonction
     * (docs/CONTRACT-decompile.md) : celui d'`ApplyEdit`, avec `decompiled`. Lecture seule : ni
     * transaction ni sauvegarde.
     */
    private JsonObject decompile(JsonObject req) throws Exception {
        if (!req.has("address")) throw new IllegalStateException("decompile: address requis");
        String text = req.get("address").getAsString().replaceFirst("^0[xX]", "");
        Address address = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(text, 16));
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        if (function == null) throw new UnknownFunction("aucune fonction à " + text);
        ApplyEdit edit = new ApplyEdit();
        edit.set(getState(), monitor, writer);
        if (decompiler == null) decompiler = edit.openDecompiler();
        return JsonParser.parseString(edit.decompileSnapshot(function, decompiler)).getAsJsonObject();
    }

    // ---- G4 : listing linéaire, assembleur, octets (docs/CONTRACT-disasm.md § ghidra) ----

    private static final int MAX_BEFORE = 5000;
    private static final int MAX_AFTER = 5000;
    private static final int MAX_BYTES = 4096;
    /** Octets montrés par ligne : une chaîne de 4 Ko ne doit pas faire une ligne de 8 Ko ; `length` donne la vraie taille. */
    private static final int LINE_BYTES = 32;

    /** `0x104020`, `00104020` ou `104020` → adresse de l'espace par défaut. */
    private Address addressArg(JsonObject req, String key) {
        if (!req.has(key)) throw new IllegalStateException(key + " requis");
        String text = req.get(key).getAsString().trim().replaceFirst("^0[xX]", "");
        if (!text.matches("[0-9a-fA-F]{1,16}")) throw new IllegalStateException(key + " illisible : " + text);
        try {
            return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(text, 16));
        } catch (RuntimeException e) {
            throw new IllegalStateException(key + " hors de l'espace d'adresses : " + text);
        }
    }

    private int intArg(JsonObject req, String key, int fallback, int max) {
        if (!req.has(key) || req.get(key).isJsonNull()) return fallback;
        return Math.max(0, Math.min(req.get(key).getAsInt(), max));
    }

    private static String hex(byte[] raw, int limit) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < raw.length && i < limit; i++) out.append(String.format("%02x", raw[i] & 0xff));
        return out.toString();
    }

    /** `{address}` → `{mapped, section}` : l'adresse est-elle dans un bloc mémoire du programme ? */
    private JsonObject mapped(JsonObject req) {
        Address address = addressArg(req, "address");
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        JsonObject body = new JsonObject();
        boolean loaded = block != null && !block.isExternalBlock();
        body.addProperty("mapped", loaded);
        body.addProperty("section", loaded ? block.getName() : "");
        return body;
    }

    /**
     * `{address, before, after}` → `{lines}` : `before` unités de code **avant** l'unité qui contient
     * l'adresse, puis `after` unités à partir d'elle. Une unité est une instruction, une donnée définie ou
     * un octet indéfini : tout ce que le Listing de Ghidra affiche, trous d'analyse compris. Lecture seule.
     */
    private JsonObject listing(JsonObject req) throws Exception {
        Address at = addressArg(req, "address");
        int before = intArg(req, "before", 0, MAX_BEFORE);
        int after = intArg(req, "after", 20, MAX_AFTER);
        Listing listing = currentProgram.getListing();
        CodeUnit anchor = listing.getCodeUnitContaining(at);
        Memory memory = currentProgram.getMemory();
        java.util.ArrayDeque<CodeUnit> units = new java.util.ArrayDeque<>();
        if (anchor != null) {
            CodeUnit cursor = anchor;
            for (int kept = 0; kept < before; ) {
                cursor = listing.getCodeUnitBefore(cursor.getMinAddress());
                if (cursor == null) break;
                if (!loaded(memory, cursor)) continue; // bloc EXTERNAL : jamais dans le listing
                units.addFirst(cursor);
                kept++;
            }
        }
        java.util.Iterator<CodeUnit> forward = listing.getCodeUnits(anchor != null ? anchor.getMinAddress() : at, true);
        for (int kept = 0; kept < after && forward.hasNext(); ) {
            CodeUnit unit = forward.next();
            if (!loaded(memory, unit)) continue;
            units.addLast(unit);
            kept++;
        }
        JsonArray lines = new JsonArray();
        for (CodeUnit unit : units) lines.add(listingLine(unit, memory));
        JsonObject body = new JsonObject();
        body.add("lines", lines);
        return body;
    }

    /** Unité dans un bloc réellement chargé (ni hors mémoire, ni EXTERNAL). */
    private static boolean loaded(Memory memory, CodeUnit unit) {
        MemoryBlock block = memory.getBlock(unit.getMinAddress());
        return block != null && !block.isExternalBlock();
    }

    private JsonObject listingLine(CodeUnit unit, Memory memory) {
        JsonObject line = new JsonObject();
        Address address = unit.getMinAddress();
        line.addProperty("address", address.toString());
        MemoryBlock block = memory.getBlock(address);
        line.addProperty("section", block == null ? "" : block.getName());
        line.addProperty("length", unit.getLength());
        byte[] raw;
        try {
            raw = unit.getBytes();
        } catch (Exception e) {
            raw = new byte[0]; // bloc non initialisé (.bss) : pas d'octets à montrer
        }
        line.addProperty("bytes", hex(raw, LINE_BYTES));
        if (unit instanceof Instruction) {
            Instruction instruction = (Instruction) unit;
            String text = UvDecompiler.instructionText(instruction);
            String mnemonic = instruction.getMnemonicString();
            // mêmes champs qu'ExportModel : la vue ASM et le listing lisent la même instruction
            String operands = text.startsWith(mnemonic) ? text.substring(mnemonic.length()).trim() : text;
            line.addProperty("unit", "code");
            line.addProperty("mnemonic", mnemonic);
            line.addProperty("operands", operands);
            line.addProperty("flow", instruction.getFlowType().getName());
        } else {
            Data data = (Data) unit;
            line.addProperty("unit", data.isDefined() ? "data" : "undefined");
            line.addProperty("mnemonic", data.getMnemonicString());
            String value = data.getDefaultValueRepresentation();
            line.addProperty("operands", value == null ? "" : value);
            line.addProperty("flow", "");
        }
        return line;
    }

    /**
     * `{address, text}` → `{assembled, bytes}` ou `{assembled:false, message}`. Ghidra n'écrit rien :
     * `assembleLine` rend les octets. Un échec d'assemblage est **métier** (réponse ok:true) : la
     * session reste saine, le service rend un 400.
     */
    private JsonObject assemble(JsonObject req) {
        Address address = addressArg(req, "address");
        if (!req.has("text")) throw new IllegalStateException("text requis");
        String text = req.get("text").getAsString();
        JsonObject body = new JsonObject();
        try {
            Assembler assembler = Assemblers.getAssembler(currentProgram);
            byte[] raw = assembleInContext(assembler, address, text);
            body.addProperty("assembled", true);
            body.addProperty("bytes", hex(raw, Integer.MAX_VALUE));
        } catch (Exception e) {
            body.addProperty("assembled", false);
            body.addProperty("message", String.valueOf(e.getMessage()).split("\n")[0]);
        }
        return body;
    }

    /**
     * Assemble avec le **contexte du programme à l'adresse** (G5) : sans lui, `assembleLine(at, text)`
     * prend le contexte par défaut du langage, donc du code ARM (4 octets) à une adresse Thumb.
     * `getContextAt` rend un contexte partiel (bits inconnus) ; `fillMask()` le complète. Si ce chemin
     * échoue (langage sans contexte exploitable), on retombe sur l'assemblage par défaut.
     */
    private byte[] assembleInContext(Assembler assembler, Address address, String text) throws Exception {
        if (assembler instanceof AbstractSleighAssembler) {
            AbstractSleighAssembler sleigh = (AbstractSleighAssembler) assembler;
            try {
                return sleigh.assembleLine(address, text, sleigh.getContextAt(address).fillMask());
            } catch (Exception contextual) {
                try {
                    return assembler.assembleLine(address, text);
                } catch (Exception plain) {
                    throw contextual; // le message du chemin contextuel est le plus fidèle
                }
            }
        }
        return assembler.assembleLine(address, text);
    }

    /** `{address, length}` → `{bytes}` (hex) : les octets **du programme** (patchs compris), tronqués au bloc initialisé. */
    private JsonObject readBytes(JsonObject req) throws Exception {
        Address address = addressArg(req, "address");
        int length = intArg(req, "length", 16, MAX_BYTES);
        Memory memory = currentProgram.getMemory();
        byte[] raw = new byte[length];
        int read = 0;
        while (read < length) {
            Address cursor;
            try {
                cursor = address.add(read);
            } catch (Exception e) {
                break;
            }
            if (!memory.getLoadedAndInitializedAddressSet().contains(cursor)) break;
            try {
                int got = memory.getBytes(cursor, raw, read, length - read);
                if (got <= 0) break;
                read += got;
            } catch (Exception e) {
                break;
            }
        }
        JsonObject body = new JsonObject();
        body.addProperty("bytes", hex(java.util.Arrays.copyOf(raw, read), Integer.MAX_VALUE));
        return body;
    }

    /**
     * `{address, hex}` → `{changed}` : écrit des octets dans le programme (patch **ou** annulation de
     * patch) avec la transaction et la sauvegarde d'une édition (`apply`) : le listing, la vue ASM et la
     * décompilation les voient. Idempotent : des octets déjà présents ne changent rien (`changed:false`,
     * ni transaction ni sauvegarde), ce qui rend la resynchronisation du service gratuite.
     */
    private JsonObject writeBytes(JsonObject req) throws Exception {
        Address address = addressArg(req, "address");
        if (!req.has("hex")) throw new IllegalStateException("hex requis");
        String want = req.get("hex").getAsString().replaceAll("\\s", "").toLowerCase();
        if (want.isEmpty() || want.length() % 2 != 0 || !want.matches("[0-9a-f]+")) {
            throw new IllegalStateException("hex invalide");
        }
        int length = want.length() / 2;
        JsonObject probe = new JsonObject();
        probe.addProperty("address", address.toString());
        probe.addProperty("length", length);
        JsonObject body = new JsonObject();
        if (readBytes(probe).get("bytes").getAsString().equals(want)) {
            body.addProperty("changed", false);
            return body;
        }
        JsonObject intent = new JsonObject();
        intent.addProperty("action", "patch-bytes");
        intent.addProperty("target", "/address/0x" + address.toString().replaceFirst("^0+(?=.)", ""));
        intent.addProperty("value", want);
        JsonObject apply = new JsonObject();
        apply.add("intent", intent);
        apply.addProperty("outDir", System.getProperty("java.io.tmpdir"));
        String log = apply(apply).get("log").getAsString();
        if (log.contains("ApplyEdit: ERROR")) throw new IllegalStateException(log.substring(log.indexOf("ApplyEdit: ERROR")).split("\n")[0]);
        body.addProperty("changed", true);
        return body;
    }

    // ---- G6 : gestionnaire de types (docs/CONTRACT-types.md § « Session Java ») ----

    /**
     * `types.*`. Lecture (liste, détail, dryRun, liste d'archives) : ni transaction ni sauvegarde.
     * Écriture : même discipline qu'`apply` — une écriture = une transaction = une sauvegarde ; un échec
     * (`UvTypes.Fail` ou autre) annule tout ce que la requête avait commencé ; jamais de session sans
     * transaction ouverte.
     */
    private JsonObject types(String op, JsonObject req) throws Exception {
        boolean dryRun = req.has("dryRun") && !req.get("dryRun").isJsonNull() && req.get("dryRun").getAsBoolean();
        boolean archiveList = op.equals("types.archive") && req.has("action") && req.get("action").getAsString().equals("list");
        boolean readOnly = op.equals("types.list") || op.equals("types.get") || archiveList
            || (dryRun && (op.equals("types.define") || op.equals("types.parseHeader")));
        ApplyEdit edit = new ApplyEdit();
        edit.set(getState(), monitor, writer);
        UvTypes types = new UvTypes(currentProgram, monitor, edit);
        if (readOnly) return runTypes(types, op, req);

        closeDecompiler(); // le programme va changer
        closeTx(true);
        openTx(); // la transaction de l'écriture
        boolean committed = false;
        JsonObject body;
        try {
            body = runTypes(types, op, req);
            committed = true;
        } finally {
            closeTx(committed);
            try {
                if (committed && currentProgram.isChanged()) currentProgram.save("uv", monitor);
            } finally {
                openTx();
            }
        }
        System.out.flush();
        return body;
    }

    private JsonObject runTypes(UvTypes types, String op, JsonObject req) throws Exception {
        switch (op) {
            case "types.list": return types.list(req);
            case "types.get": return types.get(req);
            case "types.define": return types.define(req, false);
            case "types.parseHeader": return types.define(req, true);
            case "types.delete": return types.delete(req);
            case "types.apply": return types.apply(req);
            case "types.autoStruct": return types.autoStruct(req);
            default: return types.archive(req);
        }
    }

    // ---- G7 : attributs de fonction et frame de pile (docs/CONTRACT-function-attrs.md § 1) ----

    /**
     * `function.*` et `types.targetType`. Lecture (info, frame, targetType) : ni transaction ni sauvegarde.
     * Écriture (set, frameEdit) : même discipline que `types()` — une requête = une transaction = une
     * sauvegarde ; un échec annule tout. Une écriture sans effet (`before === after`) ne sauvegarde rien
     * (`isChanged()` reste faux).
     */
    private JsonObject function(String op, JsonObject req) throws Exception {
        boolean readOnly = !(op.equals("function.set") || op.equals("function.frameEdit"));
        ApplyEdit edit = new ApplyEdit();
        edit.set(getState(), monitor, writer);
        UvFunction functions = new UvFunction(currentProgram, monitor, edit, new UvTypes(currentProgram, monitor, edit));
        if (readOnly) return runFunction(functions, op, req);

        closeDecompiler(); // le programme va changer
        closeTx(true);
        openTx(); // la transaction de l'écriture
        boolean committed = false;
        JsonObject body;
        try {
            body = runFunction(functions, op, req);
            committed = true;
        } finally {
            closeTx(committed);
            try {
                if (committed && currentProgram.isChanged()) currentProgram.save("uv", monitor);
            } finally {
                openTx();
            }
        }
        System.out.flush();
        return body;
    }

    private JsonObject runFunction(UvFunction functions, String op, JsonObject req) throws Exception {
        switch (op) {
            case "function.info": return functions.info(req);
            case "function.set": return functions.set(req);
            case "function.frame": return functions.frame(req);
            case "function.frameEdit": return functions.frameEdit(req);
            default: return functions.targetType(req);
        }
    }

    /**
     * `decompiler.*` (G8). `slice` = lecture (ni transaction ni sauvegarde, décompilateur de la session). Écritures
     * (convert, equate, splitVar, mergeVars, callOverride, restore) : même discipline que `function()` — une requête =
     * une transaction = une sauvegarde ; un échec annule tout.
     */
    private JsonObject decompilerOp(String op, JsonObject req) throws Exception {
        ApplyEdit edit = new ApplyEdit();
        edit.set(getState(), monitor, writer);
        UvTypes types = new UvTypes(currentProgram, monitor, edit);
        if (op.equals("decompiler.slice")) {
            if (decompiler == null) decompiler = edit.openDecompiler();
            return new UvDecompiler(currentProgram, monitor, edit, types, decompiler).run(op, req);
        }
        closeDecompiler(); // le programme va changer
        closeTx(true);
        openTx(); // la transaction de l'écriture
        boolean committed = false;
        JsonObject body;
        try {
            body = new UvDecompiler(currentProgram, monitor, edit, types, null).run(op, req);
            committed = true;
        } finally {
            closeTx(committed);
            try {
                if (committed && currentProgram.isChanged()) currentProgram.save("uv", monitor);
            } finally {
                openTx();
            }
        }
        System.out.flush();
        return body;
    }

    /**
     * `symbols.*` (G9). Lecture (tree, comments, bookmarks) : ni transaction ni sauvegarde. Écritures : même discipline
     * que `function()` — une requête = une transaction = une sauvegarde ; un échec annule tout.
     */
    private JsonObject symbolsOp(String op, JsonObject req) throws Exception {
        UvSymbols symbols = new UvSymbols(currentProgram, monitor);
        if (UvSymbols.isReadOnly(op)) return symbols.run(op, req);
        closeDecompiler(); // le programme va changer
        closeTx(true);
        openTx(); // la transaction de l'écriture
        boolean committed = false;
        JsonObject body;
        try {
            body = symbols.run(op, req);
            committed = true;
        } finally {
            closeTx(committed);
            try {
                if (committed && currentProgram.isChanged()) currentProgram.save("uv", monitor);
            } finally {
                openTx();
            }
        }
        System.out.flush();
        return body;
    }

    private void closeDecompiler() {
        if (decompiler != null) {
            decompiler.dispose();
            decompiler = null;
        }
    }

    /** `{intentPath | intent, outDir}` → `{log}`. Une édition = une transaction = une sauvegarde. */
    private JsonObject apply(JsonObject req) throws Exception {
        String intentJson;
        if (req.has("intentPath")) {
            intentJson = new String(Files.readAllBytes(new File(req.get("intentPath").getAsString()).toPath()), StandardCharsets.UTF_8);
        } else if (req.has("intent")) {
            intentJson = gson.toJson(req.get("intent"));
        } else {
            throw new IllegalStateException("apply: intentPath ou intent requis");
        }
        File outDir = new File(req.get("outDir").getAsString());

        closeDecompiler(); // le programme va changer
        closeTx(true);
        openTx(); // la transaction de l'édition (le headless a déjà été fermé ci-dessus)
        boolean committed = false;
        String log;
        try {
            ApplyEdit edit = new ApplyEdit();
            edit.set(getState(), monitor, writer);
            log = edit.applyIntent(intentJson, outDir);
            committed = true;
        } finally {
            closeTx(committed); // exception : l'édition à moitié faite est annulée
            try {
                if (committed && currentProgram.isChanged()) currentProgram.save("uv", monitor);
            } finally {
                openTx(); // jamais de session sans transaction ouverte
            }
        }
        System.out.flush(); // le journal d'ApplyEdit part sur stdout (writer est null en headless) : aucune ligne entamée avant la réponse
        JsonObject body = new JsonObject();
        body.addProperty("log", log);
        return body;
    }

    private void save() throws Exception {
        closeDecompiler();
        closeTx(true);
        try {
            if (currentProgram.isChanged()) currentProgram.save("uv", monitor);
        } finally {
            openTx();
        }
    }

    private void closeTx(boolean commit) {
        if (txOpen) {
            end(commit);
            txOpen = false;
        }
    }

    private void openTx() {
        if (!txOpen) {
            start();
            txOpen = true;
        }
    }

    private JsonObject prop(String key, boolean value) {
        JsonObject o = new JsonObject();
        o.addProperty(key, value);
        return o;
    }

    private JsonObject error(String code, String message) {
        JsonObject o = new JsonObject();
        o.addProperty("code", code);
        o.addProperty("message", message);
        return o;
    }

    private synchronized void reply(String id, boolean ok, JsonObject body) {
        JsonObject out = new JsonObject();
        if (id == null) out.add("id", JsonNull.INSTANCE); else out.addProperty("id", id);
        out.addProperty("ok", ok);
        out.add("body", body);
        protocolOut.println(TAG + gson.toJson(out));
        protocolOut.flush();
    }
}
