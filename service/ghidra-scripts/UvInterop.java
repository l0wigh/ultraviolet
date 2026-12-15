// Interopérabilité (G13, docs/CONTRACT-interop.md §4) : archive .gzf, annotations SARIF, source C.
// Helper du scriptPath (pas un script) : UvServer l'instancie une fois et lui passe `interop.*`.
// Les chemins sont absolus (dans le conteneur) ; le service les choisit et les supprime.
//
// Transactions : la session garde une transaction de script ouverte. Les exports lisent un état
// sauvegardé (`hostSave()` d'abord : la base sur disque = l'état courant) ; l'archive est écrite
// transaction fermée (saveToPackedFile la refuse sinon), puis la transaction est rouverte quoi
// qu'il arrive. L'import SARIF a sa propre transaction (une requête = une transaction = une
// sauvegarde ; un échec annule tout), comme `apply`.
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.stream.JsonReader;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.util.Option;
import ghidra.app.util.exporter.CppExporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import sarif.SarifProgramOptions;
import sarif.managers.ProgramInfo;
import sarif.managers.ProgramSarifMgr;

public class UvInterop {
    private static final String INVALID_SARIF = "This file is not a valid annotations file.";
    private static final String UNABLE_MARKER = "Unable to decompile '";

    private final UvServer host;

    UvInterop(UvServer host) { this.host = host; }

    JsonObject run(String op, JsonObject req) throws Exception {
        switch (op) {
            case "interop.exportGzf": return exportGzf(req);
            case "interop.exportSarif": return exportSarif(req);
            case "interop.importSarif": return importSarif(req);
            case "interop.exportC": return exportC(req);
            default: throw new UvTypes.Fail("unknown-op", "Unknown operation: " + op);
        }
    }

    private static File pathArg(JsonObject req) throws UvTypes.Fail {
        if (!req.has("path") || req.get("path").isJsonNull() || req.get("path").getAsString().isBlank()) {
            throw new UvTypes.Fail("bad-request", "path required");
        }
        File file = new File(req.get("path").getAsString());
        if (!file.isAbsolute()) throw new UvTypes.Fail("bad-request", "path must be absolute");
        return file;
    }

    private static void prepareTarget(File file) throws UvTypes.Fail {
        File parent = file.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new UvTypes.Fail("export-failed", "The export folder cannot be created.");
        }
        if (file.exists() && !file.delete()) throw new UvTypes.Fail("export-failed", "The export file cannot be replaced.");
    }

    // ---------------------------------------------------------------- interop.exportGzf

    /** `{path}` → `{path, bytes}` : `saveToPackedFile` du programme courant (sauvegardé d'abord, transaction fermée). */
    private JsonObject exportGzf(JsonObject req) throws Exception {
        File file = pathArg(req);
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();
        prepareTarget(file);
        host.hostSave(); // l'état courant est sur disque ; la transaction du script est rouverte
        host.hostCloseTx(true);
        try {
            program.saveToPackedFile(file, monitor);
        } catch (Exception e) {
            file.delete();
            throw new UvTypes.Fail("export-failed", "The archive could not be written: " + describe(e));
        } finally {
            host.hostOpenTx(); // jamais de session sans transaction ouverte
        }
        if (!file.isFile() || file.length() == 0) {
            file.delete();
            throw new UvTypes.Fail("export-failed", "The archive is empty.");
        }
        JsonObject body = new JsonObject();
        body.addProperty("path", file.getPath());
        body.addProperty("bytes", file.length());
        return body;
    }

    // ---------------------------------------------------------------- interop.exportSarif

    /** `{path}` → `{path, bytes, functions, symbols, comments}` : toutes les options SARIF sauf « Memory Contents » (les octets). */
    private JsonObject exportSarif(JsonObject req) throws Exception {
        File file = pathArg(req);
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();
        prepareTarget(file);
        host.hostSave(); // même état que l'archive : ce qui est exporté est ce qui est sur disque
        SarifProgramOptions options = new SarifProgramOptions();
        options.setMemoryContents(false);
        File bytesSibling = new File(file.getPath() + ".bytes");
        try {
            new ProgramSarifMgr(program, file, new MessageLog()).write(program, program.getMemory(), monitor, options);
        } catch (Exception e) {
            file.delete();
            throw new UvTypes.Fail("export-failed", "The annotations could not be written: " + describe(e));
        } finally {
            if (bytesSibling.exists()) bytesSibling.delete(); // jamais d'octets du binaire à côté du fichier
        }
        if (!file.isFile() || file.length() == 0) {
            file.delete();
            throw new UvTypes.Fail("export-failed", "The annotations file is empty.");
        }
        JsonObject body = new JsonObject();
        body.addProperty("path", file.getPath());
        body.addProperty("bytes", file.length());
        body.addProperty("functions", countFunctions(program));
        body.addProperty("symbols", program.getSymbolTable().getNumSymbols());
        body.addProperty("comments", countComments(program));
        return body;
    }

    /** Fonctions du programme (comme le modèle exporté) : sans les fonctions externes, que `getFunctionCount` compte. */
    private static int countFunctions(Program program) {
        int count = 0;
        for (FunctionIterator it = program.getFunctionManager().getFunctions(true); it.hasNext(); it.next()) count++;
        return count;
    }

    private static int countComments(Program program) {
        int count = 0;
        java.util.Iterator<ghidra.program.model.address.Address> it =
            program.getListing().getCommentAddressIterator(program.getMemory(), true);
        while (it.hasNext()) {
            ghidra.program.model.address.Address address = it.next();
            for (CommentType type : CommentType.values()) {
                if (program.getListing().getComment(type, address) != null) count++;
            }
        }
        return count;
    }

    // ---------------------------------------------------------------- interop.importSarif

    /**
     * `{path}` → `{functions}`. Options : Memory Blocks, Memory Contents, Relocation Table, Entry Points et External
     * Libraries coupés ; le reste actif, tous les « Overwrite … Conflicts » actifs. Une transaction, puis sauvegarde ;
     * un fichier illisible, non SARIF ou pour un autre programme → `invalid-sarif` (rien n'est modifié).
     */
    private JsonObject importSarif(JsonObject req) throws Exception {
        File file = pathArg(req);
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();
        if (!file.isFile() || !file.canRead() || file.length() == 0) throw new UvTypes.Fail("invalid-sarif", INVALID_SARIF);

        ProgramSarifMgr mgr = new ProgramSarifMgr(program, file, new MessageLog());
        ProgramInfo info;
        try {
            info = mgr.getProgramInfo(); // lit et analyse le fichier : c'est ici qu'un fichier non SARIF échoue
        } catch (Throwable e) {
            throw new UvTypes.Fail("invalid-sarif", INVALID_SARIF);
        }
        if (info == null || info.languageID == null || !info.languageID.equals(program.getLanguageID())) {
            throw new UvTypes.Fail("invalid-sarif", "This annotations file is for a different program.");
        }
        List<Option> options = importOptions();

        host.hostCloseDecompiler(); // le programme va changer
        host.hostCloseTx(true);
        host.hostOpenTx(); // la transaction de l'import (celle du script vient d'être validée)
        boolean committed = false;
        try {
            mgr.setOptions(options, true);
            mgr.read(program, monitor);
            applyFunctionNames(program, file);
            committed = true;
        } catch (Exception e) {
            // ProgramSarifMgr.read ne garde pas la cause (« SARIF Read Cancelled ») : le contenu n'a pas pu être appliqué
            throw new UvTypes.Fail("invalid-sarif", INVALID_SARIF);
        } finally {
            host.hostCloseTx(committed); // échec : tout est annulé
            try {
                if (committed) host.hostSave();
            } finally {
                host.hostOpenTx(); // jamais de session sans transaction ouverte
            }
        }
        System.out.flush();
        JsonObject body = new JsonObject();
        body.addProperty("functions", countFunctions(program));
        return body;
    }

    /**
     * Ghidra ne rend pas les noms de fonctions : sur une fonction déjà présente (créée à l'import du binaire)
     * `FunctionsSarifMgr.setName` appelle `Symbol.setName(nom, DEFAULT)`, refusé et avalé ; le nom renommé
     * n'arrive alors que comme étiquette secondaire. On relit donc les résultats « Function » du fichier
     * (en flux : pas de chargement complet) et on applique le nom. Un nom de source DEFAULT, un nom avec espace de
     * noms, une fonction externe ou absente sont laissés tels quels ; une erreur sur une fonction n'arrête pas les autres.
     */
    private static void applyFunctionNames(Program program, File file) throws IOException {
        try (JsonReader in = new JsonReader(new java.io.InputStreamReader(Files.newInputStream(file.toPath()), StandardCharsets.UTF_8))) {
            in.beginObject();
            while (in.hasNext()) {
                if (!in.nextName().equals("runs")) { in.skipValue(); continue; }
                in.beginArray();
                if (in.hasNext()) {
                    in.beginObject();
                    while (in.hasNext()) {
                        if (!in.nextName().equals("results")) { in.skipValue(); continue; }
                        in.beginArray();
                        while (in.hasNext()) {
                            JsonElement result = JsonParser.parseReader(in);
                            if (result.isJsonObject() && "FUNCTIONS".equals(string(result.getAsJsonObject(), "ruleId"))) {
                                applyFunctionName(program, result.getAsJsonObject());
                            }
                        }
                        in.endArray();
                    }
                    in.endObject();
                }
                while (in.hasNext()) in.skipValue();
                in.endArray();
            }
        }
    }

    private static void applyFunctionName(Program program, JsonObject result) {
        try {
            JsonObject props = result.getAsJsonObject("properties").getAsJsonObject("additionalProperties");
            String name = string(props, "name");
            String location = string(props, "location");
            String source = string(props, "sourceType");
            String namespace = string(props, "namespace");
            if (name == null || location == null || source == null || source.equals("DEFAULT")) return;
            if (namespace != null && !namespace.isEmpty() && !namespace.equals("Global")) return;
            if (props.has("isExternal") && props.get("isExternal").getAsBoolean()) return;
            ghidra.program.model.address.Address entry = program.getAddressFactory().getAddress(location);
            Function function = entry == null ? null : program.getFunctionManager().getFunctionAt(entry);
            if (function == null || function.getName().equals(name)) return;
            for (Symbol symbol : program.getSymbolTable().getSymbols(entry)) {
                if (symbol.getName().equals(name) && symbol.getSymbolType() == SymbolType.LABEL) symbol.delete(); // l'étiquette secondaire que l'import vient de poser
            }
            function.setName(name, SourceType.valueOf(source));
        } catch (Exception e) {
            // nom invalide ou en conflit : la fonction garde son nom, le reste de l'import continue
        }
    }

    private static String string(JsonObject object, String key) {
        JsonElement element = object.get(key);
        return element == null || element.isJsonNull() ? null : element.getAsString();
    }

    private static List<Option> importOptions() {
        List<Option> out = new ArrayList<>();
        for (Option option : new SarifProgramOptions().getOptions(true)) {
            String name = option.getName();
            // SarifProgramOptions.setOptions range ces deux libellés dans « External Libraries » (défaut de Ghidra) :
            // les passer rallumerait les bibliothèques externes. Ils ne servent qu'à un import de programme neuf.
            if (name.startsWith("Apply Processor Defined") || name.startsWith("Anchor Processor Defined")) continue;
            switch (name) {
                case "Memory Blocks": case "Memory Contents": case "Relocation Table": case "Entry Points": case "External Libraries":
                    option.setValue(Boolean.FALSE);
                    break;
                default:
                    option.setValue(Boolean.TRUE); // le reste, dont les « Overwrite … Conflicts »
            }
            out.add(option);
        }
        return out;
    }

    // ---------------------------------------------------------------- interop.exportC

    /**
     * `{path}` → `{path, bytes, functions, errors}` : `path` = `.zip` à créer ; il contient `<base>.c` et `<base>.h`
     * (`<base>` = nom du zip sans `.zip`, sans `-c`). `functions` = fonctions du programme entier traitées par
     * l'export ; `errors` = fonctions que le décompilateur n'a pas pu décompiler (commentaire dans le `.c`).
     */
    private JsonObject exportC(JsonObject req) throws Exception {
        File zip = pathArg(req);
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();
        String base = zip.getName().replaceFirst("(?i)\\.zip$", "").replaceFirst("-c$", "");
        if (base.isEmpty()) base = "program";
        prepareTarget(zip);
        host.hostSave(); // la décompilation lit la base : on la veut à jour (et sans modification en attente)

        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(program);
        options.setCommentStyle(DecompileOptions.CommentStyleEnum.CPPStyle);
        options.setWARNCommentIncluded(true); // une fonction non décompilée laisse « Unable to decompile » dans le .c : c'est ce qu'on compte

        int functions = countFunctions(program);

        File dir = Files.createTempDirectory("uvc").toFile();
        try {
            File cFile = new File(dir, base + ".c");
            File hFile = new File(dir, base + ".h");
            boolean done;
            try {
                // en-tête + fichier C, types et globales émis, aucun filtre d'étiquettes de fonction
                done = new CppExporter(options, true, true, true, true, true, null).export(cFile, program, null, monitor);
            } catch (Exception e) {
                throw new UvTypes.Fail("export-failed", "The C source could not be written: " + describe(e));
            }
            if (!done || !cFile.isFile()) throw new UvTypes.Fail("export-failed", "The C source could not be written.");
            if (!hFile.isFile()) Files.write(hFile.toPath(), new byte[0]);
            int errors = countOccurrences(cFile, UNABLE_MARKER);
            try {
                zip(zip, cFile, hFile);
            } catch (IOException e) {
                zip.delete();
                throw new UvTypes.Fail("export-failed", "The zip file could not be written: " + describe(e));
            }
            JsonObject body = new JsonObject();
            body.addProperty("path", zip.getPath());
            body.addProperty("bytes", zip.length());
            body.addProperty("functions", functions);
            body.addProperty("errors", errors);
            return body;
        } finally {
            deleteTree(dir);
        }
    }

    private static void zip(File zip, File... files) throws IOException {
        try (OutputStream raw = Files.newOutputStream(zip.toPath()); ZipOutputStream out = new ZipOutputStream(raw)) {
            for (File file : files) {
                out.putNextEntry(new ZipEntry(file.getName()));
                Files.copy(file.toPath(), out);
                out.closeEntry();
            }
        }
    }

    private static int countOccurrences(File file, String marker) throws IOException {
        String text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
        int count = 0;
        for (int at = text.indexOf(marker); at >= 0; at = text.indexOf(marker, at + marker.length())) count++;
        return count;
    }

    private static void deleteTree(File dir) {
        File[] children = dir.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        dir.delete();
    }

    private static String describe(Throwable e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message.split("\n")[0];
    }
}
