// FunctionID : application des bases, construction d'une base utilisateur (G11, docs/CONTRACT-analysis.md §3 et §6).
// Helper du scriptPath (pas un script) : UvServer l'instancie une fois et lui passe `fid.apply` / `fid.populate`.
// Les adresses échangées sont des adresses GHIDRA (`0x106920`) : le service les convertit.
//
// Bases : celles de Ghidra (`Features/FunctionID/data/*.fidbf`, MSVC seulement, « shipped ») et celles du volume
// (`UV_FID_DIR`, défaut `/data/fid`, `*.fidb|*.fidbf`, « user »). Tout passe par `FidFileManager` (singleton du
// processus, ses préférences ne vivent qu'en mémoire en headless) : on y ajoute les fichiers du volume, on n'active
// que les bases demandées et applicables au programme, puis on laisse `ApplyFidEntriesCommand` (le code de l'analyseur
// `Function ID`) renommer. Une fonction qui porte déjà un nom utilisateur ou importé n'est jamais renommée
// (sauf option « Always Apply FID Labels » du programme).
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import ghidra.feature.fid.cmd.ApplyFidEntriesCommand;
import ghidra.feature.fid.db.FidDB;
import ghidra.feature.fid.db.FidFile;
import ghidra.feature.fid.db.FidFileManager;
import ghidra.feature.fid.db.FidFilter;
import ghidra.feature.fid.db.FidProgramID;
import ghidra.feature.fid.db.FidQueryService;
import ghidra.feature.fid.service.FidPopulateResult;
import ghidra.feature.fid.service.FidSearchResult;
import ghidra.feature.fid.service.FidService;
import ghidra.framework.model.DomainFile;
import ghidra.framework.options.Options;
import ghidra.framework.preferences.Preferences;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

public class UvFid {
    private static final int MAX_FUNCTIONS = 200;
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final String NO_DATABASE = "No function ID database applies to this program";

    private final UvServer host;

    UvFid(UvServer host) { this.host = host; }

    JsonObject run(String op, JsonObject req) throws Exception {
        try {
            switch (op) {
                case "fid.apply": return apply(req);
                case "fid.populate": return populate(req);
                default: throw new UvTypes.Fail("unknown-op", "Unknown operation: " + op);
            }
        } finally {
            releaseUserFiles();
        }
    }

    /**
     * FidFileManager recopie sa liste de bases utilisateur dans les préférences Ghidra du processus (fichier
     * `preferences` du dossier utilisateur, persistant). Les bases du volume sont redécouvertes à chaque requête :
     * on les retire en sortie pour ne rien laisser dans les préférences (sinon l'analyseur `Function ID` appliquerait,
     * à chaque import suivant et même après suppression du volume, des chemins devenus périmés).
     */
    private static void releaseUserFiles() {
        FidFileManager manager = FidFileManager.getInstance();
        for (FidFile file : new ArrayList<>(manager.getFidFiles())) {
            if (!file.isInstalled()) manager.removeUserFile(file);
        }
        try {
            Preferences.store(); // un import (analyse) antérieur a pu écrire la liste sur disque : on l'efface aussi
        } catch (RuntimeException e) {
            // préférences illisibles ou en lecture seule : sans conséquence pour la requête
        }
    }

    // ---------------------------------------------------------------- volume

    /** Dossier des bases utilisateur : variable d'environnement `UV_FID_DIR` (propriété `uv.fid.dir` en secours), défaut `/data/fid`. */
    static File fidDir() {
        String dir = System.getenv("UV_FID_DIR");
        if (dir == null || dir.isBlank()) dir = System.getProperty("uv.fid.dir");
        if (dir == null || dir.isBlank()) dir = "/data/fid";
        return new File(dir);
    }

    /**
     * Aligne le gestionnaire sur le volume : les `*.fidb|*.fidbf` du dossier sont ajoutés (idempotent) ; une base
     * utilisateur dont le fichier a disparu est retirée (sinon l'ouverture d'une requête échouerait).
     */
    private static void syncUserFiles(FidFileManager manager) {
        for (FidFile file : new ArrayList<>(manager.getFidFiles())) {
            if (!file.isInstalled() && !new File(file.getPath()).isFile()) manager.removeUserFile(file);
        }
        File[] files = fidDir().listFiles((dir, name) -> name.endsWith(FidFile.FID_PACKED_DATABASE_FILE_EXTENSION)
            || name.endsWith(FidFile.FID_RAW_DATABASE_FILE_EXTENSION));
        if (files == null) return;
        java.util.Arrays.sort(files);
        for (File file : files) {
            if (file.isFile()) manager.addUserFidFile(file.getAbsoluteFile()); // null si invalide : ignorée
        }
    }

    private static String address(Function function) {
        return "0x" + Long.toHexString(function.getEntryPoint().getOffset());
    }

    private static String string(JsonObject req, String key) {
        JsonElement e = req.get(key);
        return e == null || e.isJsonNull() ? null : e.getAsString();
    }

    private static boolean has(FidFile file, String name) {
        return file.getName().equals(name) || file.getBaseName().equals(name);
    }

    // ---------------------------------------------------------------- fid.apply

    private JsonObject apply(JsonObject req) throws Exception {
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();
        List<String> wanted = new ArrayList<>();
        if (req.has("databases") && req.get("databases").isJsonArray()) {
            for (JsonElement e : req.getAsJsonArray("databases")) wanted.add(e.getAsString());
        }

        Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
        FidService service = new FidService();
        float score = floatOption(options, "Function ID.Instruction Count Threshold", service.getDefaultScoreThreshold());
        float multi = floatOption(options, "Function ID.Multiple Match Threshold", service.getDefaultMultiNameThreshold());
        boolean always = booleanOption(options, "Function ID.Always Apply FID Labels", false);
        boolean bookmarks = booleanOption(options, "Function ID.Create Analysis Bookmarks", true);
        boolean ignoreFilters = booleanOption(options, "Function ID.Ignore Database Filters", false);

        FidFileManager manager = FidFileManager.getInstance();
        syncUserFiles(manager);
        List<FidFile> all = manager.getFidFiles();
        for (String name : wanted) {
            boolean known = false;
            for (FidFile file : all) known |= has(file, name);
            if (!known) throw new UvTypes.Fail("unknown-database", "Unknown function ID database: " + name);
        }
        FidProgramID programId = new FidProgramID(program, ignoreFilters);
        List<FidFile> applicable = new ArrayList<>();
        for (FidFile file : all) {
            boolean selected = wanted.isEmpty();
            for (String name : wanted) selected |= has(file, name);
            if (selected && file.canProcess(programId)) applicable.add(file);
        }

        JsonObject body = new JsonObject();
        JsonArray databases = new JsonArray();
        JsonArray functions = new JsonArray();
        body.addProperty("renamed", 0);
        body.addProperty("scanned", 0);
        body.add("databases", databases);
        body.add("functions", functions);
        if (applicable.isEmpty()) {
            body.addProperty("message", NO_DATABASE);
            return body;
        }

        Map<FidFile, Boolean> wasActive = new LinkedHashMap<>();
        for (FidFile file : all) wasActive.put(file, file.isActive());
        try {
            // 1. combien de fonctions chaque base reconnaît (une passe de recherche par base, sans écriture)
            Map<FidFile, Integer> matches = new HashMap<>();
            for (FidFile file : applicable) {
                activateOnly(all, file);
                int count = 0;
                try (FidQueryService query = service.openFidQueryService(programId, false)) {
                    List<FidSearchResult> results = service.processProgram(program, query, score, monitor);
                    if (results != null) {
                        for (FidSearchResult result : results) {
                            if (!result.matches.isEmpty() && !result.function.isThunk()) count++;
                        }
                    }
                }
                matches.put(file, count);
            }
            for (FidFile file : all) file.setActive(applicable.contains(file));

            // 2. l'application elle-même, toutes les bases retenues ensemble (comme l'analyseur)
            Map<Long, String> before = new TreeMap<>();
            FunctionIterator iterator = program.getFunctionManager().getFunctions(true);
            for (Function function : iterator) {
                if (function.isExternal()) continue;
                before.put(function.getEntryPoint().getOffset(), function.getName());
            }
            host.hostCloseDecompiler(); // le programme va changer
            host.hostCloseTx(true);
            host.hostOpenTx(); // la transaction de l'écriture
            boolean committed = false;
            List<String[]> renames = new ArrayList<>();
            try {
                ApplyFidEntriesCommand cmd = new ApplyFidEntriesCommand(program.getMemory().getExecuteSet(), score, multi, always,
                    bookmarks, ignoreFilters);
                cmd.applyTo(program, monitor);
                FunctionIterator after = program.getFunctionManager().getFunctions(true);
                for (Function function : after) {
                    if (function.isExternal()) continue;
                    String old = before.get(function.getEntryPoint().getOffset());
                    if (old != null && !old.equals(function.getName())) {
                        renames.add(new String[] {address(function), old, function.getName()});
                    }
                }
                committed = true;
            } finally {
                host.hostCloseTx(committed);
                try {
                    if (committed && !renames.isEmpty()) host.hostSave();
                } finally {
                    host.hostOpenTx(); // jamais de session sans transaction ouverte
                }
            }
            System.out.flush();

            renames.sort(Comparator.comparingLong(r -> Long.decode(r[0])));
            body.addProperty("renamed", renames.size());
            body.addProperty("scanned", before.size());
            for (FidFile file : applicable) {
                JsonObject database = new JsonObject();
                database.addProperty("name", file.getName());
                database.addProperty("source", file.isInstalled() ? "shipped" : "user");
                database.addProperty("matches", matches.get(file));
                databases.add(database);
            }
            for (String[] rename : renames) {
                if (functions.size() >= MAX_FUNCTIONS) break;
                JsonObject row = new JsonObject();
                row.addProperty("address", rename[0]);
                row.addProperty("before", rename[1]);
                row.addProperty("after", rename[2]);
                functions.add(row);
            }
            return body;
        } finally {
            for (Map.Entry<FidFile, Boolean> entry : wasActive.entrySet()) entry.getKey().setActive(entry.getValue());
        }
    }

    private static void activateOnly(List<FidFile> all, FidFile only) {
        for (FidFile file : all) file.setActive(file.equals(only));
    }

    private static float floatOption(Options options, String name, float fallback) {
        try {
            return options.getFloat(name, fallback);
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    private static boolean booleanOption(Options options, String name, boolean fallback) {
        try {
            return options.getBoolean(name, fallback);
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    // ---------------------------------------------------------------- fid.populate

    private JsonObject populate(JsonObject req) throws Exception {
        String name = string(req, "name");
        if (name == null || !NAME.matcher(name).matches()) {
            throw new UvTypes.Fail("invalid-name", "Invalid database name: use 1 to 64 letters, digits, '.', '_' or '-'");
        }
        String library = string(req, "library");
        String version = string(req, "version");
        if (library == null || library.isBlank()) library = name;
        if (version == null || version.isBlank()) version = "1.0";
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();

        File dir = fidDir();
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new UvTypes.Fail("fid-dir-unwritable", "Cannot create the function ID folder: " + dir);
        }
        File target = new File(dir, name + FidFile.FID_PACKED_DATABASE_FILE_EXTENSION).getAbsoluteFile();
        FidFileManager manager = FidFileManager.getInstance();
        syncUserFiles(manager);
        FidFile existing = find(manager, target);
        if (existing != null) manager.removeUserFile(existing); // reconstruire = remplacer
        if (target.exists() && !target.delete()) {
            throw new UvTypes.Fail("fid-dir-unwritable", "Cannot replace the existing database: " + target);
        }
        manager.createNewFidDatabase(target);
        FidFile created = find(manager, target);
        if (created == null) throw new UvTypes.Fail("fid-populate-failed", "The new database could not be opened");

        DomainFile domainFile = program.getDomainFile();
        List<DomainFile> files = new ArrayList<>();
        files.add(domainFile);
        FidFilter filter = new FidFilter(program.getLanguageID().getIdAsString(),
            program.getCompilerSpec().getCompilerSpecID().getIdAsString(), null);
        int added = 0;
        boolean ok = false;
        try {
            FidDB db = created.getFidDB(true);
            try {
                FidPopulateResult result = new FidService().createNewLibraryFromPrograms(db, library, version, "default", files,
                    null, filter, null, null, monitor);
                if (result != null) {
                    added = result.getTotalAdded();
                    if (added > 0) {
                        db.saveDatabase("Saving", monitor);
                        ok = true;
                    }
                }
            } finally {
                db.close();
            }
        } finally {
            if (!ok) { // pas de base à moitié écrite
                manager.removeUserFile(created);
                target.delete();
            }
        }
        if (!ok) throw new UvTypes.Fail("no-named-functions", "The program has no named functions to add to a database");
        // FidFile met en cache les langages pris en charge (vides tant que la base l'était) : on la ré-enregistre.
        manager.removeUserFile(created);
        manager.addUserFidFile(target);
        JsonObject body = new JsonObject();
        body.addProperty("name", name);
        body.addProperty("path", target.getPath());
        body.addProperty("functions", added);
        return body;
    }

    private static FidFile find(FidFileManager manager, File target) {
        for (FidFile file : manager.getFidFiles()) {
            if (new File(file.getPath()).equals(target)) return file;
        }
        return null;
    }
}
