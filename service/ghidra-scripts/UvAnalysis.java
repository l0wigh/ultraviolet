// Analyseurs : options, relance, état, journal (G11, docs/CONTRACT-analysis.md §6).
// Les ops arrivent par UvServer (même paquet). Le programme est `host.getCurrentProgram()` (le champ `currentProgram` est protégé).
//
// Transactions : le script (UvServer) garde seul une transaction ouverte. Un run :
//   1. (thread de requête) sauvegarde, puis ferme la transaction du script ;
//   2. (thread d'analyse) ouvre les siennes : une pour les options temporaires, une pour la passe
//      (`reAnalyzeAll` + `startAnalysis`, comme HeadlessAnalyzer), une pour restaurer les options ;
//   3. (thread de requête, `reconcile()` au début de la requête suivante) sauvegarde et rouvre la transaction du script.
// Tant que le run n'est pas « réconcilié », `running()` reste vrai : le dispatcher refuse les écritures.
import com.google.gson.*;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.Analyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.framework.options.OptionType;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitorAdapter;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

public class UvAnalysis {
    private final UvServer host;

    UvAnalysis(UvServer host) { this.host = host; }

    private Program program() { return host.getCurrentProgram(); }

    // ---- état du run (écrit par le thread d'analyse, lu par le thread de requête) ----
    /** Du lancement jusqu'à la réconciliation (sauvegarde + transaction rouverte). */
    private volatile boolean active = false;
    private volatile boolean threadDone = false;
    private volatile String outcome = "idle"; // idle | done | failed | cancelled
    private volatile String error = null;
    private volatile long startedMs = 0;
    private volatile long endedMs = 0;
    private volatile int functionsBefore = 0;
    private volatile String startedAt = null;
    private volatile String task = null;
    private Thread worker;
    private volatile RunMonitor monitor;

    /** Moniteur annulable qui retient le dernier message (`analysis.status`). */
    private static final class RunMonitor extends TaskMonitorAdapter {
        private volatile String message = "";
        private volatile String task = null;
        private final Set<String> analyzerNames;

        RunMonitor(Set<String> analyzerNames) {
            super(true);
            this.analyzerNames = analyzerNames;
        }

        @Override public void setMessage(String message) {
            this.message = message == null ? "" : message;
            if (analyzerNames.contains(this.message)) task = this.message; // l'ordonnanceur annonce le nom de l'analyseur
        }

        @Override public String getMessage() { return message; }
    }

    /** Vrai tant qu'un run tourne (le dispatcher refuse alors les écritures avec `analysis-running`). */
    boolean running() { return active; }

    /** Appelé avant chaque requête : si un run vient de finir, sauvegarde et rouvre la transaction du script. */
    void reconcile() {
        if (!active || !threadDone) return;
        try {
            worker.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        host.hostCloseDecompiler(); // le programme a changé
        try {
            host.hostSave(); // sauvegarde l'état final, puis rouvre la transaction du script
        } catch (Exception e) {
            synchronized (logLock) { addEvent("warning", "Could not save the program after the analysis: " + e); }
        } finally {
            host.hostOpenTx(); // jamais de session sans transaction ouverte
            active = false;
        }
    }

    /** Fin de session : annule et attend un run éventuel (appelé avant `quit`). */
    void shutdown() {
        if (!active) return;
        RunMonitor m = monitor;
        if (m != null) m.cancel();
        try {
            Thread t = worker;
            if (t != null) t.join(120_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        reconcile();
    }

    JsonObject run(String op, JsonObject req) throws Exception {
        switch (op) {
            case "analysis.options": return options();
            case "analysis.setOptions": return setOptions(req);
            case "analysis.run": return start(req);
            case "analysis.status": return status();
            case "analysis.cancel": return cancel();
            case "analysis.log": return log();
            default: throw new UvTypes.Fail("unknown-op", op);
        }
    }

    // ---- analyseurs ----

    private static final class Info {
        final String name;
        final boolean enabled;
        final boolean defaultEnabled;
        final String description;

        Info(String name, boolean enabled, boolean defaultEnabled, String description) {
            this.name = name;
            this.enabled = enabled;
            this.defaultEnabled = defaultEnabled;
            this.description = description;
        }
    }

    /** Options de premier niveau de `ANALYSIS_PROPERTIES` qui correspondent à un `Analyzer` applicable, triées par nom. */
    private List<Info> analyzers() {
        Program program = program();
        Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
        Set<String> optionNames = new HashSet<>(options.getOptionNames());
        TreeMap<String, Info> byName = new TreeMap<>();
        for (Analyzer analyzer : ClassSearcher.getInstances(Analyzer.class)) {
            String name = analyzer.getName();
            if (byName.containsKey(name) || !optionNames.contains(name)) continue;
            if (options.getType(name) != OptionType.BOOLEAN_TYPE) continue;
            boolean applicable;
            try {
                applicable = analyzer.canAnalyze(program);
            } catch (RuntimeException e) {
                applicable = false;
            }
            if (!applicable) continue;
            boolean def = analyzer.getDefaultEnablement(program);
            String description = analyzer.getDescription();
            byName.put(name, new Info(name, options.getBoolean(name, def), def, description == null ? "" : description));
        }
        return new ArrayList<>(byName.values());
    }

    private JsonArray analyzersJson() {
        JsonArray out = new JsonArray();
        for (Info info : analyzers()) {
            JsonObject o = new JsonObject();
            o.addProperty("name", info.name);
            o.addProperty("enabled", info.enabled);
            o.addProperty("defaultEnabled", info.defaultEnabled);
            o.addProperty("description", info.description);
            out.add(o);
        }
        return out;
    }

    private JsonObject options() {
        JsonObject body = new JsonObject();
        body.add("analyzers", analyzersJson());
        return body;
    }

    private static UvTypes.Fail unknown(List<String> names) {
        JsonObject extra = new JsonObject();
        JsonArray array = new JsonArray();
        for (String n : names) array.add(n);
        extra.add("names", array);
        return new UvTypes.Fail("unknown-analyzer", "Unknown analyzer: " + String.join(", ", names), extra);
    }

    private static UvTypes.Fail runningFail() {
        return new UvTypes.Fail("analysis-running", "An analysis is running; try again when it has finished.");
    }

    /** `{analyzers:{nom:bool}}` → `{analyzers, changed}` : écrit les options du programme, sauvegarde. */
    private JsonObject setOptions(JsonObject req) throws Exception {
        if (active) throw runningFail();
        if (!req.has("analyzers") || !req.get("analyzers").isJsonObject()) {
            throw new UvTypes.Fail("invalid-request", "analyzers must be an object of booleans");
        }
        Map<String, Boolean> wanted = new LinkedHashMap<>();
        for (Map.Entry<String, JsonElement> e : req.getAsJsonObject("analyzers").entrySet()) {
            JsonElement v = e.getValue();
            if (!v.isJsonPrimitive() || !v.getAsJsonPrimitive().isBoolean()) {
                throw new UvTypes.Fail("invalid-request", "analyzers." + e.getKey() + " must be a boolean");
            }
            wanted.put(e.getKey(), v.getAsBoolean());
        }
        Map<String, Info> known = new HashMap<>();
        for (Info info : analyzers()) known.put(info.name, info);
        List<String> missing = new ArrayList<>();
        for (String name : wanted.keySet()) if (!known.containsKey(name)) missing.add(name);
        if (!missing.isEmpty()) throw unknown(missing);

        int changed = 0;
        if (!wanted.isEmpty()) {
            Program program = program();
            host.hostCloseDecompiler();
            host.hostCloseTx(true);
            boolean committed = false;
            int tx = program.startTransaction("Set analyzer options");
            try {
                Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
                for (Map.Entry<String, Boolean> e : wanted.entrySet()) {
                    if (known.get(e.getKey()).enabled != e.getValue()) changed++;
                    options.setBoolean(e.getKey(), e.getValue());
                }
                committed = true;
            } finally {
                program.endTransaction(tx, committed);
                try {
                    if (committed) {
                        AutoAnalysisManager.getAnalysisManager(program).initializeOptions();
                        host.hostSave(); // sauvegarde (transaction du script fermée), puis la rouvre
                    }
                } finally {
                    host.hostOpenTx();
                }
            }
        }
        JsonObject body = new JsonObject();
        body.add("analyzers", analyzersJson());
        body.addProperty("changed", changed);
        return body;
    }

    // ---- run ----

    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]{1,16}");

    private Address parseAddress(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new UvTypes.Fail("invalid-range", "Invalid range: " + key + " is missing");
        String raw = req.get(key).getAsString();
        String text = raw.trim().replaceFirst("^0[xX]", "");
        if (!HEX.matcher(text).matches()) throw new UvTypes.Fail("invalid-range", "Invalid range: cannot read " + key + " \"" + raw + "\"");
        try {
            AddressSpace space = program().getAddressFactory().getDefaultAddressSpace();
            return space.getAddress(Long.parseUnsignedLong(text, 16));
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-range", "Invalid range: " + key + " is outside the address space");
        }
    }

    /** `{analyzers?, start?, end?}` → `{started:true}` ; l'analyse tourne dans un thread. */
    private JsonObject start(JsonObject req) throws Exception {
        if (active) throw runningFail();
        final Program program = program();

        // analyseurs
        List<Info> all = analyzers();
        Set<String> only = null;
        if (req.has("analyzers") && !req.get("analyzers").isJsonNull()) {
            if (!req.get("analyzers").isJsonArray()) throw new UvTypes.Fail("invalid-request", "analyzers must be an array of names");
            only = new LinkedHashSet<>();
            for (JsonElement e : req.getAsJsonArray("analyzers")) only.add(e.getAsString());
            Set<String> names = new HashSet<>();
            for (Info info : all) names.add(info.name);
            List<String> missing = new ArrayList<>();
            for (String n : only) if (!names.contains(n)) missing.add(n);
            if (!missing.isEmpty()) throw unknown(missing);
        }

        // plage
        AddressSet range = null;
        boolean hasStart = req.has("start") && !req.get("start").isJsonNull();
        boolean hasEnd = req.has("end") && !req.get("end").isJsonNull();
        if (hasStart || hasEnd) {
            Address start = parseAddress(req, "start");
            Address end = parseAddress(req, "end");
            if (start.compareTo(end) > 0) throw new UvTypes.Fail("invalid-range", "Invalid range: start is after end");
            range = program.getMemory().intersect(new AddressSet(start, end));
            if (range.isEmpty()) throw new UvTypes.Fail("address-not-mapped", "The range " + start + ".." + end + " is not in the program's memory");
        }

        // Options temporaires : seulement les analyseurs demandés restent activés (valeurs d'origine restaurées ensuite).
        Map<String, Boolean> original = new LinkedHashMap<>();
        Map<String, Boolean> temporary = new LinkedHashMap<>();
        Set<String> names = new HashSet<>();
        for (Info info : all) {
            names.add(info.name);
            if (only != null) {
                boolean want = only.contains(info.name);
                original.put(info.name, info.enabled);
                if (want != info.enabled) temporary.put(info.name, want);
            }
        }
        final int enabledCount = only != null ? only.size() : (int) all.stream().filter(i -> i.enabled).count();

        // La transaction du script se ferme (le thread d'analyse prend les siennes) ; l'état courant est d'abord sauvegardé.
        host.hostCloseDecompiler();
        host.hostSave();
        host.hostCloseTx(true);
        final RunMonitor mon = new RunMonitor(names);
        final AddressSet runRange = range;
        try {
            monitor = mon;
            functionsBefore = program.getFunctionManager().getFunctionCount();
            startedMs = System.currentTimeMillis();
            startedAt = Instant.ofEpochMilli(startedMs).toString();
            endedMs = 0;
            error = null;
            task = null;
            outcome = "idle";
            threadDone = false;
            active = true;
            synchronized (logLock) {
                syncMessageLog();
                addEvent("info", "Analysis started (" + enabledCount + " analyzers"
                    + (runRange != null ? ", range " + runRange.getMinAddress() + ".." + runRange.getMaxAddress() : ", whole program") + ")");
            }
            worker = new Thread(() -> analyse(program, mon, runRange, temporary, original), "uv-analysis");
            worker.start();
        } catch (Throwable t) {
            active = false;
            host.hostOpenTx();
            throw t;
        }
        JsonObject body = new JsonObject();
        body.addProperty("started", true);
        return body;
    }

    /** Corps du thread d'analyse. */
    private void analyse(Program program, RunMonitor mon, AddressSet range, Map<String, Boolean> temporary, Map<String, Boolean> original) {
        AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
        boolean previousIgnore = mgr.setIgnoreChanges(false);
        String result = "done";
        String failure = null;
        boolean changedOptions = false;
        try {
            if (!temporary.isEmpty()) {
                changedOptions = true;
                writeOptions(program, temporary);
                mgr.initializeOptions();
            }
            int tx = program.startTransaction("Analysis");
            try {
                mgr.reAnalyzeAll(range); // null = tout le programme
                mgr.startAnalysis(mon);
                if (!mon.isCancelled()) GhidraProgramUtilities.markProgramAnalyzed(program);
            } finally {
                program.endTransaction(tx, true);
            }
            if (mon.isCancelled()) result = "cancelled";
        } catch (Throwable t) {
            result = "failed";
            failure = t.getMessage() != null ? t.toString() : t.getClass().getName();
        } finally {
            try {
                if (changedOptions) {
                    Map<String, Boolean> back = new LinkedHashMap<>();
                    for (String name : temporary.keySet()) back.put(name, original.get(name));
                    writeOptions(program, back);
                    mgr.initializeOptions();
                }
            } catch (Throwable t) {
                if (failure == null) {
                    result = "failed";
                    failure = "Could not restore the analyzer options: " + t;
                }
            }
            mgr.setIgnoreChanges(previousIgnore);
            if (mon.task != null) task = mon.task;
            endedMs = System.currentTimeMillis();
            error = failure;
            int after = program.getFunctionManager().getFunctionCount();
            synchronized (logLock) {
                syncMessageLog();
                if (result.equals("done")) addEvent("info", "Analysis finished in " + (endedMs - startedMs) / 1000.0 + " s (functions: " + functionsBefore + " -> " + after + ")");
                else if (result.equals("cancelled")) addEvent("warning", "Analysis cancelled (functions: " + functionsBefore + " -> " + after + ")");
                else addEvent("error", "Analysis failed: " + failure);
            }
            outcome = result;
            threadDone = true;
        }
    }

    private static void writeOptions(Program program, Map<String, Boolean> values) {
        int tx = program.startTransaction("Analyzer options");
        try {
            Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
            for (Map.Entry<String, Boolean> e : values.entrySet()) options.setBoolean(e.getKey(), e.getValue());
        } finally {
            program.endTransaction(tx, true);
        }
    }

    // ---- état / annulation ----

    private JsonObject status() {
        JsonObject body = new JsonObject();
        boolean isRunning = active;
        String state = isRunning ? "running" : outcome;
        body.addProperty("state", state);
        RunMonitor m = monitor;
        String current = isRunning && m != null ? m.task : task;
        String message;
        switch (state) {
            case "running": message = current != null ? "Running " + current : "Starting the analysis"; break;
            case "done": message = "Analysis finished"; break;
            case "cancelled": message = "Analysis cancelled"; break;
            case "failed": message = "Analysis failed"; break;
            default: message = "";
        }
        body.addProperty("message", message);
        if (current != null) body.addProperty("task", current);
        if (isRunning && m != null && !m.message.isEmpty()) body.addProperty("detail", m.message);
        long elapsed = startedMs == 0 ? 0 : (isRunning || endedMs == 0 ? System.currentTimeMillis() : endedMs) - startedMs;
        body.addProperty("elapsedMs", elapsed);
        if (startedAt != null) body.addProperty("startedAt", startedAt);
        if (error != null && state.equals("failed")) body.addProperty("error", error);
        body.addProperty("functions", program().getFunctionManager().getFunctionCount());
        if (startedMs != 0) body.addProperty("functionsBefore", functionsBefore);
        return body;
    }

    private JsonObject cancel() {
        boolean cancelled = false;
        RunMonitor m = monitor;
        if (active && !threadDone && m != null && !m.isCancelled()) {
            m.cancel();
            cancelled = true;
        }
        JsonObject body = new JsonObject();
        body.addProperty("cancelled", cancelled);
        return body;
    }

    // ---- journal ----

    private static final class Entry {
        final String level;
        final String message;
        final String time;

        Entry(String level, String message, String time) {
            this.level = level;
            this.message = message;
            this.time = time;
        }
    }

    private final Object logLock = new Object();
    private final List<Entry> entries = new ArrayList<>();
    private int consumed = 0; // messages du MessageLog déjà recopiés
    private static final Pattern ERROR = Pattern.compile("(?i)\\b(error|exception|severe)\\b");
    private static final Pattern WARNING = Pattern.compile("(?i)\\b(warn|warning|unable|failed|cannot|could not|unsupported|invalid|unexpected)\\b");

    private void addEvent(String level, String message) {
        entries.add(new Entry(level, message, Instant.now().toString()));
    }

    /** Copie les nouveaux messages `MessageLog` des analyseurs (sans heure propre : on date de la copie). Sous `logLock`. */
    private void syncMessageLog() {
        MessageLog log = AutoAnalysisManager.getAnalysisManager(program()).getMessageLog();
        String text = null;
        for (int attempt = 0; attempt < 5 && text == null; attempt++) {
            try {
                text = log.toString(); // le thread d'analyse peut ajouter un message pendant la lecture
            } catch (ConcurrentModificationException e) {
                try { Thread.sleep(20); } catch (InterruptedException i) { Thread.currentThread().interrupt(); return; }
            }
        }
        if (text == null) return;
        List<String> messages = new ArrayList<>();
        for (String line : text.split("\n")) {
            if (line.isBlank()) continue;
            if (line.startsWith("There were too many messages") || line.matches("\\d+ messages have been truncated\\.")) continue;
            boolean continuation = !messages.isEmpty() && (line.startsWith(" ") || line.startsWith("\t") || line.startsWith("at ") || line.startsWith("Caused by"));
            if (continuation) messages.set(messages.size() - 1, messages.get(messages.size() - 1) + "\n" + line);
            else messages.add(line);
        }
        if (messages.size() < consumed) consumed = 0; // le journal a été vidé
        String now = Instant.now().toString();
        for (int i = consumed; i < messages.size(); i++) {
            String message = messages.get(i);
            if (message.length() > 2000) message = message.substring(0, 2000) + "…";
            String level = ERROR.matcher(message).find() ? "error" : WARNING.matcher(message).find() ? "warning" : "info";
            entries.add(new Entry(level, message, now));
        }
        consumed = messages.size();
    }

    private JsonObject log() {
        JsonArray out = new JsonArray();
        synchronized (logLock) {
            syncMessageLog();
            for (Entry e : entries) {
                JsonObject o = new JsonObject();
                o.addProperty("level", e.level);
                o.addProperty("message", e.message);
                o.addProperty("time", e.time);
                out.add(o);
            }
        }
        JsonObject body = new JsonObject();
        body.add("entries", out);
        return body;
    }
}
