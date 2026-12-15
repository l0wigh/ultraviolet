// Scripts Ghidra : exécution, sortie en flux, arrêt, annulation en bloc (G12, docs/CONTRACT-scripts.md §5).
// Les ops arrivent par UvServer (même paquet). Le programme est `host.getCurrentProgram()`.
//
// Transactions (même discipline que UvAnalysis) : UvServer garde seul une transaction ouverte entre deux requêtes. Un run :
//   1. (thread de requête) ferme la transaction de l'hôte ;
//   2. (thread `uv-script`) compile et charge le script, ouvre SA transaction `uv-script:<runId>` (une seule étape
//      d'annulation Ghidra), exécute `GhidraScript.execute(state, controls)`, la VALIDE (même après échec ou arrêt) ;
//   3. (thread de requête, `reconcile()` au début de la requête suivante) sauvegarde (si possible, voir saveKeepingHistory) et rouvre
//      la transaction de l'hôte.
// Tant que le run n'est pas « réconcilié », `running()` reste vrai : le dispatcher refuse les écritures (`script-running`)
// et `scripts.output` ne rend un état final qu'après la sauvegarde.
//
// Sortie : `println`/`print` → fd 1, `printerr` → fd 2 (PrintWriter propres, jamais le stdout du protocole) ; `System.out` /
// `System.err` sont remplacés le temps du run par des flux qui aiguillent PAR THREAD (le thread du script et ceux qu'il
// crée → tampon du run ; tous les autres, dont le thread de requête → flux d'origine).
import com.google.gson.*;
import generic.jar.ResourceFile;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptLoadException;
import ghidra.app.script.GhidraScriptProvider;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class UvScripts {
    private final UvServer host;

    UvScripts(UvServer host) { this.host = host; }

    private static final int MAX_OUTPUT = 1024 * 1024; // octets de sortie gardés par run
    private static final int KEPT_RUNS = 10;
    private static final long INTERRUPT_AFTER_MS = 5000; // un script qui n'obéit pas à `monitor.cancel()` est interrompu
    private static final String TAG_PREFIX = "uv-script:";

    // ---- tampon de sortie ----

    private static final class Chunk {
        final int seq;
        final int fd;
        final byte[] bytes;

        Chunk(int seq, int fd, byte[] bytes) {
            this.seq = seq;
            this.fd = fd;
            this.bytes = bytes;
        }
    }

    /**
     * Sortie d'un run : morceaux `{seq, fd, octets}` immuables une fois publiés. Les écritures consécutives sur le même fd
     * s'accumulent dans `pending` (publié à 8 Ko, au changement de fd ou à chaque lecture) : l'ordre
     * entre fd 1 et fd 2 est conservé. Au-delà de 1 Mo : une ligne fd 2 `Output truncated.`, puis tout est ignoré.
     */
    private static final class Output {
        private final List<Chunk> chunks = new ArrayList<>();
        private final ByteArrayOutputStream pending = new ByteArrayOutputStream();
        private int pendingFd = 0;
        private int total = 0;
        private int seq = 0;
        private boolean truncated = false;
        private boolean closed = false;
        private boolean lineStart = true;

        synchronized void write(int fd, byte[] b, int off, int len) {
            if (truncated || closed || len <= 0) return;
            if (pendingFd != 0 && pendingFd != fd) publish();
            int room = MAX_OUTPUT - total;
            boolean cut = len > room;
            int n = cut ? room : len;
            if (cut) while (n > 0 && (b[off + n] & 0xC0) == 0x80) n--; // ne coupe pas un caractère UTF-8 en deux
            if (n > 0) {
                pending.write(b, off, n);
                pendingFd = fd;
                total += n;
                lineStart = b[off + n - 1] == '\n';
                if (!cut && pending.size() >= 8192) publish();
            }
            if (cut) {
                publish();
                truncated = true;
                add(2, ((lineStart ? "" : "\n") + "Output truncated.\n").getBytes(StandardCharsets.UTF_8));
            }
        }

        private void publish() {
            if (pending.size() > 0) add(pendingFd, pending.toByteArray());
            pending.reset();
            pendingFd = 0;
        }

        private void add(int fd, byte[] bytes) { chunks.add(new Chunk(seq++, fd, bytes)); }

        /** Publie ce qui attend (une ligne en cours) et ferme le tampon. */
        synchronized void close() {
            publish();
            closed = true;
        }

        synchronized JsonArray after(long after) {
            publish();
            JsonArray out = new JsonArray();
            for (Chunk c : chunks) {
                if (c.seq <= after) continue;
                JsonObject o = new JsonObject();
                o.addProperty("seq", c.seq);
                o.addProperty("fd", c.fd);
                o.addProperty("b64", Base64.getEncoder().encodeToString(c.bytes));
                out.add(o);
            }
            return out;
        }
    }

    /** `PrintWriter` du script : les caractères deviennent des octets UTF-8 du fd. Rien n'est gardé dans le writer. */
    private static class SinkWriter extends Writer {
        private final Output out;
        private final int fd;
        private char high = 0; // moitié haute d'une paire de substitution coupée entre deux écritures

        SinkWriter(Output out, int fd) {
            this.out = out;
            this.fd = fd;
        }

        @Override public synchronized void write(char[] cbuf, int off, int len) {
            StringBuilder text = new StringBuilder(len + 1);
            if (high != 0) {
                text.append(high);
                high = 0;
            }
            text.append(cbuf, off, len);
            if (text.length() > 0 && Character.isHighSurrogate(text.charAt(text.length() - 1))) {
                high = text.charAt(text.length() - 1);
                text.setLength(text.length() - 1);
            }
            byte[] raw = text.toString().getBytes(StandardCharsets.UTF_8);
            out.write(fd, raw, 0, raw.length);
        }

        @Override public void flush() {}

        @Override public void close() {}
    }

    /** Run dont le thread courant (ou son parent) est le script : sert à aiguiller `System.out` / `System.err`. */
    private static final InheritableThreadLocal<Run> CURRENT = new InheritableThreadLocal<>();

    private static final class Router extends OutputStream {
        private final OutputStream real;
        private final int fd;

        Router(OutputStream real, int fd) {
            this.real = real;
            this.fd = fd;
        }

        @Override public void write(int b) throws IOException { write(new byte[] { (byte) b }, 0, 1); }

        @Override public void write(byte[] b, int off, int len) throws IOException {
            Run run = CURRENT.get();
            if (run != null) run.out.write(fd, b, off, len);
            else real.write(b, off, len);
        }

        @Override public void flush() throws IOException {
            if (CURRENT.get() == null) real.flush();
        }
    }

    // ---- un run ----

    private static final class Run {
        final String id;
        final String file;
        final String name;
        final String[] args;
        final Output out = new Output();
        final TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
        volatile Thread thread;
        volatile boolean stopRequested = false;
        volatile boolean threadDone = false;
        // résultat : écrit par le thread du script avant `threadDone = true`
        volatile String state = "running"; // running | done | failed | stopped
        volatile int exitCode = 0;
        volatile String error = null;
        volatile boolean programModified = false;
        volatile long startedMs;
        volatile long endedMs = 0;

        Run(String id, String file, String[] args) {
            this.id = id;
            this.file = file;
            this.name = new File(file).getName();
            this.args = args;
        }
    }

    /** Du lancement jusqu'à la réconciliation (sauvegarde + transaction de l'hôte rouverte). */
    private volatile boolean active = false;
    private volatile Run current = null;
    private final LinkedHashMap<String, Run> runs = new LinkedHashMap<>(); // thread de requête seulement

    /** Vrai tant qu'un run tourne (le dispatcher refuse alors les écritures avec `script-running`). */
    boolean running() { return active; }

    /** Appelé avant chaque requête : si un run vient de finir, sauvegarde et rouvre la transaction de l'hôte. */
    void reconcile() {
        Run run = current;
        if (!active || run == null || !run.threadDone) return;
        try {
            run.thread.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        host.hostCloseDecompiler(); // le programme a changé
        try {
            saveKeepingHistory(); // sauvegarde l'état final, sauf si cela détruirait la pile d'annulation (voir plus bas)
        } catch (Exception e) {
            System.err.println("UvScripts: could not save the program after the script: " + e);
        } finally {
            host.hostOpenTx(); // jamais de session sans transaction ouverte
            active = false;
        }
    }

    /**
     * MESURÉ (session G12-A) : `Program.save()` vide la pile d'annulation/rétablissement de Ghidra (`getUndoName()` passe de
     * `uv-script:<runId>` à ``). Une sauvegarde juste après le run rendrait `scripts.undo` toujours en `history-conflict`.
     * On ne sauvegarde donc que lorsqu'il n'y a rien à perdre ; sinon le programme reste « modifié » en mémoire et
     * sera écrit par la prochaine sauvegarde (`save`, `apply`, `quit`), qui vide alors la pile (undo refusé après, comme
     * pour toute autre transaction validée entre-temps).
     */
    private void saveKeepingHistory() throws Exception {
        Program p = host.getCurrentProgram();
        if (!p.canUndo() && !p.canRedo()) host.hostSave();
    }

    /** Fin de session : annule, attend (puis interrompt) un run éventuel, sauvegarde (appelé avant `quit`). */
    void shutdown() {
        Run run = current;
        if (!active || run == null) return;
        run.stopRequested = true;
        run.monitor.cancel();
        try {
            Thread t = run.thread;
            t.join(INTERRUPT_AFTER_MS);
            if (t.isAlive()) {
                t.interrupt();
                t.join(60_000);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        reconcile();
    }

    JsonObject run(String op, JsonObject req) throws Exception {
        switch (op) {
            case "scripts.run": return start(req);
            case "scripts.output": return output(req);
            case "scripts.stop": return stop(req);
            case "scripts.undo": return history(req, true);
            case "scripts.redo": return history(req, false);
            default: throw new UvTypes.Fail("unknown-op", op);
        }
    }

    private static UvTypes.Fail runningFail() {
        return new UvTypes.Fail("script-running", "A script is running; try again when it has finished.");
    }

    private static String text(JsonObject req, String key) throws UvTypes.Fail {
        JsonElement e = req.get(key);
        if (e == null || !e.isJsonPrimitive() || !e.getAsJsonPrimitive().isString() || e.getAsString().isBlank()) {
            throw new UvTypes.Fail("invalid-request", key + " must be a non-empty string");
        }
        return e.getAsString();
    }

    // ---- run ----

    /** `{runId, file, args}` → `{started:true}` ; le script tourne dans le thread `uv-script`. */
    private JsonObject start(JsonObject req) throws Exception {
        if (active) throw runningFail();
        String runId = text(req, "runId");
        String file = text(req, "file");
        if (!file.endsWith(".java") || !new File(file).isAbsolute()) {
            throw new UvTypes.Fail("invalid-request", "file must be the absolute path of a .java file");
        }
        if (!new File(file).isFile()) throw new UvTypes.Fail("script-not-found", "The script was not found.");
        if (runs.containsKey(runId)) throw new UvTypes.Fail("invalid-request", "runId was already used");
        List<String> args = new ArrayList<>();
        if (req.has("args") && !req.get("args").isJsonNull()) {
            if (!req.get("args").isJsonArray()) throw new UvTypes.Fail("invalid-request", "args must be an array of strings");
            for (JsonElement e : req.getAsJsonArray("args")) {
                if (!e.isJsonPrimitive() || !e.getAsJsonPrimitive().isString()) throw new UvTypes.Fail("invalid-request", "args must be an array of strings");
                args.add(e.getAsString());
            }
        }
        final Program program = host.getCurrentProgram();
        final Run run = new Run(runId, file, args.toArray(new String[0]));

        // La transaction de l'hôte se ferme (le thread du script prend la sienne). Pas de sauvegarde ici : elle effacerait
        // l'étape d'annulation d'un run précédent encore valable (voir saveKeepingHistory).
        host.hostCloseDecompiler();
        host.hostCloseTx(true);
        try {
            run.startedMs = System.currentTimeMillis();
            runs.put(runId, run);
            while (runs.size() > KEPT_RUNS) {
                Iterator<String> it = runs.keySet().iterator();
                it.next();
                it.remove(); // le plus ancien (le run actif est le plus récent)
            }
            current = run;
            active = true;
            Thread worker = new Thread(() -> execute(run, program), "uv-script");
            worker.setDaemon(true); // un script rebelle ne retient pas la JVM à la sortie
            run.thread = worker;
            worker.start();
        } catch (Throwable t) {
            active = false;
            current = null;
            runs.remove(runId);
            host.hostOpenTx();
            throw t;
        }
        JsonObject body = new JsonObject();
        body.addProperty("started", true);
        return body;
    }

    /** Corps du thread `uv-script`. */
    private void execute(Run run, Program program) {
        PrintStream realOut = System.out;
        PrintStream realErr = System.err;
        String state = "done";
        int exitCode = 0;
        String failure = null;
        boolean modified = false;
        CURRENT.set(run);
        try {
            System.setOut(new PrintStream(new Router(realOut, 1), true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(new Router(realErr, 2), true, StandardCharsets.UTF_8));
            PrintWriter out = new PrintWriter(new SinkWriter(run.out, 1), true);
            PrintWriter err = new PrintWriter(new SinkWriter(run.out, 2), true);
            // Le dossier du script est un bundle : sa compilation parle aussi des fichiers voisins. On garde le journal de
            // compilation à part ; il ne sort (fd 2) que si CE script n'a pas pu être chargé, réduit à ses propres erreurs.
            StringWriter build = new StringWriter();
            PrintWriter buildLog = new PrintWriter(build, true);

            GhidraScript script = null;
            try {
                script = load(run, buildLog);
            } catch (Throwable t) {
                state = "failed";
                exitCode = 1;
                failure = "The script did not compile.";
                buildLog.flush();
                String own = ownDiagnostics(build.toString(), run.name);
                if (own.isEmpty()) own = describe(t) + "\n"; // le compilateur n'a rien dit : au moins la cause du chargement
                err.print(own);
                err.flush();
            }

            if (script != null) {
                script.setScriptArgs(run.args);
                String tag = TAG_PREFIX + run.id;
                GhidraState ghidraState = new GhidraState(null, host.getState().getProject(), program, entryLocation(program), null, null);
                ScriptControls controls = new ScriptControls(out, err, false, run.monitor);
                int tx = program.startTransaction(tag);
                try {
                    script.execute(ghidraState, controls);
                } catch (Throwable t) {
                    boolean cancelled = t instanceof CancelledException || t instanceof InterruptedException
                        || (t.getCause() instanceof InterruptedException);
                    if (!(run.stopRequested && cancelled)) {
                        state = "failed";
                        exitCode = 1;
                        failure = "The script threw an exception.";
                        err.print(trace(t));
                        err.flush();
                    }
                } finally {
                    program.endTransaction(tx, true); // validée : le script a déjà agi (échec, arrêt compris)
                }
                modified = tag.equals(program.getUndoName()); // une transaction vide ne crée pas d'étape d'annulation
            }
            if (run.stopRequested && !state.equals("failed")) {
                state = "stopped";
                exitCode = 130;
            }
        } catch (Throwable t) {
            // ne doit pas arriver : la session reste saine, l'échec est visible dans le run
            state = "failed";
            exitCode = 1;
            failure = "The script could not be run.";
            byte[] raw = (describe(t) + "\n").getBytes(StandardCharsets.UTF_8);
            run.out.write(2, raw, 0, raw.length);
        } finally {
            System.setOut(realOut);
            System.setErr(realErr);
            CURRENT.remove();
            run.out.close();
            run.programModified = modified;
            run.state = state;
            run.exitCode = exitCode;
            run.error = failure;
            run.endedMs = System.currentTimeMillis();
            run.threadDone = true; // en dernier : le thread de requête peut alors réconcilier
        }
    }

    /** Compile (si besoin) et instancie le script. Les diagnostics du compilateur vont au `buildLog` (fd 2). */
    private GhidraScript load(Run run, PrintWriter buildLog) throws Exception {
        ResourceFile source = new ResourceFile(new File(run.file));
        GhidraScriptProvider provider = GhidraScriptUtil.getProvider(source);
        if (provider == null) throw new GhidraScriptLoadException("No script provider for " + source.getName());
        if (GhidraScriptUtil.findSourceDirectoryContaining(source) == null) {
            // Le dossier du script devient un bundle de sources. `BundleHost` n'est pas importable depuis un script
            // (le paquet `ghidra.app.plugin.core.osgi` n'est pas visible du bundle : la compilation du service échoue) : réflexion.
            Object bundles = GhidraScriptUtil.class.getMethod("getBundleHost").invoke(null);
            bundles.getClass().getMethod("add", ResourceFile.class, boolean.class, boolean.class)
                .invoke(bundles, source.getParentFile(), true, false);
        }
        return provider.getScriptInstance(source, buildLog);
    }

    /** Position de départ des scripts : le point d'entrée du programme (pas de sélection). */
    private static ProgramLocation entryLocation(Program program) {
        Address at = null;
        AddressIterator entries = program.getSymbolTable().getExternalEntryPointIterator();
        if (entries.hasNext()) at = entries.next();
        if (at == null) at = program.getMinAddress();
        return at == null ? null : new ProgramLocation(program, at);
    }

    /** Du journal de compilation du bundle, ne garde que les diagnostics du fichier `name` (« X.java:12: error: … » et leurs lignes de suite). */
    static String ownDiagnostics(String log, String name) {
        StringBuilder out = new StringBuilder();
        boolean keep = false;
        for (String line : log.split("\\R")) {
            if (line.matches("^\\S+\\.java:\\d+: .*")) keep = line.startsWith(name + ":");
            else if (line.contains("hasn't changed") || line.startsWith("skipping ") || line.isBlank()) keep = false;
            if (keep) out.append(line).append('\n');
        }
        return out.toString();
    }

    private static String describe(Throwable t) {
        String message = t.getMessage();
        return message == null || message.isBlank() ? t.toString() : message;
    }

    /** Trace de l'exception, sans les images du service ni de l'appelant du script. */
    private static String trace(Throwable t) {
        StringWriter raw = new StringWriter();
        t.printStackTrace(new PrintWriter(raw));
        StringBuilder out = new StringBuilder();
        for (String line : raw.toString().split("\\R")) {
            String frame = line.trim();
            if (frame.startsWith("at ")
                && (frame.contains("UvScripts") || frame.contains("UvServer") || frame.startsWith("at ghidra.app.script.GhidraScript.")
                    || frame.startsWith("at java.base/java.lang.Thread."))) continue;
            out.append(line).append('\n');
        }
        return out.toString();
    }

    // ---- sortie / arrêt ----

    /** `{runId, after?}` → `{chunks, state, exitCode?, durationMs?, programModified?, error?}`. */
    private JsonObject output(JsonObject req) throws Exception {
        String runId = text(req, "runId");
        Run run = runs.get(runId);
        if (run == null) throw new UvTypes.Fail("run-not-found", "Run not found.");
        long after = req.has("after") && !req.get("after").isJsonNull() ? req.get("after").getAsLong() : -1;
        // Un état final n'est rendu qu'après la réconciliation (sauvegarde faite).
        boolean finished = run.threadDone && !(active && current == run);
        JsonObject body = new JsonObject();
        body.add("chunks", run.out.after(after));
        body.addProperty("state", finished ? run.state : "running");
        if (finished) {
            body.addProperty("exitCode", run.exitCode);
            body.addProperty("durationMs", run.endedMs - run.startedMs);
            body.addProperty("programModified", run.programModified);
            if (run.error != null) body.addProperty("error", run.error);
        }
        return body;
    }

    /** `{runId}` → `{stopped}` : annule le moniteur ; sans réponse du script sous 5 s, interrompt le thread. */
    private JsonObject stop(JsonObject req) throws Exception {
        String runId = text(req, "runId");
        Run run = runs.get(runId);
        boolean stopped = false;
        if (run != null && active && current == run && !run.threadDone && !run.stopRequested) {
            run.stopRequested = true;
            run.monitor.cancel();
            stopped = true;
            Thread watchdog = new Thread(() -> {
                try {
                    Thread.sleep(INTERRUPT_AFTER_MS);
                } catch (InterruptedException e) {
                    return;
                }
                Thread t = run.thread;
                if (!run.threadDone && t != null) t.interrupt();
            }, "uv-script-stop");
            watchdog.setDaemon(true);
            watchdog.start();
        }
        JsonObject body = new JsonObject();
        body.addProperty("stopped", stopped);
        return body;
    }

    // ---- annulation / rétablissement en bloc ----

    /**
     * `{tag}` → `{done:true}` : annule (ou rétablit) l'étape de Ghidra du run, si c'est bien celle de tête de la pile.
     * Refus `history-conflict` sinon (une autre transaction a été validée depuis). Sauvegarde le programme.
     */
    private JsonObject history(JsonObject req, boolean undo) throws Exception {
        if (active) throw runningFail();
        String tag = text(req, "tag");
        Program program = host.getCurrentProgram();
        host.hostCloseDecompiler(); // le programme va changer
        host.hostCloseTx(true); // `undo()`/`redo()` exigent qu'aucune transaction ne soit ouverte
        try {
            String top = undo ? program.getUndoName() : program.getRedoName();
            if (!tag.equals(top) || !(undo ? program.canUndo() : program.canRedo())) {
                throw new UvTypes.Fail("history-conflict", "The program changed since this script ran.");
            }
            if (undo) program.undo(); else program.redo();
            // Pas de `hostSave()` : il viderait la pile (et donc le redo). Le programme reste modifié jusqu'à la prochaine sauvegarde.
        } finally {
            host.hostOpenTx(); // jamais de session sans transaction ouverte
        }
        JsonObject body = new JsonObject();
        body.addProperty("done", true);
        return body;
    }
}
