// EchoServer : spike G0 (docs/GHIDRA-SESSION.md). Valide qu'un script
// `analyzeHeadless -process -postScript` peut rester vivant et dialoguer sur
// stdin/stdout, et que ses éditions sont durables après `kill -9`.
//
// Protocole (celui du G1, docs/GHIDRA-SESSION.md §Protocole) : une requête JSON par
// ligne sur stdin, une réponse `UVRPC {json}` par ligne sur stdout.
//
// Opérations du spike :
//   echo      {payload}            -> {"echo": payload}
//   ping                           -> {"pong": true}
//   functions {limit}              -> premières fonctions {addr,name}
//   rename    {addr,name}          -> renomme dans SA transaction (start/end locaux)
//   name      {addr}               -> nom courant de la fonction
//   tx                             -> transaction ouverte sur le programme ?
//   save      {mode}               -> "plain" : currentProgram.save
//                                     "endstart" : end(true); save; start()
//   decompile {addr}               -> C de la fonction (DecompInterface gardé ouvert) : longueur et durée
//   rss                            -> mémoire du processus (VmRSS, tas JVM)
//   quit                           -> {"bye":true} puis fin
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.framework.model.TransactionInfo;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

public class EchoServer extends GhidraScript {
    private static final String TAG = "UVRPC ";
    // serializeNulls : `new Gson()` OMET `"id": null` (constaté au G0) et casserait l'attente du `ready`
    private DecompInterface decompiler;
    private final Gson gson = new GsonBuilder().serializeNulls().create();

    @Override
    public void run() throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        JsonObject ready = new JsonObject();
        ready.addProperty("ready", true);
        ready.addProperty("pid", ProcessHandle.current().pid());
        reply(null, true, ready);
        String line;
        while ((line = in.readLine()) != null) {
            String id = null;
            try {
                JsonObject req = JsonParser.parseString(line).getAsJsonObject();
                id = req.has("id") ? req.get("id").getAsString() : null;
                String op = req.has("op") ? req.get("op").getAsString() : "";
                JsonObject body = new JsonObject();
                switch (op) {
                    case "echo":
                        body.add("echo", req.has("payload") ? req.get("payload") : JsonNull.INSTANCE);
                        break;
                    case "ping":
                        body.addProperty("pong", true);
                        break;
                    case "functions": {
                        int limit = req.has("limit") ? req.get("limit").getAsInt() : 5;
                        JsonArray list = new JsonArray();
                        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
                        while (it.hasNext() && list.size() < limit) {
                            Function f = it.next();
                            JsonObject o = new JsonObject();
                            o.addProperty("addr", f.getEntryPoint().toString());
                            o.addProperty("name", f.getName());
                            list.add(o);
                        }
                        body.add("functions", list);
                        body.addProperty("count", currentProgram.getFunctionManager().getFunctionCount());
                        break;
                    }
                    case "rename": {
                        Function f = functionAt(req.get("addr").getAsString());
                        int tx = currentProgram.startTransaction("uv rename");
                        boolean ok = false;
                        try {
                            f.setName(req.get("name").getAsString(), SourceType.USER_DEFINED);
                            ok = true;
                        } finally {
                            currentProgram.endTransaction(tx, ok);
                        }
                        body.addProperty("renamed", f.getName());
                        break;
                    }
                    case "name":
                        body.addProperty("name", functionAt(req.get("addr").getAsString()).getName());
                        break;
                    case "tx": {
                        TransactionInfo info = currentProgram.getCurrentTransactionInfo();
                        body.addProperty("open", info != null);
                        if (info != null) body.addProperty("description", info.getDescription());
                        body.addProperty("changed", currentProgram.isChanged());
                        break;
                    }
                    case "save": {
                        String mode = req.has("mode") ? req.get("mode").getAsString() : "plain";
                        body.addProperty("mode", mode);
                        long t0 = System.nanoTime();
                        if ("endstart".equals(mode)) {
                            end(true);
                            try {
                                currentProgram.save("uv", monitor);
                            } finally {
                                start();
                            }
                        } else {
                            currentProgram.save("uv", monitor);
                        }
                        body.addProperty("saved", true);
                        body.addProperty("save_ms", (System.nanoTime() - t0) / 1_000_000);
                        break;
                    }
                    case "decompile": {
                        Function f = functionAt(req.get("addr").getAsString());
                        if (decompiler == null) {
                            decompiler = new DecompInterface();
                            decompiler.openProgram(currentProgram);
                        }
                        long t0 = System.nanoTime();
                        DecompileResults r = decompiler.decompileFunction(f, 60, monitor);
                        body.addProperty("decompile_ms", (System.nanoTime() - t0) / 1_000_000);
                        body.addProperty("completed", r.decompileCompleted());
                        body.addProperty("c_chars", r.getDecompiledFunction() == null ? 0 : r.getDecompiledFunction().getC().length());
                        break;
                    }
                    case "rss": {
                        for (String l : Files.readAllLines(Paths.get("/proc/self/status"))) {
                            if (l.startsWith("VmRSS:")) body.addProperty("rss_kb", Long.parseLong(l.replaceAll("[^0-9]", "")));
                            if (l.startsWith("VmHWM:")) body.addProperty("rss_peak_kb", Long.parseLong(l.replaceAll("[^0-9]", "")));
                        }
                        Runtime rt = Runtime.getRuntime();
                        body.addProperty("heap_used_mb", (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024));
                        body.addProperty("heap_max_mb", rt.maxMemory() / (1024 * 1024));
                        break;
                    }
                    case "quit":
                        body.addProperty("bye", true);
                        reply(id, true, body);
                        return;
                    default:
                        JsonObject err = new JsonObject();
                        err.addProperty("code", "unknown-op");
                        err.addProperty("message", op);
                        reply(id, false, err);
                        continue;
                }
                reply(id, true, body);
            } catch (Throwable e) {
                JsonObject err = new JsonObject();
                err.addProperty("code", "exception");
                err.addProperty("message", String.valueOf(e));
                reply(id, false, err);
            }
        }
    }

    private Function functionAt(String addr) throws Exception {
        Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(addr.replaceFirst("^0x", ""), 16));
        Function f = currentProgram.getFunctionManager().getFunctionAt(a);
        if (f == null) throw new IllegalArgumentException("no function at " + addr);
        return f;
    }

    private synchronized void reply(String id, boolean ok, JsonObject body) {
        JsonObject out = new JsonObject();
        if (id == null) out.add("id", JsonNull.INSTANCE); else out.addProperty("id", id);
        out.addProperty("ok", ok);
        out.add("body", body);
        System.out.println(TAG + gson.toJson(out));
        System.out.flush();
    }
}
