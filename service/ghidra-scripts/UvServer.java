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

    @Override
    public void run() throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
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
                switch (op) {
                    case "ping": reply(id, true, prop("pong", true)); break;
                    case "apply": reply(id, true, apply(req)); break;
                    case "save": save(); reply(id, true, prop("saved", true)); break;
                    case "quit": reply(id, true, prop("bye", true)); return;
                    default: reply(id, false, error("unknown-op", op));
                }
            } catch (JsonParseException | IllegalStateException | ClassCastException e) {
                reply(id, false, error("bad-request", String.valueOf(e)));
            } catch (Throwable e) {
                reply(id, false, error("exception", String.valueOf(e)));
            }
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
        System.out.println(TAG + gson.toJson(out));
        System.out.flush();
    }
}
