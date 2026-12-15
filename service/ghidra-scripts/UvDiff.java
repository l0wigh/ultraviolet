// Transfert d'annotations entre deux versions (G14, docs/CONTRACT-diff.md §6) : `diff.read` lit nom, signature,
// commentaires et types d'une fonction ; `diff.apply` les écrit dans la destination.
// Helper du scriptPath (pas un script) : UvServer l'instancie une fois et lui passe `diff.*`.
//
// Transactions : la session garde une transaction ouverte. `diff.read` n'en ouvre aucune. `diff.apply` ferme celle de
// l'hôte, ouvre la sienne (`uv-diff:<runId>`, comme `scripts.run` ouvre `uv-script:<runId>`), la valide ou l'annule, puis
// rouvre celle de l'hôte quoi qu'il arrive. Pas de `hostSave()` : comme pour un script (UvScripts.saveKeepingHistory), la
// sauvegarde est faite par le service (op `save`) après l'avoir copié ; l'annulation se fait côté service par copie du .gpr.
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class UvDiff {
    private static final Set<String> WHAT = Set.of("names", "signatures", "comments", "types");
    private static final CommentType[] KINDS = {CommentType.PLATE, CommentType.PRE, CommentType.EOL, CommentType.POST, CommentType.REPEATABLE};
    private static final String[] KIND_NAMES = {"plate", "pre", "eol", "post", "repeatable"};
    private static final Pattern IDENT = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");

    private final UvServer host;

    UvDiff(UvServer host) { this.host = host; }

    JsonObject run(String op, JsonObject req) throws Exception {
        switch (op) {
            case "diff.read": return read(req);
            case "diff.apply": return apply(req);
            default: throw new UvTypes.Fail("unknown-op", "Unknown operation: " + op);
        }
    }

    // ------------------------------------------------------------------ outils

    private static UvTypes.Fail invalid(String message) {
        return new UvTypes.Fail("invalid-request", message);
    }

    private Address address(String text) {
        try {
            String hex = text.trim().replaceFirst("^0[xX]", "");
            if (!hex.matches("[0-9a-fA-F]{1,16}")) return null;
            return host.getCurrentProgram().getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(hex, 16));
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String hex(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    /** `what` absent ou vide : tout. Une valeur inconnue est une erreur de requête. */
    private static Set<String> whatOf(JsonObject req) throws UvTypes.Fail {
        Set<String> out = new LinkedHashSet<>();
        if (req.has("what") && !req.get("what").isJsonNull()) {
            if (!req.get("what").isJsonArray()) throw invalid("what must be an array");
            for (JsonElement e : req.getAsJsonArray("what")) {
                String w = e.isJsonPrimitive() ? e.getAsString() : "";
                if (!WHAT.contains(w)) throw invalid("what: unknown value " + w);
                out.add(w);
            }
        }
        if (out.isEmpty()) out.addAll(WHAT);
        return out;
    }

    private static JsonArray arrayOf(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || !req.get(key).isJsonArray()) throw invalid(key + " must be an array");
        return req.getAsJsonArray(key);
    }

    private static String text(JsonObject o, String key) {
        return o.has(key) && o.get(key).isJsonPrimitive() ? o.get(key).getAsString() : null;
    }

    private UvTypes types(Program program) {
        ApplyEdit edit = new ApplyEdit();
        edit.set(host.getState(), host.getMonitor(), (java.io.PrintWriter) null);
        return new UvTypes(program, host.getMonitor(), edit);
    }

    // ------------------------------------------------------------------ diff.read

    /** `{addresses, what?}` → `{items: [{address, found, name?, signature?, convention?, comments?, types?}]}`. Lecture seule. */
    private JsonObject read(JsonObject req) throws Exception {
        Program program = host.getCurrentProgram();
        Set<String> what = whatOf(req);
        JsonArray addresses = arrayOf(req, "addresses");
        UvTypes types = types(program);
        JsonArray items = new JsonArray();
        for (JsonElement element : addresses) {
            String given = element.isJsonPrimitive() ? element.getAsString() : "";
            JsonObject item = new JsonObject();
            item.addProperty("address", given);
            Address at = address(given);
            Function function = at == null ? null : program.getFunctionManager().getFunctionAt(at);
            item.addProperty("found", function != null);
            if (function != null) {
                if (what.contains("names") && function.getSymbol().getSource() != SourceType.DEFAULT && !function.getName().startsWith("FUN_")) {
                    item.addProperty("name", function.getName());
                }
                if (what.contains("signatures") && function.getSignatureSource() != SourceType.DEFAULT) {
                    item.addProperty("signature", signatureOf(function));
                    String convention = function.getCallingConventionName();
                    if (convention != null && !convention.equals(Function.UNKNOWN_CALLING_CONVENTION_STRING)) item.addProperty("convention", convention);
                }
                if (what.contains("comments")) item.add("comments", comments(program, function));
                if (what.contains("types")) item.add("types", citedTypes(program, function, types));
            }
            items.add(item);
        }
        JsonObject body = new JsonObject();
        body.add("items", items);
        return body;
    }

    private static String typeText(DataType type) {
        if (type == null) return "undefined";
        String name = type.getDisplayName();
        return name == null || name.isEmpty() ? "undefined" : name;
    }

    /** Même forme que `function.info` / le modèle exporté (UvFunction.signatureOf, ExportModel.canonicalSignature). */
    static String signatureOf(Function function) {
        StringBuilder b = new StringBuilder();
        String ret = typeText(function.getReturnType());
        b.append("undefined".equals(ret) || "undefined1".equals(ret) ? "void" : ret).append(' ').append(function.getName()).append('(');
        Parameter[] parameters = function.getParameters();
        for (int i = 0; i < parameters.length; i++) {
            if (i > 0) b.append(", ");
            b.append(typeText(parameters[i].getDataType())).append(' ').append(parameters[i].getName());
        }
        if (function.hasVarArgs()) {
            if (parameters.length > 0) b.append(", ");
            b.append("...");
        }
        if (parameters.length == 0 && !function.hasVarArgs()) b.append("void");
        b.append(')');
        return b.toString().replace(" * ", " *");
    }

    private static JsonObject comment(String kind, long offset, String text) {
        JsonObject o = new JsonObject();
        o.addProperty("kind", kind);
        o.addProperty("offset", offset);
        o.addProperty("text", text);
        return o;
    }

    /** Commentaire de fonction (`function`, offset 0), puis tous ceux des unités du corps, dans l'ordre des adresses. */
    private JsonArray comments(Program program, Function function) {
        JsonArray out = new JsonArray();
        Address entry = function.getEntryPoint();
        String own = function.getComment();
        if (own != null && !own.isEmpty()) out.add(comment("function", 0, own));
        Listing listing = program.getListing();
        AddressIterator it = listing.getCommentAddressIterator(function.getBody(), true);
        while (it.hasNext()) {
            Address at = it.next();
            CodeUnit unit = listing.getCodeUnitContaining(at);
            if (unit == null) continue;
            for (int i = 0; i < KINDS.length; i++) {
                String text = unit.getComment(KINDS[i]);
                // le commentaire de fonction de Ghidra est le commentaire « plate » de l'entrée : déjà émis (kind `function`)
                if (KINDS[i] == CommentType.PLATE && at.equals(entry) && own != null && own.equals(text)) continue;
                if (text != null && !text.isEmpty()) out.add(comment(KIND_NAMES[i], at.subtract(entry), text));
            }
        }
        return out;
    }

    /** Les types composites (struct, union, enum, typedef) cités par retour et paramètres, dépendances d'abord. */
    private JsonArray citedTypes(Program program, Function function, UvTypes types) {
        Map<String, DataType> found = new LinkedHashMap<>();
        collect(function.getReturnType(), found, 0);
        for (Parameter p : function.getParameters()) collect(p.getDataType(), found, 0);
        JsonArray out = new JsonArray();
        for (DataType type : found.values()) {
            JsonObject req = new JsonObject();
            req.addProperty("path", type.getPathName());
            String c = "";
            try {
                JsonElement declaration = types.get(req).get("cDeclaration");
                c = declaration == null || declaration.isJsonNull() ? "" : declaration.getAsString();
            } catch (Exception e) {
                // type sans déclaration lisible : ignoré
            }
            if (c.isEmpty()) continue;
            JsonObject o = new JsonObject();
            o.addProperty("name", type.getName());
            o.addProperty("category", type.getCategoryPath().getPath());
            o.addProperty("c", c);
            out.add(o);
        }
        return out;
    }

    private static boolean userType(DataType type) {
        return (type instanceof Composite || type instanceof Enum || type instanceof TypeDef)
            && !(type instanceof ghidra.program.model.data.BuiltInDataType)
            && type.getDataTypeManager() instanceof ghidra.program.database.data.ProgramDataTypeManager;
    }

    private void collect(DataType type, Map<String, DataType> found, int depth) {
        while (type != null && (type instanceof Pointer || type instanceof Array)) {
            type = type instanceof Pointer ? ((Pointer) type).getDataType() : ((Array) type).getDataType();
        }
        if (type == null || depth > 8 || type instanceof FunctionDefinition || !userType(type)) return;
        if (found.containsKey(type.getPathName())) return;
        if (type instanceof TypeDef) collect(((TypeDef) type).getBaseDataType(), found, depth + 1);
        if (type instanceof Composite) {
            for (DataTypeComponent component : ((Composite) type).getComponents()) collect(component.getDataType(), found, depth + 1);
        }
        found.put(type.getPathName(), type); // après ses dépendances
    }

    // ------------------------------------------------------------------ diff.apply

    private static final class Counts {
        int names, signatures, comments, types;
    }

    /** `{runId, items}` → `{applied: {names, signatures, comments, types}, skipped: [{address, reason}]}`. */
    private JsonObject apply(JsonObject req) throws Exception {
        String runId = text(req, "runId");
        if (runId == null || runId.isEmpty()) throw invalid("runId is required");
        JsonArray items = arrayOf(req, "items");
        Program program = host.getCurrentProgram();
        Counts counts = new Counts();
        JsonArray skipped = new JsonArray();

        host.hostCloseDecompiler(); // le programme va changer
        host.hostCloseTx(true); // la transaction de l'hôte se ferme : pas de sauvegarde (voir l'en-tête)
        int tx = program.startTransaction("uv-diff:" + runId);
        boolean committed = false;
        try {
            UvTypes types = types(program);
            for (JsonElement element : items) {
                if (!element.isJsonObject()) throw invalid("items must be objects");
                applyItem(program, types, element.getAsJsonObject(), counts, skipped);
            }
            committed = true;
        } catch (UvTypes.Fail e) {
            throw e;
        } catch (Throwable t) {
            throw new UvTypes.Fail("apply-failed", "The annotations could not be applied: " + t);
        } finally {
            program.endTransaction(tx, committed); // exception : tout est annulé
            host.hostOpenTx(); // jamais de session sans transaction ouverte
        }
        System.out.flush();
        JsonObject applied = new JsonObject();
        applied.addProperty("names", counts.names);
        applied.addProperty("signatures", counts.signatures);
        applied.addProperty("comments", counts.comments);
        applied.addProperty("types", counts.types);
        JsonObject body = new JsonObject();
        body.add("applied", applied);
        body.add("skipped", skipped);
        return body;
    }

    private static void skip(JsonArray skipped, String address, String reason) {
        JsonObject o = new JsonObject();
        o.addProperty("address", address);
        o.addProperty("reason", reason);
        skipped.add(o);
    }

    private void applyItem(Program program, UvTypes types, JsonObject item, Counts counts, JsonArray skipped) {
        String given = text(item, "address");
        Address at = given == null ? null : address(given);
        Function function = at == null ? null : program.getFunctionManager().getFunctionAt(at);
        if (function == null) {
            skip(skipped, given == null ? "" : given, "No function at this address.");
            return;
        }
        // Types d'abord : la signature peut les citer.
        if (item.has("types") && item.get("types").isJsonArray()) {
            for (JsonElement t : item.getAsJsonArray("types")) {
                if (t.isJsonObject()) applyType(program, types, t.getAsJsonObject(), given, counts, skipped);
            }
        }
        String signature = text(item, "signature");
        if (signature != null && !signature.isEmpty()) {
            try {
                applySignature(program, function, signature, text(item, "convention"));
                counts.signatures++;
            } catch (Exception e) {
                skip(skipped, given, "Signature could not be applied.");
            }
        }
        String name = text(item, "name");
        if (name != null && !name.isEmpty()) applyName(program, function, name, given, counts, skipped);
        if (item.has("comments") && item.get("comments").isJsonArray()) {
            applyComments(program, function, item.getAsJsonArray("comments"), given, counts, skipped);
        }
    }

    /** Crée le type s'il n'existe pas (même nom, même catégorie) : un type existant n'est jamais écrasé. */
    private void applyType(Program program, UvTypes types, JsonObject type, String address, Counts counts, JsonArray skipped) {
        String name = text(type, "name");
        String c = text(type, "c");
        String category = text(type, "category");
        if (name == null || c == null || c.isEmpty()) return;
        CategoryPath path = new CategoryPath(category == null || category.isEmpty() ? "/" : category);
        if (program.getDataTypeManager().getDataType(path, name) != null) return;
        JsonObject define = new JsonObject();
        define.addProperty("declaration", c);
        define.addProperty("replace", false);
        define.addProperty("category", path.getPath());
        try {
            types.define(define, false);
            counts.types++;
        } catch (Exception e) {
            skip(skipped, address, "Type " + name + " could not be created.");
        }
    }

    /**
     * Signature C de la source, appliquée sans toucher au nom de la destination (le nom est un élément à part : `names`).
     * Même mécanique que ApplyEdit.applySignature : `FunctionSignatureParser` puis `Function.updateFunction`.
     */
    private void applySignature(Program program, Function function, String signature, String convention) throws Exception {
        String text = signature.trim();
        int open = text.indexOf('(');
        if (open <= 0) throw new IllegalArgumentException("no parameter list");
        Matcher tail = Pattern.compile("(" + IDENT.pattern() + ")\\s*$").matcher(text.substring(0, open));
        if (!tail.find()) throw new IllegalArgumentException("no function name");
        text = text.substring(0, tail.start(1)) + function.getName() + text.substring(open);

        FunctionSignatureParser parser = new FunctionSignatureParser(program.getDataTypeManager(), null);
        FunctionDefinition parsed = parser.parse(function.getSignature(), text);
        if (parsed == null) throw new IllegalArgumentException("cannot parse");

        String applied = function.getCallingConventionName();
        if (convention != null && !convention.isEmpty() && program.getCompilerSpec().getCallingConvention(convention) != null) {
            applied = convention;
        }
        Variable returnVariable = new ReturnParameterImpl(parsed.getReturnType(), program);
        List<Variable> parameters = new ArrayList<>();
        for (ParameterDefinition parameter : parsed.getArguments()) {
            parameters.add(new ParameterImpl(parameter.getName(), parameter.getDataType(), program));
        }
        function.updateFunction(applied, returnVariable, parameters,
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
        function.setVarArgs(parsed.hasVarArgs());
    }

    private void applyName(Program program, Function function, String name, String address, Counts counts, JsonArray skipped) {
        if (function.getName().equals(name)) return; // déjà le bon nom : rien d'écrit
        for (Function other : program.getFunctionManager().getFunctions(true)) {
            if (other.getName().equals(name) && !other.getEntryPoint().equals(function.getEntryPoint())) {
                skip(skipped, address, "Name already used.");
                return;
            }
        }
        try {
            function.setName(name, SourceType.USER_DEFINED);
            counts.names++;
        } catch (ghidra.util.exception.DuplicateNameException e) {
            skip(skipped, address, "Name already used.");
        } catch (Exception e) {
            skip(skipped, address, "Name is not valid.");
        }
    }

    private void applyComments(Program program, Function function, JsonArray comments, String address, Counts counts, JsonArray skipped) {
        Listing listing = program.getListing();
        Address entry = function.getEntryPoint();
        boolean outside = false;
        for (JsonElement element : comments) {
            if (!element.isJsonObject()) continue;
            JsonObject c = element.getAsJsonObject();
            String kind = text(c, "kind");
            String body = text(c, "text");
            if (kind == null || body == null || body.isEmpty()) continue;
            if (kind.equals("function")) {
                function.setComment(body);
                counts.comments++;
                continue;
            }
            CommentType type = null;
            for (int i = 0; i < KIND_NAMES.length; i++) if (KIND_NAMES[i].equals(kind)) type = KINDS[i];
            if (type == null || !c.has("offset") || !c.get("offset").isJsonPrimitive()) continue;
            Address target;
            try {
                target = entry.add(c.get("offset").getAsLong());
            } catch (RuntimeException e) {
                outside = true;
                continue;
            }
            CodeUnit unit = function.getBody().contains(target) ? listing.getCodeUnitAt(target) : null;
            if (unit == null) {
                outside = true;
                continue;
            }
            unit.setComment(type, body);
            counts.comments++;
        }
        if (outside) skip(skipped, address, "Some comments are outside the function.");
    }
}
