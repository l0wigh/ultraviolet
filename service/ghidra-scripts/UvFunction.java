// Attributs de fonction et frame de pile (bloc G7, docs/CONTRACT-function-attrs.md § 1) : les opérations
// `function.*` et `types.targetType` de la session Ghidra persistante (UvServer.java). Helper du scriptPath,
// comme UvTypes.java : ce n'est pas un script, UvServer l'instancie à chaque requête.
//
// Discipline (identique à UvTypes) : ce fichier ne gère NI transaction NI sauvegarde. UvServer enveloppe
// chaque écriture (`function.set`, `function.frameEdit` : une requête = une transaction = une sauvegarde) et
// annule tout si une `UvTypes.Fail` est levée. Les adresses échangées sont des adresses GHIDRA (`0x106920`).
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class UvFunction {
    private static final Pattern FUNCTION_TARGET = Pattern.compile("^/function/(0x[0-9a-fA-F]+)/(return|param/(\\d+)|local/(.+))$");
    private static final Pattern DATA_TARGET = Pattern.compile("^/(global|address)/(0x[0-9a-fA-F]+)$");
    private static final Pattern FIELD_TARGET = Pattern.compile("^/type/(.+)/field/(\\d+)$");

    private final Program program;
    private final TaskMonitor monitor;
    private final ApplyEdit edit;
    private final UvTypes types;
    private final DataTypeManager dtm;

    public UvFunction(Program program, TaskMonitor monitor, ApplyEdit edit, UvTypes types) {
        this.program = program;
        this.monitor = monitor;
        this.edit = edit;
        this.types = types;
        this.dtm = program.getDataTypeManager();
    }

    // ------------------------------------------------------------------ outils

    private static String str(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new UvTypes.Fail("invalid-request", key + " requis");
        try {
            return req.get(key).getAsString();
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", key + " illisible");
        }
    }

    private static String hexOf(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    private Function functionOf(JsonObject req) throws UvTypes.Fail {
        String text = str(req, "function").trim();
        // `0x106920`, `00106920` ; on tolère aussi `/function/0x106920[:espace]`
        Matcher path = Pattern.compile("^/function/(0x[0-9a-fA-F]+)(:.*)?$").matcher(text);
        if (path.matches()) text = path.group(1);
        Address address;
        try {
            long value = Long.parseUnsignedLong(text.replaceFirst("^0[xX]", ""), 16);
            address = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("function-not-found", "unreadable function address: " + text);
        }
        Function function = program.getFunctionManager().getFunctionAt(address);
        if (function == null) throw new UvTypes.Fail("function-not-found", "no function at " + hexOf(address));
        return function;
    }

    private static String typeText(DataType type) {
        if (type == null) return "undefined";
        String name = type.getDisplayName();
        return name == null || name.isEmpty() ? "undefined" : name;
    }

    /** Même forme que le champ `signature` du modèle (ExportModel.canonicalSignature). */
    private static String signatureOf(Function function) {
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

    // ------------------------------------------------------------------ function.info / function.set

    private List<String> conventions(Function function) {
        Set<String> names = new LinkedHashSet<>();
        names.add(Function.UNKNOWN_CALLING_CONVENTION_STRING);
        names.add(Function.DEFAULT_CALLING_CONVENTION_STRING);
        PrototypeModel[] models = function.getProgram().getCompilerSpec().getCallingConventions();
        if (models != null) for (PrototypeModel model : models) if (model != null && model.getName() != null) names.add(model.getName());
        return new ArrayList<>(names);
    }

    private JsonObject infoOf(Function function) {
        JsonObject o = new JsonObject();
        o.addProperty("address", hexOf(function.getEntryPoint()));
        o.addProperty("name", function.getName());
        o.addProperty("callingConvention", function.getCallingConventionName());
        JsonArray all = new JsonArray();
        for (String name : conventions(function)) all.add(name);
        o.add("callingConventions", all);
        o.addProperty("noReturn", function.hasNoReturn());
        o.addProperty("inline", function.isInline());
        o.addProperty("varArgs", function.hasVarArgs());
        o.addProperty("isThunk", function.isThunk());
        o.addProperty("signature", signatureOf(function));
        return o;
    }

    /** `{function}` → `FunctionInfo`. Lecture seule. */
    public JsonObject info(JsonObject req) throws UvTypes.Fail {
        return infoOf(functionOf(req));
    }

    private static boolean booleanValue(JsonObject req) throws UvTypes.Fail {
        JsonElement value = req.get("value");
        if (value != null && value.isJsonPrimitive()) {
            if (value.getAsJsonPrimitive().isBoolean()) return value.getAsBoolean();
            if (value.getAsJsonPrimitive().isString()) {
                String text = value.getAsString().trim().toLowerCase();
                if (text.equals("true")) return true;
                if (text.equals("false")) return false;
            }
        }
        throw new UvTypes.Fail("invalid-value", "value must be a boolean");
    }

    /** `{function, attribute, value}` → `{attribute, before, after, info}`. Écriture (transaction à la charge d'UvServer). */
    public JsonObject set(JsonObject req) throws UvTypes.Fail {
        Function function = functionOf(req);
        String attribute = str(req, "attribute");
        JsonObject body = new JsonObject();
        body.addProperty("attribute", attribute);
        try {
            switch (attribute) {
                case "callingConvention": {
                    if (!req.has("value") || !req.get("value").isJsonPrimitive() || !req.get("value").getAsJsonPrimitive().isString()) {
                        throw new UvTypes.Fail("invalid-value", "value must be a calling convention name");
                    }
                    String wanted = req.get("value").getAsString();
                    if (!conventions(function).contains(wanted)) {
                        throw new UvTypes.Fail("invalid-value", "unknown calling convention: " + wanted);
                    }
                    String before = function.getCallingConventionName();
                    boolean same = wanted.equals(before);
                    if (!same) function.setCallingConvention(wanted);
                    body.addProperty("before", before);
                    body.addProperty("after", function.getCallingConventionName());
                    break;
                }
                case "noReturn": {
                    boolean wanted = booleanValue(req);
                    boolean before = function.hasNoReturn();
                    if (before != wanted) function.setNoReturn(wanted);
                    body.addProperty("before", before);
                    body.addProperty("after", function.hasNoReturn());
                    break;
                }
                case "inline": {
                    boolean wanted = booleanValue(req);
                    boolean before = function.isInline();
                    if (before != wanted) function.setInline(wanted);
                    body.addProperty("before", before);
                    body.addProperty("after", function.isInline());
                    break;
                }
                case "varArgs": {
                    boolean wanted = booleanValue(req);
                    boolean before = function.hasVarArgs();
                    if (before != wanted) function.setVarArgs(wanted);
                    body.addProperty("before", before);
                    body.addProperty("after", function.hasVarArgs());
                    break;
                }
                default:
                    throw new UvTypes.Fail("unsupported-attribute", "unsupported attribute: " + attribute);
            }
        } catch (InvalidInputException e) {
            throw new UvTypes.Fail("invalid-value", String.valueOf(e.getMessage()).split("\n")[0]);
        }
        body.add("info", infoOf(function));
        return body;
    }

    // ------------------------------------------------------------------ function.frame

    private static int offsetOf(Variable variable) {
        return variable.getStackOffset();
    }

    private static List<Variable> stackVariables(Function function) {
        List<Variable> out = new ArrayList<>(Arrays.asList(function.getStackFrame().getStackVariables()));
        out.sort(Comparator.comparingInt(UvFunction::offsetOf));
        return out;
    }

    private JsonObject frameVariable(Function function, Variable variable) {
        JsonObject o = new JsonObject();
        o.addProperty("offset", offsetOf(variable));
        o.addProperty("name", variable.getName());
        o.addProperty("type", typeText(variable.getDataType()));
        o.addProperty("size", variable.getLength());
        o.addProperty("kind", offsetOf(variable) >= function.getStackFrame().getParameterOffset() ? "param" : "local");
        String comment = variable.getComment();
        if (comment != null && !comment.isEmpty()) o.addProperty("comment", comment);
        return o;
    }

    /** `{function}` → `FrameBody`. Lecture seule. */
    public JsonObject frame(JsonObject req) throws UvTypes.Fail {
        Function function = functionOf(req);
        StackFrame frame = function.getStackFrame();
        JsonObject o = new JsonObject();
        o.addProperty("address", hexOf(function.getEntryPoint()));
        o.addProperty("name", function.getName());
        JsonObject info = new JsonObject();
        info.addProperty("localSize", frame.getLocalSize());
        info.addProperty("parameterSize", frame.getParameterSize());
        info.addProperty("parameterOffset", frame.getParameterOffset());
        info.addProperty("returnAddressOffset", frame.getReturnAddressOffset());
        info.addProperty("growsNegative", frame.growsNegative());
        o.add("frame", info);
        JsonArray variables = new JsonArray();
        for (Variable variable : stackVariables(function)) variables.add(frameVariable(function, variable));
        o.add("variables", variables);
        return o;
    }

    // ------------------------------------------------------------------ function.frameEdit

    private static JsonElement orNull(JsonObject variable) {
        return variable == null ? JsonNull.INSTANCE : variable;
    }

    private Variable variableAt(Function function, int offset) {
        for (Variable variable : stackVariables(function)) if (offsetOf(variable) == offset) return variable;
        return null;
    }

    private static int offsetArg(JsonObject req) throws UvTypes.Fail {
        if (!req.has("offset") || req.get("offset").isJsonNull()) throw new UvTypes.Fail("invalid-offset", "offset requis");
        try {
            JsonElement element = req.get("offset");
            double value = element.getAsDouble();
            if (value != Math.rint(value) || Math.abs(value) > Integer.MAX_VALUE) throw new NumberFormatException();
            return (int) value;
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-offset", "offset must be an integer");
        }
    }

    private static String nameArg(JsonObject req, JsonObject fallbackFrom) throws UvTypes.Fail {
        JsonObject source = fallbackFrom != null ? fallbackFrom : req;
        if (!source.has("name") || source.get("name").isJsonNull()) throw new UvTypes.Fail("invalid-name", "name requis");
        String name = source.get("name").getAsString();
        if (name.isEmpty() || !name.equals(name.trim()) || name.matches(".*\\s.*")) {
            throw new UvTypes.Fail("invalid-name", "invalid variable name: '" + name + "'");
        }
        return name;
    }

    private DataType typeArg(String text) throws UvTypes.Fail {
        if (text == null || text.trim().isEmpty()) throw new UvTypes.Fail("invalid-type", "type requis");
        try {
            return types.parseType(text);
        } catch (UvTypes.Fail e) {
            // `unknown-type` du résolveur de types.apply : ici tout type illisible est `invalid-type`
            throw new UvTypes.Fail("invalid-type", e.getMessage());
        }
    }

    private void rename(Variable variable, String name) throws UvTypes.Fail {
        if (variable.getName().equals(name)) return;
        try {
            variable.setName(name, SourceType.USER_DEFINED);
        } catch (DuplicateNameException e) {
            throw new UvTypes.Fail("name-conflict", "a variable named " + name + " already exists in this function");
        } catch (InvalidInputException e) {
            throw new UvTypes.Fail("invalid-name", String.valueOf(e.getMessage()).split("\n")[0]);
        }
    }

    private void retype(Variable variable, DataType type) throws UvTypes.Fail {
        if (variable.getDataType().isEquivalent(type)) return;
        if (type.isZeroLength() || type.getLength() <= 0) throw new UvTypes.Fail("invalid-type", "type has no fixed size: " + type.getName());
        try {
            variable.setDataType(type, SourceType.USER_DEFINED);
        } catch (InvalidInputException | RuntimeException e) {
            throw new UvTypes.Fail("invalid-type", String.valueOf(e.getMessage()).split("\n")[0]);
        }
    }

    private Variable create(Function function, int offset, String name, DataType type) throws UvTypes.Fail {
        if (type.isZeroLength() || type.getLength() <= 0) throw new UvTypes.Fail("invalid-type", "type has no fixed size: " + type.getName());
        StackFrame frame = function.getStackFrame();
        int size = type.getLength();
        boolean parameter = offset >= frame.getParameterOffset();
        int returnOffset = frame.getReturnAddressOffset();
        int end = offset + size; // exclu
        if (frame.growsNegative()) {
            // locales : [.., returnOffset[ ; paramètres : [parameterOffset, ..[ ; la zone de l'adresse de retour est interdite
            if (!parameter && end > returnOffset) throw new UvTypes.Fail("invalid-offset", "variable would overlap the return address area at " + returnOffset);
        } else if (!parameter && offset >= returnOffset) {
            throw new UvTypes.Fail("invalid-offset", "offset " + offset + " is in the return address area");
        }
        for (Variable other : stackVariables(function)) {
            int from = offsetOf(other);
            int to = from + other.getLength();
            if (offset < to && from < end) {
                throw new UvTypes.Fail("variable-exists", "offset " + offset + " overlaps variable " + other.getName() + " at " + from);
            }
        }
        for (Variable other : function.getAllVariables()) {
            if (other.getName().equals(name)) throw new UvTypes.Fail("name-conflict", "a variable named " + name + " already exists in this function");
        }
        try {
            if (parameter) {
                function.addParameter(new ParameterImpl(name, type, offset, program), SourceType.USER_DEFINED);
            } else {
                function.addLocalVariable(new LocalVariableImpl(name, type, offset, program), SourceType.USER_DEFINED);
            }
        } catch (DuplicateNameException e) {
            throw new UvTypes.Fail("name-conflict", "a variable named " + name + " already exists in this function");
        } catch (InvalidInputException e) {
            String message = String.valueOf(e.getMessage()).split("\n")[0];
            boolean nameProblem = message.toLowerCase().contains("name");
            throw new UvTypes.Fail(nameProblem ? "invalid-name" : "invalid-offset", message);
        }
        Variable created = variableAt(function, offset);
        if (created == null) throw new UvTypes.Fail("invalid-offset", "no stack variable could be created at " + offset);
        return created;
    }

    private void delete(Function function, Variable variable) throws UvTypes.Fail {
        try {
            function.removeVariable(variable);
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("variable-not-found", String.valueOf(e.getMessage()).split("\n")[0]);
        }
    }

    /**
     * `{function, action, offset, name?, type?, variable?}` → `{action, offset, before, after}`. Écriture.
     * `restore` est idempotent : `variable` = l'état voulu à l'offset (`null` = absent).
     */
    public JsonObject frameEdit(JsonObject req) throws UvTypes.Fail {
        Function function = functionOf(req);
        String action = str(req, "action");
        int offset = offsetArg(req);
        Variable current = variableAt(function, offset);
        JsonObject before = current == null ? null : frameVariable(function, current);
        switch (action) {
            case "rename": {
                if (current == null) throw new UvTypes.Fail("variable-not-found", "no stack variable at offset " + offset);
                rename(current, nameArg(req, null));
                break;
            }
            case "retype": {
                if (current == null) throw new UvTypes.Fail("variable-not-found", "no stack variable at offset " + offset);
                retype(current, typeArg(str(req, "type")));
                break;
            }
            case "create": {
                String name = nameArg(req, null);
                DataType type = typeArg(str(req, "type"));
                if (current != null) throw new UvTypes.Fail("variable-exists", "offset " + offset + " is already used by " + current.getName());
                create(function, offset, name, type);
                break;
            }
            case "delete": {
                if (current == null) throw new UvTypes.Fail("variable-not-found", "no stack variable at offset " + offset);
                delete(function, current);
                break;
            }
            case "restore": {
                if (!req.has("variable")) throw new UvTypes.Fail("invalid-request", "variable requis (objet ou null)");
                JsonElement wanted = req.get("variable");
                if (wanted == null || wanted.isJsonNull()) {
                    if (current != null) delete(function, current);
                    break;
                }
                if (!wanted.isJsonObject()) throw new UvTypes.Fail("invalid-request", "variable must be an object or null");
                JsonObject state = wanted.getAsJsonObject();
                String name = nameArg(req, state);
                DataType type = typeArg(state.has("type") && !state.get("type").isJsonNull() ? state.get("type").getAsString() : null);
                if (current == null) {
                    current = create(function, offset, name, type);
                } else {
                    retype(current, type);
                    rename(current, name);
                }
                if (state.has("comment") && !state.get("comment").isJsonNull()) {
                    String comment = state.get("comment").getAsString();
                    Variable now = variableAt(function, offset);
                    if (now != null && !comment.equals(now.getComment() == null ? "" : now.getComment())) now.setComment(comment.isEmpty() ? null : comment);
                }
                break;
            }
            default:
                throw new UvTypes.Fail("invalid-request", "unknown frame action: " + action);
        }
        Variable now = variableAt(function, offset);
        JsonObject body = new JsonObject();
        body.addProperty("action", action);
        body.addProperty("offset", offset);
        body.add("before", orNull(before));
        body.add("after", orNull(now == null ? null : frameVariable(function, now)));
        return body;
    }

    // ------------------------------------------------------------------ types.targetType

    /** Le type de la cible (non nettoyé), ou `null` si la cible existe mais n'a pas de type. */
    private DataType targetDataType(String target) throws Exception {
        Matcher function = FUNCTION_TARGET.matcher(target);
        Matcher data = DATA_TARGET.matcher(target);
        Matcher field = FIELD_TARGET.matcher(target);
        if (function.matches()) return functionTargetType(target, function);
        if (data.matches()) {
            Address address = program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(data.group(2).substring(2), 16));
            Data item = program.getListing().getDataAt(address);
            return item == null ? null : item.getDataType();
        }
        if (field.matches()) {
            String text = field.group(1);
            text = text.startsWith("/") ? text : "/" + text;
            int slash = text.lastIndexOf('/');
            DataType owner = dtm.getDataType(slash <= 0 ? ghidra.program.model.data.CategoryPath.ROOT : new ghidra.program.model.data.CategoryPath(text.substring(0, slash)), text.substring(slash + 1));
            if (!(owner instanceof Composite)) throw new UvTypes.Fail("unsupported-target", "no struct or union at " + field.group(1));
            DataTypeComponent[] components = ((Composite) owner).getComponents();
            int index = Integer.parseInt(field.group(2));
            if (index < 0 || index >= components.length) throw new UvTypes.Fail("unsupported-target", "no field " + index + " in " + field.group(1));
            return components[index].getDataType();
        }
        throw new UvTypes.Fail("unsupported-target", "unsupported target: " + target);
    }

    private DataType functionTargetType(String target, Matcher match) throws Exception {
        Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(match.group(1).substring(2), 16));
        Function function = program.getFunctionManager().getFunctionAt(entry);
        if (function == null) throw new UvTypes.Fail("unsupported-target", "no function at " + match.group(1));
        String what = match.group(2);
        if (what.equals("return")) return function.getReturnType();
        if (match.group(3) != null) {
            int index = Integer.parseInt(match.group(3));
            Parameter[] parameters = function.getParameters();
            if (index < 0 || index >= parameters.length) throw new UvTypes.Fail("unsupported-target", "no parameter " + index + " in " + function.getName());
            return parameters[index].getDataType();
        }
        String name = match.group(4).trim();
        for (Variable local : function.getLocalVariables()) if (local.getName().equals(name)) return local.getDataType();
        for (Parameter parameter : function.getParameters()) if (parameter.getName().equals(name)) return parameter.getDataType();
        // variable du décompilateur (registre, temporaire) : absente de la base
        DecompInterface decompiler = edit.openDecompiler();
        try {
            DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
            HighFunction high = results != null && results.decompileCompleted() ? results.getHighFunction() : null;
            HighSymbol symbol = high == null ? null : high.getLocalSymbolMap().getNameToSymbolMap().get(name);
            if (symbol == null) throw new UvTypes.Fail("unsupported-target", "no variable " + name + " in " + function.getName());
            return symbol.getDataType();
        } finally {
            decompiler.dispose();
        }
    }

    /** `{target}` → `{path, name, kind, text, editable}` : le type de base de la cible. Lecture seule. */
    public JsonObject targetType(JsonObject req) throws UvTypes.Fail {
        String target = str(req, "target").trim();
        DataType shown;
        try {
            shown = targetDataType(target);
        } catch (UvTypes.Fail e) {
            throw e;
        } catch (Exception e) {
            throw new UvTypes.Fail("unsupported-target", "unsupported target: " + target);
        }
        if (shown == null) throw new UvTypes.Fail("type-not-found", "no type at " + target);
        DataType base = shown;
        for (int guard = 0; guard < 64 && base != null; guard++) {
            if (base instanceof Pointer) base = ((Pointer) base).getDataType();
            else if (base instanceof Array) base = ((Array) base).getDataType();
            else if (base instanceof TypeDef && ((TypeDef) base).getBaseDataType() instanceof Pointer) base = ((TypeDef) base).getDataType();
            else break;
        }
        if (base == null || base instanceof VoidDataType || (base.getName().startsWith("undefined") && !(base instanceof Composite))) {
            throw new UvTypes.Fail("type-not-found", "no usable type at " + target);
        }
        boolean editableKind = base instanceof Structure || base instanceof Union || base instanceof Enum || base instanceof TypeDef;
        JsonObject o = new JsonObject();
        o.addProperty("path", base.getPathName());
        o.addProperty("name", base.getName());
        o.addProperty("kind", UvTypes.kindOf(base));
        o.addProperty("text", typeText(shown));
        o.addProperty("editable", editableKind && base.getDataTypeManager() == dtm);
        return o;
    }
}
