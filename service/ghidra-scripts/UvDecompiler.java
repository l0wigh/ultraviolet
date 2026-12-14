// Décompileur avancé (bloc G8, docs/CONTRACT-decompiler-advanced.md § 1) : les opérations `decompiler.*` de la session
// Ghidra persistante (UvServer.java). Helper du scriptPath, comme UvFunction.java : ce n'est pas un script, UvServer
// l'instancie à chaque requête.
//
// Discipline (identique à UvFunction) : ce fichier ne gère NI transaction NI sauvegarde. UvServer enveloppe chaque
// écriture (convert, equate, splitVar, mergeVars, callOverride, restore : une requête = une transaction = une
// sauvegarde) et annule tout si une `UvTypes.Fail` est levée. Adresses échangées : adresses GHIDRA (`0x101234`).
//
// Les options du décompilateur sont tenues en mémoire (statique) : `ApplyEdit.openDecompiler` les relit via
// `UvDecompiler.configure`, donc le C de la session les reflète.
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangVariableDecl;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.database.symbol.EquateManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.DataTypeSymbol;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighGlobal;
import ghidra.program.model.pcode.HighLocal;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateReference;
import ghidra.program.model.symbol.EquateTable;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.BigEndianDataConverter;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class UvDecompiler {
    // ------------------------------------------------------------------ options (mémoire de la session)

    private static final List<String> SIMPLIFICATIONS = Arrays.asList("decompile", "normalize", "register", "param-id", "firstpass");
    private static final Set<String> OPTION_KEYS = new LinkedHashSet<>(Arrays.asList(
        "simplification", "showCasts", "eliminateUnreachable", "respectReadonly", "maxInstructions", "commentStyle"));
    public static final int MAX_INSTRUCTIONS_LIMIT = 10_000_000;

    /** Options choisies (null = aucune : valeurs de `grabFromProgram`). Jamais persistées ici : le service les rejoue. */
    private static JsonObject current = null;
    private static final Gson GSON = new Gson();

    /**
     * Appelé par `ApplyEdit.openDecompiler` après `grabFromProgram` : applique les options en mémoire et rend le
     * style de simplification de `DecompInterface.setSimplificationStyle` (jamais null).
     */
    public static synchronized String configure(DecompileOptions options) {
        if (current == null) return "decompile";
        options.setNoCastPrint(!current.get("showCasts").getAsBoolean());
        options.setEliminateUnreachable(current.get("eliminateUnreachable").getAsBoolean());
        options.setRespectReadOnly(current.get("respectReadonly").getAsBoolean());
        options.setMaxInstructions(current.get("maxInstructions").getAsInt());
        options.setCommentStyle("cpp".equals(current.get("commentStyle").getAsString())
            ? DecompileOptions.CommentStyleEnum.CPPStyle : DecompileOptions.CommentStyleEnum.CStyle);
        return styleName(current.get("simplification").getAsString());
    }

    /** `param-id` (contrat) → `paramid` (nom de l'action Ghidra). */
    private static String styleName(String simplification) {
        return "param-id".equals(simplification) ? "paramid" : simplification;
    }

    /** Valeurs de `grabFromProgram` (ce que rend `defaults`). */
    static JsonObject defaultsOf(Program program) {
        DecompileOptions o = new DecompileOptions();
        o.grabFromProgram(program);
        JsonObject d = new JsonObject();
        d.addProperty("simplification", "decompile");
        d.addProperty("showCasts", !o.isNoCastPrint());
        d.addProperty("eliminateUnreachable", o.isEliminateUnreachable());
        d.addProperty("respectReadonly", o.isRespectReadOnly());
        d.addProperty("maxInstructions", o.getMaxInstructions());
        d.addProperty("commentStyle", o.getCommentStyle() == DecompileOptions.CommentStyleEnum.CPPStyle ? "cpp" : "c");
        return d;
    }

    /** `decompiler.options` : `{options?, reset?}` → `{options, defaults}`. Réglage en mémoire : ni transaction ni sauvegarde. */
    public static synchronized JsonObject options(Program program, JsonObject req) throws UvTypes.Fail {
        JsonObject defaults = defaultsOf(program);
        boolean reset = req.has("reset") && !req.get("reset").isJsonNull() && flag(req.get("reset"), "reset");
        JsonObject next = reset ? null : (current == null ? null : current.deepCopy());
        if (req.has("options") && !req.get("options").isJsonNull()) {
            if (!req.get("options").isJsonObject()) throw new UvTypes.Fail("invalid-request", "options must be an object");
            JsonObject partial = req.getAsJsonObject("options");
            JsonObject merged = next == null ? defaults.deepCopy() : next;
            for (String key : partial.keySet()) {
                if (!OPTION_KEYS.contains(key)) throw new UvTypes.Fail("invalid-option", "unknown option \"" + key + "\"");
                merged.add(key, checked(key, partial.get(key)));
            }
            next = merged;
        }
        current = next;
        JsonObject body = new JsonObject();
        body.add("options", current == null ? defaults : current.deepCopy());
        body.add("defaults", defaults);
        return body;
    }

    private static boolean flag(JsonElement value, String name) throws UvTypes.Fail {
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean()) throw new UvTypes.Fail("invalid-request", name + " must be a boolean");
        return value.getAsBoolean();
    }

    private static JsonElement checked(String key, JsonElement value) throws UvTypes.Fail {
        if (value == null || value.isJsonNull() || !value.isJsonPrimitive()) throw new UvTypes.Fail("invalid-option", key + " has an invalid value");
        switch (key) {
            case "simplification": {
                String text = value.getAsJsonPrimitive().isString() ? value.getAsString() : "";
                if (!SIMPLIFICATIONS.contains(text)) throw new UvTypes.Fail("invalid-option", "simplification must be one of " + String.join(", ", SIMPLIFICATIONS));
                return value;
            }
            case "commentStyle": {
                String text = value.getAsJsonPrimitive().isString() ? value.getAsString() : "";
                if (!text.equals("cpp") && !text.equals("c")) throw new UvTypes.Fail("invalid-option", "commentStyle must be \"cpp\" or \"c\"");
                return value;
            }
            case "maxInstructions": {
                double number;
                if (!value.getAsJsonPrimitive().isNumber()) throw new UvTypes.Fail("invalid-option", "maxInstructions must be an integer");
                number = value.getAsDouble();
                if (number != Math.rint(number) || number < 1 || number > MAX_INSTRUCTIONS_LIMIT) {
                    throw new UvTypes.Fail("invalid-option", "maxInstructions must be an integer between 1 and " + MAX_INSTRUCTIONS_LIMIT);
                }
                return new com.google.gson.JsonPrimitive((int) number);
            }
            default:
                if (!value.getAsJsonPrimitive().isBoolean()) throw new UvTypes.Fail("invalid-option", key + " must be a boolean");
                return value;
        }
    }

    // ------------------------------------------------------------------ instance

    private final Program program;
    private final TaskMonitor monitor;
    private final ApplyEdit edit;
    private final UvTypes types;
    private final DataTypeManager dtm;
    /** Décompilateur de la session, prêté pour les lectures (jamais fermé ici). */
    private final DecompInterface shared;

    public UvDecompiler(Program program, TaskMonitor monitor, ApplyEdit edit, UvTypes types, DecompInterface shared) {
        this.program = program;
        this.monitor = monitor;
        this.edit = edit;
        this.types = types;
        this.dtm = program.getDataTypeManager();
        this.shared = shared;
    }

    public JsonObject run(String op, JsonObject req) throws Exception {
        switch (op) {
            case "decompiler.convert": return convert(req, false);
            case "decompiler.equate": return convert(req, true);
            case "decompiler.splitVar": return splitVar(req);
            case "decompiler.mergeVars": return mergeVars(req);
            case "decompiler.callOverride": return callOverride(req);
            case "decompiler.restore": return restore(req);
            case "decompiler.slice": return slice(req);
            default: throw new UvTypes.Fail("invalid-request", "unknown operation " + op);
        }
    }

    // ------------------------------------------------------------------ outils

    private static String str(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new UvTypes.Fail("invalid-request", key + " is required");
        try {
            return req.get(key).getAsString();
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", key + " is unreadable");
        }
    }

    private static String optStr(JsonObject req, String key) throws UvTypes.Fail {
        return req.has(key) && !req.get(key).isJsonNull() ? str(req, key) : null;
    }

    private static int intOf(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new UvTypes.Fail("invalid-request", key + " is required");
        try {
            return req.get(key).getAsInt();
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", key + " must be an integer");
        }
    }

    /**
     * Texte d'une instruction avec les equates appliqués : {@code Instruction.toString()} montre toujours
     * la valeur brute, alors que le listing de Ghidra affiche le nom de l'equate posé sur l'opérande.
     */
    public static String instructionText(Instruction instruction) {
        String text = instruction.toString();
        try {
            EquateTable table = instruction.getProgram().getEquateTable();
            int count = instruction.getNumOperands();
            for (int k = 0; k < count; k++) {
                List<Equate> equates = table.getEquates(instruction.getAddress(), k);
                if (equates == null || equates.isEmpty() || instruction.getScalar(k) == null) continue;
                String rep = instruction.getDefaultOperandRepresentation(k);
                String named = rep.replaceFirst("-?0x[0-9a-fA-F]+", java.util.regex.Matcher.quoteReplacement(equates.get(0).getDisplayName()));
                if (!named.equals(rep)) text = text.replaceFirst(java.util.regex.Pattern.quote(rep), java.util.regex.Matcher.quoteReplacement(named));
            }
        } catch (RuntimeException e) {
            // l'affichage brut reste correct si l'equate ne peut pas être lu
        }
        return text;
    }

    private static String hexOf(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    private Address address(String text) throws UvTypes.Fail {
        try {
            long value = Long.parseUnsignedLong(text.trim().replaceFirst("^0[xX]", ""), 16);
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", "unreadable address: " + text);
        }
    }

    private Function functionOf(JsonObject req) throws UvTypes.Fail {
        String text = str(req, "function").trim();
        Matcher path = Pattern.compile("^/function/(0x[0-9a-fA-F]+)(:.*)?$").matcher(text);
        if (path.matches()) text = path.group(1);
        Address address;
        try {
            address = program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(text.replaceFirst("^0[xX]", ""), 16));
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("function-not-found", "unreadable function address: " + text);
        }
        Function function = program.getFunctionManager().getFunctionAt(address);
        if (function == null) throw new UvTypes.Fail("function-not-found", "no function at " + hexOf(address));
        return function;
    }

    private DecompInterface open() {
        return shared != null ? shared : edit.openDecompiler();
    }

    private void release(DecompInterface dec) {
        if (dec != null && dec != shared) dec.dispose();
    }

    private DecompileResults decompile(DecompInterface dec, Function function) throws UvTypes.Fail {
        DecompileResults results = dec.decompileFunction(function, 60, monitor);
        if (results == null || !results.decompileCompleted() || results.getHighFunction() == null) {
            String why = results == null ? "no result" : String.valueOf(results.getErrorMessage()).trim();
            throw new UvTypes.Fail("token-not-found", "the function could not be decompiled: " + why);
        }
        return results;
    }

    /** Jetons du C dans l'ordre de `ApplyEdit.collect` (jetons vides exclus) : l'index est l'identifiant `t<index>`. */
    private static void tokensOf(ClangNode node, List<ClangToken> out) {
        if (node == null) return;
        if (node instanceof ClangToken) {
            String text = ((ClangToken) node).getText();
            if (text == null || text.trim().isEmpty()) return;
            out.add((ClangToken) node);
            return;
        }
        for (int i = 0; i < node.numChildren(); i++) tokensOf(node.Child(i), out);
    }

    private ClangToken tokenAt(List<ClangToken> tokens, int index) throws UvTypes.Fail {
        if (index < 0 || index >= tokens.size()) throw new UvTypes.Fail("token-not-found", "no token t" + index + " (the function has " + tokens.size() + " tokens)");
        return tokens.get(index);
    }

    /** Le jeton doit désigner une variable (pas une constante, un opérateur, un type…). */
    /** Une déclaration compte dès qu'une instance de sa variable est dans le slice. */
    private static boolean sameVariable(Varnode representative, Set<Varnode> slice) {
        HighVariable high = representative.getHigh();
        if (high == null) return false;
        for (Varnode instance : high.getInstances()) if (slice.contains(instance)) return true;
        return false;
    }

    private static Varnode refOf(ClangToken token) {
        Varnode vn = DecompilerUtils.getVarnodeRef(token);
        if (vn != null) return vn;
        ClangNode parent = token.Parent();
        if (parent instanceof ClangVariableDecl) { // déclaration `int iVar1;` : la variable elle-même
            HighVariable high = ((ClangVariableDecl) parent).getHighVariable();
            if (high != null) return high.getRepresentative();
        }
        return null;
    }

    private Varnode variableOf(ClangToken token, int index) throws UvTypes.Fail {
        Varnode vn = refOf(token);
        if (vn == null || vn.isConstant()) throw new UvTypes.Fail("not-a-variable", "token t" + index + " (" + token.getText() + ") is not a variable");
        return vn;
    }

    private static String firstLine(String message, String fallback) {
        if (message == null || message.trim().isEmpty()) return fallback;
        String first = message.trim().split("\\r?\\n")[0].trim();
        return first.isEmpty() ? fallback : first;
    }

    // ------------------------------------------------------------------ slice

    private JsonObject slice(JsonObject req) throws Exception {
        Function function = functionOf(req);
        int index = intOf(req, "token");
        String direction = str(req, "direction");
        if (!direction.equals("forward") && !direction.equals("backward")) throw new UvTypes.Fail("invalid-request", "direction must be forward or backward");
        DecompInterface dec = open();
        try {
            DecompileResults results = decompile(dec, function);
            List<ClangToken> tokens = new ArrayList<>();
            tokensOf(results.getCCodeMarkup(), tokens);
            ClangToken start = tokenAt(tokens, index);
            Varnode seed = variableOf(start, index);
            Set<Varnode> slice = direction.equals("forward") ? DecompilerUtils.getForwardSlice(seed) : DecompilerUtils.getBackwardSlice(seed);
            TreeSet<Integer> hits = new TreeSet<>();
            hits.add(index);
            for (int i = 0; i < tokens.size(); i++) {
                Varnode vn = refOf(tokens.get(i));
                if (vn != null && (slice.contains(vn) || (tokens.get(i).Parent() instanceof ClangVariableDecl && sameVariable(vn, slice)))) hits.add(i);
            }
            JsonArray out = new JsonArray();
            for (int i : hits) out.add(i);
            JsonObject body = new JsonObject();
            body.add("tokens", out);
            return body;
        } finally {
            release(dec);
        }
    }

    // ------------------------------------------------------------------ convert / equate

    private static final class Operand {
        final int index;
        final Scalar scalar;

        Operand(int index, Scalar scalar) {
            this.index = index;
            this.scalar = scalar;
        }
    }

    private static List<Operand> scalarsOf(Instruction instruction) {
        List<Operand> out = new ArrayList<>();
        for (int i = 0; i < instruction.getNumOperands(); i++) {
            for (Object object : instruction.getOpObjects(i)) {
                if (object instanceof Scalar) out.add(new Operand(i, (Scalar) object));
            }
        }
        return out;
    }

    /** Littéral tel qu'affiché (`16`, `0x10`, `-1`, `'a'`) → valeur ; null si illisible. */
    static Long parseConstant(String text) {
        String t = text.trim();
        if (t.isEmpty()) return null;
        try {
            if (t.length() >= 3 && (t.startsWith("'") || t.startsWith("L'")) && t.endsWith("'")) {
                String body = t.substring(t.indexOf('\'') + 1, t.length() - 1);
                if (body.startsWith("\\")) {
                    switch (body) {
                        case "\\0": return 0L;
                        case "\\a": return 7L;
                        case "\\b": return 8L;
                        case "\\t": return 9L;
                        case "\\n": return 10L;
                        case "\\v": return 11L;
                        case "\\f": return 12L;
                        case "\\r": return 13L;
                        case "\\\\": return (long) '\\';
                        case "\\'": return (long) '\'';
                        default:
                            if (body.matches("\\\\x[0-9a-fA-F]+")) return Long.parseLong(body.substring(2), 16);
                            return null;
                    }
                }
                return body.codePointCount(0, body.length()) == 1 ? (long) body.codePointAt(0) : null;
            }
            String u = t.replaceFirst("[uUlL]+$", "");
            boolean negative = u.startsWith("-");
            if (negative) u = u.substring(1);
            long value;
            if (u.matches("0[xX][0-9a-fA-F]+")) value = Long.parseUnsignedLong(u.substring(2), 16);
            else if (u.matches("[0-9]+")) value = Long.parseUnsignedLong(u);
            else return null;
            return negative ? -value : value;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean sameConstant(Scalar scalar, long wanted) {
        int bits = scalar.bitLength();
        long mask = bits >= 64 ? -1L : (1L << bits) - 1;
        return (wanted & mask) == (scalar.getUnsignedValue() & mask);
    }

    /** Opérande scalaire visé : `operandIndex ≥ 0` si possible, sinon l'opérande qui porte `constant` (ou le premier scalaire). */
    private Operand pickOperand(Instruction instruction, int operandIndex, String constantText) throws UvTypes.Fail {
        List<Operand> scalars = scalarsOf(instruction);
        Long wanted = null;
        if (constantText != null && !constantText.trim().isEmpty()) {
            wanted = parseConstant(constantText);
            if (wanted == null) throw new UvTypes.Fail("invalid-request", "unreadable constant: " + constantText);
        }
        if (operandIndex >= 0) {
            for (Operand operand : scalars) {
                if (operand.index == operandIndex && (wanted == null || sameConstant(operand.scalar, wanted))) return operand;
            }
        }
        if (wanted != null) {
            for (Operand operand : scalars) if (sameConstant(operand.scalar, wanted)) return operand;
            throw new UvTypes.Fail("operand-not-found", "no operand of the instruction at " + hexOf(instruction.getAddress()) + " carries " + constantText);
        }
        if (operandIndex < 0 && !scalars.isEmpty()) return scalars.get(0);
        throw new UvTypes.Fail("operand-not-found", operandIndex >= 0
            ? "operand " + operandIndex + " of the instruction at " + hexOf(instruction.getAddress()) + " has no constant"
            : "the instruction at " + hexOf(instruction.getAddress()) + " has no constant operand");
    }

    private static String hexName(Scalar scalar) {
        if (scalar.isSigned()) {
            long v = scalar.getSignedValue();
            String valueStr = Long.toString(v, 16).toUpperCase();
            if (v < 0) return "-0x" + valueStr.substring(1);
            return "0x" + valueStr;
        }
        return "0x" + Long.toHexString(scalar.getUnsignedValue()).toUpperCase();
    }

    private static String decName(Scalar scalar) {
        return scalar.isSigned() ? Long.toString(scalar.getSignedValue()) : Long.toString(scalar.getUnsignedValue());
    }

    private static String octName(Scalar scalar) {
        return Long.toOctalString(scalar.getUnsignedValue()) + "o";
    }

    private static String binName(Scalar scalar) {
        StringBuilder b = new StringBuilder(Long.toBinaryString(scalar.getValue()));
        while (b.length() < scalar.bitLength()) b.insert(0, '0');
        return b + "b";
    }

    private static String charName(Scalar scalar) {
        int size = scalar.bitLength() / 8;
        if (size <= 0) return null;
        byte[] bytes = new byte[size];
        BigEndianDataConverter.INSTANCE.putValue(scalar.getValue(), size, bytes, 0);
        return StringDataInstance.getCharRepresentation(ByteDataType.dataType, bytes, null);
    }

    private Enum findEnum(String name) throws UvTypes.Fail {
        String wanted = name.trim();
        if (wanted.isEmpty()) throw new UvTypes.Fail("enum-not-found", "no enumeration named \"\"");
        Iterator<DataType> all = dtm.getAllDataTypes();
        Enum byPath = null;
        while (all.hasNext()) {
            DataType type = all.next();
            if (!(type instanceof Enum)) continue;
            if (type.getName().equals(wanted)) return (Enum) type;
            if (type.getPathName().equals(wanted)) byPath = (Enum) type;
        }
        if (byPath != null) return byPath;
        throw new UvTypes.Fail("enum-not-found", "no enumeration named \"" + wanted + "\"");
    }

    /** Nom d'equate pour `format` (`default` → null = effacer). */
    private String equateNameFor(String format, Scalar scalar) throws UvTypes.Fail {
        switch (format) {
            case "default": return null;
            case "hex": return hexName(scalar);
            case "dec": return decName(scalar);
            case "oct": return octName(scalar);
            case "bin": return binName(scalar);
            case "char": {
                String text = charName(scalar);
                if (text == null || text.isEmpty()) throw new UvTypes.Fail("invalid-format", "the constant has no character form");
                return text;
            }
            default:
                if (format.startsWith("enum:")) {
                    Enum enoom = findEnum(format.substring(5));
                    long value = scalar.getValue();
                    if (enoom.getName(value) == null) {
                        throw new UvTypes.Fail("enum-value-not-found", "enumeration " + enoom.getName() + " has no member for " + hexName(scalar));
                    }
                    return EquateManager.formatNameForEquate(enoom.getUniversalID(), value);
                }
                throw new UvTypes.Fail("invalid-format", "format must be hex, dec, oct, bin, char, enum:<type> or default");
        }
    }

    /** Une référence d'equate de la portée (adresse, opérande) : nom, valeur, opérande, hash dynamique (0 = par opérande). */
    private static final class Ref {
        final String name;
        final long value;
        final int opIndex;
        final long hash;

        Ref(String name, long value, int opIndex, long hash) {
            this.name = name;
            this.value = value;
            this.opIndex = opIndex;
            this.hash = hash;
        }

        JsonObject json() {
            JsonObject o = new JsonObject();
            o.addProperty("name", name);
            o.addProperty("value", value);
            o.addProperty("opIndex", opIndex);
            o.addProperty("hash", hash);
            return o;
        }
    }

    /**
     * Références d'equate sur `address` qui concernent l'opérande : celles posées sur cet opérande, et celles à hash
     * dynamique (posées par la GUI du décompilateur) de même valeur — le décompilateur lit les deux.
     */
    private List<Ref> scope(Address address, int opIndex, long value) {
        List<Ref> out = new ArrayList<>();
        for (Equate equate : program.getEquateTable().getEquates(address)) {
            for (EquateReference ref : equate.getReferences(address)) {
                long hash = ref.getDynamicHashValue();
                boolean mine = ref.getOpIndex() == opIndex || (ref.getOpIndex() < 0 && hash != 0 && equate.getValue() == value);
                if (mine) out.add(new Ref(equate.getName(), equate.getValue(), ref.getOpIndex(), hash));
            }
        }
        out.sort((a, b) -> {
            int c = a.name.compareTo(b.name);
            if (c != 0) return c;
            c = Integer.compare(a.opIndex, b.opIndex);
            return c != 0 ? c : Long.compare(a.hash, b.hash);
        });
        return out;
    }

    private static String equateState(List<Ref> refs) {
        if (refs.isEmpty()) return "";
        JsonArray array = new JsonArray();
        for (Ref ref : refs) array.add(ref.json());
        JsonObject root = new JsonObject();
        root.add("equates", array);
        return GSON.toJson(root);
    }

    private static List<Ref> parseEquateState(String state) throws UvTypes.Fail {
        List<Ref> out = new ArrayList<>();
        if (state == null || state.trim().isEmpty()) return out;
        try {
            for (JsonElement element : JsonParser.parseString(state).getAsJsonObject().getAsJsonArray("equates")) {
                JsonObject o = element.getAsJsonObject();
                out.add(new Ref(o.get("name").getAsString(), o.get("value").getAsLong(), o.get("opIndex").getAsInt(), o.get("hash").getAsLong()));
            }
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", "state is not an equate state");
        }
        return out;
    }

    private void removeRefs(Address address, List<Ref> refs) {
        EquateTable table = program.getEquateTable();
        for (Ref ref : refs) {
            Equate equate = table.getEquate(ref.name);
            if (equate == null) continue;
            if (ref.opIndex >= 0) equate.removeReference(address, ref.opIndex);
            else equate.removeReference(ref.hash, address);
            if (equate.getReferenceCount() == 0) table.removeEquate(equate.getName());
        }
    }

    private void addRefs(Address address, List<Ref> refs) throws UvTypes.Fail {
        EquateTable table = program.getEquateTable();
        for (Ref ref : refs) {
            Equate equate = table.getEquate(ref.name);
            try {
                if (equate == null) equate = table.createEquate(ref.name, ref.value);
                else if (equate.getValue() != ref.value) {
                    throw new UvTypes.Fail("name-conflict", "equate \"" + ref.name + "\" already exists with the value " + equate.getValue());
                }
            } catch (DuplicateNameException e) {
                throw new UvTypes.Fail("name-conflict", firstLine(e.getMessage(), "equate name already used"));
            } catch (InvalidInputException e) {
                throw new UvTypes.Fail("invalid-name", firstLine(e.getMessage(), "invalid equate name"));
            }
            if (ref.opIndex >= 0) equate.addReference(address, ref.opIndex); // Ghidra recalcule le hash dynamique (unique) lui-même
            else equate.addReference(ref.hash, address);
        }
    }

    private Instruction instructionAt(Address address) throws UvTypes.Fail {
        Instruction instruction = program.getListing().getInstructionAt(address);
        if (instruction == null) throw new UvTypes.Fail("operand-not-found", "no instruction at " + hexOf(address));
        return instruction;
    }

    private JsonObject equateBody(String before, String after, String name, long value, int operandIndex, long addressDelta) {
        JsonObject body = new JsonObject();
        body.addProperty("addressDelta", addressDelta);
        body.addProperty("before", before);
        body.addProperty("after", after);
        body.addProperty("name", name);
        body.addProperty("value", value);
        body.addProperty("operandIndex", operandIndex);
        return body;
    }

    /** `decompiler.convert` (`format`) et `decompiler.equate` (`name`, `""` = effacer). */
    private JsonObject convert(JsonObject req, boolean freeName) throws Exception {
        Function function = functionOf(req);
        Address address = address(str(req, "address"));
        if (!function.getBody().contains(address)) throw new UvTypes.Fail("invalid-request", "address " + hexOf(address) + " is outside the function");
        int operandIndex = req.has("operandIndex") && !req.get("operandIndex").isJsonNull() ? intOf(req, "operandIndex") : -1;
        Instruction instruction = instructionAt(address);
        Operand operand;
        String constantText = optStr(req, "constant");
        try {
            operand = pickOperand(instruction, operandIndex, constantText);
        } catch (UvTypes.Fail miss) {
            // Dans le C, la constante d'un argument d'appel porte l'adresse du CALL : l'opérande est dans une instruction
            // précédente du même bloc (`MOV dword ptr [ESP], 0x5` puis `CALL`). On remonte jusqu'à la plus proche qui la porte.
            if (!"operand-not-found".equals(miss.code) || constantText == null || constantText.trim().isEmpty()) throw miss;
            Instruction found = null;
            Operand foundOperand = null;
            Instruction cursor = instruction.getPrevious();
            for (int hops = 0; cursor != null && hops < 16 && function.getBody().contains(cursor.getAddress()); hops++, cursor = cursor.getPrevious()) {
                try {
                    foundOperand = pickOperand(cursor, -1, constantText);
                    found = cursor;
                    break;
                } catch (UvTypes.Fail next) {
                    // on continue de remonter
                }
            }
            if (found == null) throw miss;
            instruction = found;
            operand = foundOperand;
        }
        long addressDelta = instruction.getAddress().subtract(address);
        address = instruction.getAddress();
        long value = operand.scalar.getValue();

        String name;
        if (freeName) {
            name = str(req, "name");
            // Ghidra accepte presque tout ; le nom finit dans le C : ni blanc, ni caractère de contrôle
            if (!name.isEmpty() && !name.matches("[^\\s\\p{Cntrl}]+")) throw new UvTypes.Fail("invalid-name", "equate name cannot contain whitespace or control characters: '" + name + "'");
        } else {
            name = equateNameFor(str(req, "format"), operand.scalar);
        }

        List<Ref> before = scope(address, operand.index, value);
        removeRefs(address, before);
        if (name != null && !name.isEmpty()) {
            addRefs(address, Arrays.asList(new Ref(name, value, operand.index, 0)));
        }
        List<Ref> after = scope(address, operand.index, value);
        String shown = "";
        if (name != null && !name.isEmpty()) {
            Equate equate = program.getEquateTable().getEquate(name);
            shown = equate == null ? name : equate.getDisplayName();
        }
        return equateBody(equateState(before), equateState(after), shown, value, operand.index, addressDelta);
    }

    // ------------------------------------------------------------------ variables locales : état exact pour restore

    private JsonObject varRecord(Variable variable) {
        VariableStorage storage = variable.getVariableStorage();
        JsonObject o = new JsonObject();
        o.addProperty("name", variable.getName());
        o.addProperty("type", variable.getDataType().getDisplayName());
        o.addProperty("typePath", variable.getDataType().getPathName());
        o.addProperty("storage", storage.getSerializationString());
        o.addProperty("storageText", storage.toString());
        o.addProperty("firstUse", variable.getFirstUseOffset());
        o.addProperty("source", variable.getSource().name());
        return o;
    }

    /** Variables locales de la base (hors paramètres), triées : `{"vars":[…]}`. */
    private List<JsonObject> localRecords(Function function) {
        List<JsonObject> out = new ArrayList<>();
        for (Variable variable : function.getLocalVariables()) {
            if (variable.getSource() != SourceType.DEFAULT) out.add(varRecord(variable)); // les DEFAULT sont recréés par Ghidra
        }
        out.sort((a, b) -> a.toString().compareTo(b.toString()));
        return out;
    }

    private static String varsState(List<JsonObject> records) {
        JsonArray array = new JsonArray();
        for (JsonObject record : records) array.add(record);
        JsonObject root = new JsonObject();
        root.add("vars", array);
        return GSON.toJson(root);
    }

    private DataType typeOfRecord(JsonObject record) throws UvTypes.Fail {
        DataType type = dtm.getDataType(record.get("typePath").getAsString());
        if (type == null) type = types.parseType(record.get("type").getAsString());
        return type;
    }

    /** Rétablit exactement les variables locales de `state` (retire les autres, recrée les manquantes). */
    private void applyVars(Function function, String state) throws UvTypes.Fail {
        List<JsonObject> target = new ArrayList<>();
        try {
            for (JsonElement element : JsonParser.parseString(state).getAsJsonObject().getAsJsonArray("vars")) target.add(element.getAsJsonObject());
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", "state is not a variables state");
        }
        List<String> wanted = new ArrayList<>();
        for (JsonObject record : target) wanted.add(record.toString());
        List<Variable> remove = new ArrayList<>();
        for (Variable variable : function.getLocalVariables()) {
            if (variable.getSource() == SourceType.DEFAULT) continue;
            if (!wanted.remove(varRecord(variable).toString())) remove.add(variable);
        }
        for (Variable variable : remove) function.removeVariable(variable);
        for (JsonObject record : target) {
            if (!wanted.remove(record.toString())) continue; // déjà présente
            try {
                VariableStorage storage = VariableStorage.deserialize(program, record.get("storage").getAsString());
                Variable variable = new LocalVariableImpl(record.get("name").getAsString(), record.get("firstUse").getAsInt(),
                    typeOfRecord(record), storage, program);
                function.addLocalVariable(variable, SourceType.valueOf(record.get("source").getAsString()));
            } catch (DuplicateNameException e) {
                throw new UvTypes.Fail("name-conflict", firstLine(e.getMessage(), "variable name already used"));
            } catch (InvalidInputException e) {
                throw new UvTypes.Fail("invalid-request", firstLine(e.getMessage(), "variable cannot be restored"));
            }
        }
    }

    private Set<String> namesInUse(Function function, HighFunction high) {
        Set<String> names = new LinkedHashSet<>();
        for (Variable variable : function.getAllVariables()) names.add(variable.getName());
        Iterator<HighSymbol> symbols = high.getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) names.add(symbols.next().getName());
        return names;
    }

    private DataType lockedType(HighSymbol symbol) {
        DataType type = symbol.getDataType();
        if (Undefined.isUndefined(type)) type = AbstractIntegerDataType.getUnsignedDataType(type.getLength(), dtm);
        return type;
    }

    // ------------------------------------------------------------------ splitVar / mergeVars

    private JsonObject variableBody(String before, String after, String variable) {
        JsonObject body = new JsonObject();
        body.addProperty("before", before);
        body.addProperty("after", after);
        body.addProperty("variable", variable);
        return body;
    }

    /** « Split Out As New Variable » : `HighFunction.splitOutMergeGroup` puis la variable est écrite en base (IsolateVariableTask). */
    private JsonObject splitVar(JsonObject req) throws Exception {
        Function function = functionOf(req);
        int index = intOf(req, "token");
        DecompInterface dec = edit.openDecompiler();
        try {
            DecompileResults results = decompile(dec, function);
            HighFunction high = results.getHighFunction();
            List<ClangToken> tokens = new ArrayList<>();
            tokensOf(results.getCCodeMarkup(), tokens);
            Varnode vn = variableOf(tokenAt(tokens, index), index);
            HighVariable variable = vn.getHigh();
            HighSymbol symbol = variable == null ? null : variable.getSymbol();
            if (symbol == null) throw new UvTypes.Fail("not-a-variable", "token t" + index + " has no variable");
            // mêmes conditions que IsolateVariableAction.isEnabledForDecompilerContext
            if (!(variable instanceof HighLocal)) throw new UvTypes.Fail("cannot-split", "only a local variable can be split");
            if (symbol.isIsolated()) throw new UvTypes.Fail("cannot-split", "variable " + symbol.getName() + " is already split out");
            boolean mixed = false;
            for (Varnode instance : variable.getInstances()) if (instance.getMergeGroup() != vn.getMergeGroup()) mixed = true;
            if (!mixed) throw new UvTypes.Fail("cannot-split", "variable " + symbol.getName() + " holds a single value: nothing to split out");

            String before = varsState(localRecords(function));
            String original = symbol.getName();
            Set<String> used = namesInUse(function, high);
            String name = null;
            for (int k = 1; name == null; k++) if (!used.contains(original + "_" + k)) name = original + "_" + k;

            HighVariable split;
            try {
                split = high.splitOutMergeGroup(variable, vn);
            } catch (ghidra.program.model.pcode.PcodeException e) {
                throw new UvTypes.Fail("cannot-split", firstLine(e.getMessage(), "the variable cannot be split"));
            }
            HighSymbol newSymbol = split == null ? null : split.getSymbol();
            if (newSymbol == null) throw new UvTypes.Fail("cannot-split", "the variable cannot be split");
            try {
                HighFunctionDBUtil.updateDBVariable(newSymbol, name, lockedType(newSymbol), SourceType.USER_DEFINED);
            } catch (DuplicateNameException e) {
                throw new UvTypes.Fail("name-conflict", firstLine(e.getMessage(), "variable name already used"));
            } catch (InvalidInputException | UnsupportedOperationException e) {
                throw new UvTypes.Fail("cannot-split", firstLine(e.getMessage(), "the variable cannot be split"));
            }
            String after = varsState(localRecords(function));
            return variableBody(before, after, name);
        } finally {
            release(dec);
        }
    }

    /**
     * « Merge Variables » : la convention de Ghidra (LocalSymbolMap.mergeNamedSymbols) fusionne `base$1`, `base$2`… dans
     * `base` quand les variables en base ont le même type verrouillé ; on écrit donc les deux variables en base, la
     * seconde sous le nom `<base>$<n>`.
     */
    private JsonObject mergeVars(JsonObject req) throws Exception {
        Function function = functionOf(req);
        int index = intOf(req, "token");
        String otherName = str(req, "other").trim();
        DecompInterface dec = edit.openDecompiler();
        try {
            DecompileResults results = decompile(dec, function);
            HighFunction high = results.getHighFunction();
            List<ClangToken> tokens = new ArrayList<>();
            tokensOf(results.getCCodeMarkup(), tokens);
            Varnode vn = variableOf(tokenAt(tokens, index), index);
            HighVariable keptVariable = vn.getHigh();
            HighSymbol kept = keptVariable == null ? null : keptVariable.getSymbol();
            if (kept == null) throw new UvTypes.Fail("not-a-variable", "token t" + index + " has no variable");
            HighSymbol other = null;
            Iterator<HighSymbol> symbols = high.getLocalSymbolMap().getSymbols();
            while (symbols.hasNext()) {
                HighSymbol candidate = symbols.next();
                if (candidate.getName().equals(otherName)) { other = candidate; break; }
            }
            if (other == null) throw new UvTypes.Fail("variable-not-found", "no variable named \"" + otherName + "\" in the function");
            if (other == kept || other.getName().equals(kept.getName())) throw new UvTypes.Fail("cannot-merge", "a variable cannot be merged with itself");
            if (kept.isGlobal() || other.isGlobal()) throw new UvTypes.Fail("cannot-merge", "global variables cannot be merged");
            if (other.isParameter()) throw new UvTypes.Fail("cannot-merge", "parameter " + otherName + " cannot be merged into another variable");
            if (kept.getSize() != other.getSize()) {
                throw new UvTypes.Fail("cannot-merge", "variables " + kept.getName() + " (" + kept.getSize() + " bytes) and " + otherName + " (" + other.getSize() + " bytes) differ in size");
            }
            if (other.getFirstWholeMap() == null || other.getFirstWholeMap().getPCAdress() == null) {
                throw new UvTypes.Fail("cannot-merge", "variable " + otherName + " is tied to the stack and cannot be merged into another variable");
            }

            String before = varsState(localRecords(function));
            DataType type = lockedType(kept);
            String keptName = kept.getName();
            Set<String> used = namesInUse(function, high);
            String mergedName = null;
            for (int k = 1; mergedName == null; k++) if (!used.contains(keptName + "$" + k)) mergedName = keptName + "$" + k;
            try {
                if (!kept.isParameter()) HighFunctionDBUtil.updateDBVariable(kept, keptName, type, SourceType.USER_DEFINED);
                HighFunctionDBUtil.updateDBVariable(other, mergedName, type, SourceType.USER_DEFINED);
            } catch (DuplicateNameException e) {
                throw new UvTypes.Fail("name-conflict", firstLine(e.getMessage(), "variable name already used"));
            } catch (InvalidInputException | UnsupportedOperationException e) {
                throw new UvTypes.Fail("cannot-merge", firstLine(e.getMessage(), "the variables cannot be merged"));
            }
            String after = varsState(localRecords(function));
            return variableBody(before, after, keptName);
        } finally {
            release(dec);
        }
    }

    // ------------------------------------------------------------------ callOverride

    private Namespace overrideSpace(Function function) {
        return HighFunction.findOverrideSpace(function);
    }

    private List<Symbol> overrideSymbols(Function function, Address callAddress) {
        List<Symbol> out = new ArrayList<>();
        Namespace space = overrideSpace(function);
        if (space == null) return out;
        for (Symbol symbol : program.getSymbolTable().getSymbols(callAddress)) {
            if (space.equals(symbol.getParentNamespace()) && HighFunctionDBUtil.readOverride(symbol) != null) out.add(symbol);
        }
        return out;
    }

    /** Signature de l'override posé sur l'appel (`""` = aucun). */
    private String overrideText(Function function, Address callAddress) {
        for (Symbol symbol : overrideSymbols(function, callAddress)) {
            DataTypeSymbol datsym = HighFunctionDBUtil.readOverride(symbol);
            if (datsym != null) return ((ghidra.program.model.listing.FunctionSignature) datsym.getDataType()).getPrototypeString(true);
        }
        return "";
    }

    private void clearOverride(Function function, Address callAddress) {
        for (Symbol symbol : overrideSymbols(function, callAddress)) {
            DataTypeSymbol datsym = HighFunctionDBUtil.readOverride(symbol);
            symbol.delete();
            if (datsym != null) datsym.cleanupUnusedOverride();
        }
    }

    /** Parse la déclaration C ; l'erreur du parseur devient `invalid-signature` (message du parseur). */
    private FunctionDefinition parseSignature(Instruction call, String text) throws UvTypes.Fail {
        Function callee = null;
        for (Address flow : call.getFlows()) {
            callee = program.getFunctionManager().getFunctionAt(flow);
            if (callee != null) break;
        }
        FunctionSignatureParser parser = new FunctionSignatureParser(dtm, null);
        try {
            FunctionDefinition parsed = parser.parse(callee == null ? new FunctionDefinitionDataType("tmpname") : callee.getSignature(), text);
            if (parsed == null) throw new UvTypes.Fail("invalid-signature", "signature cannot be parsed");
            return parsed;
        } catch (UvTypes.Fail fail) {
            throw fail;
        } catch (Exception error) {
            throw new UvTypes.Fail("invalid-signature", firstLine(error.getMessage(), "signature cannot be parsed"));
        }
    }

    /** Pose (`text` non vide) ou efface l'override de l'appel ; rend la signature relue en base. */
    private String writeOverride(Function function, Instruction call, String text) throws UvTypes.Fail {
        String trimmed = text.trim();
        FunctionDefinition parsed = trimmed.isEmpty() ? null : parseSignature(call, trimmed);
        clearOverride(function, call.getAddress());
        if (parsed != null) {
            try {
                HighFunctionDBUtil.writeOverride(function, call.getAddress(), parsed);
            } catch (InvalidInputException e) {
                throw new UvTypes.Fail("invalid-signature", firstLine(e.getMessage(), "the override cannot be written"));
            }
        }
        return overrideText(function, call.getAddress());
    }

    private Instruction callAt(Function function, Address address) throws UvTypes.Fail {
        if (!function.getBody().contains(address)) throw new UvTypes.Fail("invalid-request", "address " + hexOf(address) + " is outside the function");
        Instruction instruction = program.getListing().getInstructionAt(address);
        if (instruction == null || !instruction.getFlowType().isCall()) throw new UvTypes.Fail("not-a-call", "the instruction at " + hexOf(address) + " is not a call");
        return instruction;
    }

    private JsonObject callOverride(JsonObject req) throws Exception {
        Function function = functionOf(req);
        Address callAddress = address(str(req, "callAddress"));
        String text = str(req, "signature");
        Instruction call = callAt(function, callAddress);
        String before = overrideText(function, callAddress);
        String after = writeOverride(function, call, text);
        JsonObject body = new JsonObject();
        body.addProperty("before", before);
        body.addProperty("after", after);
        body.addProperty("signature", after);
        return body;
    }

    // ------------------------------------------------------------------ restore

    /** `decompiler.restore` : rétablit `state` pour `action` ; rend `{before, after}` de ce passage. */
    private JsonObject restore(JsonObject req) throws Exception {
        Function function = functionOf(req);
        String action = str(req, "action");
        String state = req.has("state") && !req.get("state").isJsonNull() ? str(req, "state") : "";
        JsonObject body = new JsonObject();
        switch (action) {
            case "convert":
            case "equate": {
                Address address = address(str(req, "address"));
                if (!function.getBody().contains(address)) throw new UvTypes.Fail("invalid-request", "address " + hexOf(address) + " is outside the function");
                int operandIndex = intOf(req, "operandIndex");
                if (operandIndex < 0) throw new UvTypes.Fail("invalid-request", "operandIndex must be at least 0");
                Instruction instruction = instructionAt(address);
                List<Ref> wanted = parseEquateState(state);
                Operand operand = pickOperand(instruction, operandIndex, null);
                if (operand.index != operandIndex) throw new UvTypes.Fail("operand-not-found", "operand " + operandIndex + " has no constant");
                long value = operand.scalar.getValue();
                List<Ref> before = scope(address, operandIndex, value);
                removeRefs(address, before);
                addRefs(address, wanted);
                body.addProperty("before", equateState(before));
                body.addProperty("after", equateState(scope(address, operandIndex, value)));
                return body;
            }
            case "split-var":
            case "merge-vars": {
                String before = varsState(localRecords(function));
                applyVars(function, state);
                body.addProperty("before", before);
                body.addProperty("after", varsState(localRecords(function)));
                return body;
            }
            case "call-override": {
                Address callAddress = address(str(req, "callAddress"));
                Instruction call = callAt(function, callAddress);
                String before = overrideText(function, callAddress);
                String after = writeOverride(function, call, state);
                body.addProperty("before", before);
                body.addProperty("after", after);
                return body;
            }
            default:
                throw new UvTypes.Fail("invalid-request", "unknown action " + action);
        }
    }
}
