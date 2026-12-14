// Gestionnaire de types (bloc G6, docs/CONTRACT-types.md § « Session Java ») : les opérations
// `types.*` de la session Ghidra persistante (UvServer.java). Helper du scriptPath, comme
// ApplyEdit.java : ce n'est pas un script, UvServer l'instancie à chaque requête.
//
// Discipline : ce fichier ne gère NI transaction NI sauvegarde. UvServer enveloppe chaque écriture
// (une écriture = une transaction = une sauvegarde) et annule tout si une `Fail` est levée ; une
// requête qui échoue ne laisse donc aucun type à moitié créé. Les adresses échangées sont des
// adresses GHIDRA (`0x106920`) : le service les convertit.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.util.FillOutStructureHelper;
import ghidra.app.util.cparser.C.CParser;
import ghidra.app.util.cparser.C.ParseException;
import ghidra.app.util.cparser.C.TokenMgrError;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.InvalidDataTypeException;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.SourceArchive;
import ghidra.program.model.data.StandAloneDataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.data.DataTypeParser;
import ghidra.util.task.TaskMonitor;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class UvTypes {
    /** Échec métier : `{"ok":false,"body":{"code","message",…extra}}`. L'écriture en cours est annulée. */
    public static final class Fail extends Exception {
        final String code;
        final JsonObject extra;

        Fail(String code, String message) { this(code, message, null); }

        Fail(String code, String message, JsonObject extra) {
            super(message);
            this.code = code;
            this.extra = extra;
        }

        public JsonObject body() {
            JsonObject body = new JsonObject();
            body.addProperty("code", code);
            body.addProperty("message", getMessage());
            if (extra != null) for (Map.Entry<String, JsonElement> entry : extra.entrySet()) body.add(entry.getKey(), entry.getValue());
            return body;
        }
    }

    /** Plafond des usages renvoyés (`usageCount` reste le total). */
    private static final int MAX_USAGES = 200;
    private static final String TYPEINFO_DIR = "Ghidra/Features/Base/data/typeinfo";
    /** Nom par défaut d'un champ sans nom (`field0_0x0`, `field_0x4`) : un remplissage, pas un champ choisi. */
    private static final Pattern DEFAULT_FIELD = Pattern.compile("^field\\d*_0x[0-9a-fA-F]+$");
    /** Comptes de types par archive : ouvrir 14 `.gdt` coûte plusieurs secondes, on ne le fait qu'une fois par session. */
    private static final Map<String, Integer> ARCHIVE_COUNTS = new HashMap<>();

    private final Program program;
    private final TaskMonitor monitor;
    private final ApplyEdit edit;
    private final DataTypeManager dtm;
    private final DataTypeManager builtin = BuiltInDataTypeManager.getDataTypeManager();

    public UvTypes(Program program, TaskMonitor monitor, ApplyEdit edit) {
        this.program = program;
        this.monitor = monitor;
        this.edit = edit;
        this.dtm = program.getDataTypeManager();
    }

    // ------------------------------------------------------------------ outils

    private static String str(JsonObject req, String key) throws Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new Fail("invalid-request", key + " requis");
        return req.get(key).getAsString();
    }

    private static String strOr(JsonObject req, String key, String fallback) {
        return req.has(key) && !req.get(key).isJsonNull() ? req.get(key).getAsString() : fallback;
    }

    private static boolean flag(JsonObject req, String key, boolean fallback) {
        return req.has(key) && !req.get(key).isJsonNull() ? req.get(key).getAsBoolean() : fallback;
    }

    private Address addressOf(String hex) throws Fail {
        try {
            long value = Long.parseUnsignedLong(hex.trim().replaceFirst("^0[xX]", ""), 16);
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
        } catch (RuntimeException e) {
            throw new Fail("invalid-request", "adresse illisible : " + hex);
        }
    }

    private static String hexOf(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    private static CategoryPath categoryOf(String path) {
        String text = path == null ? "/" : path.trim();
        if (text.isEmpty() || text.equals("/")) return CategoryPath.ROOT;
        return new CategoryPath(text.startsWith("/") ? text : "/" + text);
    }

    /** `/auto/astruct` → le type du programme, sinon un type interne (`/int`). `null` si absent. */
    private DataType find(String path) {
        String text = path.startsWith("/") ? path : "/" + path;
        int slash = text.lastIndexOf('/');
        String name = text.substring(slash + 1);
        CategoryPath category = categoryOf(slash <= 0 ? "/" : text.substring(0, slash));
        DataType found = dtm.getDataType(category, name);
        return found != null ? found : builtin.getDataType(category, name);
    }

    /** Le type **du programme** (seuls ceux-là sont supprimables / remplaçables), ou `null`. */
    private DataType findInProgram(String path) {
        String text = path.startsWith("/") ? path : "/" + path;
        int slash = text.lastIndexOf('/');
        return dtm.getDataType(categoryOf(slash <= 0 ? "/" : text.substring(0, slash)), text.substring(slash + 1));
    }

    private static boolean isWrapper(DataType type) {
        return type instanceof Pointer || type instanceof Array;
    }

    private static DataType unwrap(DataType type) {
        DataType current = type;
        while (current != null && isWrapper(current)) {
            current = current instanceof Pointer ? ((Pointer) current).getDataType() : ((Array) current).getDataType();
        }
        return current;
    }

    private static String kindOf(DataType type) {
        if (type instanceof Structure) return "struct";
        if (type instanceof Union) return "union";
        if (type instanceof Enum) return "enum";
        if (type instanceof TypeDef) return "typedef";
        if (type instanceof Pointer) return "pointer";
        if (type instanceof Array) return "array";
        if (type instanceof FunctionDefinition) return "function";
        return "primitive";
    }

    private String archiveOf(DataType type) {
        if (type.getDataTypeManager() == builtin) return "BuiltInTypes";
        SourceArchive source = type.getSourceArchive();
        if (source == null) return "program";
        String archiveType = String.valueOf(source.getArchiveType());
        if (archiveType.equals("BUILT_IN")) return "BuiltInTypes";
        if (archiveType.equals("FILE") || archiveType.equals("PROJECT")) return source.getName();
        return "program";
    }

    private JsonObject entry(DataType type) {
        JsonObject o = new JsonObject();
        o.addProperty("name", type.getName());
        o.addProperty("kind", kindOf(type));
        if (!(type instanceof FunctionDefinition)) {
            int length = type.isZeroLength() ? 0 : type.getLength();
            if (length >= 0) o.addProperty("size", length);
        }
        o.addProperty("path", type.getPathName());
        o.addProperty("category", type.getCategoryPath().getPath());
        o.addProperty("archive", archiveOf(type));
        return o;
    }

    // ------------------------------------------------------------------ déclaration C

    /** Référence à un type dans une déclaration (`struct A`, `enum E`, `uint`). */
    private String typeRef(DataType type) {
        if (type == null) return "void";
        if (type instanceof Structure) return "struct " + type.getName();
        if (type instanceof Union) return "union " + type.getName();
        if (type instanceof Enum) return "enum " + type.getName();
        // `undefined` seul (DataType.DEFAULT) et le « -BAD- » d'un type supprimé ne se recompilent pas
        if (type == DataType.DEFAULT || type.getName().equals("undefined") || type.getName().startsWith("-BAD-")) return "undefined1";
        return type.getName();
    }

    /** `type nom`, avec tableaux (`char nom[2][3]`) et pointeurs de fonction (`int (*nom)(char *)`). */
    private String declarator(DataType type, String name) {
        StringBuilder dims = new StringBuilder();
        DataType current = type;
        while (current instanceof Array) {
            dims.append('[').append(((Array) current).getNumElements()).append(']');
            current = ((Array) current).getDataType();
        }
        if (current instanceof Pointer) {
            StringBuilder stars = new StringBuilder();
            while (current instanceof Pointer) {
                stars.append('*');
                current = ((Pointer) current).getDataType();
            }
            if (current instanceof FunctionDefinition) {
                FunctionDefinition function = (FunctionDefinition) current;
                return declarator(function.getReturnType(), "").trim() + " (" + stars + name + dims + ")(" + parameters(function) + ")";
            }
            // une pile de pointeurs sur un tableau reste rare : on déclare le pointeur sur l'élément
            return typeRef(current) + " " + stars + name + dims;
        }
        return typeRef(current) + " " + name + dims;
    }

    private String parameters(FunctionDefinition function) {
        List<String> parts = new ArrayList<>();
        for (ParameterDefinition parameter : function.getArguments()) {
            String name = parameter.getName() == null ? "" : parameter.getName();
            parts.add(declarator(parameter.getDataType(), name).trim());
        }
        if (function.hasVarArgs()) parts.add("...");
        return String.join(", ", parts);
    }

    /**
     * Un `#pragma pack` est nécessaire quand l'agencement naturel du C (alignements) ne reproduit pas
     * les offsets : la struct de Ghidra n'est pas « packée », ses composants (y compris les `undefined`
     * de remplissage) tombent où ils tombent. `0` : aucun pragma.
     */
    private int packFor(Composite composite) {
        if (composite.isPackingEnabled()) {
            return composite.hasExplicitPackingValue() ? composite.getExplicitPackingValue() : 0;
        }
        int maxAlign = 1;
        for (DataTypeComponent component : composite.getComponents()) {
            if (component.isBitFieldComponent()) return 1;
            int align = Math.max(1, component.getDataType().getAlignment());
            maxAlign = Math.max(maxAlign, align);
            if (composite instanceof Structure && component.getOffset() % align != 0) return 1;
        }
        if (composite instanceof Structure && composite.getLength() % maxAlign != 0) return 1;
        return 0;
    }

    private String memberName(DataTypeComponent component) {
        String name = component.getFieldName();
        return name == null || name.isEmpty() ? component.getDefaultFieldName() : name;
    }

    private String compositeDeclaration(Composite composite) {
        int pack = packFor(composite);
        StringBuilder out = new StringBuilder();
        if (pack > 0) out.append("#pragma pack(push, ").append(pack).append(")\n");
        out.append(composite instanceof Union ? "union " : "struct ").append(composite.getName()).append(" {\n");
        for (DataTypeComponent component : composite.getComponents()) {
            DataType type = component.getDataType();
            if (component.isZeroBitFieldComponent()) continue;
            out.append("    ");
            if (component.isBitFieldComponent() && type instanceof BitFieldDataType) {
                BitFieldDataType bits = (BitFieldDataType) type;
                out.append(typeRef(bits.getBaseDataType())).append(' ').append(memberName(component)).append(" : ").append(bits.getBitSize());
            } else if (type.getName().startsWith("-BAD-")) {
                int length = Math.max(1, component.getLength());
                if (length == 1 || length == 2 || length == 4 || length == 8) out.append("undefined").append(length).append(' ').append(memberName(component));
                else out.append("undefined1 ").append(memberName(component)).append('[').append(length).append(']');
            } else {
                out.append(declarator(type, memberName(component)));
            }
            out.append(";\n");
        }
        out.append("};");
        if (pack > 0) out.append("\n#pragma pack(pop)");
        return out.toString();
    }

    /** Le C que `types.define` reparse sans erreur ; `""` pour un type sans déclaration (primitif, pointeur, tableau). */
    private String declarationOf(DataType type) {
        if (type instanceof Composite) return compositeDeclaration((Composite) type);
        if (type instanceof Enum) {
            Enum value = (Enum) type;
            List<String> names = new ArrayList<>();
            for (String name : value.getNames()) names.add(name);
            names.sort(Comparator.comparingLong((String name) -> value.getValue(name)).thenComparing(name -> name));
            StringBuilder out = new StringBuilder("enum " + value.getName() + " {\n");
            for (int i = 0; i < names.size(); i++) {
                out.append("    ").append(names.get(i)).append(" = ").append(value.getValue(names.get(i)));
                out.append(i + 1 < names.size() ? ",\n" : "\n");
            }
            return out.append("};").toString();
        }
        if (type instanceof TypeDef) return "typedef " + declarator(((TypeDef) type).getDataType(), type.getName()).trim() + ";";
        if (type instanceof FunctionDefinition) {
            FunctionDefinition function = (FunctionDefinition) type;
            return declarator(function.getReturnType(), "").trim() + " " + function.getName() + "(" + parameters(function) + ");";
        }
        return "";
    }

    private JsonObject detail(DataType type, Map<Long, Usages> usages) {
        JsonObject o = entry(type);
        o.addProperty("cDeclaration", declarationOf(type));
        JsonArray members = new JsonArray();
        if (type instanceof Composite) {
            int index = 0;
            for (DataTypeComponent component : ((Composite) type).getComponents()) {
                JsonObject m = new JsonObject();
                String name = component.getFieldName() == null ? "" : component.getFieldName();
                m.addProperty("index", index++);
                m.addProperty("offset", component.getOffset());
                m.addProperty("name", name);
                m.addProperty("type", component.getDataType().getDisplayName());
                m.addProperty("size", component.getLength());
                m.addProperty("comment", component.getComment() == null ? "" : component.getComment());
                DataType componentType = component.getDataType();
                boolean undefined = !(componentType instanceof Pointer) && componentType.getName().startsWith("undefined");
                m.addProperty("padding", undefined && (name.isEmpty() || DEFAULT_FIELD.matcher(name).matches()));
                members.add(m);
            }
        }
        o.add("members", members);
        if (type instanceof Enum) {
            Enum value = (Enum) type;
            JsonArray values = new JsonArray();
            List<String> names = new ArrayList<>();
            for (String name : value.getNames()) names.add(name);
            names.sort(Comparator.comparingLong((String name) -> value.getValue(name)).thenComparing(name -> name));
            for (String name : names) {
                JsonObject v = new JsonObject();
                v.addProperty("name", name);
                v.addProperty("value", value.getValue(name));
                values.add(v);
            }
            o.add("enumValues", values);
        }
        if (type instanceof TypeDef) o.addProperty("base", ((TypeDef) type).getDataType().getDisplayName());
        if (type instanceof Pointer) o.addProperty("base", ((Pointer) type).getDataType() == null ? "void" : ((Pointer) type).getDataType().getDisplayName());
        if (type instanceof Array) o.addProperty("base", ((Array) type).getDataType().getDisplayName());
        long id = dtm.getID(type);
        Usages found = id > 0 && usages != null ? usages.get(id) : null;
        o.addProperty("usageCount", found == null ? 0 : found.total);
        return o;
    }

    // ------------------------------------------------------------------ usages

    private static final class Usages {
        int total;
        final JsonArray list = new JsonArray();

        void add(JsonObject usage) {
            total++;
            if (list.size() < MAX_USAGES) list.add(usage);
        }
    }

    private static JsonObject usage(String address, String function, String kind, String owner) {
        JsonObject o = new JsonObject();
        if (address == null) o.add("address", com.google.gson.JsonNull.INSTANCE); else o.addProperty("address", address);
        if (function == null) o.add("function", com.google.gson.JsonNull.INSTANCE); else o.addProperty("function", function);
        o.addProperty("kind", kind);
        if (owner != null) o.addProperty("owner", owner);
        return o;
    }

    private long baseId(DataType type) {
        DataType base = unwrap(type);
        return base == null ? -1 : dtm.getID(base);
    }

    /**
     * Usages des `targets` en **un seul passage** : données définies, retour / paramètres / locales des
     * fonctions, champs des types qui les contiennent (via `getParents`, en traversant pointeurs et
     * tableaux). Un type qui se référence lui-même (`struct S { S *next; }`) n'est pas « utilisé ».
     */
    private Map<Long, Usages> scan(Collection<DataType> targets) {
        Map<Long, Usages> out = new HashMap<>();
        Map<Long, DataType> byId = new HashMap<>();
        for (DataType target : targets) {
            long id = dtm.getID(target);
            if (id <= 0) continue;
            byId.put(id, target);
            out.put(id, new Usages());
        }
        if (byId.isEmpty()) return out;
        // champs : parents directs, en traversant les enveloppes (pointeur / tableau)
        for (Map.Entry<Long, DataType> target : byId.entrySet()) {
            Usages usages = out.get(target.getKey());
            Set<DataType> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
            List<DataType> queue = new ArrayList<>();
            queue.add(target.getValue());
            Set<DataType> users = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
            for (int i = 0; i < queue.size(); i++) {
                for (DataType parent : queue.get(i).getParents()) {
                    if (!seen.add(parent)) continue;
                    if (isWrapper(parent)) queue.add(parent); else users.add(parent);
                }
            }
            List<DataType> ordered = new ArrayList<>(users);
            ordered.sort(Comparator.comparing(DataType::getPathName));
            for (DataType user : ordered) {
                if (dtm.getID(user) == target.getKey()) continue; // auto-référence
                if (user instanceof Composite) {
                    for (DataTypeComponent component : ((Composite) user).getComponents()) {
                        if (baseId(component.getDataType()) == target.getKey()) usages.add(usage(null, null, "field", user.getPathName()));
                    }
                } else {
                    usages.add(usage(null, null, "field", user.getPathName()));
                }
            }
        }
        // données définies
        Iterator<Data> data = program.getListing().getDefinedData(true).iterator();
        while (data.hasNext()) {
            Data item = data.next();
            Usages usages = out.get(baseId(item.getDataType()));
            if (usages == null) continue;
            Symbol symbol = program.getSymbolTable().getPrimarySymbol(item.getMinAddress());
            boolean named = symbol != null && symbol.getSource() != SourceType.DEFAULT && !symbol.isDynamic();
            Function owner = program.getFunctionManager().getFunctionContaining(item.getMinAddress());
            usages.add(usage(hexOf(item.getMinAddress()), owner == null ? null : owner.getName(), named ? "global" : "data", null));
        }
        // fonctions
        Iterator<Function> functions = program.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function function = functions.next();
            String entry = hexOf(function.getEntryPoint());
            Usages ret = out.get(baseId(function.getReturnType()));
            if (ret != null) ret.add(usage(entry, function.getName(), "return", null));
            for (Parameter parameter : function.getParameters()) {
                Usages usages = out.get(baseId(parameter.getDataType()));
                if (usages != null) usages.add(usage(entry, function.getName(), "param", null));
            }
            for (Variable local : function.getLocalVariables()) {
                Usages usages = out.get(baseId(local.getDataType()));
                if (usages != null) usages.add(usage(entry, function.getName(), "local", null));
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ types.list / types.get

    private void collectCategories(Category category, Set<String> out) {
        out.add(category.getCategoryPath().getPath());
        for (Category child : category.getCategories()) collectCategories(child, out);
    }

    /** `{category?, q?, kind?}` → `{types, categories}`. Pointeurs et tableaux anonymes : seulement avec `kind`. */
    public JsonObject list(JsonObject req) {
        String category = strOr(req, "category", null);
        String query = strOr(req, "q", "").toLowerCase();
        String kind = strOr(req, "kind", "");
        String prefix = category == null || category.equals("/") || category.isEmpty() ? null : category.replaceAll("/+$", "");
        Map<String, DataType> byPath = new TreeMap<>();
        Iterator<DataType> own = dtm.getAllDataTypes();
        while (own.hasNext()) {
            DataType type = own.next();
            byPath.put(type.getPathName(), type);
        }
        Iterator<DataType> internal = builtin.getAllDataTypes();
        while (internal.hasNext()) {
            DataType type = internal.next();
            byPath.putIfAbsent(type.getPathName(), type);
        }
        JsonArray types = new JsonArray();
        for (DataType type : byPath.values()) {
            String typeKind = kindOf(type);
            if (!kind.isEmpty() && !typeKind.equals(kind)) continue;
            if (kind.isEmpty() && (typeKind.equals("pointer") || typeKind.equals("array"))) continue;
            String typeCategory = type.getCategoryPath().getPath();
            if (prefix != null && !typeCategory.equals(prefix) && !typeCategory.startsWith(prefix + "/")) continue;
            if (!query.isEmpty() && !type.getName().toLowerCase().contains(query)) continue;
            types.add(entry(type));
        }
        Set<String> categories = new TreeSet<>();
        collectCategories(dtm.getRootCategory(), categories);
        collectCategories(builtin.getRootCategory(), categories);
        JsonArray names = new JsonArray();
        for (String name : categories) names.add(name);
        JsonObject body = new JsonObject();
        body.add("types", types);
        body.add("categories", names);
        return body;
    }

    /** `{path}` → `GhidraTypeDetail` (avec `usageCount`). */
    public JsonObject get(JsonObject req) throws Fail {
        String path = str(req, "path");
        DataType type = find(path);
        if (type == null) throw new Fail("type-not-found", "no type at " + path);
        List<DataType> one = new ArrayList<>();
        one.add(type);
        return detail(type, scan(one));
    }

    // ------------------------------------------------------------------ CParser

    private static JsonObject position(int line, int column) {
        JsonObject o = new JsonObject();
        o.addProperty("line", line);
        o.addProperty("column", column);
        return o;
    }

    private static final Pattern LEXICAL_POSITION = Pattern.compile("line (\\d+), column (\\d+)");

    private static final Pattern UNDEFINED_TYPE = Pattern.compile("Undefined data type \"([^\"]+)\"");

    /**
     * ParseException / TokenMgrError → `invalid-declaration {line, column}` (1-based, 0 si inconnu).
     * `prefixLines` : lignes de dépendances ajoutées devant la source de l'utilisateur (non comptées).
     * Une erreur sémantique du CParser (`Undefined data type "x"`) n'a pas de jeton : on localise le
     * nom dans la source.
     */
    private static Fail parseFailure(Throwable error, String source, int prefixLines) {
        String message = String.valueOf(error.getMessage()).split("\n")[0].trim();
        int line = 0;
        int column = 0;
        if (error instanceof ParseException) {
            ParseException parse = (ParseException) error;
            if (parse.currentToken != null && parse.currentToken.next != null) {
                line = parse.currentToken.next.beginLine;
                column = parse.currentToken.next.beginColumn;
            }
        } else {
            Matcher matcher = LEXICAL_POSITION.matcher(String.valueOf(error.getMessage()));
            if (matcher.find()) {
                line = Integer.parseInt(matcher.group(1));
                column = Integer.parseInt(matcher.group(2));
            }
        }
        if (line > prefixLines) {
            line -= prefixLines;
        } else if (line > 0) {
            line = 0; // l'erreur est dans une dépendance générée, pas dans la source de l'utilisateur
            column = 0;
        }
        if (line == 0) {
            Matcher undefined = UNDEFINED_TYPE.matcher(message);
            if (undefined.find()) {
                Matcher word = Pattern.compile("\\b" + Pattern.quote(undefined.group(1)) + "\\b").matcher(source);
                if (word.find()) {
                    int before = source.lastIndexOf('\n', word.start() - 1);
                    line = 1;
                    for (int i = 0; i < word.start(); i++) if (source.charAt(i) == '\n') line++;
                    column = word.start() - before;
                }
            }
        }
        return new Fail("invalid-declaration", message.isEmpty() ? "invalid declaration" : message, position(line, column));
    }

    private static final Pattern PREPROCESSOR = Pattern.compile("(?m)^\\s*#\\s*(define|undef|if|ifdef|ifndef|elif|else|endif|include)\\b");

    /** `#define` / `#if` : passe par le préprocesseur de Ghidra (fichier temporaire) avant le CParser. */
    private String preprocess(String source) throws Fail {
        if (!PREPROCESSOR.matcher(source).find()) return source;
        File file = null;
        try {
            file = File.createTempFile("uv-header", ".h");
            Files.write(file.toPath(), source.getBytes(StandardCharsets.UTF_8));
            ghidra.app.util.cparser.CPP.PreProcessor preprocessor = new ghidra.app.util.cparser.CPP.PreProcessor();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            preprocessor.setOutputStream(out);
            if (!preprocessor.parse(file.getAbsolutePath())) {
                throw new Fail("invalid-declaration", String.valueOf(preprocessor.getParseMessages()).split("\n")[0], position(0, 0));
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Fail e) {
            throw e;
        } catch (ghidra.app.util.cparser.CPP.ParseException e) {
            int line = 0;
            int column = 0;
            if (e.currentToken != null && e.currentToken.next != null) {
                line = e.currentToken.next.beginLine;
                column = e.currentToken.next.beginColumn;
            }
            throw new Fail("invalid-declaration", String.valueOf(e.getMessage()).split("\n")[0], position(line, column));
        } catch (Exception e) {
            throw new Fail("invalid-declaration", String.valueOf(e.getMessage()), position(0, 0));
        } finally {
            if (file != null) file.delete();
        }
    }

    /** Résultat d'un parse dans un gestionnaire temporaire : les types déclarés (et eux seuls). */
    private static final class Parsed {
        StandAloneDataTypeManager scratch;
        final List<DataType> declared = new ArrayList<>();
        int transaction;

        void close() {
            if (scratch != null) {
                scratch.endTransaction(transaction, true);
                scratch.close();
                scratch = null;
            }
        }
    }

    private static final Pattern TAG_REF = Pattern.compile("\\b(struct|union|enum)\\s+([A-Za-z_]\\w*)");
    private static final Pattern TAG_BODY = Pattern.compile("\\b(struct|union|enum)\\s+([A-Za-z_]\\w*)\\s*\\{");

    private static String tagOf(DataType type) {
        if (type instanceof Structure) return "struct";
        if (type instanceof Union) return "union";
        if (type instanceof Enum) return "enum";
        return null;
    }

    /**
     * Le CParser crée un type VIDE pour un `struct X` cité sans corps, sans regarder les types du
     * programme (il ne résout par les gestionnaires « sub » que les typedef). Pour que le C d'un type
     * qui en référence un autre se recompile à l'identique, on place devant la source la déclaration des
     * `struct` / `union` / `enum` cités mais non définis, s'ils existent dans le programme (en
     * commençant par leurs propres dépendances). Rend les types ajoutés, clés `struct X`.
     */
    private LinkedHashMap<String, DataType> dependencies(String source, CategoryPath target) {
        Set<String> known = new HashSet<>();
        Matcher bodies = TAG_BODY.matcher(source);
        while (bodies.find()) known.add(bodies.group(1) + " " + bodies.group(2));
        Map<String, DataType> index = new HashMap<>();
        Iterator<DataType> all = dtm.getAllDataTypes();
        while (all.hasNext()) {
            DataType type = all.next();
            String tag = tagOf(type);
            if (tag == null) continue;
            String key = tag + " " + type.getName();
            DataType kept = index.get(key);
            if (kept == null || (type.getCategoryPath().equals(target) && !kept.getCategoryPath().equals(target))) index.put(key, type);
        }
        LinkedHashMap<String, DataType> out = new LinkedHashMap<>();
        collectDependencies(source, known, index, out);
        return out;
    }

    private void collectDependencies(String text, Set<String> known, Map<String, DataType> index, LinkedHashMap<String, DataType> out) {
        Matcher refs = TAG_REF.matcher(text);
        while (refs.find()) {
            String key = refs.group(1) + " " + refs.group(2);
            if (known.contains(key)) continue;
            known.add(key);
            DataType dependency = index.get(key);
            if (dependency == null) continue;
            collectDependencies(declarationOf(dependency), known, index, out);
            out.put(key, dependency);
        }
    }

    /**
     * Compile `source` dans un gestionnaire **temporaire** (le programme n'est pas touché) qui voit les
     * types du programme et les types internes (`uint`, `size_t`… selon ce que les deux connaissent).
     * L'appelant ferme `Parsed`.
     */
    private Parsed parse(String source, CategoryPath category) throws Fail {
        Parsed parsed = new Parsed();
        parsed.scratch = new StandAloneDataTypeManager("uv-parse", dtm.getDataOrganization());
        parsed.transaction = parsed.scratch.startTransaction("parse");
        int prefixLines = 0;
        try {
            LinkedHashMap<String, DataType> dependencies = dependencies(source, category);
            StringBuilder prefix = new StringBuilder();
            for (DataType dependency : dependencies.values()) prefix.append(declarationOf(dependency)).append('\n');
            for (int i = 0; i < prefix.length(); i++) if (prefix.charAt(i) == '\n') prefixLines++;
            CParser parser = new CParser(parsed.scratch, true, new DataTypeManager[] { dtm, builtin });
            parser.parse(prefix + source);
            // les dépendances gardent leur catégorie d'origine : elles se résolvent alors sur le type existant
            Set<DataType> context = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
            for (Map.Entry<String, DataType> dependency : dependencies.entrySet()) {
                String name = dependency.getKey().substring(dependency.getKey().indexOf(' ') + 1);
                DataType copy = parser.getComposites().get(name);
                if (copy == null) copy = parser.getEnums().get(name);
                if (copy == null) continue;
                context.add(copy);
                copy.setCategoryPath(dependency.getValue().getCategoryPath());
            }
            List<Map<String, DataType>> maps = new ArrayList<>();
            maps.add(parser.getComposites());
            maps.add(parser.getEnums());
            maps.add(parser.getTypes());
            maps.add(parser.getFunctions());
            Set<DataType> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
            for (Map<String, DataType> map : maps) {
                for (DataType type : map.values()) {
                    if (type != null && !context.contains(type) && seen.add(type)) parsed.declared.add(type);
                }
            }
            if (parsed.declared.isEmpty()) {
                throw new Fail("invalid-declaration", "no type declaration found", position(0, 0));
            }
            for (DataType type : parsed.declared) {
                try {
                    type.setCategoryPath(category);
                } catch (Exception e) {
                    throw new Fail("invalid-declaration", "cannot place " + type.getName() + " in " + category.getPath() + ": " + e.getMessage(), position(0, 0));
                }
            }
            return parsed;
        } catch (ParseException | TokenMgrError e) {
            parsed.close();
            throw parseFailure(e, source, prefixLines);
        } catch (Fail e) {
            parsed.close();
            throw e;
        } catch (Throwable e) {
            parsed.close();
            throw new Fail("invalid-declaration", String.valueOf(e.getMessage()).split("\n")[0], position(0, 0));
        }
    }

    private JsonObject newDelta() {
        JsonObject delta = new JsonObject();
        delta.add("types", new JsonArray());
        delta.add("applies", new JsonArray());
        return delta;
    }

    private static void addTypeDelta(JsonObject delta, String path, String before, String after) {
        JsonObject o = new JsonObject();
        o.addProperty("path", path);
        if (before == null) o.add("before", com.google.gson.JsonNull.INSTANCE); else o.addProperty("before", before);
        if (after == null) o.add("after", com.google.gson.JsonNull.INSTANCE); else o.addProperty("after", after);
        delta.getAsJsonArray("types").add(o);
    }

    /** `{declaration, replace, category, dryRun?}` (alias `source` pour parseHeader). */
    public JsonObject define(JsonObject req, boolean header) throws Fail {
        String source = req.has("declaration") ? str(req, "declaration") : str(req, "source");
        boolean replace = flag(req, "replace", true);
        boolean dryRun = flag(req, "dryRun", false);
        CategoryPath category = categoryOf(strOr(req, "category", "/"));
        if (source.trim().isEmpty()) throw new Fail("invalid-request", "declaration requis");
        String text = header ? preprocess(source) : source;
        Parsed parsed = parse(text, category);
        try {
            JsonObject body = new JsonObject();
            if (dryRun) {
                JsonArray types = new JsonArray();
                for (DataType type : parsed.declared) types.add(detail(type, null));
                body.addProperty("dryRun", true);
                body.addProperty("count", types.size());
                body.add("types", types);
                return body;
            }
            // existants : refus (replace:false) avant toute écriture, sinon on mémorise l'ancienne déclaration
            Map<String, String> before = new LinkedHashMap<>();
            for (DataType type : parsed.declared) {
                DataType existing = dtm.getDataType(type.getCategoryPath(), type.getName());
                if (existing == null) continue;
                if (!replace) {
                    JsonObject extra = new JsonObject();
                    extra.addProperty("path", existing.getPathName());
                    throw new Fail("type-exists", "type already exists: " + existing.getPathName(), extra);
                }
                before.put(existing.getPathName(), declarationOf(existing));
            }
            DataTypeConflictHandler handler = replace ? DataTypeConflictHandler.REPLACE_HANDLER : DataTypeConflictHandler.DEFAULT_HANDLER;
            List<DataType> resolved = new ArrayList<>();
            for (DataType type : parsed.declared) resolved.add(dtm.resolve(type, handler));
            Map<Long, Usages> usages = scan(resolved);
            JsonArray types = new JsonArray();
            JsonArray replaced = new JsonArray();
            JsonObject delta = newDelta();
            for (DataType type : resolved) {
                types.add(detail(type, usages));
                if (before.containsKey(type.getPathName())) replaced.add(type.getPathName());
                addTypeDelta(delta, type.getPathName(), before.get(type.getPathName()), declarationOf(type));
            }
            body.addProperty("dryRun", false);
            body.addProperty("count", types.size());
            body.add("types", types);
            body.add("replaced", replaced);
            body.add("delta", delta);
            return body;
        } finally {
            parsed.close();
        }
    }

    // ------------------------------------------------------------------ types.delete

    /** `{paths, force}`. Un type utilisé sans `force` : `{deleted: [], inUse}` et aucun changement. */
    public JsonObject delete(JsonObject req) throws Fail {
        if (!req.has("paths") || !req.get("paths").isJsonArray()) throw new Fail("invalid-request", "paths requis");
        boolean force = flag(req, "force", false);
        List<DataType> targets = new ArrayList<>();
        for (JsonElement element : req.getAsJsonArray("paths")) {
            String path = element.getAsString();
            DataType type = findInProgram(path);
            if (type == null) throw new Fail("type-not-found", "no type at " + path + " in the program");
            targets.add(type);
        }
        Map<Long, Usages> usages = scan(targets);
        int total = 0;
        JsonArray list = new JsonArray();
        for (DataType type : targets) {
            Usages found = usages.get(dtm.getID(type));
            if (found == null) continue;
            total += found.total;
            for (JsonElement usage : found.list) if (list.size() < MAX_USAGES) list.add(usage);
        }
        JsonObject body = new JsonObject();
        if (total > 0 && !force) {
            JsonObject inUse = new JsonObject();
            inUse.addProperty("usageCount", total);
            inUse.add("usages", list);
            body.add("deleted", new JsonArray());
            body.add("inUse", inUse);
            return body;
        }
        JsonObject delta = newDelta();
        JsonArray deleted = new JsonArray();
        List<String[]> removed = new ArrayList<>();
        for (DataType type : targets) removed.add(new String[] { type.getPathName(), declarationOf(type) });
        for (DataType type : targets) {
            if (!dtm.remove(type)) throw new Fail("type-conflict", "cannot delete " + type.getPathName());
        }
        for (String[] item : removed) {
            deleted.add(item[0]);
            addTypeDelta(delta, item[0], item[1], null);
        }
        body.add("deleted", deleted);
        body.add("delta", delta);
        return body;
    }

    // ------------------------------------------------------------------ types.apply

    private static final Pattern FUNCTION_TARGET = Pattern.compile("^/function/(0x[0-9a-fA-F]+)/(return|param/(\\d+)|local/(.+))$");
    private static final Pattern DATA_TARGET = Pattern.compile("^/(global|address)/(0x[0-9a-fA-F]+)$");
    private static final Pattern FIELD_TARGET = Pattern.compile("^/type/(.+)/field/(\\d+)$");

    /** Expression de type C (`ctx_t *`, `uint8_t[16]`, `undefined4`) → type du programme. */
    private DataType parseType(String text) throws Fail {
        String spec = text == null ? "" : text.trim();
        while (spec.startsWith("const ") || spec.startsWith("volatile ")) spec = spec.substring(spec.indexOf(' ') + 1).trim();
        for (String keyword : new String[] { "struct ", "union ", "enum " }) {
            if (spec.startsWith(keyword)) spec = spec.substring(keyword.length()).trim();
        }
        if (spec.isEmpty()) throw new Fail("invalid-type", "empty type");
        if (spec.equals("undefined")) return DataType.DEFAULT;
        DataType type;
        try {
            DataTypeParser parser = new DataTypeParser(dtm, builtin, null, DataTypeParser.AllowedDataTypes.ALL);
            type = parser.parse(spec);
        } catch (InvalidDataTypeException e) {
            String message = String.valueOf(e.getMessage()).split("\n")[0];
            boolean unknown = message.toLowerCase().contains("unable to find") || message.toLowerCase().contains("not found")
                || message.toLowerCase().contains("unknown") || message.toLowerCase().contains("no data type");
            throw new Fail(unknown ? "unknown-type" : "invalid-type", message);
        } catch (Exception e) {
            throw new Fail("invalid-type", String.valueOf(e.getMessage()).split("\n")[0]);
        }
        if (type == null) throw new Fail("unknown-type", "unknown type: " + spec);
        return dtm.resolve(type, DataTypeConflictHandler.DEFAULT_HANDLER);
    }

    private HighSymbol highSymbolOf(Function function, String name) throws Exception {
        DecompInterface decompiler = edit.openDecompiler();
        try {
            DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
            if (results == null || !results.decompileCompleted()) return null;
            HighFunction high = results.getHighFunction();
            return high == null ? null : high.getLocalSymbolMap().getNameToSymbolMap().get(name);
        } finally {
            decompiler.dispose();
        }
    }

    private JsonObject applyResult(String target, String before, String after, List<String> changed) {
        JsonObject delta = newDelta();
        JsonObject applied = new JsonObject();
        applied.addProperty("target", target);
        applied.addProperty("before", before);
        applied.addProperty("after", after);
        delta.getAsJsonArray("applies").add(applied);
        JsonArray functions = new JsonArray();
        for (String address : changed) functions.add(address);
        JsonObject body = new JsonObject();
        body.addProperty("target", target);
        body.addProperty("before", before);
        body.addProperty("after", after);
        body.add("changedFunctions", functions);
        body.add("delta", delta);
        return body;
    }

    /** `{target, type}` (cible en adresse Ghidra) → `{before, after, changedFunctions, delta}`. */
    public JsonObject apply(JsonObject req) throws Fail {
        String target = str(req, "target");
        String typeText = str(req, "type");
        Matcher function = FUNCTION_TARGET.matcher(target);
        Matcher data = DATA_TARGET.matcher(target);
        Matcher field = FIELD_TARGET.matcher(target);
        try {
            if (function.matches()) return applyToFunction(target, function, typeText);
            if (data.matches()) return applyToData(target, addressOf(data.group(2)), typeText);
            if (field.matches()) return applyToField(target, field.group(1), Integer.parseInt(field.group(2)), typeText);
        } catch (Fail e) {
            throw e;
        } catch (Exception e) {
            throw new Fail("type-conflict", String.valueOf(e.getMessage()).split("\n")[0]);
        }
        throw new Fail("unsupported-target", "unsupported target: " + target);
    }

    private JsonObject applyToFunction(String target, Matcher match, String typeText) throws Exception {
        Function function = program.getFunctionManager().getFunctionAt(addressOf(match.group(1)));
        if (function == null) throw new Fail("unsupported-target", "no function at " + match.group(1));
        DataType type = parseType(typeText);
        List<String> changed = new ArrayList<>();
        changed.add(hexOf(function.getEntryPoint()));
        String what = match.group(2);
        if (what.equals("return")) {
            String before = function.getReturnType().getDisplayName();
            function.setReturnType(type, SourceType.USER_DEFINED);
            return applyResult(target, before, function.getReturnType().getDisplayName(), changed);
        }
        Variable variable = null;
        if (match.group(3) != null) {
            int index = Integer.parseInt(match.group(3));
            Parameter[] parameters = function.getParameters();
            if (index < 0 || index >= parameters.length) throw new Fail("unsupported-target", "no parameter " + index + " in " + function.getName());
            variable = parameters[index];
        } else {
            String name = match.group(4).trim();
            for (Variable local : function.getLocalVariables()) if (local.getName().equals(name)) variable = local;
            if (variable == null) for (Parameter parameter : function.getParameters()) if (parameter.getName().equals(name)) variable = parameter;
            if (variable == null) {
                // variable du décompilateur (registre, temporaire) : absente de la base, committée par updateDBVariable
                HighSymbol symbol = highSymbolOf(function, name);
                if (symbol == null) throw new Fail("unsupported-target", "no variable " + name + " in " + function.getName());
                String before = symbol.getDataType().getDisplayName();
                commitVariable(function, symbol, type);
                return applyResult(target, before, type.getDisplayName(), changed);
            }
        }
        String before = variable.getDataType().getDisplayName();
        variable.setDataType(type, SourceType.USER_DEFINED);
        return applyResult(target, before, variable.getDataType().getDisplayName(), changed);
    }

    private JsonObject applyToData(String target, Address address, String typeText) throws Exception {
        DataType type = parseType(typeText);
        Data existing = program.getListing().getDataContaining(address);
        if (existing == null) {
            Instruction instruction = program.getListing().getInstructionContaining(address);
            if (instruction != null) throw new Fail("type-conflict", "address is inside an instruction");
        } else if (!existing.getMinAddress().equals(address)) {
            throw new Fail("type-conflict", "address is inside another data item at " + existing.getMinAddress());
        }
        String before = existing == null ? "undefined" : existing.getDataType().getDisplayName();
        Data created;
        try {
            created = DataUtilities.createData(program, address, type, -1, false, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        } catch (Exception e) {
            throw new Fail("type-conflict", String.valueOf(e.getMessage()).split("\n")[0]);
        }
        Set<String> changed = new TreeSet<>();
        for (Reference reference : program.getReferenceManager().getReferencesTo(address)) {
            Function owner = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
            if (owner != null) changed.add(hexOf(owner.getEntryPoint()));
        }
        return applyResult(target, before, created.getDataType().getDisplayName(), new ArrayList<>(changed));
    }

    private JsonObject applyToField(String target, String path, int index, String typeText) throws Exception {
        DataType owner = findInProgram(path);
        if (!(owner instanceof Composite)) throw new Fail("unsupported-target", "no struct or union at " + path);
        Composite composite = (Composite) owner;
        DataTypeComponent[] components = composite.getComponents();
        if (index < 0 || index >= components.length) throw new Fail("unsupported-target", "no field " + index + " in " + path);
        DataType type = parseType(typeText);
        if (type.isZeroLength() || type.getLength() <= 0) throw new Fail("invalid-type", "type has no fixed size: " + type.getName());
        DataTypeComponent component = components[index];
        String before = component.getDataType().getDisplayName();
        try {
            if (composite instanceof Structure) {
                ((Structure) composite).replace(index, type, type.getLength(), component.getFieldName(), component.getComment());
            } else {
                composite.delete(index);
                composite.insert(index, type, type.getLength(), component.getFieldName(), component.getComment());
            }
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            throw new Fail("type-conflict", String.valueOf(e.getMessage()).split("\n")[0]);
        }
        return applyResult(target, before, composite.getComponents()[index].getDataType().getDisplayName(), new ArrayList<>());
    }

    // ------------------------------------------------------------------ types.autoStruct

    private String uniqueName(CategoryPath category, String wanted) {
        String name = wanted;
        for (int i = 1; dtm.getDataType(category, name) != null; i++) name = wanted + "_" + i;
        return name;
    }

    /**
     * Retype une variable du décompilateur. Un paramètre automatique (`this` d'une méthode `__thiscall`) refuse
     * `updateDBVariable` (« Cannot modify auto-parameter ») : on passe le stockage en « personnalisé » (les
     * paramètres existants deviennent explicites, comme le fait l'interface de Ghidra) puis on retype le
     * paramètre par son emplacement.
     */
    private void commitVariable(Function function, HighSymbol symbol, DataType type) throws Exception {
        Parameter[] parameters = function.getParameters();
        int slot = symbol.isParameter() ? symbol.getCategoryIndex() : -1;
        boolean auto = slot >= 0 && slot < parameters.length && parameters[slot].isAutoParameter();
        if (!auto) {
            HighFunctionDBUtil.updateDBVariable(symbol, symbol.getName(), type, SourceType.USER_DEFINED);
            return;
        }
        function.setCustomVariableStorage(true);
        Parameter[] explicit = function.getParameters();
        explicit[slot].setDataType(type, SourceType.USER_DEFINED);
    }

    /** `{function, variable}` → crée la struct (`/auto`), l'applique à la variable, rend le C. */
    public JsonObject autoStruct(JsonObject req) throws Exception {
        Address entry = addressOf(str(req, "function"));
        String variable = str(req, "variable");
        Function function = program.getFunctionManager().getFunctionAt(entry);
        if (function == null) throw new Fail("unknown-function", "no function at " + hexOf(entry));
        DecompInterface decompiler = edit.openDecompiler();
        try {
            DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
            HighFunction high = results != null && results.decompileCompleted() ? results.getHighFunction() : null;
            if (high == null) throw new Fail("unsupported-target", "function does not decompile: " + function.getName());
            HighSymbol symbol = high.getLocalSymbolMap().getNameToSymbolMap().get(variable);
            HighVariable highVariable = symbol == null ? null : symbol.getHighVariable();
            if (highVariable == null) throw new Fail("unsupported-target", "no variable " + variable + " in " + function.getName());
            String before = symbol.getDataType().getDisplayName();

            DecompileOptions options = new DecompileOptions();
            options.grabFromProgram(program);
            FillOutStructureHelper helper = new FillOutStructureHelper(program, monitor);
            DecompInterface helperDecompiler = helper.setUpDecompiler(options);
            Structure created;
            try {
                helperDecompiler.openProgram(program);
                // 3ᵉ argument : toujours une NOUVELLE structure (sinon Ghidra enrichit un type existant du même nom) ;
                // 4ᵉ : pas de création d'espace de noms de classe (il renommerait la fonction, et l'undo ne le défait pas)
                created = helper.processStructure(highVariable, function, true, false, helperDecompiler);
            } finally {
                helperDecompiler.dispose();
            }
            if (created == null || created.getNumDefinedComponents() == 0) {
                throw new Fail("auto-struct-empty", "no field access found for " + variable + " in " + function.getName());
            }
            DataType placed = dtm.getID(created) > 0 ? created : dtm.resolve(created, DataTypeConflictHandler.DEFAULT_HANDLER);
            Structure structure = (Structure) placed;
            CategoryPath auto = categoryOf("/auto");
            String name = structure.getName();
            if (!(structure.getCategoryPath().equals(auto))) name = uniqueName(auto, name);
            structure.setNameAndCategory(auto, name);
            Pointer pointer = dtm.getPointer(structure);
            commitVariable(function, symbol, pointer);

            List<DataType> one = new ArrayList<>();
            one.add(structure);
            JsonObject delta = newDelta();
            addTypeDelta(delta, structure.getPathName(), null, declarationOf(structure));
            JsonObject applied = new JsonObject();
            applied.addProperty("target", "/function/" + hexOf(entry) + "/local/" + variable);
            applied.addProperty("before", before);
            applied.addProperty("after", pointer.getDisplayName());
            delta.getAsJsonArray("applies").add(applied);

            JsonObject body = new JsonObject();
            body.add("type", detail(structure, scan(one)));
            body.addProperty("variable", variable);
            body.addProperty("before", before);
            body.addProperty("after", pointer.getDisplayName());
            DecompInterface snapshot = edit.openDecompiler();
            try {
                body.add("snapshot", JsonParser.parseString(edit.decompileSnapshot(function, snapshot)));
            } finally {
                snapshot.dispose();
            }
            body.add("delta", delta);
            return body;
        } finally {
            decompiler.dispose();
        }
    }

    // ------------------------------------------------------------------ types.archive

    private File typeinfoDir() {
        try {
            return new File(Application.getInstallationDirectory().getFile(false), TYPEINFO_DIR);
        } catch (Exception e) {
            return new File("/ghidra", TYPEINFO_DIR);
        }
    }

    /** Nom → fichier `.gdt` ; un nom en double est préfixé par son dossier (`generic/foo`). */
    private Map<String, File> archiveFiles() {
        List<File> files = new ArrayList<>();
        collectArchives(typeinfoDir(), files);
        files.sort(Comparator.comparing(File::getPath));
        Map<String, Integer> occurrences = new HashMap<>();
        for (File file : files) occurrences.merge(baseName(file), 1, Integer::sum);
        Map<String, File> byName = new LinkedHashMap<>();
        for (File file : files) {
            String name = baseName(file);
            if (occurrences.get(name) > 1) name = file.getParentFile().getName() + "/" + name;
            byName.put(name, file);
        }
        return byName;
    }

    private static String baseName(File file) {
        String name = file.getName();
        return name.endsWith(".gdt") ? name.substring(0, name.length() - 4) : name;
    }

    private static void collectArchives(File dir, List<File> out) {
        File[] children = dir.listFiles();
        if (children == null) return;
        for (File child : children) {
            if (child.isDirectory()) collectArchives(child, out);
            else if (child.getName().endsWith(".gdt")) out.add(child);
        }
    }

    private Set<String> appliedArchives() {
        Set<String> names = new HashSet<>();
        for (SourceArchive source : dtm.getSourceArchives()) names.add(source.getName());
        return names;
    }

    private static boolean isDerived(DataType type) {
        return type instanceof Pointer || type instanceof Array || type instanceof ghidra.program.model.data.BuiltIn;
    }

    /** `{action: "list"}` → `{archives}` ; `{action: "apply", name}` → `{name, imported, delta}`. */
    public JsonObject archive(JsonObject req) throws Fail {
        String action = str(req, "action");
        Map<String, File> files = archiveFiles();
        if (action.equals("list")) {
            Set<String> applied = appliedArchives();
            JsonArray archives = new JsonArray();
            for (Map.Entry<String, File> item : files.entrySet()) {
                String key = item.getValue().getAbsolutePath();
                Integer count = ARCHIVE_COUNTS.get(key);
                if (count == null) {
                    FileDataTypeManager opened = null;
                    try {
                        opened = FileDataTypeManager.openFileArchive(item.getValue(), false);
                        count = opened.getDataTypeCount(true);
                    } catch (Exception e) {
                        count = 0;
                    } finally {
                        if (opened != null) opened.close();
                    }
                    ARCHIVE_COUNTS.put(key, count);
                }
                JsonObject o = new JsonObject();
                o.addProperty("name", item.getKey());
                o.addProperty("applied", applied.contains(baseName(item.getValue())));
                o.addProperty("typeCount", count);
                archives.add(o);
            }
            JsonObject body = new JsonObject();
            body.add("archives", archives);
            return body;
        }
        if (!action.equals("apply")) throw new Fail("invalid-request", "unknown archive action: " + action);
        String name = str(req, "name");
        File file = files.get(name);
        if (file == null) throw new Fail("archive-not-found", "no archive named " + name);
        FileDataTypeManager opened = null;
        try {
            opened = FileDataTypeManager.openFileArchive(file, false);
            Set<String> existing = new HashSet<>();
            Iterator<DataType> before = dtm.getAllDataTypes();
            while (before.hasNext()) existing.add(before.next().getPathName());
            List<DataType> all = new ArrayList<>();
            opened.getAllDataTypes(all);
            List<DataType> top = new ArrayList<>();
            for (DataType type : all) if (!isDerived(type)) top.add(type);
            dtm.addDataTypes(top, DataTypeConflictHandler.DEFAULT_HANDLER, monitor);
            JsonArray added = new JsonArray();
            Iterator<DataType> after = dtm.getAllDataTypes();
            List<String> paths = new ArrayList<>();
            while (after.hasNext()) {
                DataType type = after.next();
                if (isDerived(type)) continue;
                if (!existing.contains(type.getPathName())) paths.add(type.getPathName());
            }
            paths.sort(null);
            for (String path : paths) added.add(path);
            JsonObject delta = newDelta();
            JsonObject archiveDelta = new JsonObject();
            archiveDelta.addProperty("name", name);
            archiveDelta.add("added", added);
            delta.add("archive", archiveDelta);
            JsonObject body = new JsonObject();
            body.addProperty("name", name);
            body.addProperty("imported", added.size());
            body.add("delta", delta);
            return body;
        } catch (Exception e) {
            throw new Fail("type-conflict", "cannot apply archive " + name + ": " + String.valueOf(e.getMessage()).split("\n")[0]);
        } finally {
            if (opened != null) opened.close();
        }
    }
}
