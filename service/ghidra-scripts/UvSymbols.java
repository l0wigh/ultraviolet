// Symboles, commentaires typés, bookmarks, références manuelles (bloc G9, docs/CONTRACT-symbols.md § 1) :
// les opérations `symbols.*` de la session Ghidra persistante (UvServer.java). Helper du scriptPath, comme
// UvFunction.java / UvDecompiler.java : ce n'est pas un script, UvServer l'instancie à chaque requête.
//
// Discipline (identique à UvTypes / UvFunction) : ce fichier ne gère NI transaction NI sauvegarde. UvServer
// enveloppe chaque écriture (une requête = une transaction = une sauvegarde) et annule tout si une
// `UvTypes.Fail` est levée. Les adresses échangées sont des adresses GHIDRA (`0x106920`).
//
// `before` / `after` : texte opaque pour le service (JSON défini ici), renvoyé tel quel à `symbols.restore`.
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class UvSymbols {
    private static final Gson GSON = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();
    /** Plafond de nœuds de l'arbre (contrat § 1). */
    private static final int MAX_NODES = 20000;
    /** Préfixe de catégorie des Warning/Error posés par Ultraviolet (rendu sans préfixe). */
    private static final String UV_PREFIX = "uv:";
    private static final Pattern NAME = Pattern.compile("[A-Za-z_.$][\\w.$@?]*");

    private final Program program;
    private final TaskMonitor monitor;
    private final SymbolTable symbols;
    private final Listing listing;
    private final BookmarkManager bookmarks;
    private final ReferenceManager references;

    public UvSymbols(Program program, TaskMonitor monitor) {
        this.program = program;
        this.monitor = monitor;
        this.symbols = program.getSymbolTable();
        this.listing = program.getListing();
        this.bookmarks = program.getBookmarkManager();
        this.references = program.getReferenceManager();
    }

    /** Dispatch `symbols.*` (UvServer a déjà ouvert la transaction pour les écritures). */
    public JsonObject run(String op, JsonObject req) throws Exception {
        switch (op) {
            case "symbols.tree": return tree();
            case "symbols.labelCreate": return labelCreate(req);
            case "symbols.labelRename": return labelRename(req);
            case "symbols.labelDelete": return labelDelete(req);
            case "symbols.comment": return comment(req);
            case "symbols.comments": return comments(req);
            case "symbols.bookmarks": return bookmarkList(req);
            case "symbols.bookmarkAdd": return bookmarkAdd(req);
            case "symbols.bookmarkDelete": return bookmarkDelete(req);
            case "symbols.refAdd": return refAdd(req);
            case "symbols.refDelete": return refDelete(req);
            case "symbols.restore": return restore(req);
            default: throw new UvTypes.Fail("invalid-request", "unknown symbols op " + op);
        }
    }

    public static boolean isReadOnly(String op) {
        return op.equals("symbols.tree") || op.equals("symbols.comments") || op.equals("symbols.bookmarks");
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

    private static String hexOf(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    private Address address(String text) throws UvTypes.Fail {
        String raw = text == null ? "" : text.trim().replaceFirst("^0[xX]", "");
        if (!raw.matches("[0-9a-fA-F]{1,16}")) throw new UvTypes.Fail("invalid-address", "Invalid address \"" + text + "\": expected a hex address.");
        try {
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(raw, 16));
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-address", "Invalid address \"" + text + "\": outside the address space.");
        }
    }

    private Address addressArg(JsonObject req, String key) throws UvTypes.Fail {
        return address(str(req, key));
    }

    private Address mappedArg(JsonObject req, String key) throws UvTypes.Fail {
        Address address = addressArg(req, key);
        if (!program.getMemory().contains(address)) throw new UvTypes.Fail("address-not-mapped", "Address " + hexOf(address) + " is not mapped.");
        return address;
    }

    private static void checkName(String name) throws UvTypes.Fail {
        if (name == null || name.length() > 256 || !NAME.matcher(name).matches()) {
            throw new UvTypes.Fail("invalid-name", "Invalid name \"" + name + "\".");
        }
    }

    private static int intOf(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new UvTypes.Fail("invalid-reference", key + " is required");
        try {
            double value = req.get(key).getAsDouble();
            if (value != Math.rint(value) || value < -1 || value > 1024) throw new UvTypes.Fail("invalid-reference", key + " must be an integer >= -1");
            return (int) value;
        } catch (NumberFormatException | IllegalStateException | UnsupportedOperationException e) {
            throw new UvTypes.Fail("invalid-reference", key + " must be an integer >= -1");
        }
    }

    private static String json(JsonElement element) {
        return GSON.toJson(element);
    }

    // ------------------------------------------------------------------ arbre

    private static final class Node {
        String kind;
        String name;
        String address;
        int count;
        List<Node> children = new ArrayList<>();
        int group() {
            switch (kind) {
                case "global": return -1;
                case "namespace": return 0;
                case "class": return 1;
                case "function": case "method": return 2;
                default: return 3;
            }
        }
    }

    private static final Comparator<Node> NODE_ORDER = Comparator.<Node>comparingInt(Node::group)
        .thenComparing((a, b) -> a.name.compareToIgnoreCase(b.name))
        .thenComparing((a, b) -> a.name.compareTo(b.name))
        .thenComparing((a, b) -> String.valueOf(a.address).compareTo(String.valueOf(b.address)));

    /** Symboles regroupés par identifiant de namespace parent (global = 0). */
    private Map<Long, List<Symbol>> childrenIndex() {
        Map<Long, List<Symbol>> byParent = new HashMap<>();
        java.util.Set<Long> seenNamespaces = new java.util.HashSet<>();
        SymbolIterator all = symbols.getAllSymbols(false);
        while (all.hasNext()) {
            Symbol symbol = all.next();
            SymbolType type = symbol.getSymbolType();
            if (type != SymbolType.FUNCTION && type != SymbolType.LABEL) continue;
            if (symbol.isExternal()) continue; // adresses EXTERNAL:…, sans adresse hexadécimale utilisable
            // un label qui double l'entrée d'une fonction (alias importé, ex. `_ZN5ShapeC1Ev` à côté de `Shape::Shape`) n'est pas un nœud
            if (type == SymbolType.LABEL && program.getFunctionManager().getFunctionAt(symbol.getAddress()) != null) continue;
            Namespace parent = symbol.getParentNamespace();
            byParent.computeIfAbsent(parent == null ? 0L : parent.getID(), k -> new ArrayList<>()).add(symbol);
            // `getAllSymbols` ne rend pas les symboles de classe / de namespace : on remonte la chaîne des parents
            for (Namespace ns = parent; ns != null && !ns.isGlobal() && !ns.isExternal(); ns = ns.getParentNamespace()) {
                Symbol nsSymbol = ns.getSymbol();
                if (nsSymbol == null || (nsSymbol.getSymbolType() != SymbolType.CLASS && nsSymbol.getSymbolType() != SymbolType.NAMESPACE)) break;
                if (!seenNamespaces.add(ns.getID())) break;
                Namespace up = ns.getParentNamespace();
                byParent.computeIfAbsent(up == null ? 0L : up.getID(), k -> new ArrayList<>()).add(nsSymbol);
            }
        }
        return byParent;
    }

    private List<Node> build(long namespaceId, boolean parentIsClass, boolean labels, Map<Long, List<Symbol>> byParent) {
        List<Node> out = new ArrayList<>();
        List<Symbol> children = byParent.get(namespaceId);
        if (children == null) return out;
        for (Symbol symbol : children) {
            SymbolType type = symbol.getSymbolType();
            Node node = new Node();
            node.name = symbol.getName();
            if (type == SymbolType.FUNCTION) {
                node.kind = parentIsClass ? "method" : "function";
                node.address = hexOf(symbol.getAddress());
            } else if (type == SymbolType.LABEL) {
                if (!labels || symbol.getSource() == SourceType.DEFAULT) continue;
                // un label dans une fonction (namespace de fonction) n'est pas un nœud de l'arbre
                Namespace parent = symbol.getParentNamespace();
                if (parent != null && parent.getSymbol() != null && parent.getSymbol().getSymbolType() == SymbolType.FUNCTION) continue;
                node.kind = "label";
                node.address = hexOf(symbol.getAddress());
            } else {
                boolean isClass = type == SymbolType.CLASS;
                node.kind = isClass ? "class" : "namespace";
                node.children = build(symbol.getID(), isClass, labels, byParent);
                int count = 0;
                for (Node child : node.children) count += child.count + (child.children.isEmpty() && child.group() >= 2 ? 1 : 0);
                if (count == 0) continue; // namespace / classe sans fonction ni label : rien à naviguer
                node.count = count;
            }
            out.add(node);
        }
        out.sort(NODE_ORDER);
        return out;
    }

    private static int size(List<Node> nodes) {
        int total = 0;
        for (Node node : nodes) total += 1 + size(node.children);
        return total;
    }

    private JsonObject toJson(Node node, int[] budget) {
        JsonObject o = new JsonObject();
        o.addProperty("kind", node.kind);
        o.addProperty("name", node.name);
        if (node.address != null) o.addProperty("address", node.address);
        if (node.group() < 2) {
            o.addProperty("count", node.count);
            JsonArray kids = new JsonArray();
            for (Node child : node.children) {
                if (budget[0] <= 0) break;
                budget[0]--;
                kids.add(toJson(child, budget));
            }
            o.add("children", kids);
        }
        return o;
    }

    /** `symbols.tree` → `{root, truncated}`. */
    public JsonObject tree() throws UvTypes.Fail {
        Map<Long, List<Symbol>> byParent = childrenIndex();
        boolean truncated = false;
        List<Node> top = build(0L, false, true, byParent);
        if (size(top) > MAX_NODES) {
            truncated = true; // les labels sautent d'abord
            top = build(0L, false, false, byParent);
        }
        int total = size(top);
        if (total > MAX_NODES) truncated = true;
        Node root = new Node();
        root.kind = "global";
        root.name = "Global";
        root.children = top;
        int count = 0;
        for (Node node : top) count += node.count + (node.group() >= 2 ? 1 : 0);
        root.count = count;
        JsonObject body = new JsonObject();
        body.add("root", toJson(root, new int[] {MAX_NODES}));
        body.addProperty("truncated", truncated);
        return body;
    }

    // ------------------------------------------------------------------ labels

    private static String sourceName(SourceType source) {
        return source == null ? "USER_DEFINED" : source.name();
    }

    private static String namespacePath(Namespace namespace) {
        return namespace == null || namespace.isGlobal() ? "" : namespace.getName(true);
    }

    /** Tous les labels non-fonction de l'adresse (primaire d'abord), avec leur namespace s'il n'est pas global. */
    private List<Symbol> labelsAt(Address address) {
        List<Symbol> out = new ArrayList<>();
        for (Symbol symbol : symbols.getSymbols(address)) if (symbol.getSymbolType() == SymbolType.LABEL) out.add(symbol);
        out.sort(Comparator.<Symbol>comparingInt(s -> s.isPrimary() ? 0 : 1).thenComparing(s -> s.getName()));
        return out;
    }

    /** `{"labels":[{name,primary,source,namespace?}], function?, functionSource?}` — état exact de l'adresse. */
    private String labelState(Address address) {
        JsonArray labels = new JsonArray();
        for (Symbol symbol : labelsAt(address)) {
            JsonObject l = new JsonObject();
            l.addProperty("name", symbol.getName());
            l.addProperty("primary", symbol.isPrimary());
            l.addProperty("source", sourceName(symbol.getSource()));
            String ns = namespacePath(symbol.getParentNamespace());
            if (!ns.isEmpty()) l.addProperty("namespace", ns);
            labels.add(l);
        }
        JsonObject state = new JsonObject();
        state.add("labels", labels);
        // extension du contrat : le nom d'une fonction à cette entrée (un labelRename sur une entrée de fonction renomme la fonction)
        Function function = program.getFunctionManager().getFunctionAt(address);
        if (function != null) {
            state.addProperty("function", function.getName());
            state.addProperty("functionSource", sourceName(function.getSymbol().getSource()));
        }
        return json(state);
    }

    private JsonObject beforeAfter(String before, String after) {
        JsonObject o = new JsonObject();
        o.addProperty("before", before);
        o.addProperty("after", after);
        return o;
    }

    /** Un symbole global de même nom ailleurs qu'à `address` ? */
    private void checkNameFree(String name, Address address) throws UvTypes.Fail {
        for (Symbol other : symbols.getGlobalSymbols(name)) {
            if (other.isExternal()) continue;
            if (!other.getAddress().equals(address)) {
                throw new UvTypes.Fail("name-conflict", "Name \"" + name + "\" already exists at " + hexOf(other.getAddress()) + ".");
            }
        }
    }

    private Symbol labelNamed(Address address, String name) {
        for (Symbol symbol : labelsAt(address)) if (symbol.getName().equals(name)) return symbol;
        return null;
    }

    public JsonObject labelCreate(JsonObject req) throws Exception {
        Address address = mappedArg(req, "address");
        String name = str(req, "name");
        checkName(name);
        for (Symbol symbol : symbols.getGlobalSymbols(name)) {
            if (!symbol.isExternal() && symbol.getAddress().equals(address)) {
                throw new UvTypes.Fail("label-exists", "Label \"" + name + "\" already exists at " + hexOf(address) + ".");
            }
        }
        checkNameFree(name, address);
        String before = labelState(address);
        try {
            Symbol created = symbols.createLabel(address, name, program.getGlobalNamespace(), SourceType.USER_DEFINED);
            makePrimary(created);
        } catch (InvalidInputException e) {
            throw new UvTypes.Fail("invalid-name", "Invalid name \"" + name + "\".");
        }
        JsonObject body = beforeAfter(before, labelState(address));
        body.addProperty("name", name);
        return body;
    }

    /** `setPrimary` sans effet (et sans erreur) sur une entrée de fonction : la fonction reste le symbole primaire. */
    private void makePrimary(Symbol symbol) {
        if (program.getFunctionManager().getFunctionAt(symbol.getAddress()) != null) return;
        try {
            if (!symbol.isPrimary()) symbol.setPrimary();
        } catch (RuntimeException e) {
            // le label reste secondaire : sans gravité
        }
    }

    /** Cible d'un rename / delete : le label nommé `name`, sinon le symbole primaire (label ou fonction). */
    private static final class Target {
        Symbol label;
        Function function;
    }

    private Target target(Address address, String name) throws UvTypes.Fail {
        Target target = new Target();
        Function function = program.getFunctionManager().getFunctionAt(address);
        if (name != null) {
            target.label = labelNamed(address, name);
            if (target.label == null && function != null && function.getName().equals(name)) target.function = function;
            if (target.label == null && target.function == null) throw new UvTypes.Fail("label-not-found", "No label \"" + name + "\" at " + hexOf(address) + ".");
            return target;
        }
        if (function != null) { // la fonction est toujours le symbole primaire de son entrée
            target.function = function;
            return target;
        }
        List<Symbol> labels = labelsAt(address);
        if (labels.isEmpty()) throw new UvTypes.Fail("label-not-found", "No label at " + hexOf(address) + ".");
        target.label = labels.get(0);
        return target;
    }

    public JsonObject labelRename(JsonObject req) throws Exception {
        Address address = mappedArg(req, "address");
        String name = str(req, "name");
        checkName(name);
        Target target = target(address, optStr(req, "from"));
        String before = labelState(address);
        String current = target.function != null ? target.function.getName() : target.label.getName();
        if (!current.equals(name)) {
            Symbol clash = labelNamed(address, name);
            Function function = program.getFunctionManager().getFunctionAt(address);
            if (clash != null || (function != null && function.getName().equals(name))) {
                throw new UvTypes.Fail("label-exists", "Label \"" + name + "\" already exists at " + hexOf(address) + ".");
            }
            checkNameFree(name, address);
            try {
                if (target.function != null) target.function.setName(name, SourceType.USER_DEFINED);
                else target.label.setName(name, SourceType.USER_DEFINED);
            } catch (DuplicateNameException e) {
                throw new UvTypes.Fail("name-conflict", "Name \"" + name + "\" already exists.");
            } catch (InvalidInputException e) {
                throw new UvTypes.Fail("invalid-name", "Invalid name \"" + name + "\".");
            }
        }
        JsonObject body = beforeAfter(before, labelState(address));
        body.addProperty("name", name);
        return body;
    }

    public JsonObject labelDelete(JsonObject req) throws Exception {
        Address address = addressArg(req, "address");
        Target target = target(address, optStr(req, "name"));
        if (target.function != null) throw new UvTypes.Fail("cannot-delete", "\"" + target.function.getName() + "\" is a function entry; it cannot be deleted as a label.");
        String before = labelState(address);
        String name = target.label.getName();
        if (!target.label.delete()) throw new UvTypes.Fail("cannot-delete", "Label \"" + name + "\" cannot be deleted.");
        JsonObject body = beforeAfter(before, labelState(address));
        body.addProperty("name", name);
        return body;
    }

    /** `symbols.restore` kind=label : rétablit exactement les labels (et le nom de fonction) de l'état. */
    private JsonObject restoreLabels(Address address, String state) throws Exception {
        String before = labelState(address);
        JsonObject wanted;
        try {
            wanted = state.isEmpty() ? new JsonObject() : JsonParser.parseString(state).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", "state is not a label state");
        }
        JsonArray labels = wanted.has("labels") && wanted.get("labels").isJsonArray() ? wanted.getAsJsonArray("labels") : new JsonArray();
        // 1. supprime les labels absents de l'état voulu
        for (Symbol existing : labelsAt(address)) {
            boolean keep = false;
            for (JsonElement e : labels) {
                JsonObject l = e.getAsJsonObject();
                String ns = l.has("namespace") ? l.get("namespace").getAsString() : "";
                if (l.get("name").getAsString().equals(existing.getName()) && ns.equals(namespacePath(existing.getParentNamespace()))) keep = true;
            }
            if (!keep) existing.delete();
        }
        // 2. crée les labels manquants
        Symbol primary = null;
        for (JsonElement e : labels) {
            JsonObject l = e.getAsJsonObject();
            String name = l.get("name").getAsString();
            String ns = l.has("namespace") ? l.get("namespace").getAsString() : "";
            Symbol found = null;
            for (Symbol existing : labelsAt(address)) {
                if (existing.getName().equals(name) && ns.equals(namespacePath(existing.getParentNamespace()))) found = existing;
            }
            if (found == null) {
                if (ns.isEmpty()) checkNameFree(name, address);
                SourceType source = SourceType.USER_DEFINED;
                try {
                    SourceType wantedSource = SourceType.valueOf(l.has("source") ? l.get("source").getAsString() : "USER_DEFINED");
                    if (wantedSource != SourceType.DEFAULT) source = wantedSource;
                } catch (IllegalArgumentException ignored) {
                    // source inconnue : USER_DEFINED
                }
                try {
                    found = symbols.createLabel(address, name, namespaceFor(ns), source);
                } catch (InvalidInputException ex) {
                    throw new UvTypes.Fail("invalid-name", "Invalid name \"" + name + "\".");
                }
            }
            if (l.has("primary") && l.get("primary").getAsBoolean()) primary = found;
        }
        if (primary != null) makePrimary(primary);
        // 3. nom de la fonction à cette entrée
        if (wanted.has("function")) {
            Function function = program.getFunctionManager().getFunctionAt(address);
            String name = wanted.get("function").getAsString();
            if (function != null && !function.getName().equals(name)) {
                SourceType source = SourceType.USER_DEFINED;
                try {
                    if (wanted.has("functionSource")) source = SourceType.valueOf(wanted.get("functionSource").getAsString());
                } catch (IllegalArgumentException ignored) {
                    // source inconnue : USER_DEFINED
                }
                try {
                    function.setName(name, source);
                } catch (DuplicateNameException ex) {
                    throw new UvTypes.Fail("name-conflict", "Name \"" + name + "\" already exists.");
                } catch (InvalidInputException ex) {
                    throw new UvTypes.Fail("invalid-name", "Invalid name \"" + name + "\".");
                }
            }
        }
        return beforeAfter(before, labelState(address));
    }

    private Namespace namespaceFor(String path) throws Exception {
        Namespace current = program.getGlobalNamespace();
        if (path.isEmpty()) return current;
        for (String part : path.split("::")) {
            Namespace next = symbols.getNamespace(part, current);
            if (next == null) throw new UvTypes.Fail("invalid-request", "unknown namespace " + path);
            current = next;
        }
        return current;
    }

    // ------------------------------------------------------------------ commentaires

    private static CommentType commentType(String kind) throws UvTypes.Fail {
        switch (kind) {
            case "eol": return CommentType.EOL;
            case "pre": return CommentType.PRE;
            case "post": return CommentType.POST;
            case "plate": return CommentType.PLATE;
            case "repeatable": return CommentType.REPEATABLE;
            default: throw new UvTypes.Fail("invalid-kind", "Invalid comment kind \"" + kind + "\": expected eol, pre, post, plate or repeatable.");
        }
    }

    private CodeUnit unitContaining(Address address) throws UvTypes.Fail {
        CodeUnit unit = listing.getCodeUnitContaining(address);
        if (unit == null) throw new UvTypes.Fail("address-not-mapped", "Address " + hexOf(address) + " is not mapped.");
        return unit;
    }

    private static String commentOf(CodeUnit unit, CommentType type) {
        String text = unit.getComment(type);
        return text == null ? "" : text;
    }

    private JsonObject writeComment(Address address, CommentType type, String text) throws UvTypes.Fail {
        CodeUnit unit = unitContaining(address);
        String before = commentOf(unit, type);
        if (!before.equals(text)) unit.setComment(type, text.isEmpty() ? null : text);
        return beforeAfter(before, commentOf(unit, type));
    }

    public JsonObject comment(JsonObject req) throws Exception {
        Address address = addressArg(req, "address");
        CommentType type = commentType(str(req, "kind"));
        String text = req.has("text") && !req.get("text").isJsonNull() ? str(req, "text") : "";
        return writeComment(address, type, text);
    }

    public JsonObject comments(JsonObject req) throws Exception {
        Address from = addressArg(req, "from");
        Address to = addressArg(req, "to");
        if (to.compareTo(from) < 0) throw new UvTypes.Fail("invalid-request", "to must not be before from");
        CodeUnit first = listing.getCodeUnitContaining(from);
        Address start = first == null ? from : first.getMinAddress();
        JsonArray out = new JsonArray();
        AddressIterator it = listing.getCommentAddressIterator(new AddressSet(start, to), true);
        while (it.hasNext()) {
            Address at = it.next();
            CodeUnit unit = listing.getCodeUnitAt(at);
            if (unit == null) unit = listing.getCodeUnitContaining(at);
            if (unit == null) continue;
            JsonObject entry = new JsonObject();
            entry.addProperty("address", hexOf(unit.getMinAddress()));
            boolean any = false;
            String[] keys = {"eol", "pre", "post", "plate", "repeatable"};
            CommentType[] types = {CommentType.EOL, CommentType.PRE, CommentType.POST, CommentType.PLATE, CommentType.REPEATABLE};
            for (int i = 0; i < keys.length; i++) {
                String text = unit.getComment(types[i]);
                if (text != null && !text.isEmpty()) {
                    entry.addProperty(keys[i], text);
                    any = true;
                }
            }
            if (any) out.add(entry);
        }
        JsonObject body = new JsonObject();
        body.add("comments", out);
        return body;
    }

    // ------------------------------------------------------------------ bookmarks

    private static boolean uvType(String type) {
        return type.equals("Note") || type.equals("Warning") || type.equals("Error");
    }

    private static boolean knownType(String type) {
        return uvType(type) || type.equals("Analysis") || type.equals("Info");
    }

    /** Catégorie stockée par Ghidra pour une catégorie UV : préfixée pour Warning/Error seulement. */
    private static String storedCategory(String type, String category) {
        return type.equals("Note") ? category : UV_PREFIX + category;
    }

    private static boolean readOnly(Bookmark bookmark) {
        String type = bookmark.getTypeString();
        if (type.equals("Note")) return false;
        if (type.equals("Warning") || type.equals("Error")) return !bookmark.getCategory().startsWith(UV_PREFIX);
        return true;
    }

    private static String renderedCategory(Bookmark bookmark) {
        String type = bookmark.getTypeString();
        String category = bookmark.getCategory();
        if ((type.equals("Warning") || type.equals("Error")) && category.startsWith(UV_PREFIX)) return category.substring(UV_PREFIX.length());
        return category;
    }

    private JsonObject bookmarkJson(Bookmark bookmark) {
        JsonObject o = new JsonObject();
        o.addProperty("id", "b" + bookmark.getId());
        o.addProperty("type", bookmark.getTypeString());
        o.addProperty("category", renderedCategory(bookmark));
        o.addProperty("address", hexOf(bookmark.getAddress()));
        o.addProperty("comment", bookmark.getComment() == null ? "" : bookmark.getComment());
        o.addProperty("readOnly", readOnly(bookmark));
        return o;
    }

    /** `{address,type,category,comment}` (catégorie rendue) ou `""` si le signet n'existe pas. */
    private String bookmarkState(Bookmark bookmark) {
        if (bookmark == null) return "";
        JsonObject o = new JsonObject();
        o.addProperty("address", hexOf(bookmark.getAddress()));
        o.addProperty("type", bookmark.getTypeString());
        o.addProperty("category", renderedCategory(bookmark));
        o.addProperty("comment", bookmark.getComment() == null ? "" : bookmark.getComment());
        return json(o);
    }

    public JsonObject bookmarkList(JsonObject req) throws Exception {
        String type = optStr(req, "type");
        String category = optStr(req, "category");
        if (type != null && !knownType(type)) throw new UvTypes.Fail("invalid-type", "Invalid bookmark type \"" + type + "\".");
        List<Bookmark> all = new ArrayList<>();
        java.util.Iterator<Bookmark> it = bookmarks.getBookmarksIterator();
        while (it.hasNext()) {
            Bookmark bookmark = it.next();
            if (type != null && !bookmark.getTypeString().equals(type)) continue;
            if (category != null && !renderedCategory(bookmark).equals(category)) continue;
            all.add(bookmark);
        }
        all.sort(Comparator.<Bookmark, Address>comparing(Bookmark::getAddress).thenComparing(Bookmark::getTypeString).thenComparing(Bookmark::getCategory));
        JsonArray out = new JsonArray();
        for (Bookmark bookmark : all) out.add(bookmarkJson(bookmark));
        JsonObject body = new JsonObject();
        body.add("bookmarks", out);
        return body;
    }

    private Bookmark putBookmark(Address address, String type, String category, String comment, JsonObject[] beforeAfter) throws UvTypes.Fail {
        if (!uvType(type)) throw new UvTypes.Fail("invalid-type", "Invalid bookmark type \"" + type + "\": expected Note, Warning or Error.");
        if (category.isEmpty()) category = type;
        String stored = storedCategory(type, category);
        Bookmark existing = bookmarks.getBookmark(address, type, stored);
        beforeAfter[0] = new JsonObject();
        beforeAfter[0].addProperty("before", bookmarkState(existing));
        Bookmark created = bookmarks.setBookmark(address, type, stored, comment);
        beforeAfter[0].addProperty("after", bookmarkState(created));
        return created;
    }

    public JsonObject bookmarkAdd(JsonObject req) throws Exception {
        Address address = mappedArg(req, "address");
        String type = str(req, "type");
        String category = req.has("category") && !req.get("category").isJsonNull() ? str(req, "category") : "";
        String comment = req.has("comment") && !req.get("comment").isJsonNull() ? str(req, "comment") : "";
        JsonObject[] ba = new JsonObject[1];
        Bookmark created = putBookmark(address, type, category, comment, ba);
        JsonObject body = new JsonObject();
        body.add("bookmark", bookmarkJson(created));
        body.add("before", ba[0].get("before"));
        body.add("after", ba[0].get("after"));
        return body;
    }

    public JsonObject bookmarkDelete(JsonObject req) throws Exception {
        String id = str(req, "bookmarkId");
        if (!id.matches("b\\d{1,18}")) throw new UvTypes.Fail("invalid-request", "Invalid bookmark id \"" + id + "\".");
        long wanted = Long.parseLong(id.substring(1));
        Bookmark found = null;
        java.util.Iterator<Bookmark> it = bookmarks.getBookmarksIterator();
        while (it.hasNext()) {
            Bookmark bookmark = it.next();
            if (bookmark.getId() == wanted) {
                found = bookmark;
                break;
            }
        }
        if (found == null) throw new UvTypes.Fail("bookmark-not-found", "No bookmark " + id + ".");
        if (readOnly(found)) throw new UvTypes.Fail("bookmark-read-only", "Bookmark " + id + " is read-only.");
        JsonObject view = bookmarkJson(found);
        String before = bookmarkState(found);
        bookmarks.removeBookmark(found);
        JsonObject body = new JsonObject();
        body.add("bookmark", view);
        body.addProperty("before", before);
        body.addProperty("after", "");
        return body;
    }

    /** `symbols.restore` kind=bookmark : `state` = JSON du signet voulu, `""` le supprime. */
    private JsonObject restoreBookmark(Address address, String type, String category, String state) throws Exception {
        if (!uvType(type)) throw new UvTypes.Fail("invalid-type", "Invalid bookmark type \"" + type + "\": expected Note, Warning or Error.");
        if (category.isEmpty()) category = type;
        String stored = storedCategory(type, category);
        Bookmark existing = bookmarks.getBookmark(address, type, stored);
        String before = bookmarkState(existing);
        if (state.isEmpty()) {
            if (existing != null) bookmarks.removeBookmark(existing);
            return beforeAfter(before, "");
        }
        JsonObject wanted;
        try {
            wanted = JsonParser.parseString(state).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", "state is not a bookmark state");
        }
        String comment = wanted.has("comment") && !wanted.get("comment").isJsonNull() ? wanted.get("comment").getAsString() : "";
        if (existing == null || !comment.equals(existing.getComment() == null ? "" : existing.getComment())) {
            bookmarks.setBookmark(address, type, stored, comment);
        }
        return beforeAfter(before, bookmarkState(bookmarks.getBookmark(address, type, stored)));
    }

    // ------------------------------------------------------------------ références

    private static RefType refTypeOf(String type) throws UvTypes.Fail {
        switch (type) {
            case "data": return RefType.DATA;
            case "call": return RefType.UNCONDITIONAL_CALL;
            case "jump": return RefType.UNCONDITIONAL_JUMP;
            default: throw new UvTypes.Fail("invalid-type", "Invalid reference type \"" + type + "\": expected data, call or jump.");
        }
    }

    private static String refTypeName(RefType type) {
        if (type.isCall()) return "call";
        if (type.isFlow()) return "jump";
        return "data";
    }

    private JsonObject referenceJson(Reference ref) {
        JsonObject o = new JsonObject();
        o.addProperty("from", hexOf(ref.getFromAddress()));
        o.addProperty("to", hexOf(ref.getToAddress()));
        o.addProperty("type", refTypeName(ref.getReferenceType()));
        o.addProperty("operandIndex", ref.getOperandIndex());
        o.addProperty("source", ref.getSource() == SourceType.USER_DEFINED ? "manual" : "auto");
        return o;
    }

    /** `{from,to,type,operandIndex}` ou `""`. */
    private String referenceState(Reference ref) {
        if (ref == null) return "";
        JsonObject o = referenceJson(ref);
        o.remove("source");
        return json(o);
    }

    private Reference findReference(Address from, Address to, int operandIndex) {
        for (Reference ref : references.getReferencesFrom(from)) {
            if (ref.getToAddress().equals(to) && ref.getOperandIndex() == operandIndex) return ref;
        }
        return null;
    }

    private Reference addReference(Address from, Address to, RefType type, int operandIndex) {
        return references.addMemoryReference(from, to, type, SourceType.USER_DEFINED, operandIndex);
    }

    public JsonObject refAdd(JsonObject req) throws Exception {
        Address from = mappedArg(req, "from");
        Address to = addressArg(req, "to");
        RefType type = refTypeOf(str(req, "type"));
        int operandIndex = intOf(req, "operandIndex");
        if (findReference(from, to, operandIndex) != null) {
            throw new UvTypes.Fail("reference-exists", "Reference " + hexOf(from) + " -> " + hexOf(to) + " (operand " + operandIndex + ") already exists.");
        }
        Reference ref = addReference(from, to, type, operandIndex);
        JsonObject body = new JsonObject();
        body.add("reference", referenceJson(ref));
        body.addProperty("before", "");
        body.addProperty("after", referenceState(ref));
        return body;
    }

    public JsonObject refDelete(JsonObject req) throws Exception {
        Address from = addressArg(req, "from");
        Address to = addressArg(req, "to");
        int operandIndex = intOf(req, "operandIndex");
        Reference ref = findReference(from, to, operandIndex);
        if (ref == null) throw new UvTypes.Fail("reference-not-found", "No reference " + hexOf(from) + " -> " + hexOf(to) + " (operand " + operandIndex + ").");
        if (ref.getSource() != SourceType.USER_DEFINED) throw new UvTypes.Fail("not-manual", "Reference " + hexOf(from) + " -> " + hexOf(to) + " is automatic; only manual references can be deleted.");
        JsonObject view = referenceJson(ref);
        String before = referenceState(ref);
        references.delete(ref);
        JsonObject body = new JsonObject();
        body.add("reference", view);
        body.addProperty("before", before);
        body.addProperty("after", "");
        return body;
    }

    /** `symbols.restore` kind=reference : `state` = JSON de la référence voulue, `""` la supprime. */
    private JsonObject restoreReference(Address from, Address to, int operandIndex, String state) throws Exception {
        Reference existing = findReference(from, to, operandIndex);
        String before = referenceState(existing);
        if (state.isEmpty()) {
            if (existing != null) {
                if (existing.getSource() != SourceType.USER_DEFINED) throw new UvTypes.Fail("not-manual", "Reference " + hexOf(from) + " -> " + hexOf(to) + " is automatic; only manual references can be removed.");
                references.delete(existing);
            }
            return beforeAfter(before, "");
        }
        JsonObject wanted;
        try {
            wanted = JsonParser.parseString(state).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new UvTypes.Fail("invalid-request", "state is not a reference state");
        }
        RefType type = refTypeOf(wanted.has("type") ? wanted.get("type").getAsString() : "data");
        if (existing != null) {
            if (existing.getSource() != SourceType.USER_DEFINED) throw new UvTypes.Fail("reference-exists", "An automatic reference " + hexOf(from) + " -> " + hexOf(to) + " already exists.");
            if (refTypeName(existing.getReferenceType()).equals(refTypeName(type))) return beforeAfter(before, before);
            references.delete(existing);
        }
        if (!program.getMemory().contains(from)) throw new UvTypes.Fail("address-not-mapped", "Address " + hexOf(from) + " is not mapped.");
        Reference added = addReference(from, to, type, operandIndex);
        return beforeAfter(before, referenceState(added));
    }

    // ------------------------------------------------------------------ restore

    public JsonObject restore(JsonObject req) throws Exception {
        String kind = str(req, "kind");
        String state = req.has("state") && !req.get("state").isJsonNull() ? str(req, "state") : "";
        switch (kind) {
            case "label": return restoreLabels(mappedArg(req, "address"), state);
            case "comment": {
                Address address = addressArg(req, "address");
                return writeComment(address, commentType(str(req, "commentKind")), state);
            }
            case "bookmark": {
                Address address = mappedArg(req, "address");
                return restoreBookmark(address, str(req, "type"), req.has("category") && !req.get("category").isJsonNull() ? str(req, "category") : "", state);
            }
            case "reference":
                return restoreReference(addressArg(req, "address"), addressArg(req, "to"), intOf(req, "operandIndex"), state);
            default:
                throw new UvTypes.Fail("invalid-request", "unknown restore kind " + kind);
        }
    }
}
