// ApplyEdit — applique une **intention d'édition** au projet Ghidra (`3.2`).
//
// Usage (projet `.gpr` déjà analysé, donc sans ré-analyse) :
//   analyzeHeadless <projetGpr> uv -process -noanalysis \
//     -scriptPath /app/ghidra-scripts \
//     -postScript ApplyEdit.java <intent.json> <outDir>
//
// `intent.json` : { "action": "rename" | "comment", "target": "...", "value": "..." }
//   - rename  : target `/function/0x…` (ou `0x…`) → `Function.setName` ; tout
//               autre `0x…` → `SymbolTable.createLabel` (étiquette d'adresse).
//   - comment : target `/function/0x…` → `Function.setComment` (commentaire de
//               fonction, rendu dans le C) ; `0x…` → `CodeUnit.setComment`
//               (`EOL_COMMENT`, pas de `CommentType` : signature vérifiée par
//               `javap` sur 12.2.0).
//
// Après l'édition, le script **ré-exporte le C de la seule fonction touchée**
// dans `<outDir>/<adresse>.c` : jamais le modèle complet (191 Mo sur un PE,
// 270 s mesurées), et `ExportModel.java` reste le seul à écrire `model.json`.
//
// JSON lu sans dépendance : le service contrôle l'intention qu'il écrit, le
// script n'a besoin que de trois chaînes. Aucune valeur n'est inventée : une
// action inconnue ou une cible introuvable sort en `ERROR` explicite.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.model.data.DataUtilities;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.data.*;
import ghidra.app.util.parser.FunctionSignatureParser;
import java.io.*;
import java.nio.charset.StandardCharsets;

public class ApplyEdit extends GhidraScript {

    /** Valeur d'une clé dans un JSON plat (`"clé": "valeur"`), échappements simples. */
    private static String field(String json, String key) {
        String needle = "\"" + key + "\"";
        int at = json.indexOf(needle);
        if (at < 0) return null;
        int colon = json.indexOf(':', at + needle.length());
        if (colon < 0) return null;
        int start = json.indexOf('"', colon + 1);
        if (start < 0) return null;
        StringBuilder out = new StringBuilder();
        for (int i = start + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '\\') {
                char next = json.charAt(++i);
                switch (next) {
                    case 'n': out.append('\n'); break;
                    case 't': out.append('\t'); break;
                    case 'r': out.append('\r'); break;
                    default: out.append(next);
                }
                continue;
            }
            if (c == '"') return out.toString();
            out.append(c);
        }
        return null;
    }

    /** Adresse hexadécimale d'une cible (`/function/0x…`, `0x…`, `/address/0x…`). */
    private Address addressOf(String target) throws Exception {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("0x([0-9a-fA-F]+)").matcher(target);
        if (!matcher.find()) return null;
        long value = Long.parseUnsignedLong(matcher.group(1), 16);
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private Function functionOf(String target) throws Exception {
        Address address = addressOf(target);
        if (address == null) return null;
        return currentProgram.getFunctionManager().getFunctionAt(address);
    }

    /**
     * Chaîne C -> `DataType`. Gère `X`, `X *`, `X **`, `X[N]`, `struct name` et
     * les alias courants (`size_t`, `uint8_t`, `int8_t`) créés en typedef si
     * l'archive ne les connaît pas. Tout ce qui n'est pas résolu lève une
     * exception : aucun type deviné.
     */
    private DataType resolveType(String spec) throws Exception {
        String text = spec.trim();
        // `const char *` : les qualificatifs ne changent pas le type Ghidra.
        while (text.startsWith("const ") || text.startsWith("volatile ")) {
            text = text.substring(text.indexOf(' ') + 1).trim();
        }
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        if (text.endsWith("]")) {
            int open = text.lastIndexOf('[');
            if (open > 0) {
                int count = Integer.parseInt(text.substring(open + 1, text.length() - 1).trim());
                return new ArrayDataType(resolveType(text.substring(0, open)), count);
            }
        }
        if (text.endsWith("*")) {
            return dtm.getPointer(resolveType(text.substring(0, text.length() - 1).trim()));
        }
        if (text.startsWith("struct ")) {
            String name = text.substring("struct ".length()).trim();
            DataType existing = dtm.getDataType(name);
            if (existing != null) return existing;
            StructureDataType structure = new StructureDataType(name, 0, dtm);
            return dtm.addDataType(structure, DataTypeConflictHandler.DEFAULT_HANDLER);
        }
        DataType direct = dtm.getDataType(text);
        if (direct != null) return direct;
        // `getDataType(String)` ne résout **aucun** type de base dans ce
        // programme (« type inconnu: char ») : on passe par les singletons de
        // `ghidra.program.model.data`, ramenés dans l'archive du programme par
        // `resolve`. Les alias (size_t, uint8_t…) sont des typedefs explicites.
        // Type générique de Ghidra (`undefined`) : c'est `DataType.DEFAULT`.
        // Le résoudre en `undefined1` changerait le nom écrit dans le C, donc
        // l'undo ne rendrait pas exactement l'original.
        if ("undefined".equals(text)) return DataType.DEFAULT;
        String baseName = aliasOf(text);
        if (baseName == null) {
            // Nom Ghidra qu'un **undo** doit pouvoir rejouer : `string`, `pointer`, `dword`, `byte`…
            // (le type d'une donnée définie, tel que l'export le nomme). Programme d'abord, puis types intégrés.
            java.util.List<DataType> found = new java.util.ArrayList<>();
            dtm.findDataTypes(text, found);
            if (found.isEmpty()) {
                ghidra.program.model.data.BuiltInDataTypeManager.getDataTypeManager().findDataTypes(text, found);
            }
            if (!found.isEmpty()) return dtm.resolve(found.get(0), DataTypeConflictHandler.DEFAULT_HANDLER);
            throw new Exception("type inconnu: " + text);
        }
        DataType underlying = baseType(baseName, dtm);
        if (text.equals(baseName)) return underlying;
        TypedefDataType alias = new TypedefDataType(CategoryPath.ROOT, text, underlying, dtm);
        return dtm.addDataType(alias, DataTypeConflictHandler.DEFAULT_HANDLER);
    }

    /** Alias C -> nom de type de base Ghidra (`null` si inconnu). */
    private static String aliasOf(String text) {
        switch (text) {
            case "char": case "long": case "int": case "uint": case "ushort":
            case "ulong": case "void": case "undefined1":
            // Types non typés de Ghidra rencontrés comme **types de données**
            // (globale `undefined8` par exemple) : ils doivent se résoudre pour
            // qu'un undo puisse restaurer l'état d'origine.
            case "undefined2": case "undefined4": case "undefined8":
                return text;
            case "size_t": case "uint64_t": return "ulong";
            case "ssize_t": case "int64_t": return "long";
            case "uint8_t": case "int8_t": return "undefined1";
            case "uint16_t": return "ushort";
            case "uint32_t": return "uint";
            case "int32_t": return "int";
            default: return null;
        }
    }

    /** Type de base par **singleton** (jamais par nom), résolu dans le programme. */
    private static DataType baseType(String name, DataTypeManager dtm) throws Exception {
        DataType type;
        switch (name) {
            case "char": type = new CharDataType(dtm); break;
            case "undefined1": type = new Undefined1DataType(dtm); break;
            case "undefined2": type = Undefined.getUndefinedDataType(2); break;
            case "undefined4": type = Undefined.getUndefinedDataType(4); break;
            case "undefined8": type = Undefined.getUndefinedDataType(8); break;
            case "ulong": type = new UnsignedLongDataType(dtm); break;
            case "long": type = new LongDataType(dtm); break;
            case "int": type = new IntegerDataType(dtm); break;
            case "uint": type = new UnsignedIntegerDataType(dtm); break;
            case "ushort": type = new UnsignedShortDataType(dtm); break;
            case "void": type = new VoidDataType(dtm); break;
            default: throw new Exception("type de base inconnu: " + name);
        }
        return dtm.resolve(type, DataTypeConflictHandler.DEFAULT_HANDLER);
    }

    /** Cible `retype` : `/function/0xADDR/param/N` ou `/function/0xADDR/local/<nom>`. */
    private Variable variableOf(String target) throws Exception {
        String functionPart = target;
        String rest = "";
        int marker = target.indexOf("/param/");
        if (marker < 0) marker = target.indexOf("/local/");
        if (marker > 0) {
            functionPart = target.substring(0, marker);
            rest = target.substring(marker);
        }
        Function function = functionOf(functionPart);
        if (function == null) throw new Exception("fonction introuvable: " + functionPart);
        if (rest.startsWith("/param/")) {
            int index = Integer.parseInt(rest.substring("/param/".length()).trim());
            // `getParameter(i)` renvoie **null** quand le paramètre n'a pas de
            // storage (cas des entrées PLT) tout en étant compté : on indexe la
            // table dense `getParameters()`.
            Parameter[] parameters = function.getParameters();
            if (index < 0 || index >= parameters.length) {
                throw new Exception("paramètre " + index + " inexistant (" + parameters.length + ")");
            }
            Parameter parameter = parameters[index];
            if (parameter == null) throw new Exception("paramètre " + index + " sans storage");
            return parameter;
        }
        if (rest.startsWith("/local/")) {
            String name = rest.substring("/local/".length()).trim();
            for (Variable variable : function.getLocalVariables()) {
                if (variable.getName().equals(name)) return variable;
            }
            throw new Exception("variable locale introuvable: " + name);
        }
        throw new Exception("cible retype sans /param/ ou /local/ : " + target);
    }

    /** Décompilation complète d'une fonction (symboles de haut niveau). */
    private HighFunction highFunctionOf(Function function) throws Exception {
        DecompInterface dec = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        dec.setOptions(options);
        dec.toggleCCode(false);
        dec.toggleSyntaxTree(true);
        dec.setSimplificationStyle("decompile");
        dec.openProgram(currentProgram);
        try {
            DecompileResults results = dec.decompileFunction(function, 120, monitor);
            return (results != null && results.decompileCompleted()) ? results.getHighFunction() : null;
        } finally {
            dec.dispose();
        }
    }

    /** Variable du décompilateur (`cVar1`, `puVar2`…) par son nom, ou null. */
    private HighSymbol highSymbolOf(Function function, String name) throws Exception {
        HighFunction highFunction = highFunctionOf(function);
        if (highFunction == null) return null;
        return highFunction.getLocalSymbolMap().getNameToSymbolMap().get(name);
    }

    /** Nom porté par une cible `/param/N` ou `/local/<nom>` (null sinon). */
    private static String localNameOf(String target) {
        int marker = target.indexOf("/local/");
        return marker < 0 ? null : target.substring(marker + "/local/".length()).trim();
    }

    /** Symbole primaire d'une adresse, ou `null`. */
    private Symbol symbolAt(Address address) {
        return currentProgram.getSymbolTable().getPrimarySymbol(address);
    }

    /** Segment (bloc mémoire) dont l'adresse **est le début**, ou `null`. */
    private MemoryBlock blockAt(Address address) {
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        if (block == null) return null;
        return block.getStart().equals(address) ? block : null;
    }

    /**
     * Un bloc non renommable : overlay (mémoire non mappée) ou externe (import
     * PLT) — `setName` y serait trompeur. Le service répond alors
     * `422 unsupported-target`.
     */
    private static String blockRefusal(MemoryBlock block) {
        if (block.isOverlay()) return "overlay block";
        if (block.isExternalBlock()) return "external block";
        return null;
    }

    /** Rename d'une globale (`/global/0x…`) : symbole primaire ou nouvelle étiquette. */
    private void renameGlobal(String target, String value, File outDir) throws Exception {
        Address address = addressOf(target);
        if (address == null) throw new Exception("cible illisible: " + target);
        Symbol symbol = symbolAt(address);
        String before = symbol == null ? "" : symbol.getName();
        if (symbol == null) {
            currentProgram.getSymbolTable().createLabel(address, value, SourceType.USER_DEFINED);
        } else {
            symbol.setName(value, SourceType.USER_DEFINED);
        }
        log("ApplyEdit: RENAME globale " + before + " -> " + value + " @ " + address);
        exportFunctionAt(address, outDir);
    }

    /** Retype d'une globale : la donnée est (re)créée au type demandé. */
    private void retypeGlobal(String target, String value, File outDir) throws Exception {
        Address address = addressOf(target);
        if (address == null) throw new Exception("cible illisible: " + target);
        DataType type = resolveType(value);
        ghidra.program.model.listing.Data existing = currentProgram.getListing().getDataAt(address);
        String before = existing == null ? "" : existing.getDataType().getName();
        // Refus explicite si la place est occupée par autre chose : on ne
        // tronque jamais une donnée voisine en silence.
        if (existing == null) {
            ghidra.program.model.listing.Instruction ins =
                currentProgram.getListing().getInstructionContaining(address);
            if (ins != null) throw new Exception("address is inside an instruction");
        }
        ghidra.program.model.listing.Data created =
            ghidra.program.model.data.DataUtilities.createData(currentProgram, address, type, -1, false,
                ghidra.program.model.data.DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        log("ApplyEdit: RETYPE globale " + before + " -> " + created.getDataType().getName()
            + " @ " + address);
        exportFunctionAt(address, outDir);
    }

    /** Rename d'un segment (`/segment/0x…`, adresse de début du bloc). */
    private void renameSegment(String target, String value, File outDir) throws Exception {
        Address address = addressOf(target);
        if (address == null) throw new Exception("cible illisible: " + target);
        MemoryBlock block = blockAt(address);
        if (block == null) throw new Exception("no memory block starts at " + address);
        String refusal = blockRefusal(block);
        if (refusal != null) throw new Exception("block not renameable: " + refusal);
        String before = block.getName();
        block.setName(value);
        log("ApplyEdit: RENAME segment " + before + " -> " + value + " @ " + address);
    }

    /**
     * Ré-exporte le C de la fonction **qui contient** l'adresse, s'il y en a
     * une : une globale touchée peut être référencée par plusieurs fonctions,
     * le service relance un export complet derrière (voir `#ghidraReexport`).
     */
    private void exportFunctionAt(Address address, File outDir) throws Exception {
        Function owner = currentProgram.getFunctionManager().getFunctionContaining(address);
        if (owner != null) exportC(owner, outDir);
    }

    /**
     * Rename d'un **membre** (paramètre, locale de pile, variable du
     * décompilateur). Une locale de pile existe dans la base de la fonction ; une
     * variable du décompilateur (registre, temporaire) n'y existe pas et se
     * committe avec `HighFunctionDBUtil.updateDBVariable`.
     */
    private void renameMember(String target, String value, File outDir) throws Exception {
        String functionPart = target.split("/param/|/local/")[0];
        Function function = functionOf(functionPart);
        if (function == null) throw new Exception("fonction introuvable: " + functionPart);
        int paramMarker = target.indexOf("/param/");
        if (paramMarker > 0) {
            int index = Integer.parseInt(target.substring(paramMarker + "/param/".length()).trim());
            Parameter[] parameters = function.getParameters();
            if (index < 0 || index >= parameters.length) {
                throw new Exception("paramètre " + index + " inexistant (" + parameters.length + ")");
            }
            Parameter parameter = parameters[index];
            if (parameter == null) throw new Exception("paramètre " + index + " sans storage");
            String before = parameter.getName();
            parameter.setName(value, SourceType.USER_DEFINED);
            log("ApplyEdit: RENAME paramètre " + index + " " + before + " -> " + parameter.getName());
            exportC(function, outDir);
            return;
        }
        String name = localNameOf(target);
        if (name == null) throw new Exception("cible rename sans /param/ ou /local/ : " + target);
        for (Variable variable : function.getLocalVariables()) {
            if (variable.getName().equals(name)) {
                variable.setName(value, SourceType.USER_DEFINED);
                log("ApplyEdit: RENAME locale " + name + " -> " + variable.getName());
                exportC(function, outDir);
                return;
            }
        }
        HighSymbol symbol = highSymbolOf(function, name);
        if (symbol == null) throw new Exception("variable introuvable: " + name);
        HighFunctionDBUtil.updateDBVariable(symbol, value, symbol.getDataType(), SourceType.USER_DEFINED);
        log("ApplyEdit: RENAME variable décompilateur " + name + " -> " + value);
        exportC(function, outDir);
    }

    /** Ré-export du C d'une fonction, pour la preuve immédiate. */
    /** Chaîne JSON échappée. */
    private static String esc(String text) {
        if (text == null) return "";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
            }
        }
        return out.toString();
    }

    /** Nom de variable utilisable dans une cible `/local/<nom>`. */
    private static String safeName(String name) {
        return name == null ? "" : name.replace("\\", "");
    }

    /** `,"stackOffset":N` pour une variable ou un paramètre à la pile (clé stable des opérandes asm). */
    private static String stackOffsetJson(Variable v) {
        try {
            if (v != null && v.isStackVariable()) return ",\"stackOffset\":" + v.getStackOffset();
        } catch (Exception ignored) {
            // storage illisible : pas d'offset
        }
        return "";
    }

    /**
     * Instantané de la fonction après édition : nom, paramètres, locales et
     * variables du décompilateur, avec le C. Le service en remplace les entrées
     * du modèle, ce qui garde noms et cibles alignés sur la base.
     */
    private static String snapshotJson(Function function, String code, DecompileResults results, File outDir) {
        StringBuilder b = new StringBuilder();
        b.append("{\"name\":\"").append(esc(function.getName())).append("\"");
        b.append(",\"params\":[");
        Parameter[] parameters = function.getParameters();
        boolean first = true;
        for (int i = 0; i < parameters.length; i++) {
            Parameter parameter = parameters[i];
            if (parameter == null) continue;
            if (!first) b.append(",");
            first = false;
            b.append("{\"name\":\"").append(esc(safeName(parameter.getName()))).append("\"");
            b.append(",\"type\":\"").append(esc(parameter.getDataType().getName())).append("\"");
            b.append(stackOffsetJson(parameter)).append("}");
        }
        b.append("],\"locals\":[");
        first = true;
        for (Variable variable : function.getLocalVariables()) {
            if (!first) b.append(",");
            first = false;
            b.append("{\"name\":\"").append(esc(safeName(variable.getName()))).append("\"");
            b.append(",\"type\":\"").append(esc(variable.getDataType().getName())).append("\"");
            b.append(",\"size\":").append(variable.getDataType().getLength());
            b.append(stackOffsetJson(variable)).append("}");
        }
        b.append("],\"highvars\":[");
        boolean firstHigh = true;
        HighFunction highFunction = results == null ? null : results.getHighFunction();
        if (highFunction != null) {
            java.util.Iterator<HighSymbol> it = highFunction.getLocalSymbolMap().getSymbols();
            while (it.hasNext()) {
                HighSymbol symbol = it.next();
                String name = symbol.getName();
                if (name == null || name.isEmpty()) continue;
                if (!firstHigh) b.append(",");
                firstHigh = false;
                b.append("{\"name\":\"").append(esc(name)).append("\"");
                b.append(",\"type\":\"").append(esc(symbol.getDataType().getDisplayName())).append("\"");
                b.append(",\"size\":").append(symbol.getSize());
                b.append(",\"param\":").append(symbol.isParameter()).append("}");
            }
        }
        // **Jetons du C** : même format et même producteur que `ExportModel`
        // (`collect` ci-dessous). Sans eux, la fonction ré-exportée perd toute sa
        // coloration et toutes ses cibles d'édition après la première édition.
        java.util.List<String> toks = new java.util.ArrayList<>();
        boolean[] sawAddress = { false };
        TOKEN_COLUMNS.set(new java.util.HashMap<Integer, Integer>());
        try {
            if (results != null) collect(results.getCCodeMarkup(), toks, sawAddress);
        } catch (Exception e) {
            // pas de markup : liste vide, la fonction reste éditable
        }
        b.append("],\"tokens\":[").append(String.join(",", toks)).append("]");
        b.append(",\"warnings\":[");
        java.util.List<String> warnings = warningsOf(code);
        for (int i = 0; i < warnings.size(); i++) {
            if (i > 0) b.append(",");
            b.append("\"").append(esc(warnings.get(i))).append("\"");
        }
        b.append("],\"signature\":\"").append(esc(canonicalSignature(function))).append("\"");
        // Type de retour (`/function/0x…/return`) et commentaire « plate »
        // (action `comment` sur la fonction) : le service en a besoin pour
        // connaître la valeur d'avant et celle réellement appliquée.
        b.append(",\"returnType\":\"").append(esc(function.getReturnType().getName())).append("\"");
        String flatComment = function.getComment();
        b.append(",\"comment\":\"").append(esc(flatComment == null ? "" : flatComment)).append("\"");
        b.append(",\"c\":\"").append(esc(code)).append("\"}");
        return b.toString();
    }

    /** Colonnes par ligne, comme dans `ExportModel` (le C diffère donc on recompte). */
    private static final ThreadLocal<java.util.Map<Integer, Integer>> TOKEN_COLUMNS =
        ThreadLocal.withInitial(java.util.HashMap::new);

    /**
     * Jetons du C, **copie fidèle** de `ExportModel.collect` : même format JSON,
     * même nature `syntax`, même règle (aucune adresse inventée). Les deux
     * scripts sont des `GhidraScript` séparés, sans classe partagée possible de
     * façon sûre ; toute évolution doit être reportée des deux côtés.
     */
    private static void collect(ClangNode node, java.util.List<String> out, boolean[] sawAddress) {
        collect(node, out, sawAddress, false);
    }

    /** @param returnType vrai pour les jetons du **type de retour** de la signature. */
    private static void collect(ClangNode node, java.util.List<String> out, boolean[] sawAddress, boolean returnType) {
        if (node == null) return;
        if (node instanceof ClangToken) {
            ClangToken token = (ClangToken) node;
            String text = token.getText();
            if (text == null || text.trim().isEmpty()) return;
            java.util.Map<Integer, Integer> lineCols = TOKEN_COLUMNS.get();
            StringBuilder b = new StringBuilder();
            b.append("{\"text\":\"").append(esc(text)).append("\"");
            int line = token.getLineParent() == null ? -1 : token.getLineParent().getLineNumber();
            b.append(",\"line\":").append(line);
            int prev = lineCols.merge(line, text.length() + 1, Integer::sum);
            b.append(",\"col\":").append(prev - text.length() - 1);
            b.append(",\"syntax\":\"").append(syntaxLabel(token)).append("\"");
            if (returnType) b.append(",\"returnType\":true");
            // Adresse de la **donnée** globale (pas celle du site d'utilisation :
            // `ClangToken.getMinAddress()` donne l'instruction, ce qui a produit
            // `/global/0x4048c8` sur `stdout` — mesuré).
            String globalAddress = globalRefAddress(token);
            if (globalAddress != null) {
                b.append(",\"global\":\"").append(globalAddress).append("\"");
            }
            Address min = token.getMinAddress();
            if (min != null) {
                b.append(",\"address\":\"").append(min).append("\"");
                sawAddress[0] = true;
            }
            b.append("}");
            out.add(b.toString());
            return;
        }
        boolean inReturnType = returnType || node instanceof ClangReturnType;
        for (int i = 0; i < node.numChildren(); i++) {
            collect(node.Child(i), out, sawAddress, inReturnType);
        }
    }

    /**
     * Donnée **sans symbole** que le décompilateur nomme d'après son adresse (`DAT_00128410`,
     * `PTR_FUN_00128f48`, `s_Usage_0011d536`) : ce n'est pas une `HighGlobal`, donc aucune adresse
     * n'accompagne le jeton. Le nom par défaut de Ghidra **se termine** par l'adresse ; on la relit
     * si elle tombe en mémoire, hors instruction (on ne retype jamais du code).
     */
    private static String defaultNamedDataAddress(ClangToken token) {
        java.util.regex.Matcher m = DEFAULT_DATA_NAME.matcher(token.getText());
        if (!m.matches()) return null;
        try {
            ghidra.app.decompiler.ClangFunction owner = token.getClangFunction();
            ghidra.program.model.pcode.HighFunction high = owner == null ? null : owner.getHighFunction();
            ghidra.program.model.listing.Program program =
                high == null || high.getFunction() == null ? null : high.getFunction().getProgram();
            if (program == null) return null;
            Address address = program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Long.parseUnsignedLong(m.group(1), 16));
            if (address == null || !program.getMemory().contains(address)) return null;
            if (program.getListing().getInstructionContaining(address) != null) return null;
            return address.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static final java.util.regex.Pattern DEFAULT_DATA_NAME =
        java.util.regex.Pattern.compile("^(?:[A-Za-z0-9]+_)+([0-9a-fA-F]{4,16})$");


    /** Vrai pour un jeton qui référence une **donnée globale** (`HighGlobal`). */
    private static String globalRefAddress(ClangToken token) {
        if (!(token instanceof ClangVariableToken)) return null;
        ghidra.program.model.pcode.HighVariable variable =
            ((ClangVariableToken) token).getHighVariable();
        if (!(variable instanceof ghidra.program.model.pcode.HighGlobal)) {
            // une locale ou un paramètre `local_1010` finit aussi par des chiffres hexadécimaux :
            // seule une variable **sans** stockage de pile ou de registre peut être une donnée
            ghidra.program.model.pcode.HighSymbol own = variable == null ? null : variable.getSymbol();
            if (own != null) {
                ghidra.program.model.listing.VariableStorage ownStorage = own.getStorage();
                if (own.isParameter() || (ownStorage != null && !ownStorage.isMemoryStorage())) return null;
            }
            return defaultNamedDataAddress(token);
        }
        ghidra.program.model.pcode.HighSymbol symbol =
            ((ghidra.program.model.pcode.HighGlobal) variable).getSymbol();
        if (symbol == null) return null;
        ghidra.program.model.listing.VariableStorage storage = symbol.getStorage();
        if (storage == null || !storage.isMemoryStorage()) return null;
        Address address = storage.getMinAddress();
        return address == null ? null : address.toString();
    }

    private static String syntaxLabel(ClangToken token) {
        switch (token.getSyntaxType()) {
            case ClangToken.KEYWORD_COLOR:   return "keyword";
            case ClangToken.TYPE_COLOR:      return "type";
            case ClangToken.FUNCTION_COLOR:  return "function";
            case ClangToken.CONST_COLOR:     return "constant";
            case ClangToken.PARAMETER_COLOR: return "parameter";
            case ClangToken.VARIABLE_COLOR:  return "variable";
            case ClangToken.GLOBAL_COLOR:    return "global";
            case ClangToken.COMMENT_COLOR:   return "comment";
            default: break;
        }
        if (token instanceof ClangCommentToken) return "comment";
        if (token instanceof ClangFieldToken) return "field";
        if (token instanceof ClangLabelToken) return "label";
        if (token instanceof ClangOpToken) return "operator";
        if (token instanceof ClangTypeToken) return "type";
        if (token instanceof ClangFuncNameToken) return "function";
        if (token instanceof ClangVariableToken) return "variable";
        if (token instanceof ClangSyntaxToken) return "punctuation";
        return "default";
    }

    /** Avertissements du décompilateur, extraits du C (copie de `ExportModel`). */
    private static java.util.List<String> warningsOf(String code) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (code == null) return out;
        for (String line : code.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("/* WARNING") || trimmed.startsWith("WARNING:")
                || trimmed.contains("WARNING: ")) {
                out.add(trimmed);
            }
        }
        return out;
    }


    /** Mots réservés du C : un nom de fonction ou de paramètre n'en est jamais un. */
    private static final java.util.Set<String> C_KEYWORDS = new java.util.HashSet<>(java.util.Arrays.asList(
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
        "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
        "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
        "union", "unsigned", "void", "volatile", "while", "_Bool", "_Complex", "_Imaginary"));

    /** Identifiant C : lettres, chiffres et `_`, jamais un chiffre en tête. */
    private static boolean isValidIdentifier(String name) {
        if (name == null || name.isEmpty()) return false;
        if (C_KEYWORDS.contains(name)) return false;
        if (!Character.isLetter(name.charAt(0)) && name.charAt(0) != '_') return false;
        for (int i = 1; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }

    /**
     * Édition de la **signature complète**, comme « Edit Function Signature ».
     * `FunctionSignatureParser` lit le prototype C (types résolus par le même
     * `DataTypeManager` que le programme), puis `Function.updateFunction` applique
     * retour, paramètres et varargs en une passe. Les erreurs portent leur code
     * de contrat (`invalid-signature`, `invalid-name`, `name-conflict`,
     * `edit-not-applied`) : le service en fait le HTTP correspondant.
     */
    private void applySignature(String target, String value, File outDir) throws Exception {
        Function function = functionOf(target);
        if (function == null) throw new Exception("invalid-signature: no function at " + target);
        // `before` = ce que l'utilisateur voit dans le C, sinon l'undo ne
        // rendrait pas le C d'origine (mesuré sur `0x407580`).
        String before = canonicalSignature(function);

        String text = value.trim();
        // Convention d'appel optionnelle en préfixe (le parseur ne la reconnaît
        // que dans le corps de la signature).
        String convention = null;
        java.util.regex.Matcher prefixed = java.util.regex.Pattern
            .compile("^(__[A-Za-z0-9_]+)\\s+(.+)$").matcher(text);
        if (prefixed.matches()) {
            String candidate = prefixed.group(1);
            boolean known = currentProgram.getCompilerSpec().getCallingConvention(candidate) != null;
            if (!known) throw new Exception("invalid-signature: unknown calling convention \"" + candidate + "\".");
            convention = candidate;
            text = prefixed.group(2).trim();
        }

        FunctionSignatureParser parser =
            new FunctionSignatureParser(currentProgram.getDataTypeManager(), null);
        FunctionDefinition parsed;
        try {
            parsed = parser.parse(function.getSignature(), text);
        } catch (Exception error) {
            throw new Exception("invalid-signature: " + shortMessage(error));
        }
        if (parsed == null) throw new Exception("invalid-signature: signature cannot be parsed");

        if (!isValidIdentifier(parsed.getName())) {
            throw new Exception("invalid-name: \"" + parsed.getName() + "\" is not a valid function name.");
        }
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (ParameterDefinition parameter : parsed.getArguments()) {
            String name = parameter.getName();
            if (!isValidIdentifier(name)) {
                throw new Exception("invalid-name: \"" + name + "\" is not a valid parameter name.");
            }
            if (!seen.add(name)) {
                throw new Exception("name-conflict: two parameters are named \"" + name + "\".");
            }
        }
        Function other = null;
        for (Function candidate : currentProgram.getFunctionManager().getFunctions(true)) {
            if (candidate.getName().equals(parsed.getName())) { other = candidate; break; }
        }
        if (other != null && !other.getEntryPoint().equals(function.getEntryPoint())) {
            throw new Exception("name-conflict: \"" + parsed.getName() + "\" is already used by "
                + canonicalSignature(other) + ".");
        }

        String appliedConvention = convention != null ? convention : parsed.getCallingConventionName();
        if (appliedConvention == null || appliedConvention.isEmpty()) {
            appliedConvention = function.getCallingConventionName();
        }
        int transaction = currentProgram.startTransaction("Edit signature");
        boolean done = false;
        try {
            Variable returnVariable = new ReturnParameterImpl(parsed.getReturnType(), currentProgram);
            java.util.List<Variable> parameters = new java.util.ArrayList<>();
            for (ParameterDefinition parameter : parsed.getArguments()) {
                parameters.add(new ParameterImpl(parameter.getName(), parameter.getDataType(), currentProgram));
            }
            function.updateFunction(appliedConvention, returnVariable, parameters,
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
            function.setVarArgs(parsed.hasVarArgs());
            if (!parsed.getName().equals(function.getName())) {
                function.setName(parsed.getName(), SourceType.USER_DEFINED);
            }
            done = true;
        } finally {
            currentProgram.endTransaction(transaction, done);
        }

        // `after` vient de la **base** (là où `updateFunction` a écrit), et le
        // C ré-exporté est celui que l'utilisateur verra : les deux sont
        // mesurés, aucun n'est déduit de la demande.
        String after = canonicalSignature(function);
        log("ApplyEdit: SIGNATURE " + before + " -> " + after);
        exportC(function, outDir);
        log("ApplyEdit: SIGNATURE OK " + after);
    }

    /** Message d'erreur d'un parseur : première ligne, sans le préfixe de classe. */
    private static String shortMessage(Throwable error) {
        String message = error.getMessage();
        if (message == null || message.trim().isEmpty()) return error.getClass().getSimpleName();
        String first = message.trim().split("\\r?\\n")[0].trim();
        return first.isEmpty() ? error.getClass().getSimpleName() : first;
    }


    /**
     * Signature **canonique**, construite sur la base du programme : type de
     * retour, nom, paramètres (nom + type) et varargs.
     *
     * Le prototype du décompilateur n'est **pas** utilisable ici : mesuré, juste
     * après `updateFunction` il rend `int foo(void)` alors que la base contient
     * bien `(char *a, int b)` — c'est la base qui fait foi, c'est elle que
     * l'utilisateur voit dans le C ré-exporté.
     */
    static String canonicalSignature(Function function) {
        StringBuilder b = new StringBuilder();
        b.append(returnText(function.getReturnType())).append(' ').append(function.getName()).append('(');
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
        // Même forme que le C : `char *arg`, pas `char * arg`.
        return b.toString().replace(" * ", " *");
    }

    /** Texte d'un paramètre ou d'un champ : `char *`, `size_t`, `undefined8`… */
    static String typeText(ghidra.program.model.data.DataType type) {
        if (type == null) return "undefined";
        String name = type.getDisplayName();
        return name == null || name.isEmpty() ? "undefined" : name;
    }

    /** Retour : le C affiche `void` là où la base dit `undefined`. */
    static String returnText(ghidra.program.model.data.DataType type) {
        String text = typeText(type);
        return "undefined".equals(text) || "undefined1".equals(text) ? "void" : text;
    }

    /**
     * État d'une unité à l'adresse : `undefined`, `code`, `data:<type>`,
     * `string` ou `function:<nom>`. C'est la valeur `before`/`after` du contrat
     * structurel, et ce que `restore` sait rétablir.
     */
    private String unitState(Address address) {
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        if (function != null) return "function:" + function.getName().replace(" (GhidraScript)", "");
        Data data = currentProgram.getListing().getDefinedDataAt(address);
        if (data != null) {
            if (data.hasStringValue()) return "string";
            return "data:" + data.getDataType().getDisplayName();
        }
        if (currentProgram.getListing().getInstructionAt(address) != null) return "code";
        return "undefined";
    }

    /** `STRUCTURE OK` : la seule ligne que le service lit comme succès. */
    private void reportStructure(String before, String after) {
        log("ApplyEdit: STRUCTURE OK before=" + before + " after=" + after);
    }

    private Address structureAddress(String target) throws Exception {
        Address address = addressOf(target);
        if (address == null) throw new Exception("invalid-address: no address in " + target);
        if (currentProgram.getMemory().getLoadedAndInitializedAddressSet().contains(address)) return address;
        throw new Exception("invalid-address: " + address + " is not in a loaded segment");
    }

    /**
     * Écrit des octets dans le programme (patch), puis redésassemble et recalcule
     * le corps de la fonction qui les contient.
     *
     * Ce n'est **pas** une entrée de l'historique d'analyse : le patch a son
     * propre historique (`patches.json`), et l'undo d'analyse ne doit pas
     * l'annuler (contrat).
     */
    private void patchBytes(String target, String value) throws Exception {
        if (value == null) throw new Exception("invalid-bytes: hex attendu");
        byte[] bytes = hexToBytes(value);
        if (bytes.length == 0) throw new Exception("invalid-bytes: hex vide");
        Address address = structureAddress(target);
        Address end = address.add(bytes.length - 1);
        int transaction = currentProgram.startTransaction("patch-bytes " + address);
        boolean committed = false;
        try {
            Function owner = currentProgram.getFunctionManager().getFunctionContaining(address);
            // 1) Le patch peut tomber **au milieu** d'une instruction (un immédiat,
            //    par exemple) : il faut alors effacer depuis le début de
            //    l'instruction contenante, sinon le listing garde l'ancien décodage
            //    et la décompilation ne voit pas le nouveau (mesuré en P2).
            Address from = address;
            Instruction first = currentProgram.getListing().getInstructionContaining(address);
            if (first != null) from = first.getAddress();
            Address to = end;
            Instruction last = currentProgram.getListing().getInstructionContaining(end);
            if (last != null) to = last.getAddress().add(last.getLength() - 1);
            currentProgram.getListing().clearCodeUnits(from, to, false);
            // 2) écriture mémoire : le binaire du projet n'est jamais modifié sur
            //    disque, seul le programme Ghidra change.
            currentProgram.getMemory().setBytes(address, bytes);
            // 3) redésassemblage.
            DisassembleCommand disassemble = new DisassembleCommand(from, null, true);
            disassemble.applyTo(currentProgram, monitor);
            // 4) le corps de la fonction est recalculé : `false` n'est pas un
            //    échec (mesuré en P0.3), la décompilation relit le listing.
            if (owner != null) {
                CreateFunctionCmd.fixupFunctionBody(currentProgram, owner, monitor);
            }
            committed = true;
            byte[] back = new byte[bytes.length];
            currentProgram.getMemory().getBytes(address, back);
            StringBuilder hex = new StringBuilder();
            for (byte b : back) hex.append(String.format("%02x", b));
            Instruction check = currentProgram.getListing().getInstructionContaining(address);
            log("ApplyEdit: UV-PATCH " + address + " " + bytes.length + " relu=" + hex
                + " instr=" + (check == null ? "aucune" : check.toString()));
        } finally {
            currentProgram.endTransaction(transaction, committed);
        }
    }

    /** Hex (espaces tolérés) → octets ; longueur impaire ou caractère invalide refusé. */
    static byte[] hexToBytes(String hex) {
        String compact = hex.replaceAll("\\s+", "");
        if (!compact.matches("[0-9a-fA-F]*")) throw new IllegalArgumentException("invalid-bytes: hex invalide");
        if (compact.length() % 2 != 0) throw new IllegalArgumentException("invalid-bytes: longueur impaire");
        byte[] out = new byte[compact.length() / 2];
        for (int index = 0; index < out.length; index++) {
            out[index] = (byte) Integer.parseInt(compact.substring(index * 2, index * 2 + 2), 16);
        }
        return out;
    }

    /** Une opération structurelle : `create-function`, `delete-function`, … */
    private void structureEdit(String action, String target, String value, File outDir) throws Exception {
        Address address = structureAddress(target);
        String before = unitState(address);
        int transaction = currentProgram.startTransaction("structure " + action);
        boolean done = false;
        try {
            switch (action) {
                case "create-function": {
                    if (currentProgram.getFunctionManager().getFunctionAt(address) != null) {
                        throw new Exception("already-function: " + before);
                    }
                    // R0.2 : l'adresse peut porter une **donnée** (référence DATA
                    // depuis `lea rdi,[main]`) ; `CreateFunctionCmd` refuse alors
                    // avec « may not be created on defined data ». Désassembler
                    // d'abord règle le cas et ne coûte rien si c'est déjà du code.
                    if (currentProgram.getListing().getInstructionAt(address) == null) {
                        DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
                        if (!disassemble.applyTo(currentProgram)) {
                            throw new Exception("edit-not-applied: cannot disassemble " + address
                                + " (" + disassemble.getStatusMsg() + ")");
                        }
                    }
                    CreateFunctionCmd create = new CreateFunctionCmd(address);
                    if (!create.applyTo(currentProgram)) {
                        throw new Exception("edit-not-applied: " + create.getStatusMsg());
                    }
                    Function created = currentProgram.getFunctionManager().getFunctionAt(address);
                    if (created == null) throw new Exception("edit-not-applied: no function after create");
                    if (value != null && !value.isEmpty()) {
                        created.setName(value, SourceType.USER_DEFINED);
                    }
                    break;
                }
                case "delete-function": {
                    if (currentProgram.getFunctionManager().getFunctionAt(address) == null) {
                        throw new Exception("not-a-function: " + address);
                    }
                    currentProgram.getFunctionManager().removeFunction(address);
                    break;
                }
                case "disassemble": {
                    DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
                    if (!disassemble.applyTo(currentProgram)) {
                        throw new Exception("edit-not-applied: " + disassemble.getStatusMsg());
                    }
                    break;
                }
                case "undefine": {
                    if (currentProgram.getFunctionManager().getFunctionAt(address) != null) {
                        currentProgram.getFunctionManager().removeFunction(address);
                    }
                    currentProgram.getListing().clearCodeUnits(address, address, false);
                    break;
                }
                case "define-data": {
                    DataType type;
                    try {
                        type = resolveType(value);
                    } catch (Exception error) {
                        throw new Exception("invalid-type: " + error.getMessage());
                    }
                    try {
                        DataUtilities.createData(currentProgram, address, type, -1, false,
                            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                    } catch (Exception error) {
                        throw new Exception("edit-not-applied: " + error.getMessage());
                    }
                    break;
                }
                case "define-string": {
                    try {
                        DataUtilities.createData(currentProgram, address, TerminatedStringDataType.dataType,
                            -1, false, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                    } catch (Exception error) {
                        throw new Exception("edit-not-applied: " + error.getMessage());
                    }
                    break;
                }
                case "restore": {
                    restoreState(address, value);
                    break;
                }
                default:
                    throw new Exception("invalid-action: " + action);
            }
            done = true;
        } finally {
            currentProgram.endTransaction(transaction, done);
        }
        String after = unitState(address);
        log("ApplyEdit: STRUCTURE " + before + " -> " + after + " @" + address);
        reportStructure(before, after);
    }

    /** Rétablit un état `before`/`after` (undo/redo). Toujours dans une transaction. */
    private void restoreState(Address address, String state) throws Exception {
        if (state == null || state.isEmpty()) throw new Exception("invalid-state: empty");
        if ("undefined".equals(state)) {
            if (currentProgram.getFunctionManager().getFunctionAt(address) != null) {
                currentProgram.getFunctionManager().removeFunction(address);
            }
            currentProgram.getListing().clearCodeUnits(address, address, false);
            return;
        }
        if ("code".equals(state)) {
            if (currentProgram.getFunctionManager().getFunctionAt(address) != null) {
                currentProgram.getFunctionManager().removeFunction(address);
            }
            currentProgram.getListing().clearCodeUnits(address, address, false);
            DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
            if (!disassemble.applyTo(currentProgram)) {
                throw new Exception("edit-not-applied: cannot restore code at " + address);
            }
            return;
        }
        if (state.startsWith("function:")) {
            if (currentProgram.getListing().getInstructionAt(address) == null) {
                new DisassembleCommand(address, null, true).applyTo(currentProgram);
            }
            CreateFunctionCmd create = new CreateFunctionCmd(address);
            if (!create.applyTo(currentProgram)) {
                throw new Exception("edit-not-applied: " + create.getStatusMsg());
            }
            Function restored = currentProgram.getFunctionManager().getFunctionAt(address);
            String name = state.substring("function:".length());
            if (restored != null && !name.isEmpty() && !name.equals(restored.getName())) {
                restored.setName(name, SourceType.USER_DEFINED);
            }
            return;
        }
        if (state.startsWith("data:")) {
            String type = state.substring("data:".length());
            DataUtilities.createData(currentProgram, address, resolveType(type), -1, false,
                DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
            return;
        }
        if ("string".equals(state)) {
            DataUtilities.createData(currentProgram, address, TerminatedStringDataType.dataType, -1, false,
                DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
            return;
        }
        throw new Exception("invalid-state: " + state);
    }

    private String exportC(Function function, File outDir) throws Exception {
        // Configuration du décompilateur **identique à la GUI** : sans
        // `grabFromProgram`, Ghidra applique ses valeurs par défaut et rend un C
        // différent de l'interface (mesuré : 14 fonctions sur 173, ex. `_DT_INIT`
        // sortait `(*(code *)PTR___gmon_start__…)()` au lieu de
        // `__gmon_start__()`). Les trois bascules sont celles de la GUI.
        DecompInterface dec = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        dec.setOptions(options);
        dec.toggleCCode(true);
        dec.toggleSyntaxTree(true);
        dec.setSimplificationStyle("decompile");
        dec.openProgram(currentProgram);
        try {
            DecompileResults results = dec.decompileFunction(function, 60, monitor);
            String code = (results != null && results.decompileCompleted())
                ? results.getDecompiledFunction().getC()
                : "/* decompilation failed */";
            File out = new File(outDir, function.getEntryPoint() + ".c");
            try (Writer writer = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
                writer.write(code);
            }
            log("ApplyEdit: C exporté -> " + out.getPath());
            // **Instantané** de la fonction juste après l'édition : les noms
            // auto-générés par Ghidra (`cVar1`, `pcVar6`…) sont renumérotés dès
            // qu'un nom utilisateur est committé. Sans cet instantané, le modèle
            // garde des noms périmés et l'édition suivante vise une variable
            // inexistante. Même décompilation, donc aucun coût supplémentaire.
            File snapshot = new File(outDir, function.getEntryPoint() + ".json");
            try (Writer writer = new OutputStreamWriter(new FileOutputStream(snapshot), StandardCharsets.UTF_8)) {
                writer.write(snapshotJson(function, code, results, outDir));
            }
            return canonicalSignature(function);
        } finally {
            dec.dispose();
        }
    }

    /**
     * Décompilateur configuré **comme la GUI et comme `ExportModel`** : sans `grabFromProgram`
     * Ghidra rend un C différent (voir `exportC`). L'appelant le `dispose()`.
     */
    public DecompInterface openDecompiler() {
        DecompInterface dec = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        String simplification = UvDecompiler.configure(options); // options du décompilateur avancé (G8), en mémoire
        dec.setOptions(options);
        dec.toggleCCode(true);
        dec.toggleSyntaxTree(true);
        dec.setSimplificationStyle(simplification);
        dec.openProgram(currentProgram);
        return dec;
    }

    /**
     * Décompile une fonction à la demande (opération `decompile` de la session,
     * docs/CONTRACT-decompile.md) : même JSON que l'instantané d'une édition
     * (`name`, `params`, `locals`, `highvars`, `tokens`, `warnings`, `signature`,
     * `returnType`, `comment`, `c`) plus `decompiled` (false si le décompilateur a échoué,
     * comme dans l'export complet : `c` vide).
     */
    public String decompileSnapshot(Function function, DecompInterface dec) {
        DecompileResults results = dec.decompileFunction(function, 60, monitor);
        // Les styles de simplification autres que `decompile` (G8) n'impriment pas de C : getDecompiledFunction() est null.
        boolean completed = results != null && results.decompileCompleted() && results.getDecompiledFunction() != null;
        String code = completed ? results.getDecompiledFunction().getC() : "";
        String json = snapshotJson(function, code, completed ? results : null, null);
        return json.substring(0, json.length() - 1) + ",\"decompiled\":" + completed + "}";
    }

    /** Journal de l'édition en cours : ce que `applyIntent` rend à l'appelant (session `UvServer`). */
    private final StringBuilder trace = new StringBuilder();

    /** `println` de Ghidra **et** copie dans le journal rendu par `applyIntent`. */
    private void log(String message) {
        println(message);
        trace.append(message).append('\n');
    }

    /** Mode CLI (`-postScript ApplyEdit.java <intent.json> <outDir>`) : comportement inchangé. */
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            log("ApplyEdit: ERROR arguments attendus <intent.json> <outDir>");
            return;
        }
        String json = new String(java.nio.file.Files.readAllBytes(new File(args[0]).toPath()), StandardCharsets.UTF_8);
        applyIntent(json, new File(args[1]));
    }

    /**
     * Applique une intention (JSON plat) et rend le journal `ApplyEdit: …`, au même
     * format que le log du mode CLI. Appelable depuis une session persistante
     * (`UvServer`) : la transaction et la sauvegarde sont à la charge de l'appelant.
     */
    public String applyIntent(String json, File outDir) throws Exception {
        trace.setLength(0);
        applyIntentBody(json, outDir);
        return trace.toString();
    }

    private void applyIntentBody(String json, File outDir) throws Exception {
        outDir.mkdirs();

        String action = field(json, "action");
        String target = field(json, "target");
        String value = field(json, "value");
        log("ApplyEdit: action=" + action + " target=" + target);

        if (action == null || target == null) {
            log("ApplyEdit: ERROR intention incomplète (action/target)");
            return;
        }

        if ("decompile".equals(action)) {
            // Repli sans session : un processus par fonction. Écrit `<entrée>.json` dans outDir.
            Function toDecompile = functionOf(target);
            if (toDecompile == null) {
                log("ApplyEdit: ERROR unknown-function: " + target);
                return;
            }
            DecompInterface dec = openDecompiler();
            try {
                File snapshotFile = new File(outDir, toDecompile.getEntryPoint() + ".json");
                try (Writer writer = new OutputStreamWriter(new FileOutputStream(snapshotFile), StandardCharsets.UTF_8)) {
                    writer.write(decompileSnapshot(toDecompile, dec));
                }
                log("ApplyEdit: DECOMPILE " + toDecompile.getEntryPoint());
            } finally {
                dec.dispose();
            }
            return;
        }

        if ("rename".equals(action)) {
            if (value == null || value.isEmpty()) {
                log("ApplyEdit: ERROR rename sans value");
                return;
            }
            if (target.contains("/global/")) {
                try {
                    renameGlobal(target, value, outDir);
                } catch (Exception error) {
                    log("ApplyEdit: ERROR rename refuse: " + error.getMessage());
                }
                return;
            }
            if (target.contains("/segment/")) {
                try {
                    renameSegment(target, value, outDir);
                } catch (Exception error) {
                    log("ApplyEdit: ERROR segment refuse: " + error.getMessage());
                }
                return;
            }
            if (target.contains("/param/") || target.contains("/local/")) {
                try {
                    renameMember(target, value, outDir);
                } catch (Exception error) {
                    log("ApplyEdit: ERROR rename refuse: " + error.getMessage());
                }
                return;
            }
            Function function = functionOf(target);
            if (function != null) {
                String before = function.getName();
                function.setName(value, SourceType.USER_DEFINED);
                log("ApplyEdit: RENAME fonction " + before + " -> " + function.getName()
                    + " @ " + function.getEntryPoint());
                exportC(function, outDir);
                return;
            }
            Address address = addressOf(target);
            if (address == null) {
                log("ApplyEdit: ERROR cible illisible " + target);
                return;
            }
            currentProgram.getSymbolTable().createLabel(address, value, SourceType.USER_DEFINED);
            log("ApplyEdit: RENAME étiquette @ " + address + " -> " + value);
            return;
        }

        if ("comment".equals(action)) {
            if (value == null) {
                log("ApplyEdit: ERROR comment sans value");
                return;
            }
            Function function = functionOf(target);
            if (function != null) {
                // **`null` et non `""`** : une chaîne vide laisse un bloc
                // `/*  */` dans le C ré-exporté (mesuré), alors que `null`
                // supprime réellement le commentaire — c'est aussi ce qui
                // répare un projet déjà pollué par l'ancien comportement.
                function.setComment(value.isEmpty() ? null : value);
                log("ApplyEdit: COMMENT fonction @ " + function.getEntryPoint() + " = " + value);
                exportC(function, outDir);
                return;
            }
            Address address = addressOf(target);
            CodeUnit unit = address == null ? null : currentProgram.getListing().getCodeUnitContaining(address);
            if (unit == null) {
                log("ApplyEdit: ERROR cible introuvable " + target);
                return;
            }
            unit.setComment(CommentType.EOL, value.isEmpty() ? null : value);
            log("ApplyEdit: COMMENT instruction @ " + unit.getAddress() + " = " + value);
            return;
        }

        if ("retype".equals(action)) {
            if (value == null || value.isEmpty()) {
                log("ApplyEdit: ERROR retype sans value");
                return;
            }
            if (target.contains("/global/")) {
                try {
                    retypeGlobal(target, value, outDir);
                    log("ApplyEdit: RETYPE OK retour global sur " + target);
                } catch (Exception error) {
                    log("ApplyEdit: ERROR retype refuse: " + error.getMessage());
                }
                return;
            }
            if (target.contains("/return")) {
                // Type de **retour** : `Function.setReturnType`, même résolveur
                // de types libres que les paramètres et les locales.
                try {
                    Function owner = functionOf(target.substring(0, target.indexOf("/return")));
                    if (owner == null) throw new Exception("fonction introuvable: " + target);
                    String before = owner.getReturnType().getName();
                    DataType type = resolveType(value);
                    owner.setReturnType(type, SourceType.USER_DEFINED);
                    log("ApplyEdit: RETYPE retour " + before + " -> "
                        + owner.getReturnType().getName() + " sur " + owner.getEntryPoint());
                    exportC(owner, outDir);
                    log("ApplyEdit: RETYPE OK " + owner.getReturnType().getName()
                        + " sur " + owner.getEntryPoint());
                } catch (Exception error) {
                    log("ApplyEdit: ERROR retype refuse: " + error.getMessage());
                }
                return;
            }
            try {
                // La fonction propriétaire vient de la **même** cible : pas de
                // recherche heuristique après coup.
                String functionPart = target.split("/param/|/local/")[0];
                Function owner = functionOf(functionPart);
                if (owner == null) throw new Exception("fonction introuvable: " + functionPart);
                Variable variable = null;
                try {
                    variable = variableOf(target);
                } catch (Exception notInDatabase) {
                    // Pas une variable de la base : peut-être une variable du
                    // décompilateur (`cVar1`, `pcVar6`…).
                    String name = localNameOf(target);
                    HighSymbol symbol = name == null ? null : highSymbolOf(owner, name);
                    if (symbol == null) throw notInDatabase;
                    DataType decompilerType = resolveType(value);
                    String previous = symbol.getDataType().getName();
                    HighFunctionDBUtil.updateDBVariable(
                        symbol, symbol.getName(), decompilerType, SourceType.USER_DEFINED);
                    log("ApplyEdit: RETYPE variable décompilateur " + name + " : "
                        + previous + " -> " + decompilerType.getName());
                    exportC(owner, outDir);
                    log("ApplyEdit: RETYPE OK " + decompilerType.getName()
                        + " sur " + owner.getEntryPoint());
                    return;
                }
                String before = variable.getDataType().getName();
                DataType type = resolveType(value);
                variable.setDataType(type, SourceType.USER_DEFINED);
                String after = variable.getDataType().getName();
                log("ApplyEdit: RETYPE " + variable.getName() + " : " + before + " -> " + after);
                exportC(owner, outDir);
                log("ApplyEdit: RETYPE OK " + after + " sur " + owner.getEntryPoint());
            } catch (Exception error) {
                log("ApplyEdit: ERROR retype refuse: " + error.getMessage());
            }
            return;
        }

        if ("signature".equals(action)) {
            if (value == null || value.trim().isEmpty()) {
                log("ApplyEdit: ERROR signature refuse: invalid-signature: empty signature");
                return;
            }
            try {
                applySignature(target, value, outDir);
            } catch (Exception error) {
                log("ApplyEdit: ERROR signature refuse: " + error.getMessage());
            }
            return;
        }

        if ("patch-bytes".equals(action)) {
            try {
                patchBytes(target, value);
            } catch (Exception error) {
                log("ApplyEdit: ERROR " + error.getMessage());
            }
            return;
        }

        if ("create-function".equals(action) || "delete-function".equals(action)
            || "disassemble".equals(action) || "undefine".equals(action)
            || "define-data".equals(action) || "define-string".equals(action)
            || "restore".equals(action)) {
            try {
                structureEdit(action, target, value, outDir);
            } catch (Exception error) {
                log("ApplyEdit: ERROR " + error.getMessage());
            }
            return;
        }

        log("ApplyEdit: ERROR action inconnue " + action);
    }
}
