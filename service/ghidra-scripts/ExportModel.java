// ExportModel — script Ghidra (analyzeHeadless) du moteur `ghidra` d'Ultraviolet.
//
// Usage : analyzeHeadless <projet> uv -import <binaire> \
//           -scriptPath /app/ghidra-scripts \
//           -postScript ExportModel.java /data/projects/<id>/ghidra/model.json \
//           -deleteProject
//
// Le JSON produit couvre **toute** la lecture : fonctions (C décompilé et
// adresses par token), paramètres et variables locales, imports, exports,
// noms, segments (permissions réelles), chaînes typées, littéraux numériques,
// xrefs, appels (callees et sites), désassemblage (mnémonique, opérandes,
// octets), avertissements du décompilateur.
//
// API vérifiée sur blacktop/ghidra 12.2.0 (`javap`) :
// - `DataIterator`/`Data` vivent dans `ghidra.program.model.listing` ;
// - `ClangNode` expose `Parent()`, `numChildren()`, `Child(int)`, `flatten`,
//   `getMinAddress()` ; il n'y a **pas** de `ChildAt(int)` ;
// - `ClangToken` n'a **pas** de `getColumn()` : la colonne est recalculée token
//   par token, la ligne venant de `getLineParent().getLineNumber()`.
// Sérialisation JSON **manuelle** : Gson n'est pas garanti dans le classpath
// des scripts, et le script ne doit dépendre que de l'API Ghidra.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.address.*;
import java.io.*;
import java.util.*;

public class ExportModel extends GhidraScript {

    /** Version du format de `model.json` (voir le service : `MODEL_FORMAT_VERSION`). */
    static final int MODEL_VERSION = 13;

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }

    /**
     * Nature du flot d'une instruction (contrat G5) : call | jump | cjump | ret | other.
     * `isCall` d'abord (un appel n'est ni jump ni ret), puis les sauts, puis le terminal.
     */
    private static String flowLabel(FlowType flow) {
        if (flow == null) return "other";
        if (flow.isCall()) return "call";
        if (flow.isJump()) return flow.isConditional() ? "cjump" : "jump";
        if (flow.isTerminal()) return "ret";
        return "other";
    }

    /** Bloc exporté comme segment : ni overlay ni bloc EXTERNAL (pas de mémoire du binaire). */
    private static boolean isExportedBlock(MemoryBlock b) {
        return !b.isOverlay() && !b.isExternalBlock();
    }

    /**
     * Base d'image exportée. Un binaire brut (`Raw Binary`) n'a pas d'image base
     * fiable (`Program.getImageBase()` rend 0 même avec `-loader-baseAddr`) : on
     * prend le début du premier bloc initialisé.
     */
    private String exportedImageBase() {
        if ("Raw Binary".equals(currentProgram.getExecutableFormat())) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (isExportedBlock(b) && b.isInitialized()) return b.getStart().toString();
            }
        }
        return currentProgram.getImageBase().toString();
    }

    /** Types scalaires dont la valeur est un littéral numérique exploitable. */
    private static boolean isNumericType(String name) {
        String n = name.toLowerCase();
        if (n.contains("string") || n.contains("pointer") || n.contains("struct")
            || n.contains("union") || n.contains("array") || n.contains("undefined")
            || n.contains("code") || n.contains("bool")) return false;
        return n.contains("int") || n.contains("long") || n.contains("short")
            || n.contains("byte") || n.contains("word") || n.contains("dword")
            || n.contains("qword") || n.contains("float") || n.contains("double")
            || n.contains("char");
    }

    /** Avertissements du décompilateur, lus dans le C (`WARNING:`). */
    private static List<String> warningsOf(String c) {
        List<String> out = new ArrayList<>();
        if (c == null) return out;
        for (String line : c.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("/* WARNING") || trimmed.startsWith("WARNING:")
                || trimmed.contains("WARNING: ")) {
                out.add(trimmed);
            }
        }
        return out;
    }

    @Override
    public void run() throws Exception {
        long startedAt = System.currentTimeMillis();
        String[] scriptArgs = getScriptArgs();
        String out = scriptArgs[0];
        // `skipDecompile` (2e argument) : export **allégé**, sans décompiler. `c`, `tokens`,
        // `highvars` et `warnings` sont vides et `decompiled` vaut false ; le service demande
        // le C fonction par fonction à la session (opération `decompile`, docs/CONTRACT-decompile.md).
        boolean skipDecompile = scriptArgs.length > 1 && "skipDecompile".equals(scriptArgs[1]);
        // Le dossier de sortie doit exister : le service le crée, un lancement
        // manuel non.
        File parent = new File(out).getParentFile();
        if (parent != null) parent.mkdirs();

        StringBuilder json = new StringBuilder();
        // Version de format : le service refuse un `model.json` d'une autre
        // version et déclenche une ré-export par réouverture (jamais une
        // ré-analyse). À incrémenter quand la **sortie** change de forme ou de
        // contenu (ce bloc : options du décompilateur).
        json.append("{\"modelVersion\":").append(MODEL_VERSION).append(",");
        json.append("\"program\":\"").append(esc(currentProgram.getName())).append("\",");
        json.append("\"imageBase\":\"").append(exportedImageBase()).append("\",");
        json.append("\"format\":\"").append(esc(currentProgram.getExecutableFormat())).append("\",");
        json.append("\"language\":\"").append(esc(currentProgram.getLanguageID().toString())).append("\",");
        json.append("\"compiler\":\"").append(esc(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString())).append("\",");
        json.append("\"addressSpace\":\"").append(esc(currentProgram.getLanguage().getDefaultSpace().getName())).append("\",");
        // --- registres du langage : sans contexte (`isProcessorContext`) ni cachés (`isHidden`),
        // noms tels que Ghidra les imprime, tri stable par nom.
        List<ghidra.program.model.lang.Register> regs = new ArrayList<>();
        for (ghidra.program.model.lang.Register reg : currentProgram.getLanguage().getRegisters()) {
            if (reg.isProcessorContext() || reg.isHidden()) continue;
            regs.add(reg);
        }
        regs.sort(Comparator.comparing(ghidra.program.model.lang.Register::getName));
        json.append("\"registers\":[");
        for (int ri = 0; ri < regs.size(); ri++) {
            if (ri > 0) json.append(",");
            json.append("{\"name\":\"").append(esc(regs.get(ri).getName())).append("\",\"bits\":")
                .append(regs.get(ri).getBitLength()).append("}");
        }
        json.append("],");
        // Modèle allégé : le C est à la demande (`decompiled:false` ne veut pas dire « échec »).
        if (skipDecompile) json.append("\"decompileOnDemand\":true,");

        // --- segments (MemoryMap) : permissions réelles, en premier
        json.append("\"segments\":[");
        boolean first = true;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            // Blocs non initialisés (.bss) conservés ; overlays et EXTERNAL exclus.
            if (!isExportedBlock(b)) continue;
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(b.getName())).append("\",\"start\":\"")
                .append(b.getStart()).append("\",\"end\":\"").append(b.getEnd())
                .append("\",\"size\":").append(b.getSize())
                .append(",\"r\":").append(b.isRead()).append(",\"w\":").append(b.isWrite())
                .append(",\"x\":").append(b.isExecute())
                .append(",\"initialized\":").append(b.isInitialized())
                .append(",\"perms\":\"").append(b.isRead() ? "r" : "-").append(b.isWrite() ? "w" : "-")
                .append(b.isExecute() ? "x" : "-").append("\"}");
        }
        json.append("],");

        // --- fonctions : C, tokens adressés, params, locals, avertissements
        json.append("\"functions\":[");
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
        if (!skipDecompile) dec.openProgram(currentProgram);
        boolean firstFn = true;
        int withAddresses = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults r = skipDecompile ? null : dec.decompileFunction(f, 60, monitor);
            boolean completed = r != null && r.decompileCompleted();
            String c = completed ? r.getDecompiledFunction().getC() : "";
            if (!firstFn) json.append(",");
            firstFn = false;
            json.append("{\"entry\":\"").append(f.getEntryPoint()).append("\",");
            json.append("\"name\":\"").append(esc(f.getName())).append("\",");
            json.append("\"size\":").append(f.getBody().getNumAddresses()).append(",");
            json.append("\"signature\":\"").append(esc(canonicalSignature(f))).append("\",");
            // Commentaire « plate » de la fonction (`Function.getComment`).
            String flatComment = f.getComment();
            json.append("\"comment\":\"").append(esc(flatComment == null ? "" : flatComment)).append("\",");
            // Type de retour : cible d'édition `/function/0x…/return`.
            json.append("\"returnType\":\"").append(esc(f.getReturnType().getName())).append("\",");
            json.append("\"c\":\"").append(esc(c)).append("\",");
            json.append("\"decompiled\":").append(completed).append(",");

            json.append("\"tokens\":[");
            List<String> toks = new ArrayList<>();
            boolean[] sawAddress = { false };
            COLSTATE.set(new java.util.HashMap<Integer, Integer>());
            try {
                if (completed) collect(r.getCCodeMarkup(), toks, sawAddress);
            } catch (Exception e) {
                // pas de markup : tokens vides, la fonction reste exportée
            }
            if (sawAddress[0]) withAddresses++;
            json.append(String.join(",", toks));
            json.append("],");

            List<String> warnings = warningsOf(c);
            json.append("\"warnings\":[");
            for (int i = 0; i < warnings.size(); i++) {
                if (i > 0) json.append(",");
                json.append("\"").append(esc(warnings.get(i))).append("\"");
            }
            json.append("],");

            // Variables du **décompilateur** (registres, temporaires) : elles
            // n'existent pas dans la base de la fonction, donc sans cela elles
            // n'ont aucune cible d'édition dans l'interface.
            json.append("\"highvars\":[");
            if (completed) {
                try {
                    writeHighVars(r.getHighFunction(), json);
                } catch (Exception e) {
                    // pas de symboles : liste vide, la fonction reste exportée
                }
            }
            json.append("],");

            json.append("\"params\":[");
            Parameter[] params = f.getParameters();
            for (int i = 0; i < params.length; i++) {
                if (i > 0) json.append(",");
                json.append("{\"name\":\"").append(esc(params[i].getName())).append("\",\"type\":\"")
                    .append(esc(params[i].getDataType().getName())).append("\",\"size\":")
                    .append(params[i].getDataType().getLength()).append(stackOffsetJson(params[i])).append("}");
            }
            json.append("],\"locals\":[");
            boolean firstLocal = true;
            for (Variable v : f.getLocalVariables()) {
                if (!firstLocal) json.append(",");
                firstLocal = false;
                json.append("{\"name\":\"").append(esc(v.getName())).append("\",\"type\":\"")
                    .append(esc(v.getDataType().getName())).append("\",\"size\":")
                    .append(v.getDataType().getLength()).append(stackOffsetJson(v)).append("}");
            }
            json.append("]}");
        }
        dec.dispose();
        json.append("],");

        // --- désassemblage : mnémonique, opérandes, octets, longueur, appel
        json.append("\"disasm\":[");
        first = true;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!first) json.append(",");
            first = false;
            json.append("{\"entry\":\"").append(f.getEntryPoint()).append("\",\"lines\":[");
            boolean firstLine = true;
            InstructionIterator ins = currentProgram.getListing().getInstructions(f.getBody(), true);
            ghidra.app.cmd.function.CallDepthChangeInfo[] depthHolder = new ghidra.app.cmd.function.CallDepthChangeInfo[1];
            int n = 0;
            while (ins.hasNext() && n < 4000) {
                Instruction i = ins.next();
                if (!firstLine) json.append(",");
                firstLine = false;
                n++;
                String text = UvDecompiler.instructionText(i);
                String mnemonic = i.getMnemonicString();
                String operands = text.startsWith(mnemonic) ? text.substring(mnemonic.length()).trim() : text;
                byte[] raw = i.getBytes();
                StringBuilder hex = new StringBuilder();
                for (byte by : raw) hex.append(String.format("%02x", by & 0xff));
                json.append("{\"address\":\"").append(i.getAddress()).append("\",\"text\":\"")
                    .append(esc(text)).append("\",\"mnemonic\":\"").append(esc(mnemonic))
                    .append("\",\"operands\":\"").append(esc(operands)).append("\",\"bytes\":\"")
                    .append(hex.toString()).append("\",\"length\":").append(raw.length)
                    .append(",\"isCall\":").append(i.getFlowType().isCall())
                    .append(",\"flow\":\"").append(flowLabel(i.getFlowType())).append("\"")
                    .append(operandRefsJson(i, currentProgram, f, depthHolder)).append("}");
            }
            json.append("]}");
        }
        json.append("],");

        // --- xrefs (ReferenceManager) : toutes les références sortantes
        json.append("\"xrefs\":[");
        first = true;
        Set<String> seen = new HashSet<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            for (Address a : f.getBody().getAddresses(true)) {
                // références manuelles d'abord : à (from,to) égaux, la déduplication garde la manuelle (G9)
                Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(a);
                java.util.Arrays.sort(refs, java.util.Comparator.comparingInt(r -> r.getSource() == SourceType.USER_DEFINED ? 0 : 1));
                for (Reference ref : refs) {
                    Address to = ref.getToAddress();
                    if (!seen.add(a + "->" + to)) continue;
                    if (!first) json.append(",");
                    first = false;
                    Function target = currentProgram.getFunctionManager().getFunctionAt(to);
                    json.append("{\"from\":\"").append(a).append("\",\"to\":\"").append(to)
                        .append("\",\"type\":\"").append(esc(ref.getReferenceType().toString()))
                        .append("\",\"isCall\":").append(ref.getReferenceType().isCall())
                        .append(",\"source\":\"").append(ref.getSource() == SourceType.USER_DEFINED ? "manual" : "auto")
                        .append("\",\"operandIndex\":").append(ref.getOperandIndex())
                        .append(",\"targetFunction\":")
                        .append(target == null ? "null" : "\"" + target.getEntryPoint() + "\"").append("}");
                }
            }
        }
        json.append("],");

        // --- appels : callees et sites d'appel, par fonction appelante
        json.append("\"calls\":[");
        first = true;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            List<String> sites = new ArrayList<>();
            for (Address a : f.getBody().getAddresses(true)) {
                Instruction ins = currentProgram.getListing().getInstructionAt(a);
                if (ins == null || !ins.getFlowType().isCall()) continue;
                for (Address target : ins.getFlows()) {
                    Function callee = currentProgram.getFunctionManager().getFunctionAt(target);
                    if (callee == null) continue;
                    sites.add("{\"site\":\"" + a + "\",\"to\":\"" + callee.getEntryPoint()
                        + "\",\"name\":\"" + esc(callee.getName()) + "\"}");
                }
            }
            if (!first) json.append(",");
            first = false;
            json.append("{\"entry\":\"").append(f.getEntryPoint()).append("\",\"callees\":[")
                .append(String.join(",", sites)).append("]}");
        }
        json.append("],");

        // --- imports (symboles externes et bibliothèque d'origine)
        json.append("\"imports\":[");
        first = true;
        for (Symbol s : currentProgram.getSymbolTable().getExternalSymbols()) {
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(s.getName())).append("\",\"library\":\"")
                .append(esc(s.getParentNamespace() == null ? "" : s.getParentNamespace().getName()))
                .append("\"").append(importLinksJson(s)).append("}");
        }
        json.append("],");

        // --- exports (points d'entrée externes) et noms non externes
        json.append("\"exports\":[");
        first = true;
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
            if (!s.isExternalEntryPoint()) continue;
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(s.getName())).append("\",\"address\":\"")
                .append(s.getAddress()).append("\"}");
        }
        json.append("],\"names\":[");
        first = true;
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
            if (s.isExternal()) continue;
            if (!first) json.append(",");
            first = false;
            json.append("{\"address\":\"").append(s.getAddress()).append("\",\"name\":\"")
                .append(esc(s.getName())).append("\",\"type\":\"")
                .append(esc(s.getSymbolType().toString())).append("\"}");
        }
        json.append("],");

        // --- globales typées : données définies portant un symbole primaire
        // (cible `/global/0x…` : rename + retype)
        json.append("\"globals\":[");
        boolean firstGlobal = true;
        ghidra.program.model.listing.DataIterator git = currentProgram.getListing().getDefinedData(true);
        while (git.hasNext()) {
            ghidra.program.model.listing.Data d = git.next();
            if (d == null) continue;
            Symbol primary = currentProgram.getSymbolTable().getPrimarySymbol(d.getAddress());
            if (primary == null) continue;
            if (primary.getSymbolType() == SymbolType.FUNCTION) continue;
            if (!firstGlobal) json.append(",");
            firstGlobal = false;
            json.append("{\"address\":\"").append(d.getAddress()).append("\",\"name\":\"")
                .append(esc(primary.getName())).append("\",\"type\":\"")
                .append(esc(d.getDataType().getName())).append("\",\"size\":")
                .append(d.getLength()).append("}");
        }
        json.append("],");

        // --- chaînes typées (>= 4 caractères) et littéraux numériques typés
        StringBuilder strings = new StringBuilder();
        StringBuilder literals = new StringBuilder();
        boolean firstString = true;
        boolean firstLiteral = true;
        ghidra.program.model.listing.DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            ghidra.program.model.listing.Data d = di.next();
            if (d == null || d.getValue() == null) continue;
            String typeName = d.getDataType().getName();
            String lower = typeName.toLowerCase();
            String value = d.getValue().toString();
            MemoryBlock block = currentProgram.getMemory().getBlock(d.getAddress());
            String blockName = block == null ? "" : block.getName();
            long blockOffset = block == null ? -1 : d.getAddress().subtract(block.getStart());
            if (lower.contains("string") || lower.equals("unicode")) {
                if (value.length() < 4) continue;
                if (!firstString) strings.append(",");
                firstString = false;
                strings.append("{\"address\":\"").append(d.getAddress()).append("\",\"value\":\"")
                    .append(esc(value)).append("\",\"length\":").append(value.length())
                    .append(",\"type\":\"").append(esc(typeName)).append("\",\"block\":\"")
                    .append(esc(blockName)).append("\",\"blockOffset\":").append(blockOffset).append("}");
                continue;
            }
            if (isNumericType(typeName)) {
                if (!firstLiteral) literals.append(",");
                firstLiteral = false;
                literals.append("{\"address\":\"").append(d.getAddress()).append("\",\"value\":\"")
                    .append(esc(value)).append("\",\"type\":\"").append(esc(typeName))
                    .append("\",\"size\":").append(d.getDataType().getLength()).append("}");
            }
        }
        json.append("\"strings\":[").append(strings).append("],");
        json.append("\"literals\":[").append(literals).append("],");
        json.append("\"stats\":{\"functionsWithTokenAddresses\":").append(withAddresses).append("}}");

        // Écriture atomique : le service lit le fichier dès qu'il existe.
        File target = new File(out);
        File tmp = new File(out + ".tmp");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(tmp), "UTF-8")) {
            w.write(json.toString());
        }
        if (!tmp.renameTo(target)) {
            try (Writer w = new OutputStreamWriter(new FileOutputStream(target), "UTF-8")) {
                w.write(json.toString());
            }
        }
        println("ExportModel: " + out + " — fonctions avec adresses de tokens = " + withAddresses
            + (skipDecompile ? " (sans décompilation)" : "") + " en " + (System.currentTimeMillis() - startedAt) + " ms");
    }

    private static final ThreadLocal<java.util.Map<Integer, Integer>> COLSTATE = new ThreadLocal<>();

    /**
     * Nature d'un jeton d'après Ghidra : `getSyntaxType()` (les mêmes constantes
     * que les couleurs de la GUI), affinée par la sous-classe pour ce que le
     * type de syntaxe ne distingue pas (champ, étiquette, opérateur, ponctuation).
     */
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


    /**
     * Le jeton désigne-t-il une **donnée globale** ? Vrai quand sa variable de
     * haut niveau est une `HighGlobal` (symbole en mémoire, pas de pile).
     */
    private static String globalRefAddress(ClangToken t) {
        if (!(t instanceof ClangVariableToken)) return null;
        ghidra.program.model.pcode.HighVariable variable =
            ((ClangVariableToken) t).getHighVariable();
        if (!(variable instanceof ghidra.program.model.pcode.HighGlobal)) {
            // une locale ou un paramètre `local_1010` finit aussi par des chiffres hexadécimaux :
            // seule une variable **sans** stockage de pile ou de registre peut être une donnée
            ghidra.program.model.pcode.HighSymbol own = variable == null ? null : variable.getSymbol();
            if (own != null) {
                ghidra.program.model.listing.VariableStorage ownStorage = own.getStorage();
                if (own.isParameter() || (ownStorage != null && !ownStorage.isMemoryStorage())) return null;
            }
            return defaultNamedDataAddress(t);
        }
        ghidra.program.model.pcode.HighSymbol symbol =
            ((ghidra.program.model.pcode.HighGlobal) variable).getSymbol();
        if (symbol == null) return null;
        ghidra.program.model.listing.VariableStorage storage = symbol.getStorage();
        if (storage == null || !storage.isMemoryStorage()) return null;
        Address address = storage.getMinAddress();
        return address == null ? null : address.toString();
    }


    /**
     * Signature **canonique** telle que l'utilisateur la lit dans le C : Ghidra
     * nomme le retour « undefined » et écrit `()` sans paramètre, alors que le C
     * affiche `void f(void)`. Sans cette normalisation, l'éditeur de signature
     * s'ouvrirait prérempli avec une chaîne absente du C.
     */
    private static String canonicalSignature(Function function) {
        StringBuilder b = new StringBuilder();
        b.append(returnText(function.getReturnType())).append(' ').append(function.getName()).append('(');
        ghidra.program.model.listing.Parameter[] parameters = function.getParameters();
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

    private static String typeText(ghidra.program.model.data.DataType type) {
        if (type == null) return "undefined";
        String name = type.getDisplayName();
        return name == null || name.isEmpty() ? "undefined" : name;
    }

    private static String returnText(ghidra.program.model.data.DataType type) {
        String text = typeText(type);
        return "undefined".equals(text) || "undefined1".equals(text) ? "void" : text;
    }

    private static String syntaxLabel(ClangToken t) {
        int syntax = t.getSyntaxType();
        switch (syntax) {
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
        // DEFAULT_COLOR / SPECIAL_COLOR / ERROR_COLOR : la sous-classe tranche.
        if (t instanceof ClangCommentToken) return "comment";
        if (t instanceof ClangFieldToken) return "field";
        if (t instanceof ClangLabelToken) return "label";
        if (t instanceof ClangOpToken) return "operator";
        if (t instanceof ClangTypeToken) return "type";
        if (t instanceof ClangFuncNameToken) return "function";
        if (t instanceof ClangVariableToken) return "variable";
        if (t instanceof ClangSyntaxToken) return "punctuation";
        return "default";
    }

    /**
     * Liens d'un import (v13) : adresse de la position externe (`EXTERNAL:…`), thunks (PLT, `jmp [IAT]`)
     * qui y mènent, et cases IAT/GOT (donnée qui porte la référence vers l'externe). Les appels du binaire
     * visent l'un de ces trois points, jamais l'adresse « affichée » de l'import, qui n'en a pas.
     */
    private String importLinksJson(Symbol s) {
        StringBuilder out = new StringBuilder();
        Address ext = s.getAddress();
        out.append(",\"address\":\"").append(ext).append("\",\"thunks\":[");
        Object object = s.getObject();
        if (object instanceof Function) {
            Address[] thunks = ((Function) object).getFunctionThunkAddresses(true);
            if (thunks != null) {
                for (int i = 0; i < thunks.length; i++) {
                    if (i > 0) out.append(",");
                    out.append("\"").append(thunks[i]).append("\"");
                }
            }
        }
        out.append("],\"slots\":[");
        Set<String> slots = new java.util.LinkedHashSet<>();
        for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(ext)) {
            Address from = ref.getFromAddress();
            if (from.isMemoryAddress() && currentProgram.getListing().getInstructionAt(from) == null) slots.add(from.toString());
        }
        boolean firstSlot = true;
        for (String slot : slots) {
            if (!firstSlot) out.append(",");
            firstSlot = false;
            out.append("\"").append(slot).append("\"");
        }
        out.append("]");
        return out.toString();
    }

    /** Variables du décompilateur d'une fonction (`getLocalSymbolMap`). */
    /**
     * `,"stackOffset":N` pour une variable ou un paramètre **à la pile** (vide sinon). C'est la
     * clé stable qui relie un opérande `[esp + 0x20]` à la variable : le nom, lui, change au
     * renommage.
     */
    static String stackOffsetJson(Variable v) {
        try {
            if (v != null && v.isStackVariable()) return ",\"stackOffset\":" + v.getStackOffset();
        } catch (Exception ignored) {
            // variable sans storage lisible : pas d'offset
        }
        return "";
    }

    /**
     * `,"operandRefs":[...]` : pour chaque opérande **mémoire** (`[esp + 0x20]`, `[rip + 0x2ee4]`) d'une
     * instruction, la **variable de pile** (`{"op":1,"stack":4}`, décalage dans le cadre de la
     * fonction : l'adresse de retour est à 0, le premier paramètre à 4) ou la **donnée**
     * (`{"op":0,"data":"00428418"}`) qu'il désigne. Ce sont les seules cibles de type que
     * l'assembleur propose : pas de registre nu, pas d'immédiat, pas de flux (appel, saut), pas
     * d'adresse dans une instruction ni au début d'une fonction.
     *
     * Le décalage d'un opérande relatif à `sp` est calculé ici (profondeur de pile à l'instruction,
     * `CallDepthChangeInfo`, plus le déplacement) quand Ghidra n'a posé aucune référence de pile ;
     * un `ebp` ou un `sp` à la profondeur inconnue ne produit rien plutôt qu'un décalage faux.
     */
    static String operandRefsJson(Instruction ins, Program program, Function owner,
                                  ghidra.app.cmd.function.CallDepthChangeInfo[] depthHolder) {
        StringBuilder out = new StringBuilder();
        ghidra.program.model.lang.Register sp = program.getCompilerSpec().getStackPointer();
        for (int op = 0; op < ins.getNumOperands(); op++) {
            String shown = ins.getDefaultOperandRepresentation(op);
            if (shown == null || shown.indexOf('[') < 0) continue;
            String item = null;
            // 1. référence que Ghidra a déjà posée sur cet opérande
            for (Reference ref : ins.getOperandReferences(op)) {
                if (ref.isStackReference()) {
                    item = "{\"op\":" + op + ",\"stack\":" + ((StackReference) ref).getStackOffset() + "}";
                    break;
                }
            }
            if (item == null) {
                for (Reference ref : ins.getOperandReferences(op)) {
                    Address to = ref.getToAddress();
                    if (!to.isMemoryAddress() || !ref.getReferenceType().isData() || ref.getReferenceType().isFlow()) continue;
                    if (program.getListing().getInstructionContaining(to) != null) continue;
                    if (program.getFunctionManager().getFunctionAt(to) != null) continue;
                    item = "{\"op\":" + op + ",\"data\":\"" + to + "\"}";
                    break;
                }
            }
            // 2. `[sp + d]` sans référence : décalage = profondeur de pile + d
            if (item == null && sp != null && owner != null) {
                Object[] objects = ins.getOpObjects(op);
                boolean usesSp = false;
                boolean other = false;
                long disp = 0;
                for (Object object : objects) {
                    if (object instanceof ghidra.program.model.lang.Register) {
                        if (object.equals(sp)) usesSp = true; else other = true;
                    } else if (object instanceof ghidra.program.model.scalar.Scalar) {
                        disp += ((ghidra.program.model.scalar.Scalar) object).getSignedValue();
                    }
                }
                if (usesSp && !other) {
                    try {
                        if (depthHolder[0] == null) {
                            depthHolder[0] = new ghidra.app.cmd.function.CallDepthChangeInfo(
                                owner, ghidra.util.task.TaskMonitor.DUMMY);
                        }
                        int depth = depthHolder[0].getDepth(ins.getAddress());
                        if (depth != Function.INVALID_STACK_DEPTH_CHANGE
                            && depth != Function.UNKNOWN_STACK_DEPTH_CHANGE) {
                            item = "{\"op\":" + op + ",\"stack\":" + (depth + disp) + "}";
                        }
                    } catch (Exception ignored) {
                        // profondeur illisible : pas de cible
                    }
                }
            }
            if (item == null) continue;
            if (out.length() > 0) out.append(",");
            out.append(item);
        }
        return out.length() == 0 ? "" : ",\"operandRefs\":[" + out + "]";
    }

    private static void writeHighVars(HighFunction highFunction, StringBuilder json) {
        if (highFunction == null) return;
        java.util.Iterator<HighSymbol> it = highFunction.getLocalSymbolMap().getSymbols();
        boolean first = true;
        while (it.hasNext()) {
            HighSymbol symbol = it.next();
            String name = symbol.getName();
            if (name == null || name.isEmpty()) continue;
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(name)).append("\"");
            json.append(",\"type\":\"").append(esc(symbol.getDataType().getDisplayName())).append("\"");
            json.append(",\"size\":").append(symbol.getSize());
            json.append(",\"param\":").append(symbol.isParameter());
            json.append("}");
        }
    }

    private void collect(ClangNode node, List<String> out, boolean[] sawAddress) {
        collect(node, out, sawAddress, false);
    }

    /**
     * @param returnType vrai pour les jetons du **type de retour** de la
     *     signature (`ClangReturnType` est un groupe, pas un jeton) : ils portent
     *     la cible d'édition `/function/0x…/return`.
     */
    private void collect(ClangNode node, List<String> out, boolean[] sawAddress, boolean returnType) {
        if (node == null) return;
        if (node instanceof ClangToken) {
            ClangToken t = (ClangToken) node;
            Address min = t.getMinAddress();
            String text = t.getText();
            java.util.Map<Integer, Integer> lineCols = COLSTATE.get();
            if (text == null || text.trim().isEmpty()) return;
            StringBuilder b = new StringBuilder();
            b.append("{\"text\":\"").append(esc(text)).append("\"");
            int line = t.getLineParent() == null ? -1 : t.getLineParent().getLineNumber();
            b.append(",\"line\":").append(line);
            int prev = lineCols.merge(line, text.length() + 1, Integer::sum);
            b.append(",\"col\":").append(prev - text.length() - 1);
            // Nature du jeton, **telle que Ghidra la connaît** : c'est elle qui
            // pilote la coloration de la GUI, donc plus fiable qu'une analyse du
            // texte. Le service la traduit en `data-token`.
            b.append(",\"syntax\":\"").append(syntaxLabel(t)).append("\"");
            if (returnType) b.append(",\"returnType\":true");
            // Référence à une **donnée globale** : le service en fait une cible
            // `/global/0x<adresse>` (rename + retype livrés en S2b).
            // Adresse de la **donnée** globale (pas celle du site d'utilisation :
            // `ClangToken.getMinAddress()` donne l'instruction, ce qui a produit
            // `/global/0x4048c8` sur `stdout` — mesuré).
            String globalAddress = globalRefAddress(t);
            if (globalAddress != null) {
                b.append(",\"global\":\"").append(globalAddress).append("\"");
            }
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
}
