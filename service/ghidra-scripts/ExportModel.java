// ExportModel — script Ghidra (analyzeHeadless) du moteur `ghidra` d'Ultraviolet.
//
// Usage : analyzeHeadless <projet> uv -import <binaire> \
//           -scriptPath /app/ghidra-scripts \
//           -postScript ExportModel.java /data/projects/<id>/ghidra/model.json \
//           -deleteProject
//
// Écrit un `model.json` unique : fonctions (avec le C décompilé et les
// **adresses par token**), paramètres et variables locales, imports, exports,
// segments, chaînes, xrefs et désassemblage. Sérialisation JSON **manuelle**
// (Gson n'est pas garanti dans le classpath des scripts) ; les noms d'API sont
// ceux de Ghidra 12.2.0, vérifiés par `javap` (ClangNode : Parent,
// numChildren, Child(int), flatten, getMinAddress ; ClangToken n'a pas
// getColumn, la colonne est donc recalculée token par token).
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.address.*;
import java.io.*;
import java.util.*;

public class ExportModel extends GhidraScript {

    private static String esc(String s) {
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

    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        // Le dossier de sortie doit exister : analyzeHeadless le crée côté service,
        // mais un lancement manuel ne le fait pas.
        File parent = new File(out).getParentFile();
        if (parent != null) parent.mkdirs();

        StringBuilder json = new StringBuilder();
        json.append("{\"program\":\"").append(esc(currentProgram.getName())).append("\",");
        json.append("\"imageBase\":\"").append(currentProgram.getImageBase()).append("\",");

        json.append("\"functions\":[");
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        boolean firstFn = true;
        int withAddresses = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults r = dec.decompileFunction(f, 60, monitor);
            if (r == null || !r.decompileCompleted()) continue;
            String c = r.getDecompiledFunction().getC();
            if (!firstFn) json.append(",");
            firstFn = false;
            json.append("{\"entry\":\"").append(f.getEntryPoint()).append("\",");
            json.append("\"name\":\"").append(esc(f.getName())).append("\",");
            json.append("\"size\":").append(f.getBody().getNumAddresses()).append(",");
            json.append("\"signature\":\"").append(esc(f.getPrototypeString(false, false))).append("\",");
            json.append("\"c\":\"").append(esc(c)).append("\",");

            json.append("\"tokens\":[");
            List<String> toks = new ArrayList<>();
            boolean[] sawAddress = { false };
            java.util.Map<Integer, Integer> lineCols = new java.util.HashMap<>();
            COLSTATE.set(lineCols);
            try {
                collect(r.getCCodeMarkup(), toks, sawAddress);
            } catch (Exception e) {
                // Pas de markup : tokens vides, la fonction reste exportée.
            }
            if (sawAddress[0]) withAddresses++;
            json.append(String.join(",", toks));
            json.append("],");

            json.append("\"params\":[");
            Parameter[] params = f.getParameters();
            for (int i = 0; i < params.length; i++) {
                if (i > 0) json.append(",");
                json.append("{\"name\":\"").append(esc(params[i].getName())).append("\",\"type\":\"")
                    .append(esc(params[i].getDataType().getName())).append("\"}");
            }
            json.append("],\"locals\":[");
            boolean firstLocal = true;
            for (Variable v : f.getLocalVariables()) {
                if (!firstLocal) json.append(",");
                firstLocal = false;
                json.append("{\"name\":\"").append(esc(v.getName())).append("\",\"type\":\"")
                    .append(esc(v.getDataType().getName())).append("\",\"size\":")
                    .append(v.getDataType().getLength()).append("}");
            }
            json.append("]}");
        }
        dec.dispose();
        json.append("],");

        json.append("\"imports\":[");
        boolean first = true;
        for (Symbol s : currentProgram.getSymbolTable().getExternalSymbols()) {
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(s.getName())).append("\"}");
        }
        json.append("],\"exports\":[");
        first = true;
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
            if (!s.isExternalEntryPoint()) continue;
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(s.getName())).append("\",\"address\":\"")
                .append(s.getAddress()).append("\"}");
        }
        json.append("],");

        json.append("\"segments\":[");
        first = true;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!first) json.append(",");
            first = false;
            json.append("{\"name\":\"").append(esc(b.getName())).append("\",\"start\":\"").append(b.getStart())
                .append("\",\"end\":\"").append(b.getEnd()).append("\",\"size\":").append(b.getSize())
                .append(",\"r\":").append(b.isRead()).append(",\"w\":").append(b.isWrite())
                .append(",\"x\":").append(b.isExecute()).append("}");
        }
        json.append("],");

        json.append("\"strings\":[");
        first = true;
        ghidra.program.model.listing.DataIterator di = currentProgram.getListing().getDefinedData(true);
        int strings = 0;
        while (di.hasNext() && strings < 5000) {
            ghidra.program.model.listing.Data d = di.next();
            if (d == null || d.getValue() == null) continue;
            String type = d.getDataType().getName().toLowerCase();
            if (!(type.contains("string") || type.equals("unicode"))) continue;
            if (!first) json.append(",");
            first = false;
            strings++;
            json.append("{\"address\":\"").append(d.getAddress()).append("\",\"value\":\"")
                .append(esc(d.getValue().toString())).append("\"}");
        }
        json.append("],");

        json.append("\"xrefs\":[");
        first = true;
        Set<String> seen = new HashSet<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            for (Address a : f.getBody().getAddresses(true)) {
                for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(a)) {
                    Address to = ref.getToAddress();
                    Function target = currentProgram.getFunctionManager().getFunctionAt(to);
                    if (target == null) continue;
                    if (!seen.add(a + "->" + target.getEntryPoint())) continue;
                    if (!first) json.append(",");
                    first = false;
                    json.append("{\"from\":\"").append(a).append("\",\"to\":\"")
                        .append(target.getEntryPoint()).append("\",\"type\":\"")
                        .append(ref.getReferenceType()).append("\"}");
                }
            }
        }
        json.append("],");

        json.append("\"disasm\":[");
        first = true;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!first) json.append(",");
            first = false;
            json.append("{\"entry\":\"").append(f.getEntryPoint()).append("\",\"lines\":[");
            boolean firstLine = true;
            InstructionIterator ins = currentProgram.getListing().getInstructions(f.getBody(), true);
            int n = 0;
            while (ins.hasNext() && n < 4000) {
                Instruction i = ins.next();
                if (!firstLine) json.append(",");
                firstLine = false;
                n++;
                json.append("{\"address\":\"").append(i.getAddress()).append("\",\"text\":\"")
                    .append(esc(i.toString())).append("\"}");
            }
            json.append("]}");
        }
        json.append("],");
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
        println("ExportModel: " + out + " — fonctions avec adresses de tokens = " + withAddresses);
    }

    private static final ThreadLocal<java.util.Map<Integer, Integer>> COLSTATE = new ThreadLocal<>();

    private void collect(ClangNode node, List<String> out, boolean[] sawAddress) {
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
            if (min != null) {
                b.append(",\"address\":\"").append(min).append("\"");
                sawAddress[0] = true;
            }
            b.append("}");
            out.add(b.toString());
            return;
        }
        for (int i = 0; i < node.numChildren(); i++) collect(node.Child(i), out, sawAddress);
    }
}
