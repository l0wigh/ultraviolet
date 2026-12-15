// Diff de versions (G14, docs/CONTRACT-diff.md §7) : Version Tracking de `source` vers `destination`.
// Lancement (service) :
//   analyzeHeadless <dir> diff -import source.gzf destination.gzf -noanalysis -scriptPath <scripts> \
//     -postScript UvVersionDiff.java <result.json>
// Le script ne travaille que lorsque le programme courant est le second import, `destination` (le fichier `source` a été
// importé avant lui et se trouve déjà dans le projet) ; voir `isDestination`. Sortie : `result.json` (adresses Ghidra), lignes `UV-DIFF-STEP <i>/<n> <libellé>`
// sur la sortie standard, une par corrélateur (lancé ou sauté).
//
// Appariement un-pour-un : les corrélateurs tournent dans l'ordre de priorité ; chacun ne retient que des fonctions encore
// libres des deux côtés (meilleur score d'abord) ; les correspondances retenues sont « acceptées » dans la session VT, ce qui
// nourrit le corrélateur « Function Reference ».
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.script.GhidraScript;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.main.VTProgramCorrelatorFactory;
import ghidra.feature.vt.api.main.VTSession;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class UvVersionDiff extends GhidraScript {
    private static final String BSIM_FACTORY = "ghidra.feature.vt.api.BSimProgramCorrelatorFactory";
    private static final String BSIM_QUERY = "ghidra.features.bsim.query.GenSignatures";
    /** Au-delà, la décompilation de toutes les fonctions (BSim) prendrait trop de temps pour une tâche interactive. */
    private static final int BSIM_MAX_FUNCTIONS = 4000;
    private static final int LCS_CELLS_MAX = 60_000_000;
    private static final int STEPS = 5;

    /** Correspondance retenue pour une fonction source. */
    private static final class Pair {
        final Address source;
        final Address destination;
        final int correlator; // indice dans CORRELATORS
        final double similarity; // score VT (secours d'ordre)

        Pair(Address source, Address destination, int correlator, double similarity) {
            this.source = source;
            this.destination = destination;
            this.correlator = correlator;
            this.similarity = similarity;
        }
    }

    private static final String[] LABELS = { "Exact Function Bytes", "Exact Function Instructions", "Symbol Name", "Function Reference", "BSim" };

    private Program source;
    private Program destination;
    private final Map<Address, Function> sourceFunctions = new java.util.TreeMap<>();
    private final Map<Address, Function> destinationFunctions = new java.util.TreeMap<>();
    private final Map<Address, Pair> bySource = new HashMap<>();
    private final Set<Address> destinationTaken = new HashSet<>();

    @Override
    public void cleanup(boolean success) {
        if (source != null) source.release(this);
        if (destination != null) destination.release(this);
        super.cleanup(success);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new IllegalArgumentException("usage: UvVersionDiff.java <result.json>");
        File out = new File(args[0]);
        // Mesuré : en headless, `-import` fait tourner le postScript AVANT l'enregistrement du programme dans le projet.
        // `getName()` rend le nom interne du programme (`hello-v2`, pas `destination`) et le fichier de domaine est `Untitled` ;
        // seul le projet distingue les deux imports : à l'exécution pour `destination`, `/source` est déjà enregistré
        // (importé et sauvegardé en premier) et `/destination` ne l'est pas encore.
        if (!isDestination()) {
            println("UV-DIFF skip program " + currentProgram.getName());
            return;
        }
        destination = openDestinationCopy(out.getAbsoluteFile().getParentFile());
        source = openSource();
        if (source == null) throw new IllegalStateException("The source program was not found in the project.");

        LanguageID a = source.getLanguageID();
        LanguageID b = destination.getLanguageID();
        if (!a.equals(b)) {
            JsonObject error = new JsonObject();
            error.addProperty("code", "incompatible-programs");
            JsonObject body = new JsonObject();
            body.add("error", error);
            write(out, body);
            println("UV-DIFF incompatible " + a + " / " + b);
            return;
        }

        for (FunctionIterator it = source.getFunctionManager().getFunctions(true); it.hasNext();) {
            Function f = it.next();
            sourceFunctions.put(f.getEntryPoint(), f);
        }
        for (FunctionIterator it = destination.getFunctionManager().getFunctions(true); it.hasNext();) {
            Function f = it.next();
            destinationFunctions.put(f.getEntryPoint(), f);
        }

        VTSession session = new VTSessionDB("uv-diff", source, destination, this);
        JsonArray correlators = new JsonArray();
        int tx = session.startTransaction("uv-diff");
        try {
            for (int i = 0; i < STEPS; i++) {
                step(i + 1, LABELS[i]);
                correlators.add(runStep(session, i));
            }
        } finally {
            session.endTransaction(tx, false);
            session.release(this);
        }
        write(out, build(correlators));
    }

    private void step(int index, String label) {
        System.out.println("UV-DIFF-STEP " + index + "/" + STEPS + " " + label);
        System.out.flush();
    }

    private boolean isDestination() {
        ghidra.framework.model.DomainFolder root = state.getProject().getProjectData().getRootFolder();
        return root.getFile("source") != null && root.getFile("destination") == null;
    }

    /**
     * Mesuré : VTSessionDB exige un programme destination enregistrable (`canSave`), or le programme courant n'est pas encore
     * enregistré dans le projet pendant le postScript (et `saveToPackedFile` échoue : la transaction « Post-Analysis » de
     * l'hôte est ouverte). On importe donc, sous un autre nom, l'archive `destination.gzf` qui se trouve à côté de
     * `result.json` (contrat §1 : `<dossier du run>/{source,destination}.gzf`) ; le programme courant n'est jamais modifié.
     */
    private Program openDestinationCopy(File dir) throws Exception {
        File packed = new File(dir, "destination.gzf");
        if (!packed.isFile()) throw new IllegalStateException("destination.gzf not found next to result.json");
        DomainFile copy = state.getProject().getProjectData().getRootFolder().createFile("destination-vt", packed, monitor);
        return (Program) copy.getDomainObject(this, true, false, monitor);
    }

    private Program openSource() throws Exception {
        DomainFile file = state.getProject().getProjectData().getRootFolder().getFile("source");
        if (file == null) return null;
        return (Program) file.getDomainObject(this, true, false, monitor);
    }

    // ---------------------------------------------------------------- corrélateurs

    private JsonObject runStep(VTSession session, int index) {
        JsonObject entry = new JsonObject();
        entry.addProperty("name", LABELS[index]);
        try {
            VTProgramCorrelatorFactory factory;
            String skip = null;
            switch (index) {
                case 0: factory = new ghidra.feature.vt.api.correlator.program.ExactMatchBytesProgramCorrelatorFactory(); break;
                case 1: factory = new ghidra.feature.vt.api.correlator.program.ExactMatchInstructionsProgramCorrelatorFactory(); break;
                case 2: factory = new ghidra.feature.vt.api.correlator.program.SymbolNameProgramCorrelatorFactory(); break;
                case 3: factory = new ghidra.feature.vt.api.correlator.program.FunctionReferenceProgramCorrelatorFactory(); break;
                default:
                    factory = null;
                    skip = bsimUnavailable();
                    if (skip == null) factory = bsimFactory();
            }
            if (factory == null) {
                entry.addProperty("status", "skipped");
                entry.addProperty("reason", skip == null ? "BSim is not available." : skip);
                return entry;
            }
            int matches = correlate(session, factory, index);
            if (index == 2) matches += pairThunksByName();
            entry.addProperty("status", "ran");
            entry.addProperty("matches", matches);
        } catch (Throwable t) {
            Throwable cause = t.getCause() != null && t.getMessage() == null ? t.getCause() : t;
            String reason = cause.getMessage() == null || cause.getMessage().isBlank() ? cause.getClass().getSimpleName() : cause.getMessage().split("\n")[0];
            entry.addProperty("status", "failed");
            entry.addProperty("reason", reason);
            entry.remove("matches");
            printerr("UV-DIFF correlator " + LABELS[index] + " failed: " + t);
        }
        return entry;
    }

    /** `null` si BSim peut tourner dans ce processus ; sinon la raison courte. BSim Function Matching n'utilise aucun serveur : il décompile les deux programmes. */
    private String bsimUnavailable() {
        try {
            Class.forName(BSIM_FACTORY);
        } catch (Throwable t) {
            return "BSim is not installed.";
        }
        if (sourceFunctions.size() + destinationFunctions.size() > BSIM_MAX_FUNCTIONS) {
            return "The programs are too large for BSim matching.";
        }
        try {
            Class<?> query = Class.forName(BSIM_QUERY);
            Object weights = query.getMethod("getWeightsFile", LanguageID.class, LanguageID.class)
                .invoke(null, source.getLanguageID(), destination.getLanguageID());
            if (weights == null) return "BSim has no weights for this architecture.";
        } catch (Throwable t) {
            return "BSim is not usable here.";
        }
        return null;
    }

    private VTProgramCorrelatorFactory bsimFactory() throws Exception {
        return (VTProgramCorrelatorFactory) Class.forName(BSIM_FACTORY).getDeclaredConstructor().newInstance();
    }

    /** Lance un corrélateur sur les fonctions libres, retient les correspondances un-pour-un et les accepte. Rend leur nombre. */
    private int correlate(VTSession session, VTProgramCorrelatorFactory factory, int index) throws Exception {
        AddressSetView sourceSet;
        AddressSetView destinationSet;
        if (index >= 2) { // Symbol Name (les doublons de thunks), Function Reference et BSim : tout le programme (les libres sont filtrés ensuite)
            sourceSet = source.getMemory().getLoadedAndInitializedAddressSet();
            destinationSet = destination.getMemory().getLoadedAndInitializedAddressSet();
        } else {
            sourceSet = freeBodies(sourceFunctions, true);
            destinationSet = freeBodies(destinationFunctions, false);
        }
        VTOptions options = factory.createDefaultOptions();
        if (index <= 1) options.setInt("Function Minimum Size", 0); // défaut 10 octets : les petites fonctions comptent aussi
        VTProgramCorrelator correlator = factory.createCorrelator(source, sourceSet, destination, destinationSet, options);
        VTMatchSet set = correlator.correlate(session, monitor);

        List<VTMatch> candidates = new ArrayList<>();
        for (VTMatch match : set.getMatches()) {
            VTAssociation association = match.getAssociation();
            if (association.getType() != VTAssociationType.FUNCTION) continue;
            Address s = association.getSourceAddress();
            Address d = association.getDestinationAddress();
            if (!sourceFunctions.containsKey(s) || !destinationFunctions.containsKey(d)) continue;
            if (bySource.containsKey(s) || destinationTaken.contains(d)) continue;
            candidates.add(match);
        }
        candidates.sort(Comparator
            .comparingDouble((VTMatch m) -> -m.getSimilarityScore().getScore())
            .thenComparingDouble(m -> -m.getConfidenceScore().getScore())
            .thenComparing(m -> m.getAssociation().getSourceAddress())
            .thenComparing(m -> m.getAssociation().getDestinationAddress()));
        int kept = 0;
        for (VTMatch match : candidates) {
            VTAssociation association = match.getAssociation();
            Address s = association.getSourceAddress();
            Address d = association.getDestinationAddress();
            if (bySource.containsKey(s) || destinationTaken.contains(d)) continue;
            bySource.put(s, new Pair(s, d, index, match.getSimilarityScore().getScore()));
            destinationTaken.add(d);
            kept++;
            try {
                association.setAccepted(); // nourrit « Function Reference »
            } catch (Exception e) {
                // association bloquée par une autre : la correspondance reste retenue
            }
        }
        return kept;
    }

    /**
     * Le corrélateur « Symbol Name » ignore les thunks (PLT, entrées de la GOT) : mesuré, `printf` et `__cxa_finalize`
     * restaient non appariés des deux côtés. On les apparie ici par nom (ni `FUN_…`, ni `thunk_…`), dans l'ordre des
     * adresses, quand les deux côtés en ont autant sous ce nom.
     */
    private int pairThunksByName() {
        Map<String, List<Function>> source = freeThunksByName(sourceFunctions, true);
        Map<String, List<Function>> target = freeThunksByName(destinationFunctions, false);
        int kept = 0;
        for (Map.Entry<String, List<Function>> e : source.entrySet()) {
            List<Function> other = target.get(e.getKey());
            if (other == null || other.size() != e.getValue().size()) continue;
            for (int i = 0; i < other.size(); i++) {
                Address s = e.getValue().get(i).getEntryPoint();
                Address d = other.get(i).getEntryPoint();
                bySource.put(s, new Pair(s, d, 2, 1.0));
                destinationTaken.add(d);
                kept++;
            }
        }
        return kept;
    }

    private Map<String, List<Function>> freeThunksByName(Map<Address, Function> functions, boolean sourceSide) {
        Map<String, List<Function>> out = new java.util.TreeMap<>();
        for (Function f : functions.values()) { // ordre d'adresses
            boolean free = sourceSide ? !bySource.containsKey(f.getEntryPoint()) : !destinationTaken.contains(f.getEntryPoint());
            String name = f.getName();
            if (!free || !f.isThunk() || name.startsWith("FUN_") || name.startsWith("thunk_")) continue;
            out.computeIfAbsent(name, k -> new ArrayList<>()).add(f);
        }
        return out;
    }

    private AddressSet freeBodies(Map<Address, Function> functions, boolean sourceSide) {
        AddressSet set = new AddressSet();
        for (Function f : functions.values()) {
            boolean free = sourceSide ? !bySource.containsKey(f.getEntryPoint()) : !destinationTaken.contains(f.getEntryPoint());
            if (free) set.add(f.getBody());
        }
        return set;
    }

    // ---------------------------------------------------------------- résultat

    private JsonObject build(JsonArray correlators) {
        JsonArray matches = new JsonArray();
        int identical = 0;
        int changed = 0;
        for (Function f : sourceFunctions.values()) {
            Pair pair = bySource.get(f.getEntryPoint());
            if (pair == null) continue;
            Function d = destinationFunctions.get(pair.destination);
            boolean same = pair.correlator == 0 || sameInstructions(f, d);
            double score = same ? 1.0 : Math.min(0.99, similarity(f, d));
            JsonObject m = new JsonObject();
            m.addProperty("sourceFunction", f.getName());
            m.addProperty("sourceAddress", hex(pair.source));
            m.addProperty("destinationFunction", d.getName());
            m.addProperty("destinationAddress", hex(pair.destination));
            m.addProperty("score", score);
            m.addProperty("status", same ? "identical" : "changed");
            matches.add(m);
            if (same) identical++; else changed++;
        }
        JsonArray unmatched = new JsonArray();
        for (Function f : sourceFunctions.values()) {
            if (!bySource.containsKey(f.getEntryPoint())) unmatched.add(unmatched("source", f));
        }
        for (Function f : destinationFunctions.values()) {
            if (!destinationTaken.contains(f.getEntryPoint())) unmatched.add(unmatched("destination", f));
        }
        JsonObject counts = new JsonObject();
        counts.addProperty("identical", identical);
        counts.addProperty("changed", changed);
        counts.addProperty("unmatched", unmatched.size());
        JsonObject body = new JsonObject();
        body.add("matches", matches);
        body.add("unmatched", unmatched);
        body.add("correlators", correlators);
        body.add("counts", counts);
        return body;
    }

    private static JsonObject unmatched(String side, Function f) {
        JsonObject o = new JsonObject();
        o.addProperty("side", side);
        o.addProperty("function", f.getName());
        o.addProperty("address", hex(f.getEntryPoint()));
        return o;
    }

    private static String hex(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    /**
     * Mêmes instructions : mêmes mnémoniques et mêmes opérandes, hors opérandes qui portent une référence (appels, sauts,
     * données : leur adresse suit le décalage du programme). « Exact Function Instructions » masque aussi les constantes ;
     * ici une constante qui change (`x * 2` → `x * 3`) rend la fonction `changed`.
     */
    private static boolean sameInstructions(Function a, Function b) {
        try {
            InstructionIterator ia = a.getProgram().getListing().getInstructions(a.getBody(), true);
            InstructionIterator ib = b.getProgram().getListing().getInstructions(b.getBody(), true);
            while (ia.hasNext() && ib.hasNext()) {
                Instruction x = ia.next();
                Instruction y = ib.next();
                if (!x.getMnemonicString().equals(y.getMnemonicString()) || x.getNumOperands() != y.getNumOperands()) return false;
                for (int i = 0; i < x.getNumOperands(); i++) {
                    if (x.getOperandReferences(i).length > 0 || y.getOperandReferences(i).length > 0) continue;
                    if (!x.getDefaultOperandRepresentation(i).equals(y.getDefaultOperandRepresentation(i))) return false;
                }
            }
            return !ia.hasNext() && !ib.hasNext();
        } catch (Exception e) {
            return false;
        }
    }

    /** Plus longue sous-suite commune des mnémoniques / max des longueurs, arrondie à 2 décimales. */
    private static double similarity(Function a, Function b) {
        String[] x = mnemonics(a);
        String[] y = mnemonics(b);
        int max = Math.max(x.length, y.length);
        if (max == 0) return 0.0;
        int lo = 0;
        while (lo < x.length && lo < y.length && x[lo].equals(y[lo])) lo++;
        int hi = 0;
        while (hi < x.length - lo && hi < y.length - lo && x[x.length - 1 - hi].equals(y[y.length - 1 - hi])) hi++;
        int n = x.length - lo - hi;
        int m = y.length - lo - hi;
        int common = lo + hi;
        if ((long) n * m <= LCS_CELLS_MAX) {
            int[] prev = new int[m + 1];
            int[] cur = new int[m + 1];
            for (int i = 1; i <= n; i++) {
                for (int j = 1; j <= m; j++) {
                    cur[j] = x[lo + i - 1].equals(y[lo + j - 1]) ? prev[j - 1] + 1 : Math.max(prev[j], cur[j - 1]);
                }
                int[] t = prev; prev = cur; cur = t;
            }
            common += prev[m];
        } // sinon (fonctions énormes) : seuls préfixe et suffixe communs comptent
        return Math.round(100.0 * common / max) / 100.0;
    }

    private static String[] mnemonics(Function f) {
        List<String> out = new ArrayList<>();
        InstructionIterator it = f.getProgram().getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction instruction = it.next();
            out.add(instruction.getMnemonicString());
        }
        return out.toArray(new String[0]);
    }

    private static void write(File out, JsonObject body) throws Exception {
        Gson gson = new GsonBuilder().disableHtmlEscaping().create();
        File parent = out.getAbsoluteFile().getParentFile();
        if (parent != null) parent.mkdirs();
        Files.write(out.toPath(), gson.toJson(body).getBytes(StandardCharsets.UTF_8));
    }
}
