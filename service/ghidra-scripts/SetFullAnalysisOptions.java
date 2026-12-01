// SetFullAnalysisOptions — active, **avant l'analyse**, les analyseurs que
// Ghidra laisse désactivés par défaut (option de projet `analysis: "full"`).
//
// S'exécute en `-preScript` : après l'import, avant l'analyse. Les noms sont
// ceux de **notre** version de Ghidra (12.2), relevés par
// `getCurrentAnalysisOptionsAndValues` ; tout nom absent est signalé dans le
// log de l'analyse et ignoré — aucun analyseur n'est inventé.
//
// Relevé de référence sur 12.2 (33 options, /bin/ls) : les seules désactivées
// par défaut sont « Aggressive Instruction Finder », « Condense Filler Bytes »
// et « Decompiler Parameter ID ». « Decompiler Switch Analysis », « Stack »,
// « Variadic Function Signature Override », « GCC Exception Handlers » et
// « Shared Return Calls » sont **déjà actives** : les activer serait un
// no-op, on se contente de le journaliser.
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class SetFullAnalysisOptions extends GhidraScript {

    /** Analyseurs à activer (noms exacts de cette version). */
    private static final String[] ENABLE = {
        "Decompiler Parameter ID",
        "Aggressive Instruction Finder",
        "Condense Filler Bytes",
    };

    @Override
    public void run() throws Exception {
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        java.util.List<String> known = options.getLeafOptionNames();
        println("SetFullAnalysisOptions: " + known.size() + " options d'analyse dans cette version");
        for (String name : ENABLE) {
            if (!known.contains(name)) {
                println("SetFullAnalysisOptions: ABSENT de cette version, ignoré: " + name);
                continue;
            }
            boolean before = options.getBoolean(name, false);
            if (before) {
                println("SetFullAnalysisOptions: déjà actif: " + name);
                continue;
            }
            setAnalysisOption(currentProgram, name, "true");
            println("SetFullAnalysisOptions: ACTIVÉ: " + name + " (était false)");
        }
    }
}
