// SetAnalyzerOptions (G11, docs/CONTRACT-analysis.md §1) : surcharges d'analyseurs à l'import.
//
// `-preScript SetAnalyzerOptions.java <chemin d'un JSON {"nom": true|false}>` : après SetFullAnalysisOptions
// (le préréglage `full`), avant l'analyse. Les noms sont ceux des options de premier niveau de
// `Program.ANALYSIS_PROPERTIES` ; un nom inconnu (ou qui n'est pas un booléen) est signalé par
// `SetAnalyzerOptions: ABSENT <nom>` et ignoré — aucun analyseur n'est inventé.
import com.google.gson.*;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public class SetAnalyzerOptions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("SetAnalyzerOptions: aucun argument (chemin du JSON attendu), rien à faire");
            return;
        }
        JsonObject wanted;
        try {
            String text = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
            wanted = JsonParser.parseString(text).getAsJsonObject();
        } catch (Exception e) {
            println("SetAnalyzerOptions: JSON illisible (" + args[0] + "): " + e);
            return;
        }
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        java.util.List<String> known = options.getLeafOptionNames();
        println("SetAnalyzerOptions: " + wanted.size() + " surcharge(s), " + known.size() + " options d'analyse dans cette version");
        for (java.util.Map.Entry<String, JsonElement> entry : wanted.entrySet()) {
            String name = entry.getKey();
            JsonElement value = entry.getValue();
            if (!known.contains(name) || options.getType(name) != OptionType.BOOLEAN_TYPE) {
                println("SetAnalyzerOptions: ABSENT " + name);
                continue;
            }
            if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean()) {
                println("SetAnalyzerOptions: INVALIDE (booléen attendu), ignoré: " + name);
                continue;
            }
            boolean want = value.getAsBoolean();
            boolean before = options.getBoolean(name, false);
            if (before == want) {
                println("SetAnalyzerOptions: inchangé " + name + " = " + want);
                continue;
            }
            setAnalysisOption(currentProgram, name, String.valueOf(want));
            println("SetAnalyzerOptions: " + name + " = " + want + " (était " + before + ")");
        }
    }
}
