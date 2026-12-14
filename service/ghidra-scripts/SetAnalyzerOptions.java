// SetAnalyzerOptions (G11, docs/CONTRACT-analysis.md §1). SQUELETTE : A1 le remplace.
// `-preScript SetAnalyzerOptions.java <chemin d'un JSON {"nom": true|false}>` : après SetFullAnalysisOptions, avant l'analyse.
import ghidra.app.script.GhidraScript;

public class SetAnalyzerOptions extends GhidraScript {
    @Override
    public void run() throws Exception { }
}
