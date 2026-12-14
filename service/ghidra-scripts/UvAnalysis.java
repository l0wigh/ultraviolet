// Analyseurs : options, relance, état, journal (G11, docs/CONTRACT-analysis.md §6). SQUELETTE : l'agent propriétaire du fichier le remplace.
// Les ops arrivent par UvServer (même paquet) ; `host.currentProgram` / `host.monitor` sont ceux du script.
import com.google.gson.*;

public class UvAnalysis {
    private final UvServer host;

    UvAnalysis(UvServer host) { this.host = host; }

    /** Vrai tant qu'un run tourne (le dispatcher refuse alors les écritures avec `analysis-running`). */
    boolean running() { return false; }

    /** Appelé avant chaque requête : si un run vient de finir, rouvre la transaction du script (`host.hostOpenTx()`). */
    void reconcile() { }

    JsonObject run(String op, JsonObject req) throws Exception {
        throw new UvTypes.Fail("not-implemented", op);
    }
}
