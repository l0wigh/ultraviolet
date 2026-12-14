// FunctionID : application des bases, construction d'une base utilisateur (G11, docs/CONTRACT-analysis.md §6). SQUELETTE : l'agent propriétaire du fichier le remplace.
// Les ops arrivent par UvServer (même paquet) ; `host.currentProgram` / `host.monitor` sont ceux du script.
import com.google.gson.*;

public class UvFid {
    private final UvServer host;

    UvFid(UvServer host) { this.host = host; }

    JsonObject run(String op, JsonObject req) throws Exception {
        throw new UvTypes.Fail("not-implemented", op);
    }
}
