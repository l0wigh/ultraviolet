//@category Ultraviolet
//@description Prints one line and changes nothing.
import ghidra.app.script.GhidraScript;

public class Quiet extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("quiet: nothing to change");
    }
}
