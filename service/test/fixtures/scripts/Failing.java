//@category Ultraviolet
//@description Prints a line, then throws an exception.
import ghidra.app.script.GhidraScript;

public class Failing extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("about to fail");
        throw new RuntimeException("boom");
    }
}
