//@category Ultraviolet.Examples
//@description Always fails.
import ghidra.app.script.GhidraScript;

public class Failing extends GhidraScript {
	@Override
	protected void run() throws Exception {
		throw new RuntimeException("boom");
	}
}
