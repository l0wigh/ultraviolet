//@category Ultraviolet.Examples
//@description Counts slowly until it is stopped.
import ghidra.app.script.GhidraScript;

public class LongRunning extends GhidraScript {
	@Override
	protected void run() throws Exception {
		for (int tick = 0; tick < 600; tick++) {
			monitor.checkCancelled();
			println("tick " + tick);
			Thread.sleep(100);
		}
	}
}
