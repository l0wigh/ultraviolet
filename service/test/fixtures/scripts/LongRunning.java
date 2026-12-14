//@category Ultraviolet
//@description Counts up to 120 seconds, one tick per second; stops when cancelled.
import ghidra.app.script.GhidraScript;

public class LongRunning extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (int tick = 1; tick <= 120; tick++) {
            monitor.checkCancelled();
            println("tick " + tick);
            Thread.sleep(1000);
        }
    }
}
