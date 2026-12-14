//@category Ultraviolet.Examples
//@description Renames the function at the entry point to the first argument.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class RenameMain extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		String name = args.length > 0 ? args[0] : "main";
		Function function = getFunctionAt(currentAddress);
		if (function == null) {
			printerr("No function at the entry point.");
			return;
		}
		function.setName(name, SourceType.USER_DEFINED);
		println("Renamed to " + name);
	}
}
