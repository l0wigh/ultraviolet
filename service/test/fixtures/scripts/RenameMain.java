//@category Ultraviolet
//@description Renames the function main to entry_main (or to the first argument).
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class RenameMain extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String target = args.length > 0 && !args[0].isBlank() ? args[0] : "entry_main";
        FunctionManager functions = currentProgram.getFunctionManager();
        int renamed = 0;
        Function main = find(functions);
        if (main != null && !main.getName().equals(target)) {
            main.setName(target, SourceType.USER_DEFINED);
            renamed++;
        }
        println("Renamed " + renamed + " function(s) to " + target);
    }

    /** The function called main, else the function at the symbol main, _main or entry. */
    private Function find(FunctionManager functions) {
        for (Function function : functions.getFunctions(true)) {
            if (function.getName().equals("main")) return function;
        }
        for (String name : new String[] { "main", "_main", "entry" }) {
            SymbolIterator symbols = currentProgram.getSymbolTable().getSymbols(name);
            while (symbols.hasNext()) {
                Symbol symbol = symbols.next();
                Function function = functions.getFunctionAt(symbol.getAddress());
                if (function != null) return function;
            }
        }
        return null;
    }
}
