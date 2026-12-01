// Spike B0/R0.2 — pourquoi `main` (0x10017c0) n'est pas créée : qui référence
// cette adresse, et que fait `entry` autour de `__libc_start_main`.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class WhyMain extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("WhyMain: imageBase=" + currentProgram.getImageBase());
        println("WhyMain: format=" + currentProgram.getExecutableFormat() + " lang=" + currentProgram.getLanguageID());
        Address main = toAddr(getScriptArgs()[0]);
        println("WhyMain: cible=" + main + " fonction=" + getFunctionAt(main));

        println("WhyMain: --- références VERS " + main);
        Reference[] to = getReferencesTo(main);
        println("WhyMain: nombre=" + to.length);
        for (Reference reference : to) {
            println("WhyMain:   " + reference.getReferenceType() + " depuis " + reference.getFromAddress()
                + " (instruction=" + getInstructionAt(reference.getFromAddress()) + ")");
        }

        println("WhyMain: --- fonction entry");
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!"entry".equals(function.getName())) continue;
            println("WhyMain: entry @" + function.getEntryPoint());
            Instruction instruction = getInstructionAt(function.getEntryPoint());
            int guard = 0;
            while (instruction != null && guard++ < 40) {
                println("WhyMain:   " + instruction.getAddress() + "  " + instruction);
                for (Reference reference : instruction.getReferencesFrom()) {
                    Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(reference.getToAddress());
                    println("WhyMain:      -> " + reference.getReferenceType() + " " + reference.getToAddress()
                        + " symbole=" + (symbol == null ? "(aucun)" : symbol.getName()));
                }
                instruction = instruction.getNext();
            }
        }
    }
}
