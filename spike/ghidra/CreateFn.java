// Spike B0/R0.1 — crée une fonction à l'adresse donnée en headless et
// décompile. Jetable : aucun code produit n'en dépend.
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class CreateFn extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("CreateFn: imageBase=" + currentProgram.getImageBase());
        println("CreateFn: name=" + currentProgram.getName());
        Address address = toAddr(getScriptArgs()[0]);
        println("CreateFn: adresse demandée=" + address);
        println("CreateFn: instruction=" + getInstructionAt(address));
        if (getInstructionAt(address) == null) {
            DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
            println("CreateFn: disassemble=" + disassemble.applyTo(currentProgram) + " " + disassemble.getStatusMsg());
        }
        println("CreateFn: instruction après désassemblage=" + getInstructionAt(address));
        CreateFunctionCmd create = new CreateFunctionCmd(address);
        println("CreateFn: create=" + create.applyTo(currentProgram) + " " + create.getStatusMsg());
        Function function = getFunctionAt(address);
        println("CreateFn: fonction=" + (function == null ? "null" : function.getName() + " @" + function.getEntryPoint()));
        if (function == null) return;
        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        decompiler.setOptions(options);
        decompiler.openProgram(currentProgram);
        try {
            DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
            println("CreateFn: C-DEBUT");
            println(results == null ? "(pas de résultat)" : results.getDecompiledFunction().getC());
            println("CreateFn: C-FIN");
        } finally {
            decompiler.dispose();
        }
        for (Reference reference : getReferencesTo(address)) {
            println("CreateFn: refTo " + reference.getReferenceType() + " depuis " + reference.getFromAddress());
        }
    }
}
