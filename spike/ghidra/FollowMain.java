// Spike B0/R0.2 — un script qui suit le 1er argument de `__libc_start_main`
// suffit-il à créer `main` ? On lit le `lea rdi,[<main>]` de `entry`, on résout
// l'adresse, puis on crée la fonction.
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;

public class FollowMain extends GhidraScript {
    @Override
    public void run() throws Exception {
        Function entry = null;
        for (Function candidate : currentProgram.getFunctionManager().getFunctions(true)) {
            if ("entry".equals(candidate.getName())) entry = candidate;
        }
        if (entry == null) { println("FollowMain: pas de fonction entry"); return; }
        Address target = null;
        Instruction instruction = getInstructionAt(entry.getEntryPoint());
        int guard = 0;
        while (instruction != null && guard++ < 30) {
            String text = instruction.toString();
            if (text.startsWith("LEA RDI")) {
                for (int i = 0; i < instruction.getNumOperands(); i++) {
                    for (Object object : instruction.getOpObjects(i)) {
                        if (object instanceof Scalar) {
                            target = toAddr(((Scalar) object).getUnsignedValue());
                        }
                    }
                }
                println("FollowMain: " + instruction.getAddress() + "  " + text + "  -> " + target);
            }
            instruction = instruction.getNext();
        }
        if (target == null) { println("FollowMain: aucun lea rdi,[...] trouvé"); return; }
        println("FollowMain: fonction déjà là = " + (getFunctionAt(target) != null));
        CreateFunctionCmd create = new CreateFunctionCmd(target);
        println("FollowMain: create=" + create.applyTo(currentProgram) + " " + create.getStatusMsg());
        Function created = getFunctionAt(target);
        println("FollowMain: fonction=" + (created == null ? "null" : created.getName() + " @" + created.getEntryPoint()));
    }
}
