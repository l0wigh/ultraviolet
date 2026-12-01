// Crée `main` à l'import quand Ghidra ne la trouve pas seul.
//
// POURQUOI (R0.2) : sur un binaire PIE-like comme `revchall`, Ghidra ne crée
// pas la fonction `main`. La seule trace est `lea rdi,[0x10017c0]` dans `entry`,
// dont la constante est passée à `__libc_start_main` — directement ou par la GOT
// (`call qword ptr [0x01002c08]`, binaire sans PLT).
//
// Le script suit ce premier argument, désassemble l'adresse trouvée, y crée la
// fonction et la nomme `main`. Il n'écrit rien dans le C exporté : c'est le
// modèle de programme qui gagne la fonction, donc `ExportModel.java` la voit.
//
// Ordre : ce script passe **avant** `ExportModel.java` dans les `-postScript`.
// @category Ultraviolet

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class CreateMainFromEntry extends GhidraScript {

    /** Nombre d'instructions parcourues depuis l'entrée avant d'abandonner. */
    private static final int SCAN_LIMIT = 400;
    /** Profondeur de remontée pour trouver le `RDI` du `__libc_start_main`. */
    private static final int BACK_LIMIT = 24;

    @Override
    public void run() throws Exception {
        if (findMain() != null) {
            Function main = findMain();
            println("CreateMainFromEntry: main=" + main.getEntryPoint() + " exists");
            return;
        }

        Address entry = entryPoint();
        if (entry == null) {
            println("CreateMainFromEntry: main=not-found");
            return;
        }
        ensureInstruction(entry);

        Address call = findLibcStartMainCall(entry);
        if (call == null) {
            println("CreateMainFromEntry: main=not-found (no __libc_start_main call from " + entry + ")");
            return;
        }
        Address candidate = firstArgumentOf(call);
        if (candidate == null || candidate.getOffset() == 0) {
            println("CreateMainFromEntry: main=not-found (no RDI constant before " + call + ")");
            return;
        }

        // Désassembler **avant** de créer : sinon `CreateFunctionCmd` refuse avec
        // « may not be created on defined data » (prouvé en R0.2).
        ensureInstruction(candidate);

        Function existing = currentProgram.getFunctionManager().getFunctionAt(candidate);
        if (existing != null) {
            if (!"main".equals(existing.getName())) {
                existing.setName("main", SourceType.ANALYSIS);
            }
            println("CreateMainFromEntry: main=" + candidate + " exists");
            return;
        }

        CreateFunctionCmd create = new CreateFunctionCmd(candidate);
        if (!create.applyTo(currentProgram)) {
            println("CreateMainFromEntry: main=" + candidate + " not-found (" + create.getStatusMsg() + ")");
            return;
        }
        Function created = currentProgram.getFunctionManager().getFunctionAt(candidate);
        if (created == null) {
            println("CreateMainFromEntry: main=" + candidate + " not-found");
            return;
        }
        created.setName("main", SourceType.ANALYSIS);
        println("CreateMainFromEntry: main=" + candidate + " created");
    }

    /** La fonction `main` existe-t-elle déjà (par son nom) ? */
    private Function findMain() {
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if ("main".equals(function.getName())) return function;
        }
        return null;
    }

    /**
     * Point d'entrée : celui qu'ELF déclare (`getExternalEntryPointIterator`),
     * sinon le symbole `entry` / `_start`. `Program.getEntryPoint()` n'existe
     * plus dans cette version de Ghidra.
     */
    private Address entryPoint() {
        // Le premier point d'entrée déclaré n'est pas forcément du code : sur
        // `/bin/ls`, l'itérateur rend une adresse de `.data` (`0x127280`) alors
        // que `_start` est à `0x106760`. On ne retient donc qu'un point d'entrée
        // situé dans un bloc **exécutable**.
        // Les symboles `entry` / `_start` d'abord : c'est ce que Ghidra pose sur
        // le point d'entrée ELF, et c'est plus fiable que l'itérateur (qui peut
        // rendre une adresse de données ou de thunk).
        for (String name : new String[] { "entry", "_start" }) {
            // `getGlobalSymbols` rend une **List** (pas un itérateur) ici.
            for (Symbol symbol : currentProgram.getSymbolTable().getGlobalSymbols(name)) {
                Address address = symbol.getAddress();
                if (address != null && !address.isExternalAddress() && isExecutable(address)) return address;
            }
        }
        var iterator = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (iterator.hasNext()) {
            Address candidate = iterator.next();
            if (isExecutable(candidate)) return candidate;
        }
        return null;
    }

    /** Vrai si l'adresse tombe dans un bloc de mémoire exécutable. */
    private boolean isExecutable(Address address) {
        var block = currentProgram.getMemory().getBlock(address);
        return block != null && block.isExecute();
    }

    /** Désassemble si l'adresse n'a pas encore d'instruction. */
    private void ensureInstruction(Address address) {
        if (currentProgram.getListing().getInstructionAt(address) != null) return;
        new DisassembleCommand(address, null, true).applyTo(currentProgram);
    }

    /**
     * Premier `CALL` vers `__libc_start_main` depuis l'entrée. Le binaire peut
     * ne pas avoir de PLT : on regarde les références de l'instruction, puis le
     * pointeur si l'opérande est un accès mémoire (`[0x…]`).
     */
    private Address findLibcStartMainCall(Address entry) {
        InstructionIterator iterator = currentProgram.getListing().getInstructions(entry, true);
        int visited = 0;
        while (iterator.hasNext() && visited++ < SCAN_LIMIT) {
            Instruction instruction = iterator.next();
            String mnemonic = instruction.getMnemonicString();
            if (!mnemonic.equalsIgnoreCase("CALL")) continue;
            if (targetsLibcStartMain(instruction)) return instruction.getAddress();
        }
        return null;
    }

    private boolean targetsLibcStartMain(Instruction instruction) {
        // Cas le plus courant d'un binaire à PLT : Ghidra écrit le nom résolu
        // dans le texte de l'instruction (`CALL 0x… <__libc_start_main>`).
        if (instruction.toString().contains("__libc_start_main")) return true;
        for (Reference reference : instruction.getReferencesFrom()) {
            Address to = reference.getToAddress();
            if (to == null) continue;
            if (isLibcStartMain(to)) return true;
            // `call qword ptr [0x…]` : la cible réelle est le pointeur stocké là.
            try {
                Address pointee = to.getNewAddress(currentProgram.getMemory().getLong(to));
                if (isLibcStartMain(pointee)) return true;
            } catch (Exception ignored) {
                // Adresse non lisible : ce n'est pas notre appel.
            }
        }
        return false;
    }

    private boolean isLibcStartMain(Address address) {
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(address);
        if (symbol != null && symbol.getName().contains("__libc_start_main")) return true;
        for (Symbol other : currentProgram.getSymbolTable().getSymbols(address)) {
            if (other.getName().contains("__libc_start_main")) return true;
        }
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        return function != null && function.getName().contains("__libc_start_main");
    }

    /**
     * Constante chargée dans `RDI` juste avant l'appel : `LEA RDI,[0x…]` ou
     * `MOV RDI, imm`. C'est le premier argument de `__libc_start_main`, donc
     * l'adresse de `main`.
     */
    private Address firstArgumentOf(Address call) {
        Instruction instruction = currentProgram.getListing().getInstructionBefore(call);
        for (int step = 0; instruction != null && step < BACK_LIMIT; step++) {
            String mnemonic = instruction.getMnemonicString().toUpperCase();
            if ((mnemonic.equals("LEA") || mnemonic.equals("MOV")) && writesRdi(instruction)) {
                Address value = constantOf(instruction);
                if (value != null) return value;
            }
            // Un `CALL` rencontré avant : on a quitté le bloc de `entry`.
            if (mnemonic.equals("CALL") || mnemonic.equals("RET")) return null;
            instruction = currentProgram.getListing().getInstructionBefore(instruction.getAddress());
        }
        return null;
    }

    private boolean writesRdi(Instruction instruction) {
        return instruction.getDefaultOperandRepresentation(0) != null
            && instruction.getDefaultOperandRepresentation(0).toUpperCase().contains("RDI");
    }

    /** Constante de l'instruction, qu'elle soit une adresse ou un scalaire. */
    private Address constantOf(Instruction instruction) {
        Object[] objects = instruction.getOpObjects(1);
        for (Object object : objects) {
            if (object instanceof Address address) return address;
            if (object instanceof Scalar scalar) {
                long value = scalar.getUnsignedValue();
                if (value == 0) continue;
                return instruction.getAddress().getNewAddress(value);
            }
        }
        // Un `LEA` peut n'exposer qu'une référence.
        for (Reference reference : instruction.getReferencesFrom()) {
            Address to = reference.getToAddress();
            if (to != null) return to;
        }
        return null;
    }
}
