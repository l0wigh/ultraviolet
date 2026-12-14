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
// Stratégies (la première qui trouve gagne) :
//   1. `x86-64-rdi`  : valeur de RDI (LEA/MOV) avant l'appel à `__libc_start_main` ;
//   2. `generic-ref` : x86 32 bits, ARM (Thumb), AArch64… — en remontant depuis
//      l'appel, dernière instruction dont une référence sortante (DATA/PARAM, y
//      compris résolue à travers la GOT) vise de la mémoire exécutable hors de `entry`.
// Binaire brut ARM Cortex-M (pas de `entry`) : `Reset_Handler` d'après la table
// de vecteurs (mot 1), si le programme n'a aucune fonction.
//
// Ordre : ce script passe **avant** `ExportModel.java` dans les `-postScript`.
// @category Ultraviolet

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;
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
            println("CreateMainFromEntry: main=" + main.getEntryPoint() + " exists (strategy=existing)");
            return;
        }

        Address entry = entryPoint();
        if (entry == null) {
            // Binaire brut sans symbole `entry` : cas Cortex-M uniquement.
            if (createCortexMResetHandler()) return;
            println("CreateMainFromEntry: main=not-found");
            return;
        }
        ensureInstruction(entry);

        Address call = findLibcStartMainCall(entry);
        if (call == null) {
            println("CreateMainFromEntry: main=not-found (no __libc_start_main call from " + entry + ")");
            return;
        }
        String strategy = "x86-64-rdi";
        boolean thumb = false;
        Address candidate = firstArgumentOf(call);
        if (candidate != null && candidate.getOffset() == 0) candidate = null;
        if (candidate == null) {
            // Stratégie générique : x86 32 bits, ARM, AArch64…
            strategy = "generic-ref";
            candidate = genericMainCandidate(entry, call);
            if (candidate == null) {
                println("CreateMainFromEntry: main=not-found (no RDI constant nor code reference before " + call + ")");
                return;
            }
            // ARM : une adresse de code impaire porte le bit Thumb (ISA mode).
            if (isArm() && (candidate.getOffset() & 1L) != 0) {
                thumb = true;
                candidate = candidate.getNewAddress(candidate.getOffset() & ~1L);
            }
        }
        if (thumb) setThumbMode(candidate);

        // Désassembler **avant** de créer : sinon `CreateFunctionCmd` refuse avec
        // « may not be created on defined data » (prouvé en R0.2).
        ensureInstruction(candidate);

        Function existing = currentProgram.getFunctionManager().getFunctionAt(candidate);
        if (existing != null) {
            if (!"main".equals(existing.getName())) {
                existing.setName("main", SourceType.ANALYSIS);
            }
            println("CreateMainFromEntry: main=" + candidate + " exists (strategy=" + strategy + ")");
            return;
        }

        CreateFunctionCmd create = new CreateFunctionCmd(candidate);
        if (!create.applyTo(currentProgram)) {
            println("CreateMainFromEntry: main=" + candidate + " not-found (strategy=" + strategy + ": " + create.getStatusMsg() + ")");
            return;
        }
        Function created = currentProgram.getFunctionManager().getFunctionAt(candidate);
        if (created == null) {
            println("CreateMainFromEntry: main=" + candidate + " not-found");
            return;
        }
        created.setName("main", SourceType.ANALYSIS);
        println("CreateMainFromEntry: main=" + candidate + " created (strategy=" + strategy
            + (thumb ? ", thumb" : "") + ")");
    }

    // ------------------------------------------------------------------
    // Stratégie générique
    // ------------------------------------------------------------------

    /** Noms de symboles qui ne sont jamais `main` (autres arguments de `__libc_start_main`). */
    private static final java.util.Set<String> NOT_MAIN = new java.util.HashSet<>(java.util.Arrays.asList(
        "__libc_csu_init", "__libc_csu_fini", "_init", "_fini", "_dl_relocate_static_pie",
        "__libc_start_main", "_start", "entry", "__do_global_dtors_aux", "frame_dummy"));

    private boolean isArm() {
        return currentProgram.getLanguageID().toString().startsWith("ARM:");
    }

    /**
     * Remonte depuis l'appel (exclu) : première instruction (donc la dernière avant
     * l'appel) dont une référence DATA/PARAM vise du code exécutable hors `entry`.
     * Seconde passe : référence READ vers un pointeur (GOT) dont la valeur vise du code.
     */
    private Address genericMainCandidate(Address entry, Address call) {
        for (int pass = 0; pass < 2; pass++) {
            Instruction instruction = currentProgram.getListing().getInstructionBefore(call);
            for (int step = 0; instruction != null && step < BACK_LIMIT; step++) {
                if (instruction.getAddress().compareTo(entry) < 0) break;
                // Quitter le bloc de `entry` : un appel/retour/saut inconditionnel.
                ghidra.program.model.symbol.FlowType flow = instruction.getFlowType();
                if (flow.isCall() || flow.isTerminal() || (flow.isJump() && !flow.isConditional())) break;
                Address found = pass == 0 ? codeRefOf(instruction, entry, call) : gotRefOf(instruction, entry, call);
                if (found != null) return found;
                instruction = currentProgram.getListing().getInstructionBefore(instruction.getAddress());
            }
        }
        return null;
    }

    /** Référence DATA ou PARAM d'une instruction vers du code candidat. */
    private Address codeRefOf(Instruction instruction, Address entry, Address call) {
        for (Reference reference : instruction.getReferencesFrom()) {
            String type = reference.getReferenceType().toString();
            if (!type.equals("DATA") && !type.equals("PARAM")) continue;
            Address to = codeTarget(reference.getToAddress(), entry, call);
            if (to != null) return to;
        }
        return null;
    }

    /** Référence READ vers un pointeur (slot GOT) dont la valeur vise du code candidat. */
    private Address gotRefOf(Instruction instruction, Address entry, Address call) {
        for (Reference reference : instruction.getReferencesFrom()) {
            if (!reference.getReferenceType().toString().equals("READ")) continue;
            Address slot = reference.getToAddress();
            if (slot == null || slot.isExternalAddress() || slot.isStackAddress() || slot.isRegisterAddress()) continue;
            try {
                long pointer = currentProgram.getDefaultPointerSize() == 4
                    ? (currentProgram.getMemory().getInt(slot) & 0xffffffffL)
                    : currentProgram.getMemory().getLong(slot);
                Address to = codeTarget(slot.getNewAddress(pointer), entry, call);
                if (to != null) return to;
            } catch (Exception ignored) {
                // Slot illisible ou valeur hors espace d'adresses : pas un pointeur de code.
            }
        }
        return null;
    }

    /**
     * Normalise et filtre une cible : mémoire exécutable, hors de la fonction `entry`
     * (et de la plage entry..call), pas un symbole connu pour ne pas être `main`.
     * L'adresse rendue **garde** le bit Thumb éventuel (retiré par l'appelant).
     */
    private Address codeTarget(Address to, Address entry, Address call) {
        if (to == null || to.isExternalAddress() || to.isStackAddress() || to.isRegisterAddress()
            || !to.isMemoryAddress()) return null;
        Address plain = to;
        if (isArm() && (to.getOffset() & 1L) != 0) plain = to.getNewAddress(to.getOffset() & ~1L);
        if (!isExecutable(plain)) return null;
        if (plain.getOffset() == 0) return null;
        Function entryFunction = currentProgram.getFunctionManager().getFunctionContaining(entry);
        if (entryFunction != null && entryFunction.getBody().contains(plain)) return null;
        if (plain.compareTo(entry) >= 0 && plain.compareTo(call) <= 0) return null;
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(plain);
        if (symbol != null && NOT_MAIN.contains(symbol.getName())) return null;
        return to;
    }

    /** Pose `TMode = 1` sur l'adresse, comme Ghidra le fait au désassemblage Thumb. */
    private void setThumbMode(Address address) {
        Register tmode = currentProgram.getLanguage().getRegister("TMode");
        if (tmode == null) return;
        try {
            currentProgram.getProgramContext().setValue(tmode, address, address, BigInteger.ONE);
        } catch (Exception e) {
            println("CreateMainFromEntry: TMode non posé à " + address + " (" + e.getMessage() + ")");
        }
    }

    // ------------------------------------------------------------------
    // Binaire brut ARM Cortex-M
    // ------------------------------------------------------------------

    /**
     * `Raw Binary` Cortex-M sans fonction : le mot 1 de la table de vecteurs est le
     * reset handler (bit 0 = Thumb). Désassemble puis crée `Reset_Handler`.
     * @return vrai si le script a traité le cas (créé ou échoué avec message)
     */
    private boolean createCortexMResetHandler() throws Exception {
        if (!"Raw Binary".equals(currentProgram.getExecutableFormat())) return false;
        String language = currentProgram.getLanguageID().toString();
        if (!language.startsWith("ARM:LE:32:Cortex")) return false;
        if (currentProgram.getFunctionManager().getFunctionCount() > 0) return false;

        MemoryBlock first = null;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (block.isInitialized() && !block.isOverlay() && !block.isExternalBlock()) {
                first = block;
                break;
            }
        }
        if (first == null || first.getSize() < 8) return false;

        long word = currentProgram.getMemory().getInt(first.getStart().add(4)) & 0xffffffffL;
        if ((word & 1L) == 0) {
            println("CreateMainFromEntry: Reset_Handler=not-found (vector 1 = 0x" + Long.toHexString(word) + " sans bit Thumb)");
            return true;
        }
        Address handler = first.getStart().getNewAddress(word & ~1L);
        if (!isExecutable(handler)) {
            println("CreateMainFromEntry: Reset_Handler=not-found (" + handler + " hors mémoire exécutable)");
            return true;
        }
        setThumbMode(handler);
        disassemble(handler);
        Function function = createFunction(handler, "Reset_Handler");
        if (function == null) {
            println("CreateMainFromEntry: Reset_Handler=" + handler + " not-found (createFunction a échoué)");
            return true;
        }
        println("CreateMainFromEntry: Reset_Handler=" + handler + " created (strategy=cortex-m-vector, thumb)");
        return true;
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
            // `CALL` (x86), `bl`/`blx` (ARM, AArch64) : on se fie au type de flot.
            if (!instruction.getFlowType().isCall()) continue;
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
                long pointer = currentProgram.getDefaultPointerSize() == 4
                    ? (currentProgram.getMemory().getInt(to) & 0xffffffffL)
                    : currentProgram.getMemory().getLong(to);
                Address pointee = to.getNewAddress(pointer);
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
