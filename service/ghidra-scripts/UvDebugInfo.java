// Infos de debug : DWARF d'un fichier de symboles séparé (`.debug`, G11, docs/CONTRACT-analysis.md §4 et §6).
// Helper du scriptPath (pas un script) : UvServer l'instancie une fois et lui passe `debuginfo.dwarf`.
//
// On fait ce que fait l'analyseur `DWARF` de Ghidra (DWARFProgram + DWARFImporter, options par défaut), mais les
// sections `.debug_*` viennent du fichier ELF donné et non de la mémoire du programme. Les adresses DWARF sont celles
// du binaire d'origine : Ghidra applique lui-même le décalage de base d'image (ElfLoader original image base).
//
// Transaction : l'import se fait dans une transaction dédiée (comme les autres éditions d'UvServer) ; un fichier qui
// n'apparie rien (aucune fonction ni aucun type appliqué, ou identifiant de build différent) annule tout et répond
// `debug-info-mismatch`. Succès : le programme est sauvegardé (hostSave).
import com.google.gson.JsonObject;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.format.dwarf.DWARFImportOptions;
import ghidra.app.util.bin.format.dwarf.DWARFImportSummary;
import ghidra.app.util.bin.format.dwarf.DWARFImporter;
import ghidra.app.util.bin.format.dwarf.DWARFProgram;
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

public class UvDebugInfo {
    private static final long MAX_SECTION = 1L << 30;
    private static final long SHF_COMPRESSED = 0x800;
    private static final int SHT_NOBITS = 8;
    private static final String DWARF_LOADED = "DWARF Loaded"; // la même propriété que l'analyseur : il ne réimportera pas

    private final UvServer host;

    UvDebugInfo(UvServer host) { this.host = host; }

    JsonObject run(String op, JsonObject req) throws Exception {
        if (!op.equals("debuginfo.dwarf")) throw new UvTypes.Fail("unknown-op", "Unknown operation: " + op);
        if (!req.has("path") || req.get("path").isJsonNull() || req.get("path").getAsString().isBlank()) {
            throw new UvTypes.Fail("invalid-request", "path is required");
        }
        File file = new File(req.get("path").getAsString());
        if (!file.isFile()) throw new UvTypes.Fail("file-not-found", "Debug file not found: " + file);
        Program program = host.getCurrentProgram();
        TaskMonitor monitor = host.getMonitor();

        Sections sections;
        try {
            sections = Sections.read(file);
        } catch (IOException e) {
            throw new UvTypes.Fail("debug-info-mismatch", "The file is not an ELF file with DWARF sections");
        }
        if (!sections.has("debug_info") || !sections.has("debug_abbrev")) {
            throw new UvTypes.Fail("debug-info-mismatch", "The file has no DWARF sections (.debug_info, .debug_abbrev)");
        }
        // Un identifiant de build présent des deux côtés doit être le même : sinon ce n'est pas le fichier de ce binaire.
        byte[] programBuildId = programBuildId(program);
        byte[] fileBuildId = sections.has("note.gnu.build-id") ? sections.bytes("note.gnu.build-id") : null;
        if (programBuildId != null && fileBuildId != null && !Arrays.equals(programBuildId, fileBuildId)) {
            throw new UvTypes.Fail("debug-info-mismatch", "The debug file belongs to a different build of this program (build id differs)");
        }

        host.hostCloseDecompiler(); // le programme va changer
        host.hostCloseTx(true);
        host.hostOpenTx(); // la transaction de l'import
        boolean committed = false;
        int functions;
        int types;
        try {
            int typesBefore = program.getDataTypeManager().getDataTypeCount(true);
            Map<Long, String> before = signatures(program);
            DWARFImportOptions options = new DWARFImportOptions();
            DWARFImportSummary summary;
            try (DWARFProgram dwarf = new DWARFProgram(program, options, new SeparateSections(sections))) {
                dwarf.init(monitor);
                summary = new DWARFImporter(dwarf, monitor).performImport();
            }
            // Comptage : `functions` = fonctions dont le nom, la signature ou l'origine de la signature a changé
            // (le compteur funcsAdded du résumé de Ghidra n'est jamais incrémenté) ; `types` = types ajoutés au
            // gestionnaire (compteur dataTypesAdded du résumé, repli : écart du nombre de types).
            Map<Long, String> after = signatures(program);
            functions = 0;
            for (Map.Entry<Long, String> entry : after.entrySet()) {
                if (!entry.getValue().equals(before.get(entry.getKey()))) functions++;
            }
            int added = summary(summary, "dataTypesAdded");
            types = added >= 0 ? added : Math.max(0, program.getDataTypeManager().getDataTypeCount(true) - typesBefore);
            if (functions == 0 && types <= 0 && !hasDwarfSignature(program)) {
                throw new UvTypes.Fail("debug-info-mismatch", "No function or type of the debug file matches this program");
            }
            Options info = program.getOptions(Program.PROGRAM_INFO);
            info.setBoolean(DWARF_LOADED, true);
            committed = true;
        } finally {
            host.hostCloseTx(committed); // échec : l'import à moitié fait est annulé
            try {
                if (committed) host.hostSave();
            } finally {
                host.hostOpenTx(); // jamais de session sans transaction ouverte
            }
        }
        System.out.flush();
        JsonObject body = new JsonObject();
        body.addProperty("functions", functions);
        body.addProperty("types", types);
        return body;
    }

    /** Compteurs du résumé de Ghidra (champs de visibilité paquet) ; -1 si illisibles. */
    private static int summary(DWARFImportSummary summary, String field) {
        try {
            Field f = DWARFImportSummary.class.getDeclaredField(field);
            f.setAccessible(true);
            return f.getInt(summary);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return -1;
        }
    }

    /** Entrée de la fonction → « nom | prototype | origine de la signature » (image avant/après l'import). */
    private static Map<Long, String> signatures(Program program) {
        Map<Long, String> map = new HashMap<>();
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            if (function.isExternal()) continue;
            map.put(function.getEntryPoint().getOffset(),
                function.getName() + "|" + function.getPrototypeString(false, false) + "|" + function.getSignatureSource());
        }
        return map;
    }

    /** Vrai si une fonction porte déjà une signature issue de DWARF (import déjà fait : rien de neuf, mais pas de désaccord). */
    private static boolean hasDwarfSignature(Program program) {
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            if (!function.isExternal() && function.getSignatureSource() == ghidra.program.model.symbol.SourceType.IMPORTED) return true;
        }
        return false;
    }

    /** Contenu de `.note.gnu.build-id` du programme (null s'il n'y en a pas). */
    private static byte[] programBuildId(Program program) {
        MemoryBlock block = program.getMemory().getBlock(".note.gnu.build-id");
        if (block == null || !block.isInitialized() || block.getSize() > 4096) return null;
        try {
            byte[] bytes = new byte[(int) block.getSize()];
            block.getBytes(block.getStart(), bytes);
            return bytes;
        } catch (Exception e) {
            return null;
        }
    }

    // ---------------------------------------------------------------- sections du fichier séparé

    /** Les sections d'un ELF (32 ou 64 bits, les deux boutismes) : nom sans point initial → octets (décompressés si SHF_COMPRESSED). */
    private static final class Sections {
        private final Map<String, byte[]> data = new HashMap<>();

        static Sections read(File file) throws IOException {
            Sections result = new Sections();
            try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
                byte[] ident = new byte[16];
                if (in.length() < 64 || in.read(ident) != 16 || ident[0] != 0x7f || ident[1] != 'E' || ident[2] != 'L' || ident[3] != 'F') {
                    throw new IOException("not an ELF file");
                }
                boolean is64 = ident[4] == 2;
                ByteOrder order = ident[5] == 2 ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
                ByteBuffer header = ByteBuffer.allocate(is64 ? 48 : 36).order(order);
                in.readFully(header.array());
                long shoff = is64 ? header.getLong(24 - 16) : header.getInt(32 - 16) & 0xffffffffL;
                int shentsize = header.getShort((is64 ? 58 : 46) - 16) & 0xffff;
                int shnum = header.getShort((is64 ? 60 : 48) - 16) & 0xffff;
                int shstrndx = header.getShort((is64 ? 62 : 50) - 16) & 0xffff;
                if (shoff == 0 || shnum == 0 || shentsize < (is64 ? 64 : 40)) throw new IOException("no section headers");
                List<long[]> headers = new ArrayList<>(); // nameOff, type, flags, offset, size
                for (int i = 0; i < shnum; i++) {
                    ByteBuffer sh = ByteBuffer.allocate(shentsize).order(order);
                    in.seek(shoff + (long) i * shentsize);
                    in.readFully(sh.array());
                    if (is64) {
                        headers.add(new long[] {sh.getInt(0) & 0xffffffffL, sh.getInt(4), sh.getLong(8), sh.getLong(24), sh.getLong(32)});
                    } else {
                        headers.add(new long[] {sh.getInt(0) & 0xffffffffL, sh.getInt(4), sh.getInt(8) & 0xffffffffL,
                            sh.getInt(16) & 0xffffffffL, sh.getInt(20) & 0xffffffffL});
                    }
                }
                if (shstrndx >= headers.size()) throw new IOException("bad section name table");
                long[] strtab = headers.get(shstrndx);
                if (strtab[4] > MAX_SECTION) throw new IOException("section name table too large");
                byte[] names = new byte[(int) strtab[4]];
                in.seek(strtab[3]);
                in.readFully(names);
                for (long[] h : headers) {
                    int start = (int) h[0];
                    if (start >= names.length) continue;
                    int end = start;
                    while (end < names.length && names[end] != 0) end++;
                    String name = new String(names, start, end - start, java.nio.charset.StandardCharsets.ISO_8859_1);
                    String key = normalize(name);
                    if (!(key.startsWith("debug_") || key.startsWith("zdebug_") || key.equals("note.gnu.build-id"))) continue;
                    if (h[1] == SHT_NOBITS || h[4] <= 0 || h[4] > MAX_SECTION || h[3] + h[4] > in.length()) continue;
                    byte[] bytes = new byte[(int) h[4]];
                    in.seek(h[3]);
                    in.readFully(bytes);
                    if ((h[2] & SHF_COMPRESSED) != 0) bytes = inflateChdr(bytes, order, is64);
                    result.data.put(key, bytes);
                }
            }
            return result;
        }

        private static byte[] inflateChdr(byte[] bytes, ByteOrder order, boolean is64) throws IOException {
            ByteBuffer b = ByteBuffer.wrap(bytes).order(order);
            int type = b.getInt(0);
            long size = is64 ? b.getLong(8) : b.getInt(4) & 0xffffffffL;
            int header = is64 ? 24 : 12;
            if (type != 1 || size <= 0 || size > MAX_SECTION) throw new IOException("unsupported compressed section");
            Inflater inflater = new Inflater();
            try {
                inflater.setInput(bytes, header, bytes.length - header);
                byte[] out = new byte[(int) size];
                int n = 0;
                while (n < out.length && !inflater.finished()) {
                    int got = inflater.inflate(out, n, out.length - n);
                    if (got == 0 && (inflater.needsInput() || inflater.needsDictionary())) break;
                    n += got;
                }
                if (n != out.length) throw new IOException("truncated compressed section");
                return out;
            } catch (DataFormatException e) {
                throw new IOException("corrupt compressed section", e);
            } finally {
                inflater.end();
            }
        }

        /** `.debug_info`, `__debug_info`, `.zdebug_info` → `debug_info` (les `.zdebug` sont ignorés : non compressés par zlib-gnu ici). */
        static String normalize(String name) {
            String n = name;
            while (n.startsWith(".") || n.startsWith("_")) n = n.substring(1);
            return n;
        }

        boolean has(String name) { return data.containsKey(normalize(name)); }

        byte[] bytes(String name) { return data.get(normalize(name)); }
    }

    /** Le fournisseur de sections que DWARFProgram attend, adossé aux sections du fichier séparé. */
    private static final class SeparateSections implements DWARFSectionProvider {
        private final Sections sections;

        SeparateSections(Sections sections) { this.sections = sections; }

        @Override
        public boolean hasSection(String... names) {
            for (String name : names) {
                if (!sections.has(name)) return false;
            }
            return true;
        }

        @Override
        public ByteProvider getSectionAsByteProvider(String name, TaskMonitor monitor) throws IOException {
            byte[] bytes = sections.bytes(name);
            return bytes == null ? null : new ByteArrayProvider(bytes);
        }

        @Override
        public void close() {
            // rien à fermer : les octets sont en mémoire
        }
    }
}
