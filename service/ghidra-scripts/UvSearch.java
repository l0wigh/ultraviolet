// Recherche multi-modes (bloc G10, docs/CONTRACT-search.md § 2) : les opérations `search.*` de la session Ghidra
// persistante (UvServer.java). Helper du scriptPath, comme UvSymbols.java : ce n'est pas un script, UvServer
// l'instancie à chaque requête. LECTURE SEULE : ni transaction ni sauvegarde. Les adresses échangées sont des
// adresses GHIDRA (`0x106920`).
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.plugin.assembler.AssemblySelector;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolution;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolutionResults;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;
import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.asm.wild.WildSleighAssembler;
import ghidra.asm.wild.WildSleighAssemblerBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.util.DefinedDataIterator;
import ghidra.util.task.TaskMonitor;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

public class UvSearch {
    private static final int PREVIEW_MAX = 200;
    private static final int MAX_PATTERN_BYTES = 256;

    /** Assembleur à jokers du langage du programme : sa grammaire coûte ≈ 60 s sur x86, construite une fois, en arrière-plan. */
    private static volatile java.util.concurrent.FutureTask<WildSleighAssemblerBuilder> builder;
    private static volatile String builderLanguage = "";

    /** Lance la construction du builder (idempotent, sans effet pour un langage sans Sleigh). */
    static synchronized void prewarm(Program program) {
        if (!(program.getLanguage() instanceof SleighLanguage)) return;
        String id = program.getLanguage().getLanguageID().getIdAsString();
        if (builder != null && id.equals(builderLanguage)) return;
        SleighLanguage language = (SleighLanguage) program.getLanguage();
        java.util.concurrent.FutureTask<WildSleighAssemblerBuilder> task = new java.util.concurrent.FutureTask<>(() -> new WildSleighAssemblerBuilder(language));
        Thread thread = new Thread(task, "uv-wild-assembler");
        thread.setDaemon(true);
        thread.start();
        builder = task;
        builderLanguage = id;
    }

    private final Program program;
    private final TaskMonitor monitor;
    private final Memory memory;
    private final Listing listing;

    /** Résultats d'une recherche, bornés par `limit`. */
    private static final class Hits {
        final JsonArray array = new JsonArray();
        final int limit;
        boolean truncated;

        Hits(int limit) { this.limit = limit; }

        /** `false` : plein (un résultat de plus existait). */
        boolean add(JsonObject hit) {
            if (array.size() >= limit) {
                truncated = true;
                return false;
            }
            array.add(hit);
            return true;
        }
    }

    public UvSearch(Program program, TaskMonitor monitor) {
        this.program = program;
        this.monitor = monitor;
        this.memory = program.getMemory();
        this.listing = program.getListing();
    }

    public static boolean handles(String op) {
        return op.startsWith("search.");
    }

    public JsonObject run(String op, JsonObject req) throws Exception {
        int limit = req.has("limit") ? Math.max(1, Math.min(req.get("limit").getAsInt(), 20000)) : 5001;
        Hits hits = new Hits(limit);
        switch (op) {
            case "search.bytes": bytes(req, hits); break;
            case "search.instruction": instruction(req, hits); break;
            case "search.scalar": scalar(req, hits); break;
            case "search.strings": strings(req, hits); break;
            case "search.text": text(req, hits); break;
            default: throw new UvTypes.Fail("invalid-request", "unknown search op " + op);
        }
        JsonObject body = new JsonObject();
        body.add("hits", hits.array);
        body.addProperty("truncated", hits.truncated);
        return body;
    }

    // ------------------------------------------------------------------ outils

    private static String str(JsonObject req, String key) throws UvTypes.Fail {
        if (!req.has(key) || req.get(key).isJsonNull()) throw new UvTypes.Fail("invalid-request", key + " is required");
        return req.get(key).getAsString();
    }

    private static boolean flag(JsonObject req, String key) {
        return req.has(key) && !req.get(key).isJsonNull() && req.get(key).getAsBoolean();
    }

    private static String hex(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    /** Début `[start, start+len)` ramené dans une fenêtre de PREVIEW_MAX caractères autour du résultat. */
    private static String[] window(String text, int start, int length) {
        String flat = text.replace('\r', ' ').replace('\n', ' ');
        if (flat.length() <= PREVIEW_MAX) return new String[] {flat, String.valueOf(start), String.valueOf(length)};
        int from = Math.max(0, Math.min(start - 40, flat.length() - PREVIEW_MAX));
        String cut = flat.substring(from, Math.min(flat.length(), from + PREVIEW_MAX));
        int newStart = start < 0 ? -1 : start - from;
        int newLength = newStart < 0 ? 0 : Math.min(length, cut.length() - newStart);
        return new String[] {cut, String.valueOf(newStart), String.valueOf(newLength)};
    }

    private JsonObject hit(Address address, String kind, String preview, int matchStart, int matchLength) {
        JsonObject hit = new JsonObject();
        hit.addProperty("address", hex(address));
        Function function = program.getFunctionManager().getFunctionContaining(address);
        hit.addProperty("function", function == null ? "" : function.getName());
        if (function != null) hit.addProperty("functionEntry", hex(function.getEntryPoint()));
        String[] cut = window(preview, matchStart, matchLength);
        hit.addProperty("preview", cut[0]);
        hit.addProperty("kind", kind);
        int start = Integer.parseInt(cut[1]);
        if (start >= 0 && Integer.parseInt(cut[2]) > 0) {
            hit.addProperty("matchStart", start);
            hit.addProperty("matchLength", Integer.parseInt(cut[2]));
        }
        return hit;
    }

    private String instructionText(Address address) {
        Instruction instruction = listing.getInstructionAt(address);
        return instruction == null ? null : instruction.toString();
    }

    /** Résultat de motif texte : sous-chaîne (casse ignorée) ou regex. */
    private static final class Matcher2 {
        final Pattern regex;
        final String needle;

        Matcher2(String query, boolean regex) throws UvTypes.Fail {
            if (regex) {
                try {
                    this.regex = Pattern.compile(query, Pattern.CASE_INSENSITIVE);
                } catch (PatternSyntaxException e) {
                    throw new UvTypes.Fail("invalid-regex", "Invalid regular expression \"" + query + "\": " + e.getDescription());
                }
                this.needle = null;
            } else {
                this.regex = null;
                this.needle = query.toLowerCase();
            }
        }

        /** `{start, length}` du premier résultat ou `null`. */
        int[] find(String text) {
            if (text == null) return null;
            if (regex != null) {
                Matcher m = regex.matcher(text);
                while (m.find()) {
                    if (m.end() > m.start()) return new int[] {m.start(), m.end() - m.start()};
                    if (m.start() == m.end() && text.isEmpty()) return null;
                }
                return null;
            }
            if (needle.isEmpty()) return null;
            int at = text.toLowerCase().indexOf(needle);
            return at < 0 ? null : new int[] {at, needle.length()};
        }
    }

    // ------------------------------------------------------------------ bytes

    /** `48 8b ?? 24` → `{bytes, masks}` ; erreurs `invalid-pattern`. */
    static byte[][] parseBytePattern(String query) throws UvTypes.Fail {
        String trimmed = query.trim();
        String[] tokens = trimmed.isEmpty() ? new String[0] : trimmed.split("\\s+");
        if (tokens.length == 0) throw new UvTypes.Fail("invalid-pattern", "Invalid byte pattern \"" + trimmed + "\": empty pattern");
        if (tokens.length > MAX_PATTERN_BYTES) {
            throw new UvTypes.Fail("invalid-pattern", "Invalid byte pattern \"" + trimmed + "\": longer than " + MAX_PATTERN_BYTES + " bytes");
        }
        byte[] bytes = new byte[tokens.length];
        byte[] masks = new byte[tokens.length];
        boolean anyFixed = false;
        for (int i = 0; i < tokens.length; i++) {
            String token = tokens[i];
            if (token.equals("??")) continue;
            if (token.matches("[0-9a-fA-F]{2}")) {
                bytes[i] = (byte) Integer.parseInt(token, 16);
                masks[i] = (byte) 0xff;
                anyFixed = true;
            } else if (token.matches("[0-9a-fA-F?]+") && token.length() % 2 == 1) {
                throw new UvTypes.Fail("invalid-pattern", "Invalid byte pattern \"" + trimmed + "\": odd number of hex nibbles at token " + (i + 1));
            } else {
                throw new UvTypes.Fail("invalid-pattern", "Invalid byte pattern \"" + trimmed + "\": unexpected token \"" + token + "\" at token " + (i + 1));
            }
        }
        if (!anyFixed) throw new UvTypes.Fail("invalid-pattern", "Invalid byte pattern \"" + trimmed + "\": all wildcards");
        return new byte[][] {bytes, masks};
    }

    private static String hexBytes(byte[] data) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            if (i > 0) out.append(' ');
            out.append(String.format("%02x", data[i] & 0xff));
        }
        return out.toString();
    }

    /** Adresses de début des occurrences de `(bytes, masks)` dans la mémoire chargée, ordre croissant. */
    private void scanMasked(byte[] bytes, byte[] masks, java.util.function.Predicate<Address> accept) throws Exception {
        AddressSetView set = memory.getLoadedAndInitializedAddressSet();
        for (AddressRange range : set) {
            Address start = range.getMinAddress();
            Address end = range.getMaxAddress();
            while (start != null && start.compareTo(end) <= 0) {
                monitor.checkCancelled();
                Address found = memory.findBytes(start, end, bytes, masks, true, monitor);
                if (found == null) break;
                if (!accept.test(found)) return;
                start = found.next();
            }
        }
    }

    private void bytes(JsonObject req, Hits hits) throws Exception {
        byte[][] pattern = parseBytePattern(str(req, "pattern"));
        byte[] bytes = pattern[0];
        byte[] masks = pattern[1];
        scanMasked(bytes, masks, found -> {
            try {
                byte[] actual = new byte[bytes.length];
                int read = memory.getBytes(found, actual);
                String head = hexBytes(read == actual.length ? actual : java.util.Arrays.copyOf(actual, read));
                String text = instructionText(found);
                String preview = text == null ? head : head + "  ; " + text;
                return hits.add(hit(found, "bytes", preview, 0, head.length()));
            } catch (ghidra.program.model.mem.MemoryAccessException e) {
                return true;
            }
        });
    }

    // ------------------------------------------------------------------ instruction

    private void instruction(JsonObject req, Hits hits) throws Exception {
        String pattern = str(req, "pattern").trim();
        if (pattern.isEmpty()) throw new UvTypes.Fail("invalid-pattern", "Invalid instruction pattern \"\": empty pattern");
        if (!(program.getLanguage() instanceof SleighLanguage)) {
            throw new UvTypes.Fail("assembler-unavailable", "Instruction search is not available for this language.");
        }
        WildSleighAssembler assembler;
        try {
            prewarm(program);
            assembler = builder.get().getAssembler(new AssemblySelector(), program);
        } catch (Exception e) {
            throw new UvTypes.Fail("assembler-unavailable", "Instruction search is not available for this language: " + e.getMessage());
        }
        Address at = program.getMinAddress();
        AssemblyResolutionResults results = null;
        String firstError = null;
        // L'assembleur de Ghidra est sensible à la casse (mnémonique et registres en majuscules, `ptr` en minuscules) :
        // on essaie d'abord la normalisation fine, puis le motif tel quel.
        List<String> candidates = new ArrayList<>();
        String fine = wildcards(pattern, (SleighLanguage) program.getLanguage());
        candidates.add(fine);
        candidates.add(wildcards(pattern, null));
        if (fine.contains("[") && !fine.toLowerCase().contains("ptr")) {
            // opérande mémoire sans taille : l'assembleur x86 la veut explicite, on essaie chaque taille et on fusionne
            for (String size : new String[] {"qword ptr ", "dword ptr ", "word ptr ", "byte ptr "}) candidates.add(fine.replace("[", size + "["));
        }
        boolean direct = false;
        for (String candidate : candidates) {
            if (direct && !candidate.contains("ptr ")) continue;
            try {
                AssemblyResolutionResults one = assembler.resolveLine(at, candidate);
                if (one == null || one.isEmpty()) continue;
                if (results == null) results = new AssemblyResolutionResults();
                results.absorb(one);
                if (!candidate.contains("ptr ") || candidate.equals(fine)) break; // forme directe valide : pas de variantes de taille
                direct = true;
            } catch (Exception e) {
                if (firstError == null) firstError = String.valueOf(e.getMessage()).split("\\n")[0];
            }
        }
        if (results == null || results.isEmpty()) {
            throw new UvTypes.Fail("invalid-pattern", "Invalid instruction pattern \"" + pattern + "\": " + (firstError == null ? "no encoding found for this language" : firstError));
        }
        // longueur → masque (hex) → valeurs masquées (hex) : une seule passe sur les instructions, quel que soit le nombre d'encodages
        java.util.Map<Integer, java.util.Map<String, Set<String>>> byLength = new java.util.HashMap<>();
        java.util.Map<String, byte[]> masks = new java.util.HashMap<>();
        for (AssemblyResolution resolution : results) {
            if (!(resolution instanceof AssemblyResolvedPatterns) || resolution.isError()) continue;
            AssemblyResolvedPatterns resolved = (AssemblyResolvedPatterns) resolution;
            AssemblyPatternBlock block = resolved.getInstruction();
            byte[] values = block.getValsAll();
            byte[] mask = block.getMaskAll();
            boolean anyFixed = false;
            for (byte m : mask) if (m != 0) anyFixed = true;
            if (!anyFixed) continue;
            byte[] masked = new byte[values.length];
            for (int i = 0; i < values.length; i++) masked[i] = (byte) (values[i] & mask[i]);
            String maskKey = hexBytes(mask);
            masks.put(maskKey, mask);
            byLength.computeIfAbsent(values.length, key -> new java.util.HashMap<>()).computeIfAbsent(maskKey, key -> new HashSet<>()).add(hexBytes(masked));
        }
        if (byLength.isEmpty()) {
            throw new UvTypes.Fail("invalid-pattern", "Invalid instruction pattern \"" + pattern + "\": no encoding found for this language");
        }
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = it.next();
            java.util.Map<String, Set<String>> lengthMasks = byLength.get(instruction.getLength());
            if (lengthMasks == null) continue;
            byte[] actual = instruction.getBytes();
            boolean matched = false;
            for (java.util.Map.Entry<String, Set<String>> entry : lengthMasks.entrySet()) {
                byte[] mask = masks.get(entry.getKey());
                byte[] masked = new byte[actual.length];
                for (int i = 0; i < actual.length; i++) masked[i] = (byte) (actual[i] & mask[i]);
                if (entry.getValue().contains(hexBytes(masked))) {
                    matched = true;
                    break;
                }
            }
            if (!matched) continue;
            String text = instruction.toString();
            if (!hits.add(hit(instruction.getMinAddress(), "instruction", text, 0, text.length()))) return;
        }
    }

    /**
     * `?` isolé → joker numéroté (`Q1`, `Q2`…) de l'assembleur à jokers ; avec un langage, le mnémonique et les registres
     * sont mis en majuscules (forme de Ghidra), les mots-clés (`qword`, `ptr`…) restent tels quels.
     */
    static String wildcards(String pattern, SleighLanguage language) {
        StringBuilder out = new StringBuilder();
        int n = 0;
        boolean mnemonicSeen = false;
        boolean bracket = false;
        for (int i = 0; i < pattern.length(); ) {
            char c = pattern.charAt(i);
            if (c == '?') {
                n++;
                out.append("`Q").append(n).append('`');
                i++;
                while (i < pattern.length() && pattern.charAt(i) == '?') i++; // `??` = un seul joker
            } else if (language != null && (Character.isLetter(c) || c == '_')) {
                int j = i;
                while (j < pattern.length() && (Character.isLetterOrDigit(pattern.charAt(j)) || pattern.charAt(j) == '_')) j++;
                String word = pattern.substring(i, j);
                boolean hexPrefix = i > 0 && pattern.charAt(i - 1) == 'x' || (i > 1 && pattern.substring(i - 2, i).equalsIgnoreCase("0x"));
                if (!mnemonicSeen) {
                    out.append(word.toUpperCase());
                    mnemonicSeen = true;
                } else if (!hexPrefix && language.getRegister(word.toUpperCase()) != null) {
                    out.append(word.toUpperCase());
                } else {
                    out.append(word);
                }
                i = j;
            } else {
                if (Character.isDigit(c)) {
                    // un nombre (y compris `0x1f`) : copié en entier, sans toucher aux lettres hexadécimales
                    int j = i;
                    while (j < pattern.length() && Character.isLetterOrDigit(pattern.charAt(j))) j++;
                    out.append(pattern, i, j);
                    i = j;
                    continue;
                }
                if (c == '[') bracket = true;
                if (c == ']') bracket = false;
                if (language != null && bracket && (c == '+' || c == '-')) {
                    out.append(' ').append(c).append(' '); // Ghidra écrit `[RSP + 0x18]` : les opérateurs sont des jetons
                    i++;
                    while (i < pattern.length() && pattern.charAt(i) == ' ') i++;
                } else {
                    out.append(c);
                    i++;
                }
            }
        }
        return out.toString();
    }

    // ------------------------------------------------------------------ scalar

    private static BigInteger decimal(JsonObject req, String key) throws UvTypes.Fail {
        try {
            return new BigInteger(str(req, key));
        } catch (NumberFormatException e) {
            throw new UvTypes.Fail("invalid-pattern", "Invalid scalar value for " + key + ": " + str(req, key));
        }
    }

    private void scalar(JsonObject req, Hits hits) throws Exception {
        BigInteger lo = decimal(req, "lo");
        BigInteger hi = decimal(req, "hi");
        if (lo.compareTo(hi) > 0) throw new UvTypes.Fail("invalid-pattern", "Invalid scalar range: the lower bound is above the upper bound");
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = it.next();
            Scalar found = null;
            int operands = instruction.getNumOperands();
            for (int op = 0; op < operands && found == null; op++) {
                for (Object object : instruction.getOpObjects(op)) {
                    if (!(object instanceof Scalar)) continue;
                    Scalar scalar = (Scalar) object;
                    BigInteger signed = BigInteger.valueOf(scalar.getSignedValue());
                    BigInteger unsigned = new BigInteger(Long.toUnsignedString(scalar.getUnsignedValue()));
                    if ((signed.compareTo(lo) >= 0 && signed.compareTo(hi) <= 0) || (unsigned.compareTo(lo) >= 0 && unsigned.compareTo(hi) <= 0)) {
                        found = scalar;
                        break;
                    }
                }
            }
            if (found == null) continue;
            String text = instruction.toString();
            int start = -1;
            int length = 0;
            String lowered = text.toLowerCase();
            for (String literal : new String[] {"0x" + Long.toHexString(found.getUnsignedValue()), "0x" + Long.toHexString(found.getSignedValue()), Long.toString(found.getSignedValue())}) {
                int at = lowered.indexOf(literal);
                if (at >= 0) {
                    start = at;
                    length = literal.length();
                    break;
                }
            }
            if (!hits.add(hit(instruction.getMinAddress(), "scalar", text, start, length))) return;
        }
    }

    // ------------------------------------------------------------------ strings

    private void strings(JsonObject req, Hits hits) throws Exception {
        String query = req.has("query") && !req.get("query").isJsonNull() ? req.get("query").getAsString() : "";
        Matcher2 filter = query.isEmpty() ? null : new Matcher2(query, flag(req, "regex"));
        int minLength = req.has("minLength") ? req.get("minLength").getAsInt() : 4;
        String encoding = req.has("encoding") && !req.get("encoding").isJsonNull() ? req.get("encoding").getAsString() : "ascii";
        if (!encoding.equals("ascii") && !encoding.equals("utf8") && !encoding.equals("utf16")) {
            throw new UvTypes.Fail("invalid-request", "encoding must be ascii, utf8 or utf16");
        }
        boolean referencedOnly = flag(req, "referencedOnly");
        for (Data data : DefinedDataIterator.byDataInstance(program, candidate -> candidate.hasStringValue())) {
            monitor.checkCancelled();
            StringDataInstance instance = StringDataInstance.getStringDataInstance(data);
            String value = instance.getStringValue();
            if (value == null || value.length() < minLength) continue;
            String charset = instance.getCharsetName() == null ? "" : instance.getCharsetName().toUpperCase();
            boolean wide = charset.startsWith("UTF-16") || charset.startsWith("UTF-32") || charset.startsWith("UCS");
            boolean plain = true;
            for (int i = 0; i < value.length(); i++) if (value.charAt(i) >= 0x80) { plain = false; break; }
            String actual = wide ? "utf16" : (plain ? "ascii" : "utf8");
            if (!actual.equals(encoding)) continue;
            if (referencedOnly && program.getReferenceManager().getReferenceCountTo(data.getMinAddress()) == 0) continue;
            int[] at = null;
            if (filter != null) {
                at = filter.find(value);
                if (at == null) continue;
            }
            String shown = value.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
            int start = -1;
            int length = 0;
            if (at != null && shown.length() == value.length()) {
                start = at[0];
                length = at[1];
            } else if (at != null) {
                // les échappements ont décalé les indices : on retrouve le littéral dans la version affichée
                int guess = shown.toLowerCase().indexOf(value.substring(at[0], at[0] + at[1]).toLowerCase());
                if (guess >= 0) {
                    start = guess;
                    length = at[1];
                }
            }
            if (!hits.add(hit(data.getMinAddress(), "string", shown, start, length))) return;
        }
    }

    // ------------------------------------------------------------------ text

    private void text(JsonObject req, Hits hits) throws Exception {
        String query = str(req, "query");
        Matcher2 matcher = new Matcher2(query, flag(req, "regex"));
        Set<String> scopes = new HashSet<>();
        if (req.has("scopes") && req.get("scopes").isJsonArray()) {
            for (com.google.gson.JsonElement element : req.getAsJsonArray("scopes")) scopes.add(element.getAsString());
        }
        if (scopes.contains("comments") && !comments(matcher, hits)) return;
        if (scopes.contains("labels") && !labels(matcher, hits)) return;
        if (scopes.contains("listing")) listing(matcher, hits);
    }

    private boolean comments(Matcher2 matcher, Hits hits) throws Exception {
        String[] keys = {"eol", "pre", "post", "plate", "repeatable"};
        CommentType[] types = {CommentType.EOL, CommentType.PRE, CommentType.POST, CommentType.PLATE, CommentType.REPEATABLE};
        AddressIterator it = listing.getCommentAddressIterator(program.getMemory(), true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Address at = it.next();
            CodeUnit unit = listing.getCodeUnitContaining(at);
            if (unit == null) continue;
            for (int i = 0; i < keys.length; i++) {
                String comment = unit.getComment(types[i]);
                if (comment == null || comment.isEmpty()) continue;
                // une ligne de commentaire par résultat : la première qui correspond
                for (String line : comment.split("\\R")) {
                    int[] found = matcher.find(line);
                    if (found == null) continue;
                    String prefix = "[" + keys[i] + "] ";
                    if (!hits.add(hit(unit.getMinAddress(), "comment", prefix + line, prefix.length() + found[0], found[1]))) return false;
                    break;
                }
            }
        }
        return true;
    }

    private boolean labels(Matcher2 matcher, Hits hits) throws Exception {
        TreeMap<Address, List<Symbol>> byAddress = new TreeMap<>();
        SymbolIterator it = program.getSymbolTable().getAllSymbols(false);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Symbol symbol = it.next();
            if (symbol.isExternal() || symbol.getSource() == SourceType.DEFAULT) continue;
            SymbolType type = symbol.getSymbolType();
            if (type != SymbolType.LABEL && type != SymbolType.FUNCTION) continue;
            byAddress.computeIfAbsent(symbol.getAddress(), key -> new ArrayList<>()).add(symbol);
        }
        for (java.util.Map.Entry<Address, List<Symbol>> entry : byAddress.entrySet()) {
            for (Symbol symbol : entry.getValue()) {
                String name = symbol.getName(true);
                int[] found = matcher.find(name);
                if (found == null) continue;
                if (!hits.add(hit(entry.getKey(), "label", name, found[0], found[1]))) return false;
            }
        }
        return true;
    }

    private boolean listing(Matcher2 matcher, Hits hits) throws Exception {
        for (CodeUnit unit : listing.getCodeUnits(true)) {
            monitor.checkCancelled();
            String text;
            if (unit instanceof Instruction) {
                text = unit.toString();
            } else if (unit instanceof Data) {
                Data data = (Data) unit;
                if (!data.isDefined()) continue;
                text = data.getMnemonicString() + " " + data.getDefaultValueRepresentation();
            } else {
                continue;
            }
            int[] found = matcher.find(text);
            if (found == null) continue;
            if (!hits.add(hit(unit.getMinAddress(), "listing", text, found[0], found[1]))) return false;
        }
        return true;
    }
}
