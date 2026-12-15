// Écrit le fichier d'origine du programme (les octets que Ghidra a importés) dans le chemin donné.
//
// POURQUOI (G13) : une archive `.gzf` ne contient pas l'exécutable, mais Ghidra en garde les octets d'origine
// (`FileBytes`) dans le programme. Le service lit ces octets (carte d'adresses, listing linéaire, hexdump) : sans
// eux, un projet restauré depuis une archive n'afficherait aucun listing. Archive sans octets d'origine : rien
// n'est écrit et le service garde l'archive telle quelle.
//
// Argument : le chemin du fichier à écrire. Ce script passe **avant** `ExportModel.java`.
// @category Ultraviolet

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.util.List;

public class ExtractOriginalFile extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("ExtractOriginalFile : chemin de sortie manquant");
            return;
        }
        List<FileBytes> all = currentProgram.getMemory().getAllFileBytes();
        FileBytes best = null;
        for (FileBytes fb : all) {
            if (best == null || fb.getSize() > best.getSize()) best = fb;
        }
        if (best == null || best.getSize() <= 0) {
            println("ExtractOriginalFile : aucun octet d'origine dans ce programme");
            return;
        }
        byte[] buffer = new byte[1 << 20];
        long size = best.getSize();
        try (OutputStream out = new FileOutputStream(args[0])) {
            for (long offset = 0; offset < size; ) {
                int count = (int) Math.min(buffer.length, size - offset);
                int read = best.getOriginalBytes(offset, buffer, 0, count);
                if (read <= 0) throw new java.io.IOException("lecture des octets d'origine interrompue à " + offset);
                out.write(buffer, 0, read);
                offset += read;
            }
        }
        println("ExtractOriginalFile : " + size + " octets écrits dans " + args[0]);
    }
}
