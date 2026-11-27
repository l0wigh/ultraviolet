#!/usr/bin/env node
/**
 * Import des échantillons RÉELS de rev.ng (binaire `ls`, projet `ls`).
 *
 * Source (lecture seule) : $UV_SAMPLES, par défaut
 *   ./spike/samples
 *
 * Le script :
 *   1. lit model.json (ou model.yaml) → YAML du modèle → section Functions ;
 *   2. sélectionne ~20 fonctions représentatives (toujours `0x404870`, renommée
 *      `spike_renamed_strlen`, plus l'entrée et des fonctions nommées réparties) ;
 *   3. extrait C et asm des tars d'artefacts (les tars complets du binaire) ;
 *   4. écrit public/samples/ : manifest complet (toutes les fonctions) + les
 *      fichiers des seules fonctions retenues + un repli générique.
 *
 * Les identifiants rev.ng sont des chemins (`/function/0x404870:Code_x86_64`) :
 * on garde l'identifiant intact dans le manifest (`id`) et on n'utilise que
 * l'adresse comme nom de fichier (`fileId`), parce qu'un `:` ou un `/` n'est pas
 * un caractère sûr dans un nom de fichier.
 */
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

const HERE = dirname(fileURLToPath(import.meta.url));
const WEB = resolve(HERE, "..");
const OUT = join(WEB, "public", "samples");
const SAMPLES = process.env.UV_SAMPLES ?? "./spike/samples";

const KEEP = Number(process.env.UV_KEEP ?? 20);
const ALWAYS = "0x404870:Code_x86_64"; // spike_renamed_strlen

/** Lecteur tar (ustar) minimal : entrées régulières, contenu texte UTF-8. */
function readTar(buffer) {
  const bytes = new Uint8Array(buffer);
  const decoder = new TextDecoder("utf-8");
  const entries = new Map();
  let offset = 0;
  while (offset + 512 <= bytes.length) {
    const header = bytes.subarray(offset, offset + 512);
    if (header.every((value) => value === 0)) break;
    const field = (start, length) => decoder.decode(header.subarray(start, start + length)).replace(/\0.*$/, "").trim();
    const name = field(0, 100);
    const prefix = field(345, 155);
    const size = Number.parseInt(field(124, 12), 8) || 0;
    const type = field(156, 1) || "0";
    const start = offset + 512;
    if (type === "0" || type === "") {
      const key = (prefix ? `${prefix}/${name}` : name).replace(/^\/+/, "");
      entries.set(key, decoder.decode(bytes.subarray(start, start + size)));
    }
    offset = start + Math.ceil(size / 512) * 512;
  }
  return entries;
}

async function readArtifact(name) {
  const path = join(SAMPLES, name);
  if (!existsSync(path)) throw new Error(`tar absent : ${path} (régénère-le avec spike/scripts/02-artifacts.sh)`);
  return readTar(await readFile(path));
}

function fileId(entry) {
  const address = entry.split(":")[0];
  return address.replace(/[^0-9a-zA-Z_]/g, "_");
}

async function main() {
  if (!existsSync(SAMPLES)) throw new Error(`dossier d'échantillons introuvable : ${SAMPLES}`);

  // 1. Modèle réel
  const modelJson = [join(SAMPLES, "model-after-rename.json"), join(SAMPLES, "model.json")].find((path) => existsSync(path));
  let epoch = null;
  let yaml;
  if (modelJson) {
    const payload = JSON.parse(await readFile(modelJson, "utf8"));
    epoch = payload.epoch ?? null;
    yaml = payload.model;
  } else {
    yaml = await readFile(join(SAMPLES, "model.yaml"), "utf8");
  }
  const doc = parseYaml(yaml);
  const functions = doc?.Functions ?? [];
  if (functions.length === 0) throw new Error("aucune entrée `Functions` dans le modèle");

  // 2. Sélection : toujours strlen, l'entrée, puis des fonctions nommées réparties
  const entries = functions.map((fn) => fn.Entry).filter(Boolean);
  const named = functions.filter((fn) => fn.Name).map((fn) => fn.Entry);
  const picked = new Set([ALWAYS]);
  if (entries[0]) picked.add(entries[0]);
  const namedSpread = named.filter((_, index) => index % Math.max(1, Math.floor(named.length / (KEEP - picked.size))) === 0);
  for (const entry of namedSpread) {
    if (picked.size >= KEEP) break;
    picked.add(entry);
  }
  for (const entry of entries) {
    if (picked.size >= KEEP) break;
    picked.add(entry);
  }

  // 3. Artefacts réels
  const c = await readArtifact("artifact-emit-c-all.tar");
  const asm = await readArtifact("artifact-disassemble-all.tar");

  await rm(join(OUT, "c"), { recursive: true, force: true });
  await rm(join(OUT, "disassembly"), { recursive: true, force: true });
  await mkdir(join(OUT, "c"), { recursive: true });
  await mkdir(join(OUT, "disassembly"), { recursive: true });

  const imported = [];
  const missing = [];
  for (const entry of picked) {
    const key = `function/${entry}`;
    const id = fileId(entry);
    const renamed = join(SAMPLES, "extracted", "artifact-emit-c-after-rename", key);
    const cText = existsSync(renamed) ? await readFile(renamed, "utf8") : c.get(key);
    const asmText = asm.get(key);
    if (!cText || !asmText) {
      missing.push(entry);
      continue;
    }
    await writeFile(join(OUT, "c", `${id}.html`), cText);
    await writeFile(join(OUT, "disassembly", `${id}.html`), asmText);
    imported.push({ entry, id });
  }

  // 4. Repli générique (les fonctions du manifest sans fichiers embarqués)
  await writeFile(
    join(OUT, "c", "_fallback.html"),
    '<div><span data-token="c.comment">/* contenu non embarqué dans l’échantillon — relancer web/scripts/import-samples.mjs pour l’ajouter */</span></div>\n',
  );
  await writeFile(
    join(OUT, "disassembly", "_fallback.html"),
    '<div><span data-token="indentation">    </span><span data-token="asm.mnemonic">ret</span></div>\n',
  );

  const importedMap = new Map(imported.map((item) => [item.entry, item.id]));
  const manifest = {
    binary: "ls",
    binaryDetail: "ELF x86-64 PIE, strippé — //bin/ls",
    origin: `rev.ng daemon, projet « ls », epoch ${epoch ?? "?"} — spike/samples de ultraviolet-backend (f880e5f)`,
    generatedBy: "web/scripts/import-samples.mjs",
    epoch,
    functions: functions.map((fn) => {
      const entry = fn.Entry;
      const address = entry.split(":")[0];
      return {
        id: `/function/${entry}`,
        name: fn.Name ?? address,
        address,
        size: 0,
        kind: entry.includes(":Code_") ? "function" : "imported",
        ...(importedMap.has(entry) ? { fileId: importedMap.get(entry) } : {}),
      };
    }),
  };
  await writeFile(join(OUT, "manifest.json"), `${JSON.stringify(manifest, null, 1)}\n`);

  console.log(`manifest : ${manifest.functions.length} fonctions (epoch ${epoch})`);
  console.log(`embarquées : ${imported.length} fonctions × 2 fichiers (C, asm)`);
  if (missing.length) console.log(`sans artefact : ${missing.length} → ${missing.slice(0, 5).join(", ")}`);
  console.log(`exemple : ${imported[0]?.entry} → c/${imported[0]?.id}.html`);
}

await main();
