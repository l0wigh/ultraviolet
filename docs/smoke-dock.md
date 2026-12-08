# Smoke réel du mode `rz>` (lot 3 design v3)

Image jetable (service + dist du lot), projet Rizin `provebin` (ELF x86-64, 16 Ko), `POST /api/uv/command` avec `mode:"rz"`.

| Ligne | HTTP | Résultat |
| --- | --- | --- |
| `afl` | 200 | liste des 18 fonctions (`0x00401000 3 23 sym._init` …) |
| `px 32 @ 0x401000` | 200 | 32 octets : `4883 ec08 488b 05d5 2f00 0048 85c0 7402` / `ffd0 4883 c408 c300 0000 0000 0000 0000` |
| `w 90 @ 0x401000` | 403 | `forbidden-command` : commande `w` hors liste blanche |
| `!id` | 403 | `forbidden-command` : caractère `!` refusé |
| `afl; !id` | 403 | `forbidden-command` : enchaînement `;` refusé |
| `afl \| grep x` | 403 | `forbidden-command` : caractère `\|` refusé |
| `e asm.arch=arm` | 403 | `forbidden-command` : caractère `=` refusé |
| ``pd 5 @ `!id` `` | 403 | `forbidden-command` : caractère `` ` `` refusé |

Sur un projet rev.ng : `mode:"rz"` répond 422 `unsupported-for-engine` ("The rz> mode is only available for rizin projects.") et l'interface n'affiche aucune bascule uv/rz (invite `uv>` simple).
