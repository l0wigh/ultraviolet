# Contrat — profondeur d'analyse Ghidra (`analysis`)

Statut : livré (branche `feat/ghidra-full-analysis`). Moteur : **ghidra** uniquement.

## Création de projet

`POST /api/uv/projects` (multipart) accepte un champ facultatif :

| Champ | Valeurs | Défaut |
|---|---|---|
| `analysis` | `"default"` \| `"full"` | `"default"` |

```bash
curl -F "file=@./ls" -F "engine=ghidra" -F "analysis=full" \
  http://127.0.0.1:7777/api/uv/projects
```

- `"default"` : analyse Ghidra telle quelle, **exactement comme avant** ce champ.
- `"full"` : analyseurs supplémentaires activés **avant** l'analyse (voir § Analyseurs).
- Valeur inconnue → `400 invalid-analysis` (`analysis must be "default" or "full"`).
- Le champ est **ignoré** sur `revng` et `rizin` (§ Choix) : le projet reste `default`.
- Aucune migration : les projets existants n'ont pas le champ et restent `default`,
  sans ré-analyse.

## Lecture

`GET /api/uv/projects` et `GET /api/uv/projects/:id` renvoient **toujours** `analysis`
(`"default"` pour tous les moteurs autres que ghidra, et pour les projets antérieurs
au champ). La réponse `201` de la création utilise la même vue.

```json
{
  "id": "1f2e…", "name": "ls", "engine": "ghidra", "analysis": "full",
  "status": "queued", "timeoutMs": 1800000, "size": 151336, "sha256": "833d6f…"
}
```

## Analyseurs activés par `full`

Le script de pré-analyse `service/ghidra-scripts/SetFullAnalysisOptions.java`
s'exécute en `-preScript` (après l'import, avant l'analyse) et appelle
`setAnalysisOption(program, "<nom exact>", "true")`.

Noms relevés dans **notre** version (Ghidra 12.2, 33 options d'analyse sur `/bin/ls`) :

| Option | Défaut 12.2 | `full` |
|---|---|---|
| `Decompiler Parameter ID` | `false` | **activée** |
| `Aggressive Instruction Finder` | `false` | **activée** |
| `Condense Filler Bytes` | `false` | **activée** |
| `Decompiler Switch Analysis` | `true` | déjà active |
| `Stack` | `true` | déjà active |
| `Variadic Function Signature Override` | `true` | déjà active |
| `GCC Exception Handlers` | `true` | déjà active |
| `Shared Return Calls` | `true` | déjà active |

Toute autre option de la liste demandée est **déjà active par défaut** dans 12.2 :
`full` ne les touche pas. Le log de l'analyse
(`<projet>/ghidra/analyze.log`) porte une ligne
`SetFullAnalysisOptions: ACTIVÉ: <nom>` par option réellement basculée, et
`ABSENT de cette version, ignoré: <nom>` si une version future retire l'une d'elles.

## Délai

`timeoutMs` du projet suit `UV_ANALYSIS_TIMEOUT_MS` (30 min par défaut). `full`
allonge l'analyse (mesures dans la PR) : le service applique un plancher de
**60 min** (`FULL_ANALYSIS_TIMEOUT_MS`) quand `analysis = "full"`, sans toucher
au délai des projets `default`.

## Choix : option ignorée hors ghidra

Sur `revng` et `rizin`, le champ est **accepté mais ignoré** (aucune erreur, aucune
persistance). Justification : `analysis` décrit un réglage d'analyse ghidra ; un
client qui envoie le même formulaire quel que soit le moteur ne doit pas être
cassé, et la réponse `analysis: "default"` dit explicitement que rien n'a été
appliqué. Une valeur **invalide** reste refusée (`400`) quel que soit le moteur,
pour ne pas laisser passer une faute de frappe.
