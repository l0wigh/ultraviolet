/**
 * Identifiant de fonction **Rizin** : `/function/0x404d10:Code_x86_64`.
 *
 * Rizin garde cette forme (contrat docs/CONTRACT-rizin.md) ; elle n'est valable que pour lui. Un projet
 * Ghidra écrit `/function/0x…:<espace>` par `serviceFunctionId` (`ghidra-model.ts`), l'espace venant du
 * modèle. Aucun autre fichier ne doit écrire le suffixe `Code_x86_64`.
 */
export function rizinFunctionLocation(address: number): string {
	return `/function/0x${address.toString(16)}:Code_x86_64`;
}
