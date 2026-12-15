/**
 * Jeu d'instructions servi par `/code/disasm` dans les tests de la vue de
 * fonction : mêmes adresses que le désassemblage simulé historique (0x5000, pas
 * de 4, une ligne vide sur sept), pour que les assertions restent identiques.
 */
export const CODE_DISASM_FIXTURE = Array.from({ length: 40 }, (_, index) => {
  const address = `0x${(0x5000 + index * 4).toString(16)}`;
  if (index % 7 === 6) return { address, bytes: "90", mnemonic: "", operands: "" };
  if (index % 5 === 0) {
    return {
      address,
      bytes: "e8000000",
      mnemonic: "call",
      operands: "0x1010",
      kind: "call" as const,
      target: "0x1010",
      targetFunction: "/function/0x1010:Code_x86_64",
    };
  }
  return { address, bytes: "4889e5", mnemonic: "mov", operands: "rbp, rsp", kind: "other" as const };
});
