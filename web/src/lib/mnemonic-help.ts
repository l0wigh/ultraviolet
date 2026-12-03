/**
 * Explication courte des mnémoniques x86 / x86-64, façon « brief » de x64dbg
 * (demande de Thomas) : `mov` → `Move`, `jnz` → `Jump if not zero/not equal (ZF=0)`.
 *
 * Règles :
 *  - descriptions **courtes** (60 caractères au plus) et **exactes** (Intel SDM) ;
 *  - une entrée douteuse n'est pas mise : l'absence vaut mieux qu'une erreur ;
 *  - les alias de condition (`jnz`/`jne`, `jae`/`jnb`/`jnc`…) partagent la même
 *    description, et `setcc`/`cmovcc` reprennent la condition correspondante ;
 *  - le texte vient de trois moteurs : Ghidra écrit en MAJUSCULES, rizin en
 *    minuscules, rev.ng préfixe la ligne par un helper (`fn_0x…:Code_x86_64`).
 */

export interface MnemonicExplanation {
  /** Mnémonique reconnu (minuscules, préfixes retirés). */
  mnemonic: string;
  /** Forme courte, pour le commentaire (`; Move`). */
  short: string;
  /** Forme longue (une phrase), pour la bulle ; absente si rien de sûr. */
  long?: string;
}

/** Une entrée : description courte, puis forme longue facultative. */
type Entry = [short: string, long?: string];

/**
 * Table des mnémoniques. Volontairement limitée à ce qui est vérifiable :
 * arithmétique et logique, décalages, pile, contrôle de flux (toutes les
 * conditions), chaînes, conversions, divers, et le SSE/AVX courant.
 */
const TABLE: Record<string, Entry> = {
  /* --- déplacement de données --- */
  mov: ["Move", "Copies the source operand into the destination operand."],
  movabs: ["Move 64-bit immediate"],
  lea: ["Load effective address", "Computes the effective address of the source and stores it."],
  xchg: ["Exchange operands"],
  bswap: ["Byte swap", "Reverses the byte order of a 32- or 64-bit register."],
  xadd: ["Exchange and add"],
  cmpxchg: ["Compare and exchange"],
  "cmpxchg8b": ["Compare and exchange 8 bytes"],
  "cmpxchg16b": ["Compare and exchange 16 bytes"],

  /* --- conversions --- */
  movsx: ["Move with sign-extension"],
  movsxd: ["Move with sign-extension to 64-bit"],
  movzx: ["Move with zero-extension"],
  cbw: ["Sign-extend AL into AX"],
  cwde: ["Sign-extend AX into EAX"],
  cdqe: ["Sign-extend EAX into RAX"],
  cwd: ["Sign-extend AX into DX:AX"],
  cdq: ["Sign-extend EAX into EDX:EAX"],
  cqo: ["Sign-extend RAX into RDX:RAX"],

  /* --- arithmétique --- */
  add: ["Add"],
  adc: ["Add with carry"],
  sub: ["Subtract"],
  sbb: ["Subtract with borrow"],
  inc: ["Increment"],
  dec: ["Decrement"],
  neg: ["Two's complement negate"],
  cmp: ["Compare two operands (sets flags)", "Subtracts the source from the destination and sets the flags."],
  mul: ["Unsigned multiply"],
  imul: ["Signed multiply"],
  div: ["Unsigned divide"],
  idiv: ["Signed divide"],

  /* --- logique --- */
  and: ["Logical AND"],
  or: ["Logical OR"],
  xor: ["Logical exclusive OR", "Bitwise exclusive OR; `xor eax, eax` clears the register."],
  not: ["One's complement negate"],
  test: ["Logical compare (AND, sets flags)", "ANDs the operands, sets the flags, discards the result."],

  /* --- décalages et rotations --- */
  shl: ["Shift left"],
  sal: ["Shift left (same as shl)"],
  shr: ["Logical shift right"],
  sar: ["Arithmetic shift right"],
  rol: ["Rotate left"],
  ror: ["Rotate right"],
  rcl: ["Rotate left through carry"],
  rcr: ["Rotate right through carry"],
  shld: ["Double-precision shift left"],
  shrd: ["Double-precision shift right"],

  /* --- pile --- */
  push: ["Push onto stack"],
  pop: ["Pop from stack"],
  pushf: ["Push flags onto stack"],
  pushfd: ["Push 32-bit flags onto stack"],
  pushfq: ["Push 64-bit flags onto stack"],
  popf: ["Pop flags from stack"],
  popfd: ["Pop 32-bit flags from stack"],
  popfq: ["Pop 64-bit flags from stack"],
  leave: ["Release stack frame", "Copies RBP into RSP, then pops RBP."],
  enter: ["Build stack frame", "Pushes RBP, sets RBP to the frame, allocates locals."],

  /* --- contrôle de flux --- */
  call: ["Call procedure"],
  ret: ["Return from procedure"],
  retn: ["Return from procedure"],
  retf: ["Return from far procedure"],
  iret: ["Return from interrupt"],
  iretd: ["Return from interrupt"],
  iretq: ["Return from interrupt"],
  jmp: ["Unconditional jump"],
  loop: ["Decrement RCX, jump if not zero"],
  loope: ["Decrement RCX, jump if zero and ZF=1"],
  loopz: ["Decrement RCX, jump if zero and ZF=1"],
  loopne: ["Decrement RCX, jump if not zero and ZF=0"],
  loopnz: ["Decrement RCX, jump if not zero and ZF=0"],

  /* --- sauts conditionnels (jcc) --- */
  jo: ["Jump if overflow (OF=1)", "Jumps when the overflow flag is set."],
  jno: ["Jump if no overflow (OF=0)"],
  jb: ["Jump if below (CF=1)", "Unsigned comparison: jumps when the destination is below the source."],
  jc: ["Jump if below (CF=1)"],
  jnae: ["Jump if below (CF=1)"],
  jae: ["Jump if above or equal (CF=0)"],
  jnb: ["Jump if above or equal (CF=0)"],
  jnc: ["Jump if above or equal (CF=0)"],
  je: ["Jump if equal/zero (ZF=1)", "Jumps when the zero flag is set after a compare."],
  jz: ["Jump if equal/zero (ZF=1)", "Jumps when the zero flag is set after a compare."],
  jne: ["Jump if not zero/not equal (ZF=0)", "Jumps when the zero flag is clear."],
  jnz: ["Jump if not zero/not equal (ZF=0)", "Jumps when the zero flag is clear."],
  jbe: ["Jump if below or equal (CF=1 or ZF=1)"],
  jna: ["Jump if below or equal (CF=1 or ZF=1)"],
  ja: ["Jump if above (CF=0 and ZF=0)"],
  jnbe: ["Jump if above (CF=0 and ZF=0)"],
  js: ["Jump if sign (SF=1)"],
  jns: ["Jump if not sign (SF=0)"],
  jp: ["Jump if parity even (PF=1)"],
  jpe: ["Jump if parity even (PF=1)"],
  jnp: ["Jump if parity odd (PF=0)"],
  jpo: ["Jump if parity odd (PF=0)"],
  jl: ["Jump if less (SF<>OF)", "Signed comparison: jumps when the destination is less than the source."],
  jnge: ["Jump if less (SF<>OF)"],
  jge: ["Jump if greater or equal (SF=OF)"],
  jnl: ["Jump if greater or equal (SF=OF)"],
  jle: ["Jump if less or equal (ZF=1 or SF<>OF)"],
  jng: ["Jump if less or equal (ZF=1 or SF<>OF)"],
  jg: ["Jump if greater (ZF=0 and SF=OF)", "Signed comparison: greater than, and not equal."],
  jnle: ["Jump if greater (ZF=0 and SF=OF)"],
  jcxz: ["Jump if CX=0"],
  jecxz: ["Jump if ECX=0"],
  jrcxz: ["Jump if RCX=0"],

  /* --- setcc / cmovcc (mêmes conditions) --- */
  seto: ["Set byte if overflow (OF=1)"],
  setno: ["Set byte if no overflow (OF=0)"],
  setb: ["Set byte if below (CF=1)"],
  setc: ["Set byte if carry (CF=1)"],
  setnae: ["Set byte if not above or equal (CF=1)"],
  setae: ["Set byte if above or equal (CF=0)"],
  setnb: ["Set byte if not below (CF=0)"],
  setnc: ["Set byte if not carry (CF=0)"],
  sete: ["Set byte if equal (ZF=1)"],
  setz: ["Set byte if zero (ZF=1)"],
  setne: ["Set byte if not equal (ZF=0)"],
  setnz: ["Set byte if not zero (ZF=0)"],
  setbe: ["Set byte if below or equal (CF=1 or ZF=1)"],
  setna: ["Set byte if not above (CF=1 or ZF=1)"],
  seta: ["Set byte if above (CF=0 and ZF=0)"],
  setnbe: ["Set byte if not below or equal (CF=0 and ZF=0)"],
  sets: ["Set byte if sign (SF=1)"],
  setns: ["Set byte if not sign (SF=0)"],
  setp: ["Set byte if parity even (PF=1)"],
  setpe: ["Set byte if parity even (PF=1)"],
  setnp: ["Set byte if parity odd (PF=0)"],
  setpo: ["Set byte if parity odd (PF=0)"],
  setl: ["Set byte if less (SF<>OF)"],
  setnge: ["Set byte if not greater or equal (SF<>OF)"],
  setge: ["Set byte if greater or equal (SF=OF)"],
  setnl: ["Set byte if not less (SF=OF)"],
  setle: ["Set byte if less or equal (ZF=1 or SF<>OF)"],
  setng: ["Set byte if not greater (ZF=1 or SF<>OF)"],
  setg: ["Set byte if greater (ZF=0 and SF=OF)"],
  setnle: ["Set byte if not less or equal (ZF=0 and SF=OF)"],

  cmovo: ["Conditional move if overflow (OF=1)"],
  cmovno: ["Conditional move if no overflow (OF=0)"],
  cmovb: ["Conditional move if below (CF=1)"],
  cmovc: ["Conditional move if carry (CF=1)"],
  cmovnae: ["Conditional move if not above or equal (CF=1)"],
  cmovae: ["Conditional move if above or equal (CF=0)"],
  cmovnb: ["Conditional move if not below (CF=0)"],
  cmovnc: ["Conditional move if not carry (CF=0)"],
  cmove: ["Conditional move if equal (ZF=1)"],
  cmovz: ["Conditional move if zero (ZF=1)"],
  cmovne: ["Conditional move if not equal (ZF=0)"],
  cmovnz: ["Conditional move if not zero (ZF=0)"],
  cmovbe: ["Conditional move if below or equal (CF=1 or ZF=1)"],
  cmovna: ["Conditional move if not above (CF=1 or ZF=1)"],
  cmova: ["Conditional move if above (CF=0 and ZF=0)"],
  cmovnbe: ["Conditional move if not below or equal (CF=0 and ZF=0)"],
  cmovs: ["Conditional move if sign (SF=1)"],
  cmovns: ["Conditional move if not sign (SF=0)"],
  cmovp: ["Conditional move if parity even (PF=1)"],
  cmovpe: ["Conditional move if parity even (PF=1)"],
  cmovnp: ["Conditional move if parity odd (PF=0)"],
  cmovpo: ["Conditional move if parity odd (PF=0)"],
  cmovl: ["Conditional move if less (SF<>OF)"],
  cmovnge: ["Conditional move if not greater or equal (SF<>OF)"],
  cmovge: ["Conditional move if greater or equal (SF=OF)"],
  cmovnl: ["Conditional move if not less (SF=OF)"],
  cmovle: ["Conditional move if less or equal (ZF=1 or SF<>OF)"],
  cmovng: ["Conditional move if not greater (ZF=1 or SF<>OF)"],
  cmovg: ["Conditional move if greater (ZF=0 and SF=OF)"],
  cmovnle: ["Conditional move if not less or equal (ZF=0 and SF=OF)"],

  /* --- chaînes --- */
  movs: ["Move string"],
  movsb: ["Move string byte"],
  movsw: ["Move string word"],
  movsd: ["Move string doubleword (or scalar double)"],
  movsq: ["Move string quadword"],
  stos: ["Store string"],
  stosb: ["Store string byte"],
  stosw: ["Store string word"],
  stosd: ["Store string doubleword"],
  stosq: ["Store string quadword"],
  lods: ["Load string"],
  lodsb: ["Load string byte"],
  lodsw: ["Load string word"],
  lodsd: ["Load string doubleword"],
  lodsq: ["Load string quadword"],
  scas: ["Scan string"],
  scasb: ["Scan string byte"],
  scasw: ["Scan string word"],
  scasd: ["Scan string doubleword"],
  scasq: ["Scan string quadword"],
  cmps: ["Compare string"],
  cmpsb: ["Compare string byte"],
  cmpsw: ["Compare string word"],
  cmpsd: ["Compare string doubleword (or scalar double)"],
  cmpsq: ["Compare string quadword"],

  /* --- divers --- */
  nop: ["No operation"],
  endbr64: ["Indirect branch landing pad (64-bit)"],
  endbr32: ["Indirect branch landing pad (32-bit)"],
  hlt: ["Halt"],
  ud2: ["Invalid opcode (raises an exception)"],
  int: ["Software interrupt"],
  int3: ["Breakpoint (software interrupt 3)"],
  into: ["Interrupt on overflow"],
  syscall: ["System call"],
  sysenter: ["Fast system call"],
  sysret: ["Return from fast system call"],
  cpuid: ["CPU identification"],
  rdtsc: ["Read time-stamp counter"],
  rdtscp: ["Read time-stamp counter and processor ID"],
  rdrand: ["Read random number"],
  pause: ["Spin-loop hint"],
  lfence: ["Load fence"],
  sfence: ["Store fence"],
  mfence: ["Memory fence"],
  prefetch: ["Prefetch data into cache"],
  prefetchnta: ["Prefetch data (non-temporal)"],
  prefetcht0: ["Prefetch data into all cache levels"],
  cli: ["Clear interrupt flag"],
  sti: ["Set interrupt flag"],
  cld: ["Clear direction flag"],
  std: ["Set direction flag"],
  clc: ["Clear carry flag (CF=0)"],
  stc: ["Set carry flag (CF=1)"],
  cmc: ["Complement carry flag"],
  sahf: ["Store AH into flags"],
  lahf: ["Load flags into AH"],
  setssbsy: ["Set shadow stack busy flag"],
  xgetbv: ["Get extended control register"],

  /* --- SSE / AVX courant (les variantes `v…` sont dérivées) --- */
  movaps: ["Move aligned packed single-precision"],
  movups: ["Move unaligned packed single-precision"],
  movapd: ["Move aligned packed double-precision"],
  movupd: ["Move unaligned packed double-precision"],
  movdqa: ["Move aligned double quadword"],
  movdqu: ["Move unaligned double quadword"],
  movq: ["Move quadword"],
  movd: ["Move doubleword"],
  movss: ["Move scalar single-precision"],
  pxor: ["Logical exclusive OR on packed integers"],
  por: ["Logical OR on packed integers"],
  pand: ["Logical AND on packed integers"],
  pandn: ["Logical AND NOT on packed integers"],
  xorps: ["Logical exclusive OR (packed single)"],
  xorpd: ["Logical exclusive OR (packed double)"],
  pcmpeqb: ["Compare packed bytes for equality"],
  pcmpeqw: ["Compare packed words for equality"],
  pcmpeqd: ["Compare packed doublewords for equality"],
  pmovmskb: ["Move byte mask to general-purpose register"],
  ptest: ["Logical compare of packed values (sets flags)"],
  punpcklbw: ["Unpack low bytes"],
  punpcklwd: ["Unpack low words"],
  punpckldq: ["Unpack low doublewords"],
  paddb: ["Add packed bytes"],
  paddw: ["Add packed words"],
  paddd: ["Add packed doublewords"],
  paddq: ["Add packed quadwords"],
  psubb: ["Subtract packed bytes"],
  psubd: ["Subtract packed doublewords"],
};

/**
 * Préfixes reconnus, avec leur mention dans l'explication (`rep movsb` →
 * `Repeat: Move string byte`).
 */
const PREFIXES: Record<string, string> = {
  lock: "Lock",
  rep: "Repeat",
  repe: "Repeat while equal",
  repz: "Repeat while equal",
  repne: "Repeat while not equal",
  repnz: "Repeat while not equal",
  bnd: "BND",
  notrack: "NoTrack",
  xacquire: "XACQUIRE",
  xrelease: "XRELEASE",
};

/** Un mot utilisable comme mnémonique (lettres et chiffres, sans ponctuation). */
function normalizeWord(word: string): string {
  return word.toLowerCase().replace(/^[^a-z]+/, "").replace(/[^a-z0-9]+$/, "");
}

/**
 * Explique un mnémonique, éventuellement accompagné de préfixes et précédé du
 * helper de rev.ng (`fn_0x10017c0:Code_x86_64  jne 0x…`).
 * `null` si le mnémonique est inconnu (on ne devine pas).
 */
export function explainMnemonic(text: string): MnemonicExplanation | null {
  if (!text) return null;
  const words = text.split(/[\s,;:()[\]]+/).filter(Boolean);
  const prefixes: string[] = [];
  for (const raw of words) {
    const word = normalizeWord(raw);
    if (!word) continue;
    const prefix = PREFIXES[word];
    if (prefix) {
      prefixes.push(prefix);
      continue;
    }
    const entry = lookup(word);
    if (!entry) continue; // helper, adresse, opérande : on continue à chercher
    const short = prefixes.length > 0 ? `${prefixes.join(" ")}: ${entry.short}` : entry.short;
    return { mnemonic: entry.mnemonic, short, ...(entry.long ? { long: entry.long } : {}) };
  }
  return null;
}

/** Entrée résolue de la table. */
interface Lookup {
  short: string;
  long?: string;
  mnemonic: string;
}

/** Cherche dans la table, y compris la variante VEX (`vpxor` → `pxor`). */
function lookup(word: string): Lookup | null {
  const direct = TABLE[word];
  if (direct) return { short: direct[0], long: direct[1], mnemonic: word };
  // AVX : même opération, encodage VEX (`vmovaps`, `vpxor`, `vpcmpeqb`…)
  if (word.startsWith("v")) {
    const base = TABLE[word.slice(1)];
    if (base) return { short: base[0], long: base[1], mnemonic: word };
  }
  return null;
}

/** Nombre d'entrées de la table (rapport de PR). */
export const MNEMONIC_COUNT = Object.keys(TABLE).length;
