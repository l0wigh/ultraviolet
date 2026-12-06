/**
 * Saut conditionnel x86 pris ou non, d'après les drapeaux de l'émulateur
 * (`EmuState.flags`, 0/1) et `rcx` pour `jrcxz`/`loop`. `null` : pas un saut
 * conditionnel, ou un drapeau nécessaire manque — on n'invente rien.
 */
export type BranchOutcome = "taken" | "not-taken" | null;

type Flags = Record<string, number>;
type Cond = (f: (name: string) => boolean | null) => boolean | null;

const and = (...v: (boolean | null)[]) => (v.includes(null) ? null : v.every(Boolean));
const not = (v: boolean | null) => (v === null ? null : !v);
const eq = (a: boolean | null, b: boolean | null) => (a === null || b === null ? null : a === b);

const CONDITIONS: Record<string, Cond> = {
  o: (f) => f("OF"), no: (f) => not(f("OF")),
  b: (f) => f("CF"), c: (f) => f("CF"), nae: (f) => f("CF"),
  ae: (f) => not(f("CF")), nb: (f) => not(f("CF")), nc: (f) => not(f("CF")),
  e: (f) => f("ZF"), z: (f) => f("ZF"), ne: (f) => not(f("ZF")), nz: (f) => not(f("ZF")),
  be: (f) => { const c = f("CF"), z = f("ZF"); return c === true || z === true ? true : c === null || z === null ? null : false; },
  na: (f) => CONDITIONS.be(f),
  a: (f) => not(CONDITIONS.be(f)), nbe: (f) => not(CONDITIONS.be(f)),
  s: (f) => f("SF"), ns: (f) => not(f("SF")),
  p: (f) => f("PF"), pe: (f) => f("PF"), np: (f) => not(f("PF")), po: (f) => not(f("PF")),
  l: (f) => not(eq(f("SF"), f("OF"))), nge: (f) => CONDITIONS.l(f),
  ge: (f) => eq(f("SF"), f("OF")), nl: (f) => CONDITIONS.ge(f),
  le: (f) => { const z = f("ZF"); const l = CONDITIONS.l(f); return z === true || l === true ? true : z === null || l === null ? null : false; },
  ng: (f) => CONDITIONS.le(f),
  g: (f) => not(CONDITIONS.le(f)), nle: (f) => not(CONDITIONS.le(f)),
};

const toOutcome = (value: boolean | null): BranchOutcome => (value === null ? null : value ? "taken" : "not-taken");

function rcxOf(regs: Record<string, string>, bits: 16 | 32 | 64): bigint | null {
  const raw = regs.rcx ?? regs.RCX ?? regs.ecx ?? regs.ECX;
  if (raw === undefined) return null;
  try {
    return BigInt(raw) & ((1n << BigInt(bits)) - 1n);
  } catch {
    return null;
  }
}

/** Dernier mot du mnémonique, sans préfixe (`bnd`, `notrack`) ni suffixe (`.d`). */
function normalize(mnemonic: string): string {
  const words = mnemonic.trim().toLowerCase().split(/\s+/);
  return (words[words.length - 1] ?? "").replace(/\..*$/, "");
}

export function branchOutcome(mnemonic: string, flags: Flags, regs: Record<string, string>): BranchOutcome {
  const m = normalize(mnemonic);
  const f = (name: string): boolean | null => (flags[name] === 0 || flags[name] === 1 ? flags[name] === 1 : null);
  if (m === "jcxz" || m === "jecxz" || m === "jrcxz") {
    const rcx = rcxOf(regs, m === "jcxz" ? 16 : m === "jecxz" ? 32 : 64);
    return rcx === null ? null : toOutcome(rcx === 0n);
  }
  if (m === "loop" || m === "loope" || m === "loopz" || m === "loopne" || m === "loopnz") {
    const rcx = rcxOf(regs, 64);
    if (rcx === null) return null;
    const nonZero = rcx - 1n !== 0n;
    if (m === "loop") return toOutcome(nonZero);
    const zf = f("ZF");
    return toOutcome(and(nonZero, m === "loope" || m === "loopz" ? zf : not(zf)));
  }
  if (!m.startsWith("j") || m === "jmp") return null;
  const cond = CONDITIONS[m.slice(1)];
  return cond ? toOutcome(cond(f)) : null;
}
