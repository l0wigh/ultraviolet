"""Soutien du démon d'émulation : bouchons d'imports, mode fonction, arguments.

Le démon (`uv_emu.py`) reste le seul point d'entrée ; ce module ne fait que les
opérations « mécaniques » que le contrat `docs/CONTRACT-emu.md` décrit :

  - lecture de chaînes et formatage des valeurs pour `events` ;
  - bouchons d'imports (ELF par GOT, PE par IAT), écrits en Python ;
  - préparation d'un appel de fonction isolée (tas, pile, arguments, sentinelle).

Aucune de ces fonctions ne dépend de l'état du démon : elles prennent un
`Qiling` et rendent des valeurs, ce qui les rend testables à part.
"""

from __future__ import annotations

import struct

# Régions du contrat.
STUB_BASE = 0x50000000
STUB_PAGE = 0x10000
HEAP_BASE = 0x70000000
HEAP_SIZE = 0x10000
SENTINEL = 0xDEAD0000
MAX_STRING = 64

SYSV_INT_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
MS_INT_REGS = ["rcx", "rdx", "r8", "r9"]
MS_SHADOW = 32

#: Import dont le bouchon a un vrai comportement (le reste renvoie 0).
KNOWN_IMPORTS = (
    "strlen",
    "strcmp",
    "strncmp",
    "memcmp",
    "memcpy",
    "memmove",
    "memset",
    "puts",
    "printf",
    "putchar",
    "fputs",
)


def p64(value: int) -> bytes:
    return struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)


def read_bytes(ql, address: int, size: int) -> bytes:
    """Lecture tolérante : ce qui est mappé est rendu, le reste est vide."""
    if size <= 0 or not address:
        return b""
    out = bytearray()
    offset = 0
    while offset < size:
        chunk = min(0x1000, size - offset)
        try:
            out += bytes(ql.mem.read(address + offset, chunk))
        except Exception:  # noqa: BLE001 — limite de page non mappée
            break
        offset += chunk
    return bytes(out)


def read_cstring(ql, address: int, limit: int = MAX_STRING) -> str | None:
    """Chaîne UTF-8 terminée par NUL, bornée à `limit` octets (contrat).

    Lecture par petits blocs : une chaîne peut être suivie d'une page non
    mappée, et `mem.read` d'un bloc trop grand échouerait en entier.
    """
    if not address:
        return None
    out = bytearray()
    while len(out) < limit:
        chunk = read_bytes(ql, address + len(out), min(0x40, limit - len(out)))
        if not chunk:
            break
        end = chunk.find(b"\x00")
        if end >= 0:
            out += chunk[:end]
            return out.decode("utf-8", "replace") if out else None
        out += chunk
    return out.decode("utf-8", "replace") if out else None


def read_int(ql, address: int, size: int) -> int:
    raw = read_bytes(ql, address, size)
    return int.from_bytes(raw, "little") if raw else 0


def quote(text: str | None) -> str:
    if text is None:
        return "?"
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")
    return f'"{escaped}"'


# --------------------------------------------------------------------------
# Bouchons : chaque fonction rend la valeur de retour (`rax`).
# --------------------------------------------------------------------------
def stub_strlen(ql, args: list[int]) -> int:
    text = read_cstring(ql, args[0] if args else 0, limit=1 << 16)
    return len(text.encode("utf-8")) if text is not None else 0


def stub_strcmp(ql, args: list[int]) -> int:
    left = read_cstring(ql, args[0] if args else 0, limit=1 << 16) or ""
    right = read_cstring(ql, args[1] if len(args) > 1 else 0, limit=1 << 16) or ""
    return _compare(left.encode(), right.encode())


def stub_strncmp(ql, args: list[int]) -> int:
    count = args[2] if len(args) > 2 else 0
    left = read_cstring(ql, args[0] if args else 0, limit=1 << 16) or ""
    right = read_cstring(ql, args[1] if len(args) > 1 else 0, limit=1 << 16) or ""
    return _compare(left.encode()[:count], right.encode()[:count])


def stub_memcmp(ql, args: list[int]) -> int:
    count = args[2] if len(args) > 2 else 0
    return _compare(read_bytes(ql, args[0], count), read_bytes(ql, args[1], count))


def _compare(left: bytes, right: bytes) -> int:
    if left < right:
        return 0xFFFFFFFFFFFFFFFF  # -1 en complément à deux
    if left > right:
        return 1
    return 0


def stub_memcpy(ql, args: list[int]) -> int:
    destination = args[0] if args else 0
    source = args[1] if len(args) > 1 else 0
    count = args[2] if len(args) > 2 else 0
    data = read_bytes(ql, source, count)
    if data and destination:
        try:
            ql.mem.write(destination, data)
        except Exception:  # noqa: BLE001
            pass
    return destination


def stub_memset(ql, args: list[int]) -> int:
    destination = args[0] if args else 0
    value = (args[1] if len(args) > 1 else 0) & 0xFF
    count = args[2] if len(args) > 2 else 0
    if destination and count:
        try:
            ql.mem.write(destination, bytes([value]) * count)
        except Exception:  # noqa: BLE001
            pass
    return destination


def stub_puts(ql, args: list[int]) -> int:
    text = read_cstring(ql, args[0] if args else 0, limit=1 << 16) or ""
    return len(text.encode("utf-8")) + 1


def stub_putchar(ql, args: list[int]) -> int:
    return args[0] if args else 0


def _stdin_read(ql, size: int) -> bytes:
    """Lit sur l'entrée émulée, en respectant son mode (`tty` ou `pipe`)."""
    stream = getattr(getattr(ql, "os", None), "stdin", None)
    if stream is None:
        return b""
    try:
        return bytes(stream.read(size))
    except Exception:  # noqa: BLE001
        return b""


def _stdin_line(ql, limit: int = 256) -> bytes:
    """Une ligne (ou ce qui reste), sans le `\n` final, pour `scanf`."""
    raw = _stdin_read(ql, limit)
    return raw.split(b"\n", 1)[0]


def stub_fgets(ql, args: list[int]) -> int:
    """`fgets(buf, size, stream)` : une ligne au plus, `\n` inclus."""
    buffer = args[0] if args else 0
    size = args[1] if len(args) > 1 else 0
    if not buffer or size <= 1:
        return 0
    data = _stdin_read(ql, size - 1)
    if not data:
        return 0
    try:
        ql.mem.write(buffer, data + b"\x00")
    except Exception:  # noqa: BLE001
        return 0
    return buffer


def stub_getchar(ql, args: list[int]) -> int:
    data = _stdin_read(ql, 1)
    return data[0] if data else 0xFFFFFFFFFFFFFFFF


def stub_scanf(ql, args: list[int]) -> int:
    """`scanf("%d"/"%s", ptr)` : un champ, puis rend 1 (ou 0 si rien à lire)."""
    fmt = read_cstring(ql, args[0] if args else 0, limit=64) or ""
    target = args[1] if len(args) > 1 else 0
    if not target:
        return 0
    raw = _stdin_line(ql)
    if not raw:
        return 0
    if "%d" in fmt or "%i" in fmt or "%u" in fmt:
        try:
            value = int(raw.decode("utf-8", "replace").strip(), 0)
        except ValueError:
            return 0
        try:
            ql.mem.write(target, struct.pack("<i", value & 0xFFFFFFFF))
        except Exception:  # noqa: BLE001
            return 0
        return 1
    # `%s` : le mot, terminé par NUL.
    word = raw.split()[0] if raw.split() else b""
    try:
        ql.mem.write(target, word + b"\x00")
    except Exception:  # noqa: BLE001
        return 0
    return 1


def stub_printf(ql, args: list[int]) -> int:
    text = read_cstring(ql, args[0] if args else 0, limit=1 << 16) or ""
    return len(text.encode("utf-8"))


STUBS = {
    "strlen": stub_strlen,
    "strcmp": stub_strcmp,
    "strncmp": stub_strncmp,
    "memcmp": stub_memcmp,
    "memcpy": stub_memcpy,
    "memmove": stub_memcpy,
    "memset": stub_memset,
    "puts": stub_puts,
    "putchar": stub_putchar,
    "fputs": stub_puts,
    "printf": stub_printf,
    "__printf_chk": stub_printf,
    # Alias Windows (`lstrlenA`/`lstrcmpA` de kernel32).
    "lstrlenA": stub_strlen,
    "lstrcmpA": stub_strcmp,
    "lstrcmpiA": stub_strcmp,
    "__isoc99_scanf": stub_scanf,
    "__isoc99_sscanf": stub_scanf,
    "fgets": stub_fgets,
    "getchar": stub_getchar,
}

#: Imports dont le texte de sortie doit être **émis** (sortie seulement).
OUTPUT_IMPORTS = {"puts", "printf", "putchar", "fputs"}


def stub_result(ql, name: str, args: list[int]) -> int:
    handler = STUBS.get(name)
    if handler is None:
        return 0
    try:
        return handler(ql, args) & 0xFFFFFFFFFFFFFFFF
    except Exception:  # noqa: BLE001 — un bouchon ne fait jamais tomber le démon
        return 0


def stub_output_text(ql, name: str, args: list[int]) -> str | None:
    """Texte que `puts`/`printf` écrirait, pour l'ajouter à la sortie."""
    if name not in OUTPUT_IMPORTS:
        return None
    if name == "putchar":
        return chr((args[0] if args else 0) & 0xFF)
    text = read_cstring(ql, args[0] if args else 0, limit=1 << 16) or ""
    if name in ("puts", "fputs"):
        return text + "\n"
    # `printf` : le format n'est pas interprété, seul le littéral est rendu.
    return text


# --------------------------------------------------------------------------
# Imports : trouver les emplacements à rediriger vers les bouchons.
# --------------------------------------------------------------------------
def elf_import_slots(path: str, base: int) -> dict[str, int]:
    """Emplacements GOT des imports d'un ELF (`R_X86_64_JUMP_SLOT`)."""
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:  # pragma: no cover — pyelftools est dans l'image
        return {}
    slots: dict[str, int] = {}
    try:
        with open(path, "rb") as handle:
            elf = ELFFile(handle)
            for section in elf.iter_sections():
                if section.header.sh_type not in ("SHT_RELA", "SHT_REL"):
                    continue
                symbols = elf.get_section(section.header.sh_link)
                for relocation in section.iter_relocations():
                    index = relocation.entry.r_info_sym
                    if index == 0:
                        continue
                    name = symbols.get_symbol(index).name
                    if not name:
                        continue
                    # ET_EXEC : l'offset est déjà une adresse ; ET_DYN : base + offset.
                    slots.setdefault(name, int(relocation.entry.r_offset) + base)
    except Exception:  # noqa: BLE001 — binaire non ELF ou tronqué : aucun import
        return {}
    return slots


def pe_import_slots(ql) -> dict[str, int]:
    """Emplacements IAT des imports d'un PE, d'après le chargeur de Qiling."""
    slots: dict[str, int] = {}
    table = getattr(ql.loader, "import_address_table", None)
    if not isinstance(table, dict):
        return slots
    for entries in table.values():
        if not isinstance(entries, dict):
            continue
        for key, value in entries.items():
            name = key[0] if isinstance(key, tuple) else key
            address = value[0] if isinstance(value, tuple) else value
            if isinstance(name, str) and isinstance(address, int):
                slots.setdefault(name.lstrip("_"), int(address))
    return slots


def normalise_import(name: str) -> str:
    """`__imp_strlen`, `_strlen`, `strlen@GLIBC_2.2.5` → `strlen`."""
    cleaned = name.split("@", 1)[0]
    for prefix in ("__imp_", "imp.", "_imp_", "__"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    if cleaned.startswith("_") and cleaned[1:] in STUBS:
        cleaned = cleaned[1:]
    return cleaned


def install_stubs(ql, slots: dict[str, int], on_call) -> dict[int, str]:
    """Redirige chaque import vers un bouchon et pose un hook par bouchon.

    Chaque bouchon est un `ret` (0xC3) à une adresse dédiée : la callback pose le
    résultat dans `rax` puis laisse le `ret` rendre la main à l'appelant.
    """
    if not slots:
        return {}
    ordered = sorted(slots.items())
    size = ((len(ordered) + 1) * 16 + 0xFFF) & ~0xFFF
    try:
        ql.mem.map(STUB_BASE, max(size, 0x1000), info="[uv-emu stubs]")
    except Exception:  # noqa: BLE001 — déjà mappé (session réutilisée)
        pass
    ql.mem.write(STUB_BASE, b"\xc3" * max(size, 0x1000))

    installed: dict[int, str] = {}
    for index, (raw_name, slot) in enumerate(ordered):
        name = normalise_import(raw_name)
        address = STUB_BASE + index * 16
        try:
            ql.mem.write(slot, p64(address))
        except Exception:  # noqa: BLE001 — emplacement en lecture seule
            continue
        ql.hook_address(lambda ql_, name=name: on_call(ql_, name), address)
        installed[address] = name
    return installed


# --------------------------------------------------------------------------
# Mode fonction : tas, pile, arguments, sentinelle.
# --------------------------------------------------------------------------
def setup_heap(ql) -> int:
    try:
        ql.mem.map(HEAP_BASE, HEAP_SIZE, info="[uv-emu heap]")
    except Exception:  # noqa: BLE001
        pass
    return HEAP_BASE


def allocate_string(ql, cursor: int, text: str) -> tuple[int, int]:
    """Écrit `text` + NUL à `cursor` ; rend (adresse, curseur suivant aligné)."""
    data = text.encode("utf-8") + b"\x00"
    ql.mem.write(cursor, data)
    next_cursor = (cursor + len(data) + 7) & ~0x7
    return cursor, next_cursor


def parse_argument(spec) -> tuple[str, object]:
    if isinstance(spec, dict):
        return str(spec.get("type", "int")), spec.get("value", 0)
    return "int", spec


def setup_function_call(
    ql,
    entry: int,
    args: list,
    convention: str,
    stack_top: int,
) -> dict:
    """Prépare la pile et les registres d'un appel isolé.

    Rend `{"addresses": [...], "convention": ..., "rsp": ...}` ; l'appelant saute
    ensuite à `entry` et attend la sentinelle.
    """
    heap = setup_heap(ql)
    cursor = heap
    resolved: list[int] = []
    addresses: list[dict] = []
    for spec in args:
        kind, value = parse_argument(spec)
        if kind == "string":
            address, cursor = allocate_string(ql, cursor, str(value))
            resolved.append(address)
            addresses.append({"type": kind, "address": address, "value": str(value)})
        elif kind == "bytes":
            data = bytes.fromhex(str(value))
            ql.mem.write(cursor, data + b"\x00")
            resolved.append(cursor)
            addresses.append({"type": kind, "address": cursor, "value": str(value)})
            cursor = (cursor + len(data) + 8) & ~0x7
        elif kind == "ptr":
            number = int(str(value), 16) if isinstance(value, str) else int(value)
            resolved.append(number)
            addresses.append({"type": kind, "address": number})
        else:
            number = int(value) & 0xFFFFFFFFFFFFFFFF
            resolved.append(number)
            addresses.append({"type": "int", "value": number})

    registers = MS_INT_REGS if convention == "ms" else SYSV_INT_REGS
    on_stack = resolved[len(registers) :]
    shadow = MS_SHADOW if convention == "ms" else 0
    # Disposition **à l'entrée de la fonction** :
    #   [rsp]            adresse de retour (la sentinelle)
    #   [rsp+8 .. +40]   espace fantôme (Microsoft x64 seulement)
    #   [rsp+8+fantôme]  arguments de pile, dans l'ordre
    size = 8 + shadow + 8 * len(on_stack)
    rsp = (stack_top - 0x1000 - size) & ~0xF  # aligné sur 16…
    rsp -= 8  # … puis décalé de 8 : `rsp % 16 == 8` à l'entrée, comme après un `call`
    ql.mem.write(rsp, p64(SENTINEL))
    for index, value in enumerate(on_stack):
        ql.mem.write(rsp + 8 + shadow + 8 * index, p64(value))
    ql.arch.regs.rsp = rsp
    ql.arch.regs.rip = entry
    # Les 8 premiers arguments vont dans les registres.
    for index, value in enumerate(resolved[: len(registers)]):
        setattr(ql.arch.regs, registers[index], value)

    return {
        "convention": convention,
        "rsp": rsp,
        "addresses": addresses,
        "stackArgs": len(on_stack),
    }


def sentinel_page(ql) -> None:
    try:
        ql.mem.map(SENTINEL, 0x1000, info="[uv-emu sentinel]")
    except Exception:  # noqa: BLE001
        pass
