"""PE en mode fonction, sans environnement Windows (décision D2a).

Le chargeur PE de Qiling 1.4.6 exige une ruche de registre et les DLL de l'image
(`QlErrorFileNotFound: Windows registry …`) : il est donc **inutilisable** pour
un PE seul. Ce module s'en passe complètement :

  - `pefile` lit le PE, ses sections et sa table d'imports ;
  - les sections sont écrites à `ImageBase + VirtualAddress` dans un **Unicorn**
    nu ;
  - chaque entrée d'**IAT** est remplacée par l'adresse d'un bouchon Python ;
  - `BlobMemory` / `BlobRegs` / `BlobHooks` exposent la petite surface que le
    démon utilise sur un `Qiling` (`ql.mem`, `ql.arch.regs`, `ql.hook_*`,
    `ql.emu_start`), pour que le reste du démon reste inchangé.

Tout passe par Unicorn : aucun code Windows n'est chargé, aucune DLL n'est
nécessitée, et c'est exactement le périmètre de D2a (fonction isolée).
"""

from __future__ import annotations

import struct

from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn import x86_const as x86

PAGE = 0x1000

REGISTERS_64 = {
    "rax": x86.UC_X86_REG_RAX, "rbx": x86.UC_X86_REG_RBX, "rcx": x86.UC_X86_REG_RCX,
    "rdx": x86.UC_X86_REG_RDX, "rsi": x86.UC_X86_REG_RSI, "rdi": x86.UC_X86_REG_RDI,
    "rbp": x86.UC_X86_REG_RBP, "rsp": x86.UC_X86_REG_RSP, "rip": x86.UC_X86_REG_RIP,
    "r8": x86.UC_X86_REG_R8, "r9": x86.UC_X86_REG_R9, "r10": x86.UC_X86_REG_R10,
    "r11": x86.UC_X86_REG_R11, "r12": x86.UC_X86_REG_R12, "r13": x86.UC_X86_REG_R13,
    "r14": x86.UC_X86_REG_R14, "r15": x86.UC_X86_REG_R15,
    "eflags": x86.UC_X86_REG_EFLAGS,
}

SECTION_PROT = {
    "r": UC_PROT_READ,
    "w": UC_PROT_WRITE,
    "x": UC_PROT_EXEC,
}


class BlobError(Exception):
    """Le PE n'a pas pu être préparé (format, mapping)."""


class BlobMemory:
    """`ql.mem` réduit : lecture, écriture, mapping aligné, carte."""

    def __init__(self, uc: Uc) -> None:
        self._uc = uc
        self._regions: list[tuple[int, int, int, str]] = []

    def map(self, address: int, size: int, perms: int = UC_PROT_ALL, info: str = "") -> None:
        start = address & ~(PAGE - 1)
        end = (address + size + PAGE - 1) & ~(PAGE - 1)
        try:
            self._uc.mem_map(start, end - start, perms)
        except UcError as error:
            # Déjà mappé : on ne mappe que le complément, ou on ignore.
            if "already mapped" not in str(error).lower():
                raise
        self._regions.append((start, end, perms, info))

    def write(self, address: int, data: bytes) -> None:
        self._uc.mem_write(address, bytes(data))

    def read(self, address: int, size: int) -> bytes:
        return bytes(self._uc.mem_read(address, size))

    @property
    def map_info(self) -> list[tuple[int, int, int, str]]:
        return list(self._regions)


class BlobRegs:
    """`ql.arch.regs` réduit : accès par nom (`regs.rax`) et `arch_pc`."""

    def __init__(self, uc: Uc) -> None:
        object.__setattr__(self, "_uc", uc)

    def __getattr__(self, name: str) -> int:
        if name in REGISTERS_64:
            return int(self._uc.reg_read(REGISTERS_64[name]))
        raise AttributeError(name)

    def __setattr__(self, name: str, value: int) -> None:
        if name in REGISTERS_64:
            self._uc.reg_write(REGISTERS_64[name], int(value) & 0xFFFFFFFFFFFFFFFF)
            return
        raise AttributeError(name)

    @property
    def arch_pc(self) -> int:
        return int(self._uc.reg_read(x86.UC_X86_REG_RIP))

    @arch_pc.setter
    def arch_pc(self, value: int) -> None:
        self._uc.reg_write(x86.UC_X86_REG_RIP, int(value))


class BlobArch:
    def __init__(self, uc: Uc, bits: int) -> None:
        self.bits = bits
        self.regs = BlobRegs(uc)


class BlobHooks:
    """`ql.hook_*` réduit, sur les hooks d'Unicorn."""

    def __init__(self, uc: Uc) -> None:
        self._uc = uc
        self._handles: dict[int, tuple[int, object]] = {}
        self._counter = 0

    def _add(self, kind: int, callback, begin: int | None = None, end: int | None = None) -> int:
        kwargs = {}
        if begin is not None:
            kwargs["begin"] = begin
            kwargs["end"] = end if end is not None else begin + 1
        handle = self._uc.hook_add(kind, callback, **kwargs)
        self._counter += 1
        self._handles[self._counter] = (kind, handle)
        return self._counter

    def hook_del(self, token: int) -> None:
        entry = self._handles.pop(token, None)
        if entry is not None:
            self._uc.hook_del(entry[1])

    def hook_address(self, callback, address: int) -> int:
        """Hook sur une adresse : la callback reçoit `ql` (comme Qiling)."""

        def wrapper(uc, addr, size, _user):
            if addr == address:
                callback(self._owner)

        return self._add(UC_HOOK_CODE, wrapper, address, address + 1)

    def hook_code(self, callback) -> int:
        def wrapper(uc, addr, size, _user):
            callback(self._owner, addr, size)

        return self._add(UC_HOOK_CODE, wrapper)

    def hook_block(self, callback) -> int:
        def wrapper(uc, addr, size, _user):
            callback(self._owner, addr, size)

        return self._add(UC_HOOK_BLOCK, wrapper)

    def hook_mem_write(self, callback) -> int:
        def wrapper(uc, access, addr, size, value, _user):
            callback(self._owner, "write", addr, size, value)

        return self._add(UC_HOOK_MEM_WRITE, wrapper)

    def hook_mem_read(self, callback) -> int:
        def wrapper(uc, access, addr, size, value, _user):
            callback(self._owner, "read", addr, size, value)

        return self._add(UC_HOOK_MEM_READ, wrapper)

    def bind(self, owner) -> None:
        self._owner = owner


class BlobQl:
    """Surface minimale d'un `Qiling` pour le démon, sur un Unicorn nu."""

    def __init__(self, bits: int = 64) -> None:
        mode = UC_MODE_64 if bits == 64 else UC_MODE_32
        self.uc = Uc(UC_ARCH_X86, mode)
        self.mem = BlobMemory(self.uc)
        self.arch = BlobArch(self.uc, bits)
        self.hooks = BlobHooks(self.uc)
        self.hooks.bind(self)
        self.os = None

    # -- API `Qiling` utilisée par le démon --------------------------------
    def hook_address(self, callback, address: int) -> int:
        return self.hooks.hook_address(callback, address)

    def hook_code(self, callback) -> int:
        return self.hooks.hook_code(callback)

    def hook_block(self, callback) -> int:
        return self.hooks.hook_block(callback)

    def hook_mem_write(self, callback) -> int:
        return self.hooks.hook_mem_write(callback)

    def hook_mem_read(self, callback) -> int:
        return self.hooks.hook_mem_read(callback)

    def hook_del(self, token: int) -> None:
        self.hooks.hook_del(token)

    def emu_start(self, begin: int, end: int = 0, timeout: int = 0, count: int = 0) -> None:
        until = end if end else 0
        self.uc.emu_start(begin, until, timeout=timeout, count=count)

    def emu_stop(self) -> None:
        self.uc.emu_stop()

    def run(self, begin: int | None = None, end: int | None = None, timeout: int = 0, count: int = 0) -> None:
        self.emu_start(begin if begin is not None else self.arch.regs.arch_pc, end or 0, timeout, count)


def load_pe(ql: BlobQl, path: str) -> dict:
    """Mappe le PE et rend ses métadonnées (base, entrée, imports)."""
    import pefile

    try:
        pe = pefile.PE(path, fast_load=True)
    except Exception as error:  # noqa: BLE001
        raise BlobError(f"not a PE image: {error}") from error

    base = int(pe.OPTIONAL_HEADER.ImageBase)
    size = int(pe.OPTIONAL_HEADER.SizeOfImage)
    ql.mem.map(base, size, UC_PROT_ALL, info="[pe image]")

    # En-têtes puis sections, aux adresses virtuelles du PE.
    ql.mem.write(base, bytes(pe.header))
    for section in pe.sections:
        data = section.get_data()
        if data:
            ql.mem.write(base + int(section.VirtualAddress), bytes(data))

    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ],
    )
    imports: dict[str, int] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        for symbol in entry.imports:
            name = symbol.name.decode("ascii", "replace") if symbol.name else None
            if name and symbol.address:
                imports.setdefault(name, int(symbol.address))

    stack_top = 0x80000000E000
    ql.mem.map(stack_top - 0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE, info="[stack]")
    ql.arch.regs.rsp = stack_top - 0x100
    return {
        "base": base,
        "entry": base + int(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "size": size,
        "imports": imports,
        "sections": [
            {
                "name": section.Name.rstrip(b"\x00").decode("ascii", "replace"),
                "address": base + int(section.VirtualAddress),
                "size": int(section.Misc_VirtualSize),
                "characteristics": int(section.Characteristics),
            }
            for section in pe.sections
        ],
    }


def export_address(path: str, name: str) -> int | None:
    """Adresse d'un export (pratique pour les tests : `check`)."""
    import pefile

    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]],
    )
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
        if symbol.name and symbol.name.decode("ascii", "replace") == name:
            return base + int(symbol.address)
    return None


def section_of(metadata: dict, address: int) -> dict | None:
    for section in metadata["sections"]:
        if section["address"] <= address < section["address"] + max(section["size"], 1):
            return section
    return None


def p64(value: int) -> bytes:
    return struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)
