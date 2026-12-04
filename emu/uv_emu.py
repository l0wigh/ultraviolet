#!/usr/bin/env python3
"""Démon d'émulation Ultraviolet — contrat `docs/CONTRACT-emu.md`.

Un processus par session, piloté en JSON lines sur stdin/stdout, **une commande
en vol**. Le démon ne meurt jamais sur une commande invalide ou une faute
d'émulation : il répond `ok:false` avec un code du contrat.

API Qiling utilisée = celle prouvée en E0 (`docs/EMU-SPIKES.md`) :
  - `ql.hook_address(cb, addr)` (callback `cb(ql)`) + `ql.emu_stop()` ;
  - reprise par `ql.emu_start(begin=pc, end=0, count=N)` — jamais `ql.run()` ;
  - `ql.hook_del(handle)` ; `count=1` pour un pas.
Deux règles qui viennent des mesures :
  - on **n'écrit pas** de registre dans une callback (perdu au retour du hook) ;
  - on **enjambe** le point d'arrêt en reprenant (sinon boucle infinie sur place).
"""

from __future__ import annotations

import base64
import collections
import json
import os
import resource
import shutil
import sys
import tempfile
import traceback

import emu_support as support
import pe_blob
from qiling import Qiling
from qiling.const import QL_INTERCEPT, QL_VERBOSE
from qiling.extensions import pipe

# --------------------------------------------------------------------------
# Constantes du contrat
# --------------------------------------------------------------------------
FLAG_BITS = {"CF": 0, "PF": 2, "AF": 4, "ZF": 6, "SF": 7, "TF": 8, "IF": 9, "DF": 10, "OF": 11}

REGS_X8664 = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
]
REGS_X86 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"]

HISTORY_DEPTH = int(os.environ.get("UV_EMU_HISTORY", "10000"))
STEP_LIMIT = int(os.environ.get("UV_EMU_STEP_LIMIT", "50000000"))
COMMAND_TIMEOUT_US = int(os.environ.get("UV_EMU_COMMAND_TIMEOUT_MS", "30000")) * 1000
MEMORY_LIMIT = int(os.environ.get("UV_EMU_MEMORY_LIMIT", "1073741824"))
MAX_MEM_READ = 65536


_DISASSEMBLER = {}


def disassemble(ql, address: int) -> str:
    """Texte de l'instruction à `address`, lu dans la mémoire émulée (capstone)."""
    bits = int(getattr(getattr(ql, "arch", None), "bits", 64) or 64)
    engine = _DISASSEMBLER.get(bits)
    if engine is None and bits not in _DISASSEMBLER:
        try:
            import capstone
        except ImportError:  # pragma: no cover
            _DISASSEMBLER[bits] = None
            return ""
        mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        _DISASSEMBLER[bits] = capstone.Cs(capstone.CS_ARCH_X86, mode)
        engine = _DISASSEMBLER[bits]
    if engine is None:
        return ""
    try:
        code = bytes(ql.mem.read(address, 16))
    except Exception:  # noqa: BLE001 — page non mappée
        return ""
    for instruction in engine.disasm(code, address):
        text = instruction.mnemonic
        if instruction.op_str:
            text += " " + instruction.op_str
        return text
    return ""


STDIN_MODES = ("tty", "pipe")


class EmuInStream(pipe.SimpleStreamBase):
    """Entrée standard émulée, en mode **terminal** ou **pipe**.

    Un vrai terminal rend **au plus une ligne** par `read` (le `\n` inclus, et
    jamais plus de `count` octets) ; un pipe rend ce qu'il a. Le binaire
    `crackme_01` lit son nom par un `read(0, buf, 15)` brut : avec un pipe, il
    avalait `hello\n26556\n` d'un coup et la suite ne correspondait plus.

    Les deux chemins de lecture passent par ici : le syscall `read` (Qiling lit
    `ql.os.stdin`) et les fonctions libc émulées (`fgets`, `scanf`, …), qui
    finissent par le même appel système.
    """

    def __init__(self, fd: int = 0, mode: str = "tty") -> None:
        pipe.SimpleStreamBase.__init__(self, fd)
        self.mode = mode if mode in STDIN_MODES else "tty"
        self._buffer = bytearray()

    # -- écriture (le service pousse la saisie) ---------------------------
    def write(self, data) -> int:
        payload = bytes(data)
        self._buffer += payload
        return len(payload)

    def seek(self, *_args, **_kwargs) -> int:
        # Même contrat que `SimpleStringBuffer` : un FIFO ne se déplace pas.
        raise OSError("Illegal seek")

    def seekable(self) -> bool:
        return False

    @property
    def name(self):
        return None

    # -- lecture ----------------------------------------------------------
    def read(self, size: int = -1) -> bytes:
        if not self._buffer:
            return b""
        if size is None or size < 0:
            size = len(self._buffer)
        if size == 0:
            return b""
        if self.mode == "pipe":
            chunk = bytes(self._buffer[:size])
            del self._buffer[:size]
            return chunk
        # tty : au plus une ligne, `\n` inclus, et au plus `size` octets.
        limit = min(size, len(self._buffer))
        newline = self._buffer.find(b"\n", 0, limit)
        take = newline + 1 if newline >= 0 else limit
        chunk = bytes(self._buffer[:take])
        del self._buffer[:take]
        return chunk

    def readline(self, size: int = -1) -> bytes:
        return self.read(size)

    def readinto(self, target) -> int:
        data = self.read(len(target))
        target[: len(data)] = data
        return len(data)

    @property
    def pending(self) -> bytes:
        return bytes(self._buffer)


class EmuError(Exception):
    """Erreur du contrat : un code stable et un message lisible."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def hexa(value: int) -> str:
    return f"0x{value:x}"


TRUE_WORDS = ("true", "on", "yes")
FALSE_WORDS = ("false", "off", "no")


def parse_value(name: str, value) -> int:
    """Valeur d'un registre ou d'un drapeau, ou `emu_bad_value`.

    Un drapeau n'accepte que 0 ou 1, sous toutes ses écritures (`0`, `1`, `0x0`,
    `0x1`, `true`, `false`) ; un registre accepte un entier, décimal ou
    hexadécimal. Toute autre valeur est une **erreur du contrat**, jamais un
    échec silencieux.
    """
    is_flag = isinstance(name, str) and name.upper() in FLAG_BITS
    if isinstance(value, bool):
        number = 1 if value else 0
    elif isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip().lower()
        if text in TRUE_WORDS:
            number = 1
        elif text in FALSE_WORDS:
            number = 0
        else:
            try:
                number = int(text, 16) if text.startswith("0x") else int(text, 10)
            except ValueError as error:
                raise EmuError("emu_bad_value", f"{value!r} is not a value for {name}.") from error
    else:
        raise EmuError("emu_bad_value", f"{value!r} is not a value for {name}.")
    if is_flag and number not in (0, 1):
        raise EmuError("emu_bad_value", f"A flag takes 0 or 1, not {value!r}.")
    return number


def parse_hex(value) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise EmuError("emu_bad_address", f"adresse invalide : {value!r}")
    text = value.strip().lower()
    try:
        return int(text, 16) if text.startswith("0x") else int(text, 0)
    except ValueError as error:
        raise EmuError("emu_bad_address", f"adresse invalide : {value!r}") from error


class Session:
    """Une session d'émulation : un `Qiling`, ses points d'arrêt et son état."""

    def __init__(self) -> None:
        self.ql: Qiling | None = None
        self.tempdir: str | None = None
        self.regs: list[str] = REGS_X8664
        self.breakpoints: dict[int, dict] = {}
        self.bp_hooks: dict[int, object] = {}
        self.watchpoints: dict[int, dict] = {}
        self.watch_hooks: dict[int, object] = {}
        self.history: collections.deque = collections.deque(maxlen=HISTORY_DEPTH)
        self.out_chunks: list[dict] = []
        self.events: list[dict] = []
        self.coverage: set[int] = set()
        self.snapshots: dict[str, dict] = {}
        self.seq = 0
        self.steps = 0
        self.status = "idle"
        self.reason: str | None = None
        self.exit_code: int | None = None
        self.fault: dict | None = None
        self.previous: dict[str, str] = {}
        self.skip_once = False
        self._writes: list[tuple[int, bytes, bytes]] = []
        self.mode = "process"
        self.function_mode = False
        self.return_value: int | None = None
        self.args_info: list[dict] = []
        self.history_on = os.environ.get("UV_EMU_HISTORY_ON", "1") != "0"
        # `instruction` (pas à pas) ou `block` (cont) : le coût d'un instantané
        # par instruction est mesuré ; en `cont` on recule donc par bloc.
        self.history_mode = "instruction"
        self.coverage_limit = 200000
        self.coverage_truncated = False
        self.trace_on = False
        self.trace_limit = 1_000_000
        self.trace_lines: list[dict] = []
        self.trace_truncated = False
        self.previous_regs: dict | None = None
        self.stub_names: dict[int, str] = {}
        self.stream_names: dict[str, int] = {}
        self.pending_events: list[dict] = []
        self.event_seq = 0
        self.output_seq = 0
        self.convention = "sysv"
        self.stdin_mode = "tty"

    def stop(self) -> None:
        """Ferme la session : rootfs temporaire supprimé, état remis à `idle`."""
        if self.tempdir and os.path.isdir(self.tempdir):
            shutil.rmtree(self.tempdir, ignore_errors=True)
        self.tempdir = None
        self.status = "idle"
        self._touch("idle", None)

    # -- utilitaires -------------------------------------------------------
    def _touch(self, status: str | None = None, reason: str | None = None) -> None:
        self.seq += 1
        if status is not None:
            self.status = status
        self.reason = reason

    def _reg_read(self, name: str) -> int:
        assert self.ql is not None
        return int(getattr(self.ql.arch.regs, name))

    def _regs(self) -> dict[str, str]:
        return {name: hexa(self._reg_read(name)) for name in self.regs}

    def _eflags(self) -> int:
        assert self.ql is not None
        return int(self.ql.arch.regs.eflags)

    def _flags(self) -> dict[str, int]:
        value = self._eflags()
        return {name: (value >> bit) & 1 for name, bit in FLAG_BITS.items()}

    def state(self) -> dict:
        current = self._regs() if self.ql is not None else {}
        changed = [name for name, value in current.items() if self.previous.get(name) != value]
        self.previous = current
        return {
            "seq": self.seq,
            "status": self.status,
            "reason": self.reason,
            "pc": current.get("rip", "0x0"),
            "regs": current,
            "flags": self._flags() if self.ql is not None else {name: 0 for name in FLAG_BITS},
            "changed": changed,
            "exitCode": self.exit_code,
            "fault": self.fault,
            "steps": self.steps,
            "historyDepth": len(self.history),
            "mode": self.mode,
            "returnValue": hexa(self.return_value) if self.return_value is not None else None,
            "args": self.args_info,
        }

    def _require_session(self) -> None:
        if self.ql is None or self.status in ("idle", "exited", "faulted"):
            raise EmuError("emu_not_running", "aucune session active")

    # -- hooks -------------------------------------------------------------
    def _install_bp(self, address: int) -> None:
        if address in self.bp_hooks:
            return
        assert self.ql is not None

        def callback(ql) -> bool:
            if self.skip_once:
                self.skip_once = False
                return True
            spec = self.breakpoints.get(address, {})
            condition = spec.get("condition")
            if condition and not self._condition_holds(condition):
                return True
            if spec.get("autoContinue") and spec.get("action"):
                self._apply_action(spec["action"])
                self.events.append({"seq": self.seq, "kind": "bp", "pc": hexa(address), "text": f"auto {json.dumps(spec['action'])}"})
                return True
            self._touch("paused", "breakpoint")
            self.events.append({"seq": self.seq, "kind": "bp", "pc": hexa(address), "text": "breakpoint"})
            ql.emu_stop()
            return True

        self.bp_hooks[address] = self.ql.hook_address(callback, address)

    def _drop_bp(self, address: int) -> None:
        handle = self.bp_hooks.pop(address, None)
        if handle is not None and self.ql is not None:
            self.ql.hook_del(handle)

    def _condition_holds(self, condition: str) -> bool:
        text = condition.replace(" ", "")
        for operator in ("==", "!=", ">=", "<=", ">", "<"):
            if operator in text:
                left, right = text.split(operator, 1)
                break
        else:
            return False
        value = self._operand_value(left)
        if value is None:
            return False
        try:
            expected = int(right, 0)
        except ValueError:
            return False
        return {
            "==": value == expected,
            "!=": value != expected,
            ">=": value >= expected,
            "<=": value <= expected,
            ">": value > expected,
            "<": value < expected,
        }[operator]

    def _operand_value(self, name: str) -> int | None:
        if name.startswith("[") and name.endswith("]"):
            inner = name[1:-1]
            base = self._operand_value(inner)
            if base is None:
                return None
            try:
                assert self.ql is not None
                return int.from_bytes(self.ql.mem.read(base, 8), "little")
            except Exception:  # noqa: BLE001
                return None
        if name.upper() in FLAG_BITS:
            return (self._eflags() >> FLAG_BITS[name.upper()]) & 1
        if name.lower() in self.regs:
            try:
                return self._reg_read(name.lower())
            except Exception:  # noqa: BLE001
                return None
        return None

    def _apply_action(self, action: dict) -> None:
        """Applique `{"set": {...}}` **hors** d'un hook (règle E0)."""
        for name, value in (action.get("set") or {}).items():
            self._set_reg(name, value)

    def _set_reg(self, name: str, value) -> None:
        assert self.ql is not None
        number = parse_value(name, value)
        upper = name.upper()
        if upper in FLAG_BITS:
            flags = self._eflags()
            bit = 1 << FLAG_BITS[upper]
            flags = (flags | bit) if number else (flags & ~bit)
            self.ql.arch.regs.eflags = flags
            return
        lower = name.lower()
        if lower not in self.regs:
            raise EmuError("emu_bad_address", f"registre inconnu : {name}")
        setattr(self.ql.arch.regs, lower, number)

    def _watch_hook(self, access: str) -> None:
        assert self.ql is not None

        def callback(ql, kind, address, size, value) -> bool:
            for start, spec in self.watchpoints.items():
                if spec["access"] not in (access, "rw"):
                    continue
                if start <= address < start + spec["size"]:
                    self.events.append({
                        "seq": self.seq,
                        "kind": "watch",
                        "pc": hexa(int(ql.arch.regs.arch_pc)),
                        "text": f"{kind} {hexa(address)} ({size})",
                    })
                    self._touch("paused", "watch")
                    ql.emu_stop()
                    return True
            return True

        if access == "r":
            return self.ql.hook_mem_read(callback)
        return self.ql.hook_mem_write(callback)

    # -- événements --------------------------------------------------------
    def _add_event(self, kind: str, name: str | None, args: list, result, pc: int) -> dict:
        """Ajoute un événement décodé (`text` lisible), et le rend."""
        rendered = ", ".join(args) if args else ""
        suffix = ""
        if result is not None:
            suffix = f" = {result}"
        text = f"{name}({rendered}){suffix}" if name else rendered
        self.event_seq += 1
        event = {
            "seq": self.event_seq,
            "kind": kind,
            "pc": hexa(pc),
            "name": name,
            "args": args,
            "result": result,
            "text": text,
        }
        self.events.append(event)
        if len(self.events) > 50000:
            del self.events[:10000]
        return event

    def _string_operand(self, value: int) -> str | None:
        return support.read_cstring(self.ql, value)

    def _format_args(self, name: str, raw: list[int]) -> list[str]:
        """Rend les arguments lisibles, selon la signature connue de `name`."""
        formats = {
            "printf": ["str"], "puts": ["str"], "fputs": ["str", "stream"],
            "strlen": ["str"], "strcmp": ["str", "str"], "strncmp": ["str", "str", "int"],
            "memcmp": ["addr", "addr", "int"], "memcpy": ["addr", "addr", "int"],
            "memmove": ["addr", "addr", "int"], "memset": ["addr", "int", "int"],
            "fgets": ["buf", "int", "stream"], "gets": ["buf"],
            "scanf": ["str"], "__isoc99_scanf": ["str"],
            "read": ["fd", "buf", "int"], "write": ["fd", "buf", "int"],
            "fopen": ["str", "str"], "open": ["str", "int"],
            "malloc": ["int"], "calloc": ["int", "int"], "free": ["addr"],
            "atoi": ["str"], "strcpy": ["buf", "str"], "strncpy": ["buf", "str", "int"],
            "putchar": ["int"], "getchar": [],
        }
        plan = formats.get(name, [])
        rendered: list[str] = []
        arity = len(plan) if plan else 3
        for index, value in enumerate(raw[:arity]):
            kind = plan[index] if index < len(plan) else "addr"
            if kind == "str":
                rendered.append(support.quote(self._string_operand(value)))
            elif kind == "buf":
                rendered.append(hexa(value))
            elif kind == "stream":
                rendered.append(self._stream_name(value))
            elif kind == "fd":
                rendered.append({0: "stdin", 1: "stdout", 2: "stderr"}.get(value, str(value)))
            elif kind == "int":
                rendered.append(str(value))
            elif kind == "addr":
                rendered.append(hexa(value))
            else:
                rendered.append(hexa(value))
        return rendered

    def _stream_name(self, value: int) -> str:
        for name, address in self.stream_names.items():
            if address and address == value:
                return name
        return hexa(value)

    def _read_call_args(self, count: int = 6) -> list[int]:
        assert self.ql is not None
        registers = support.MS_INT_REGS if self.convention == "ms" else support.SYSV_INT_REGS
        values: list[int] = []
        for name in registers[:count]:
            try:
                values.append(self._reg_read(name))
            except Exception:  # noqa: BLE001
                values.append(0)
        return values

    def _trace_api_call(self, name: str) -> None:
        """Trace un appel d'import en mode `process` (hook `ENTER` de Qiling)."""
        assert self.ql is not None
        pc = self._reg_read("rip")
        raw = self._read_call_args()
        event = self._add_event("import", name, self._format_args(name, raw), None, pc)
        self.pending_events.append(event)

    def _trace_api_return(self, ql_, *args) -> bool:
        assert self.ql is not None
        result = self._reg_read("rax")
        if self.pending_events:
            event = self.pending_events.pop(0)
            event["result"] = hexa(result)
            rendered = ", ".join(event["args"]) if event["args"] else ""
            event["text"] = f"{event['name']}({rendered}) = {hexa(result)}"
        return True

    # -- exécution ---------------------------------------------------------
    def _on_instruction(self, ql_, address: int, size: int) -> None:
        """Hook de code unique : compteur, couverture, trace et journal.

        Appelé **avant** l'exécution de l'instruction : l'entrée de journal
        décrit donc bien l'état qu'il faudra restaurer pour reculer d'un pas.
        """
        assert self.ql is not None
        self.steps += 1
        if self.trace_on and len(self.trace_lines) < self.trace_limit:
            changed = []
            if self.previous_regs is not None:
                for name in self.regs:
                    if self.previous_regs.get(name) != self._reg_read(name):
                        changed.append(name)
            self.previous_regs = {name: self._reg_read(name) for name in self.regs}
            if len(self.trace_lines) >= self.trace_limit:
                self.trace_truncated = True
            else:
                self.trace_lines.append({
                "address": address,
                "instruction": disassemble(self.ql, address),
                "changed": changed,
            })
        if not self.history_on or self.history_mode != "instruction":
            return
        # `regs.save()` de Qiling relit **tous** les registres du mapping (dont
        # des pseudo-registres) : mesuré, il casse la reprise de l'émulation.
        # On ne garde donc que le jeu du contrat, plus `eflags`.
        context = {name: self._reg_read(name) for name in self.regs}
        context["eflags"] = self._eflags()
        self.history.append({"pc": address, "regs": context, "writes": []})

    def _on_block(self, ql_, address: int, size: int) -> None:
        """Hook de bloc : couverture (adresses de blocs, borne du contrat)."""
        if address not in self.coverage:
            if len(self.coverage) >= self.coverage_limit:
                self.coverage_truncated = True
            else:
                self.coverage.add(address)
        # Journal par bloc pendant `cont` : un instantané par bloc de base, au
        # lieu d'un par instruction (mesure : ×12,5 sinon, cf. PR).
        if not self.history_on or self.history_mode != "block":
            return
        context = {name: self._reg_read(name) for name in self.regs}
        context["eflags"] = self._eflags()
        self.history.append({"pc": address, "regs": context, "writes": []})

    def _set_history_mode(self, mode: str) -> None:
        self.history_mode = mode

    def _trace_write(self, ql, kind, address, size, value) -> bool:
        assert self.ql is not None
        try:
            before = self.ql.mem.read(address, size)
        except Exception:  # noqa: BLE001
            before = b""
        mask = (1 << (8 * size)) - 1
        after = (int(value) & mask).to_bytes(size, "little")
        # Attribuée à l'instruction en cours : c'est ce que `stepBack` rejouera.
        if self.history:
            self.history[-1]["writes"].append((address, before, after))
        self._writes.append((address, before, after))
        return True

    def _run(self, count: int, timeout_us: int = COMMAND_TIMEOUT_US, reason: str = "limit") -> None:
        """Lance l'émulation ; traduit toute sortie anormale en état."""
        assert self.ql is not None
        start = self._reg_read("rip")
        if start in self.bp_hooks:
            # Enjamber le point d'arrêt sur place (règle du contrat).
            self.skip_once = True
        self.status = "running"
        self.reason = None
        self.fault = None
        try:
            self.ql.emu_start(begin=start, end=0, timeout=timeout_us, count=count)
        except Exception as error:  # noqa: BLE001 — toute faute devient un état
            text = str(error)
            kind = "other"
            for candidate in ("unmapped_read", "unmapped_write", "unmapped_fetch"):
                if candidate in text.lower():
                    kind = candidate
                    break
            self.fault = {"kind": kind, "address": "0x0", "pc": hexa(self._reg_read("rip"))}
            self._touch("faulted", "fault")
            return
        if self.ql is not None and getattr(self.ql.os, "exit_code", None) is not None and self.status != "paused":
            self.exit_code = int(self.ql.os.exit_code)
            self._touch("exited", "exit")
            return
        if self.status == "running":
            # Ni faute, ni sortie, ni point d'arrêt : `count` épuisé (un pas ou
            # la limite demandée) — c'est `reason` qui le dit.
            self._touch("paused", reason)

    def _drain_output(self) -> None:
        assert self.ql is not None
        if getattr(self.ql, "os", None) is None:
            return
        try:
            data = self.ql.os.stdout.read()
        except Exception:  # noqa: BLE001
            return
        if data:
            self.output_seq += 1
            self.out_chunks.append({"fd": 1, "b64": base64.b64encode(bytes(data)).decode(), "seq": self.output_seq})


# --------------------------------------------------------------------------
# Commandes
# --------------------------------------------------------------------------
def _binary_kind(path: str) -> str:
    """`elf`, `pe` ou `other`, par les octets de tête."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(0x40)
    except OSError:
        return "other"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        try:
            with open(path, "rb") as handle:
                handle.seek(0x3C)
                offset = int.from_bytes(handle.read(4), "little")
                handle.seek(offset)
                if handle.read(4) == b"PE\x00\x00":
                    return "pe"
        except OSError:
            return "other"
    return "other"


#: APIs tracées en mode `process` (hook `ENTER`/`EXIT` de Qiling).
TRACE_APIS = (
    "fgets", "gets", "scanf", "__isoc99_scanf", "printf", "puts", "putchar", "fputs",
    "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "memcmp", "memcpy", "memmove",
    "memset", "malloc", "calloc", "free", "atoi", "read", "write", "open", "fopen", "system",
)


def cmd_load(session: Session, request: dict) -> dict:
    binary = request.get("binary")
    rootfs = request.get("rootfs")
    if not binary or not os.path.exists(binary):
        raise EmuError("emu_unsupported_format", f"binaire introuvable : {binary!r}")
    if not rootfs or not os.path.isdir(rootfs):
        raise EmuError("emu_unsupported_format", f"rootfs introuvable : {rootfs!r}")

    mode = "function" if request.get("mode") == "function" else "process"
    kind = _binary_kind(binary)
    if kind == "other":
        raise EmuError("emu_unsupported_format", "Only ELF and PE images are supported.")
    if kind == "pe" and mode == "process":
        raise EmuError(
            "emu_unsupported_format",
            'A PE image needs its Windows DLLs; use mode "function" to emulate a single function.',
        )


    if kind == "pe":
        return _load_pe_function(session, request)

    # Rootfs jetable : copie par session, supprimée à la fin.
    session.tempdir = tempfile.mkdtemp(prefix="uv-emu-")
    copied_rootfs = os.path.join(session.tempdir, "rootfs")
    shutil.copytree(rootfs, copied_rootfs, symlinks=True)
    target = os.path.join(copied_rootfs, "tmp", os.path.basename(binary))
    shutil.copyfile(binary, target)
    os.chmod(target, 0o755)

    try:
        ql = Qiling([target], copied_rootfs, verbose=QL_VERBOSE.DISABLED)
    except Exception as error:  # noqa: BLE001 — PE sans DLL, binaire illisible…
        raise EmuError(
            "emu_unsupported_format",
            f"The image could not be loaded: {type(error).__name__}: {error}",
        ) from error
    # `exit_code` vaut 0 par défaut : on le met à `None` pour distinguer
    # « pas encore sorti » de « sorti avec 0 » (mesuré en E1).
    ql.os.exit_code = None
    session.ql = ql
    session.steps = 0
    session.seq = 0
    session.history.clear()
    session.out_chunks.clear()
    session.events.clear()
    session.trace_lines.clear()
    session.coverage.clear()
    session.coverage_truncated = False
    session.return_value = None
    session.args_info = []
    session.mode = mode
    session.function_mode = mode == "function"
    # Au chargement, le journal par bloc suffit (on n'y recule pas).
    session._set_history_mode("block")
    session.pending_events.clear()
    session.previous_regs = None
    session.convention = request.get("convention") or ("ms" if kind == "pe" else "sysv")
    session.regs = REGS_X8664 if int(ql.arch.bits) == 64 else REGS_X86

    stdin_mode = str(request.get("stdinMode") or "tty").lower()
    if stdin_mode not in STDIN_MODES:
        raise EmuError("emu_bad_value", 'stdinMode must be "tty" or "pipe".')
    session.stdin_mode = stdin_mode
    ql.os.stdin = EmuInStream(0, stdin_mode)
    payload = base64.b64decode(request.get("stdin_b64") or "")
    if payload:
        ql.os.stdin.write(payload)
    ql.os.stdout = pipe.SimpleOutStream(1)

    ql.hook_mem_write(session._trace_write)
    ql.hook_code(session._on_instruction)
    ql.hook_block(session._on_block)
    # D5 : réseau hors service.
    for name in ("socket", "connect"):
        try:
            ql.os.set_syscall(name, lambda *args, **kwargs: -101)
        except Exception:  # noqa: BLE001 — selon la version, l'appel n'existe pas
            pass

    # Journaux d'imports : en `process`, les fonctions sont celles de libc
    # (Qiling les émule) ; on les observe par `set_api`, sans les remplacer.
    if mode == "process":
        for name in TRACE_APIS:
            try:
                ql.os.set_api(name, lambda ql_, name=name: session._trace_api_call(name), QL_INTERCEPT.ENTER)
                ql.os.set_api(name, session._trace_api_return, QL_INTERCEPT.EXIT)
            except Exception:  # noqa: BLE001 — API absente de l'OS émulé
                continue
        # Noms des flux standard, pour rendre `stdin`/`stdout` dans le journal.
        for name, slot in support.elf_import_slots(target, 0).items():
            if name in ("stdin", "stdout", "stderr"):
                session.stream_names[name] = support.read_int(ql, slot, 8)

    if mode == "function":
        return _load_function(session, ql, request, kind, target)

    entry = int(ql.loader.elf_entry)
    handle = {}

    def at_entry(ql_) -> bool:
        ql_.hook_del(handle["h"])
        session._touch("paused", "step")
        ql_.emu_stop()
        return True

    handle["h"] = ql.hook_address(at_entry, entry)
    # Le démarrage du *loader* n'est pas une exécution du programme : on ne
    # l'enregistre pas (98 000 instructions de bruit, et le coût est mesuré).
    recording = session.history_on
    session.history_on = False
    try:
        ql.run(timeout=COMMAND_TIMEOUT_US)
    except Exception as error:  # noqa: BLE001
        session.fault = {"kind": "other", "address": "0x0", "pc": hexa(entry), "text": f"{type(error).__name__}: {error}"}
        session._touch("faulted", "fault")
        return {"state": session.state()}
    finally:
        session.history_on = recording
    session._drain_output()
    if session.status == "idle":
        session._touch("paused", "step")
    return {"state": session.state()}


def _reset_session(session: Session, mode: str, convention: str) -> None:
    session.steps = 0
    session.seq = 0
    session.history.clear()
    session.out_chunks.clear()
    session.events.clear()
    session.trace_lines.clear()
    session.coverage.clear()
    session.coverage_truncated = False
    session.return_value = None
    session.args_info = []
    session.mode = mode
    session.function_mode = mode == "function"
    session.pending_events.clear()
    session.previous_regs = None
    session.convention = convention
    session._set_history_mode("block")


def _attach_hooks(session: Session, ql) -> None:
    ql.hook_mem_write(session._trace_write)
    ql.hook_code(session._on_instruction)
    ql.hook_block(session._on_block)


def _install_import_stubs(session: Session, ql, slots: dict[str, int]) -> None:
    """Bouchons d'imports : `rax` posé par le stub, `ret` rendu à l'appelant."""

    def on_stub_call(ql_, name: str) -> bool:
        raw = session._read_call_args()
        result = support.stub_result(ql_, name, raw)
        try:
            setattr(ql_.arch.regs, "rax", result)
        except Exception:  # noqa: BLE001
            pass
        text = support.stub_output_text(ql_, name, raw)
        if text:
            session.output_seq += 1
            session.out_chunks.append({
                "fd": 1,
                "b64": base64.b64encode(text.encode("utf-8")).decode(),
                "seq": session.output_seq,
            })
        caller = support.read_int(ql_, session._reg_read("rsp"), 8)
        session._add_event("import", name, session._format_args(name, raw), hexa(result), caller)
        return True

    session.stub_names = support.install_stubs(ql, slots, on_stub_call)


def _load_pe_function(session: Session, request: dict) -> dict:
    """PE en fonction isolée **sans** environnement Windows (D2a).

    Le chargeur PE de Qiling exige ruche de registre et DLL : on ne l'utilise
    pas. `pe_blob` mappe le PE dans un Unicorn nu, remplit l'IAT de bouchons et
    fournit la même surface que `Qiling` au reste du démon.
    """
    binary = request["binary"]
    rootfs = request["rootfs"]
    if not os.path.exists(binary):
        raise EmuError("emu_unsupported_format", f"binaire introuvable : {binary!r}")
    if not rootfs or not os.path.isdir(rootfs):
        raise EmuError("emu_unsupported_format", f"rootfs introuvable : {rootfs!r}")
    entry_param = request.get("entry")
    if entry_param is None:
        raise EmuError("emu_bad_address", 'mode "function" needs an entry address.')

    session.tempdir = tempfile.mkdtemp(prefix="uv-emu-")
    target = os.path.join(session.tempdir, os.path.basename(binary))
    shutil.copyfile(binary, target)

    try:
        ql = pe_blob.BlobQl(64)
        metadata = pe_blob.load_pe(ql, target)
    except Exception as error:  # noqa: BLE001 — PE illisible : cause exacte
        raise EmuError(
            "emu_unsupported_format",
            f"The PE image could not be mapped: {type(error).__name__}: {error}",
        ) from error

    session.ql = ql
    session.regs = REGS_X8664
    _reset_session(session, "function", request.get("convention") or "ms")
    _attach_hooks(session, ql)
    _install_import_stubs(session, ql, metadata["imports"])
    support.sentinel_page(ql)

    def at_sentinel(ql_) -> bool:
        session.return_value = session._reg_read("rax")
        session.exit_code = 0
        session._touch("exited", "exit")
        ql_.emu_stop()
        return True

    ql.hook_address(at_sentinel, support.SENTINEL)

    entry_address = parse_hex(entry_param)
    info = support.setup_function_call(ql, entry_address, list(request.get("args") or []), session.convention, 0x80000000E000)
    session.args_info = info["addresses"]
    session.status = "running"
    session.reason = None
    try:
        ql.emu_start(begin=entry_address, end=0, timeout=COMMAND_TIMEOUT_US, count=STEP_LIMIT)
    except Exception as error:  # noqa: BLE001
        session.fault = {
            "kind": "other",
            "address": "0x0",
            "pc": hexa(session._reg_read("rip")),
            "text": f"{type(error).__name__}: {error}",
        }
        session._touch("faulted", "fault")
        return {"state": session.state()}
    if session.status == "running":
        session._touch("paused", "limit")
    session._drain_output()
    return {"state": session.state()}


def _load_function(session: Session, ql, request: dict, kind: str, target: str) -> dict:
    """Mode fonction : bouchons d'imports, tas, arguments, sentinelle."""
    entry = request.get("entry")
    if entry is None:
        raise EmuError("emu_bad_address", "mode \"function\" needs an entry address.")
    entry_address = parse_hex(entry)

    # Bouchons : chaque import est redirigé vers un `ret` dédié.
    slots = support.pe_import_slots(ql) if kind == "pe" else support.elf_import_slots(target, 0)

    def on_stub_call(ql_, name: str) -> bool:
        raw = session._read_call_args()
        result = support.stub_result(ql_, name, raw)
        try:
            setattr(ql_.arch.regs, "rax", result)
        except Exception:  # noqa: BLE001
            pass
        text = support.stub_output_text(ql_, name, raw)
        if text:
            session.output_seq += 1
            session.out_chunks.append({
                "fd": 1,
                "b64": base64.b64encode(text.encode("utf-8")).decode(),
                "seq": session.output_seq,
            })
        caller = support.read_int(ql_, session._reg_read("rsp"), 8)
        session._add_event("import", name, session._format_args(name, raw), hexa(result), caller)
        return True

    session.stub_names = support.install_stubs(ql, slots, on_stub_call)

    support.sentinel_page(ql)

    def at_sentinel(ql_) -> bool:
        session.return_value = session._reg_read("rax")
        session.exit_code = 0
        session._touch("exited", "exit")
        ql_.emu_stop()
        return True

    ql.hook_address(at_sentinel, support.SENTINEL)

    stack_top = 0x80000000E000
    info = support.setup_function_call(
        ql,
        entry_address,
        list(request.get("args") or []),
        session.convention,
        stack_top,
    )
    session.args_info = info["addresses"]

    session.status = "running"
    session.reason = None
    try:
        ql.emu_start(begin=entry_address, end=0, timeout=COMMAND_TIMEOUT_US, count=STEP_LIMIT)
    except Exception as error:  # noqa: BLE001
        session.fault = {
            "kind": "other",
            "address": "0x0",
            "pc": hexa(session._reg_read("rip")),
            "text": f"{type(error).__name__}: {error}",
        }
        session._touch("faulted", "fault")
        return {"state": session.state()}
    if session.status == "running":
        session._touch("paused", "limit")
    session._drain_output()
    return {"state": session.state()}


def cmd_step(session: Session, request: dict) -> dict:
    session._require_session()
    session._set_history_mode("instruction")
    count = int(request.get("count", 1))
    for _ in range(max(1, count)):
        session._run(1, reason="step")
        if session.status in ("exited", "faulted") or session.reason in ("breakpoint", "watch"):
            break
    session._drain_output()
    return {"state": session.state()}


def cmd_cont(session: Session, request: dict) -> dict:
    session._require_session()
    session._set_history_mode("block")
    limit = int(request.get("limit", STEP_LIMIT))
    session._run(limit, reason="limit")
    session._drain_output()
    return {"state": session.state()}


def cmd_pause(session: Session, request: dict) -> dict:
    session._require_session()
    session._touch("paused", "user")
    return {"state": session.state()}


def cmd_reg_set(session: Session, request: dict) -> dict:
    session._require_session()
    name = request.get("name")
    value = request.get("value")
    if not isinstance(name, str):
        raise EmuError("emu_bad_address", "nom de registre manquant")
    session._set_reg(name, value)
    session._touch("paused", session.reason)
    return {"state": session.state()}


def cmd_step_back(session: Session, request: dict) -> dict:
    session._require_session()
    count = int(request.get("count", 1))
    if len(session.history) < count:
        raise EmuError("emu_no_history", f"seulement {len(session.history)} pas en historique")
    for _ in range(count):
        entry = session.history.pop()
        assert session.ql is not None
        for address, before, _after in reversed(entry["writes"]):
            if before:
                session.ql.mem.write(address, bytes(before))
        for name, value in entry["regs"].items():
            if name == "eflags":
                session.ql.arch.regs.eflags = value
            else:
                setattr(session.ql.arch.regs, name, value)
        session.steps = max(0, session.steps - 1)
    session._touch("paused", "user")
    return {"state": session.state()}


def cmd_mem_read(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    size = int(request.get("size", 16))
    if size <= 0 or size > MAX_MEM_READ:
        raise EmuError("emu_bad_address", f"taille hors bornes : {size}")
    assert session.ql is not None
    try:
        data = session.ql.mem.read(address, size)
    except Exception as error:  # noqa: BLE001
        raise EmuError("emu_bad_address", f"lecture impossible à {hexa(address)}") from error
    return {"address": hexa(address), "bytes": base64.b64encode(bytes(data)).decode()}


def cmd_quit(session: Session, request: dict) -> dict:
    session.stop()
    return {"bye": True}


def cmd_mem_write(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    data = bytes.fromhex(request.get("hex") or "")
    assert session.ql is not None
    try:
        session.ql.mem.write(address, data)
    except Exception as error:  # noqa: BLE001
        raise EmuError("emu_bad_address", f"écriture impossible à {hexa(address)}") from error
    # Le cache de traduction d'unicorn doit être purgé : sans cela, un bloc déjà
    # traduit continuerait d'exécuter l'ancien code (contrat § « Écriture »).
    try:
        session.ql.uc.ctl_flush_tb()
    except Exception:  # noqa: BLE001 — version d'unicorn sans ce contrôle
        pass
    return {"state": session.state()}


def cmd_bp_set(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    session.breakpoints[address] = {
        "condition": request.get("condition"),
        "action": request.get("action"),
        "autoContinue": bool(request.get("autoContinue", False)),
    }
    session._install_bp(address)
    return {"breakpoints": sorted(hexa(item) for item in session.breakpoints)}


def cmd_bp_del(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    session.breakpoints.pop(address, None)
    session._drop_bp(address)
    return {"breakpoints": sorted(hexa(item) for item in session.breakpoints)}


def cmd_bp_list(session: Session, request: dict) -> dict:
    return {
        "breakpoints": [
            {"address": hexa(address), **{key: value for key, value in spec.items() if value is not None}}
            for address, spec in sorted(session.breakpoints.items())
        ]
    }


def cmd_output(session: Session, request: dict) -> dict:
    after = int(request.get("after", 0))
    return {"chunks": [chunk for chunk in session.out_chunks if chunk["seq"] > after]}


ACCESS_VALUES = ("r", "w", "rw")


def _watch_list(session: Session) -> list[dict]:
    """Watchpoints sous forme d'**objets** `{address, size, access}` (contrat).

    Des chaînes seules ne portent ni la taille ni l'accès : l'interface ne
    pouvait pas afficher autre chose que « byte(s) ».
    """
    return [
        {"address": hexa(address), "size": spec["size"], "access": spec["access"]}
        for address, spec in sorted(session.watchpoints.items())
    ]


def cmd_watch_set(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    # Pas de `or 8` : `size: 0` doit être refusé, pas remplacé par la valeur par
    # défaut (c'est le piège classique du `0` faux en Python).
    raw_size = request.get("size")
    size = 8 if raw_size is None else int(raw_size)
    raw_access = request.get("access")
    access = ("w" if raw_access is None else str(raw_access)).lower()
    if size <= 0:
        raise EmuError("emu_bad_address", "A watchpoint size must be positive.")
    if access not in ACCESS_VALUES:
        raise EmuError("emu_bad_value", 'A watchpoint access is "r", "w" or "rw".')
    spec = {"size": size, "access": access}
    session.watchpoints[address] = spec
    if access in ("r", "rw") and f"{address}:r" not in session.watch_hooks:
        session.watch_hooks[f"{address}:r"] = session._watch_hook("r")
    if access in ("w", "rw") and f"{address}:w" not in session.watch_hooks:
        session.watch_hooks[f"{address}:w"] = session._watch_hook("w")
    return {"watchpoints": _watch_list(session)}


def cmd_watch_del(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    session.watchpoints.pop(address, None)
    return {"watchpoints": _watch_list(session)}


def cmd_watch_list(session: Session, request: dict) -> dict:
    session._require_session()
    return {"watchpoints": _watch_list(session)}


def cmd_events(session: Session, request: dict) -> dict:
    after = int(request.get("after", 0))
    return {"events": [event for event in session.events if event["seq"] > after]}


def cmd_stack(session: Session, request: dict) -> dict:
    session._require_session()
    count = int(request.get("count", 32))
    assert session.ql is not None
    sp = session._reg_read("rsp" if session.regs is REGS_X8664 else "esp")
    width = 8 if session.regs is REGS_X8664 else 4
    entries = []
    for index in range(max(1, count)):
        address = sp + index * width
        try:
            value = int.from_bytes(session.ql.mem.read(address, width), "little")
        except Exception:  # noqa: BLE001
            break
        entries.append({"address": hexa(address), "value": hexa(value)})
    return {"sp": hexa(sp), "entries": entries}


def cmd_maps(session: Session, request: dict) -> dict:
    session._require_session()
    assert session.ql is not None
    regions = []
    for entry in session.ql.mem.map_info:
        start, end, perms, label = entry[0], entry[1], entry[2], entry[3]
        regions.append({
            "start": hexa(start),
            "end": hexa(end),
            "perms": str(perms),
            "label": str(label or ""),
        })
    return {"regions": regions}


def cmd_snapshot(session: Session, request: dict) -> dict:
    session._require_session()
    assert session.ql is not None
    if not hasattr(session.ql, "save"):
        raise EmuError("emu_unsupported_format", "Snapshots are not available for a PE session.")
    name = request.get("name") or "default"
    session.snapshots[name] = session.ql.save(reg=True, mem=True, cpu_context=True)
    return {"snapshot": name}


def cmd_restore(session: Session, request: dict) -> dict:
    session._require_session()
    name = request.get("name") or "default"
    stored = session.snapshots.get(name)
    if stored is None:
        raise EmuError("emu_no_history", f"snapshot inconnu : {name}")
    assert session.ql is not None
    session.ql.restore(stored)
    session._touch("paused", "user")
    return {"state": session.state()}


def cmd_stdin_write(session: Session, request: dict) -> dict:
    session._require_session()
    assert session.ql is not None
    if getattr(session.ql, "os", None) is None:
        raise EmuError("emu_unsupported_format", "No stdin stream for this session.")
    data = base64.b64decode(request.get("b64") or "")
    # Même mode que le `load` : en `tty`, la ligne suivante sera rendue seule.
    session.ql.os.stdin.write(data)
    return {"written": len(data), "mode": session.stdin_mode}


def cmd_coverage(session: Session, request: dict) -> dict:
    return {
        "addresses": sorted(hexa(address) for address in session.coverage),
        "limit": session.coverage_limit,
        "truncated": session.coverage_truncated,
    }


def cmd_trace(session: Session, request: dict) -> dict:
    """Active/désactive la trace (hook de code) ; désactiver purge le tampon."""
    on = bool(request.get("on"))
    session.trace_on = on
    session.previous_regs = None
    if not on:
        session.trace_lines.clear()
        session.trace_truncated = False
    return {"on": on, "lines": len(session.trace_lines), "limit": session.trace_limit}


def cmd_trace_lines(session: Session, request: dict) -> dict:
    after = int(request.get("after", 0))
    rows = [
        {
            "address": hexa(line["address"]),
            "instruction": line.get("instruction", ""),
            "changed": line["changed"],
        }
        for line in session.trace_lines[after:]
    ]
    return {
        "rows": rows,
        "total": len(session.trace_lines),
        "limit": session.trace_limit,
        "truncated": session.trace_truncated,
    }


def _caps(ql) -> "object | None":
    """Capstone configuré pour l'architecture de la session (fourni avec Qiling)."""
    try:
        import capstone
    except ImportError:  # pragma: no cover
        return None
    bits = 64 if ql.arch.bits == 64 else 32
    machine = capstone.CS_ARCH_X86
    return capstone.Cs(machine, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)


def _instruction_at(session: Session, address: int):
    """(mnémonique, taille) de l'instruction à `address`, ou (None, None)."""
    assert session.ql is not None
    caps = _caps(session.ql)
    if caps is None:
        return None, None
    try:
        code = bytes(session.ql.mem.read(address, 16))
    except Exception:  # noqa: BLE001
        return None, None
    for instruction in caps.disasm(code, address):
        return instruction.mnemonic, instruction.size
    return None, None


def cmd_run_to(session: Session, request: dict) -> dict:
    session._require_session()
    session._set_history_mode("block")
    address = parse_hex(request.get("address"))
    session.breakpoints.setdefault(address, {"temporary": True})
    session._install_bp(address)
    session._run(STEP_LIMIT)
    session._drain_output()
    return {"state": session.state()}


def cmd_step_over(session: Session, request: dict) -> dict:
    session._require_session()
    session._set_history_mode("instruction")
    assert session.ql is not None
    pc = session._reg_read("rip")
    mnemonic, size = _instruction_at(session, pc)
    if mnemonic == "call" and size:
        target = pc + size
        session.breakpoints.setdefault(target, {"temporary": True})
        session._install_bp(target)
        session._run(STEP_LIMIT)
        session._drain_output()
        return {"state": session.state()}
    return cmd_step(session, request)


def cmd_step_out(session: Session, request: dict) -> dict:
    session._require_session()
    session._set_history_mode("instruction")
    assert session.ql is not None
    sp_register = "rsp" if session.regs is REGS_X8664 else "esp"
    start_sp = session._reg_read(sp_register)
    limit = int(request.get("limit", 500000))
    for _ in range(limit):
        session._run(1, reason="step")
        if session.status in ("exited", "faulted") or session.reason in ("breakpoint", "watch"):
            break
        if session._reg_read(sp_register) > start_sp:
            session._touch("paused", "step")
            break
    session._drain_output()
    return {"state": session.state()}


COMMANDS = {
    "load": cmd_load,
    "step": cmd_step,
    "stepOver": cmd_step_over,
    "stepOut": cmd_step_out,
    "runTo": cmd_run_to,
    "cont": cmd_cont,
    "pause": cmd_pause,
    "regSet": cmd_reg_set,
    "stepBack": cmd_step_back,
    "memRead": cmd_mem_read,
    "memWrite": cmd_mem_write,
    "bpSet": cmd_bp_set,
    "bpDel": cmd_bp_del,
    "bpList": cmd_bp_list,
    "watchSet": cmd_watch_set,
    "watchDel": cmd_watch_del,
    "watchList": cmd_watch_list,
    "events": cmd_events,
    "output": cmd_output,
    "stack": cmd_stack,
    "maps": cmd_maps,
    "snapshot": cmd_snapshot,
    "restore": cmd_restore,
    "stdinWrite": cmd_stdin_write,
    "coverage": cmd_coverage,
    "trace": cmd_trace,
    "traceLines": cmd_trace_lines,
    "quit": cmd_quit,
}


def dispatch(session: Session, request: dict) -> dict:
    name = request.get("cmd")
    handler = COMMANDS.get(name) if isinstance(name, str) else None
    if handler is None:
        raise EmuError("emu_unsupported_format", f"commande inconnue : {name!r}")
    return handler(session, request)


def main() -> int:
    try:
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    except (ValueError, OSError):
        pass
    session = Session()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = {}
        try:
            request = json.loads(line)
            payload = dispatch(session, request)
            answer = {"id": request.get("id"), "ok": True, **payload}
            if "state" not in answer and session.ql is not None:
                answer["state"] = session.state()
        except EmuError as error:
            answer = {"id": request.get("id"), "ok": False, "error": error.code, "message": error.message}
        except Exception as error:  # noqa: BLE001 — le démon ne meurt jamais
            answer = {
                "id": request.get("id"),
                "ok": False,
                "error": "emu_fault",
                "message": f"{type(error).__name__}: {error}",
                "trace": traceback.format_exc(limit=3),
            }
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()
        if request.get("cmd") == "quit":
            break
    return 0



if __name__ == "__main__":
    sys.exit(main())
