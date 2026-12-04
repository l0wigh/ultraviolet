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

from qiling import Qiling
from qiling.const import QL_VERBOSE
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


class EmuError(Exception):
    """Erreur du contrat : un code stable et un message lisible."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def hexa(value: int) -> str:
    return f"0x{value:x}"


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
        upper = name.upper()
        if upper in FLAG_BITS:
            assert self.ql is not None
            flags = self._eflags()
            bit = 1 << FLAG_BITS[upper]
            flags = (flags | bit) if int(value) else (flags & ~bit)
            self.ql.arch.regs.eflags = flags
            return
        lower = name.lower()
        if lower not in self.regs:
            raise EmuError("emu_bad_address", f"registre inconnu : {name}")
        setattr(self.ql.arch.regs, lower, int(value))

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

    # -- exécution ---------------------------------------------------------
    def _record(self) -> None:
        """Enregistre l'état **avant** l'instruction : base de `stepBack`."""
        assert self.ql is not None
        self.history.append({
            "pc": self._reg_read("rip"),
            "regs": {name: self._reg_read(name) for name in self.regs},
            "eflags": self._eflags(),
            "writes": list(self._writes),
        })
        self._writes.clear()

    def _trace_write(self, ql, kind, address, size, value) -> bool:
        assert self.ql is not None
        try:
            before = self.ql.mem.read(address, size)
        except Exception:  # noqa: BLE001
            before = b""
        mask = (1 << (8 * size)) - 1
        after = (int(value) & mask).to_bytes(size, "little")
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
        try:
            data = self.ql.os.stdout.read()
        except Exception:  # noqa: BLE001
            return
        if data:
            self.out_chunks.append({"fd": 1, "b64": base64.b64encode(bytes(data)).decode(), "seq": self.seq})


# --------------------------------------------------------------------------
# Commandes
# --------------------------------------------------------------------------
def cmd_load(session: Session, request: dict) -> dict:
    binary = request.get("binary")
    rootfs = request.get("rootfs")
    if not binary or not os.path.exists(binary):
        raise EmuError("emu_unsupported_format", f"binaire introuvable : {binary!r}")
    if not rootfs or not os.path.isdir(rootfs):
        raise EmuError("emu_unsupported_format", f"rootfs introuvable : {rootfs!r}")

    # Rootfs jetable : copie par session, supprimée à la fin.
    session.tempdir = tempfile.mkdtemp(prefix="uv-emu-")
    copied_rootfs = os.path.join(session.tempdir, "rootfs")
    shutil.copytree(rootfs, copied_rootfs, symlinks=True)
    target = os.path.join(copied_rootfs, "tmp", os.path.basename(binary))
    shutil.copyfile(binary, target)
    os.chmod(target, 0o755)

    ql = Qiling([target], copied_rootfs, verbose=QL_VERBOSE.DISABLED)
    # `exit_code` vaut 0 par défaut : on le met à `None` pour distinguer
    # « pas encore sorti » de « sorti avec 0 » (mesuré en E1).
    ql.os.exit_code = None
    session.ql = ql
    session.steps = 0
    session.seq = 0
    session.history.clear()
    session.out_chunks.clear()
    session.events.clear()

    session.regs = REGS_X8664 if int(ql.arch.bits) == 64 else REGS_X86

    ql.os.stdin = pipe.SimpleInStream(0)
    payload = base64.b64decode(request.get("stdin_b64") or "")
    if payload:
        ql.os.stdin.write(payload)
    ql.os.stdout = pipe.SimpleOutStream(1)

    ql.hook_mem_write(session._trace_write)

    def count_instruction(ql_, address, size) -> None:
        session.steps += 1
        if len(session.coverage) < 200000:
            session.coverage.add(address)

    ql.hook_code(count_instruction)
    # D5 : réseau hors service.
    for name in ("socket", "connect"):
        try:
            ql.os.set_syscall(name, lambda *args, **kwargs: -101)
        except Exception:  # noqa: BLE001 — selon la version, l'appel n'existe pas
            pass

    entry = int(ql.loader.elf_entry)
    handle = {}

    def at_entry(ql_) -> bool:
        ql_.hook_del(handle["h"])
        session._touch("paused", "step")
        ql_.emu_stop()
        return True

    handle["h"] = ql.hook_address(at_entry, entry)
    try:
        ql.run(timeout=COMMAND_TIMEOUT_US)
    except Exception as error:  # noqa: BLE001
        session.fault = {"kind": "other", "address": "0x0", "pc": hexa(entry), "text": f"{type(error).__name__}: {error}"}
        session._touch("faulted", "fault")
        return {"state": session.state()}
    session._drain_output()
    if session.status == "idle":
        session._touch("paused", "step")
    return {"state": session.state()}


def cmd_step(session: Session, request: dict) -> dict:
    session._require_session()
    count = int(request.get("count", 1))
    for _ in range(max(1, count)):
        session._record()
        session._run(1, reason="step")
        if session.status in ("exited", "faulted") or session.reason in ("breakpoint", "watch"):
            break
    session._drain_output()
    return {"state": session.state()}


def cmd_cont(session: Session, request: dict) -> dict:
    session._require_session()
    limit = int(request.get("limit", STEP_LIMIT))
    session._record()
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
    session._set_reg(name, int(value))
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
            setattr(session.ql.arch.regs, name, value)
        session.ql.arch.regs.eflags = entry["eflags"]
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


def cmd_watch_set(session: Session, request: dict) -> dict:
    session._require_session()
    address = parse_hex(request.get("address"))
    spec = {"size": int(request.get("size", 8)), "access": request.get("access", "w")}
    session.watchpoints[address] = spec
    if spec["access"] in ("r", "rw") and str(address) not in session.watch_hooks:
        session.watch_hooks[str(address)] = session._watch_hook("r")
    if spec["access"] in ("w", "rw") and str(address) + "w" not in session.watch_hooks:
        session.watch_hooks[str(address) + "w"] = session._watch_hook("w")
    return {"watchpoints": [hexa(item) for item in session.watchpoints]}


def cmd_watch_del(session: Session, request: dict) -> dict:
    address = parse_hex(request.get("address"))
    session.watchpoints.pop(address, None)
    return {"watchpoints": [hexa(item) for item in session.watchpoints]}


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
    data = base64.b64decode(request.get("b64") or "")
    session.ql.os.stdin.write(data)
    return {"written": len(data)}


def cmd_coverage(session: Session, request: dict) -> dict:
    return {"addresses": sorted(hexa(address) for address in session.coverage)}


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
    address = parse_hex(request.get("address"))
    session.breakpoints.setdefault(address, {"temporary": True})
    session._install_bp(address)
    session._record()
    session._run(STEP_LIMIT)
    session._drain_output()
    return {"state": session.state()}


def cmd_step_over(session: Session, request: dict) -> dict:
    session._require_session()
    assert session.ql is not None
    pc = session._reg_read("rip")
    mnemonic, size = _instruction_at(session, pc)
    if mnemonic == "call" and size:
        target = pc + size
        session.breakpoints.setdefault(target, {"temporary": True})
        session._install_bp(target)
        session._record()
        session._run(STEP_LIMIT)
        session._drain_output()
        return {"state": session.state()}
    return cmd_step(session, request)


def cmd_step_out(session: Session, request: dict) -> dict:
    session._require_session()
    assert session.ql is not None
    sp_register = "rsp" if session.regs is REGS_X8664 else "esp"
    start_sp = session._reg_read(sp_register)
    limit = int(request.get("limit", 500000))
    for _ in range(limit):
        session._record()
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
    "events": cmd_events,
    "output": cmd_output,
    "stack": cmd_stack,
    "maps": cmd_maps,
    "snapshot": cmd_snapshot,
    "restore": cmd_restore,
    "stdinWrite": cmd_stdin_write,
    "coverage": cmd_coverage,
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
