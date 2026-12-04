"""Tests E4/E5 du démon : fonction isolée, écriture dans .text, journal, couverture, trace.

Le démon est piloté par le protocole JSON-lines, comme le fait le service.
Fixtures committées dans `test/fixtures/` :
  - `revchall` (ELF64) : recette complète ;
  - `check-elf` (ELF64, `check(char*)` à 0x401146) : fonction isolée, imports
    `strlen`, `strcmp`, `puts` ;
  - `check-pe.exe` (PE64 mingw, `check` à 0x140001530) : PE, bloqué par Qiling.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys

import pytest

import pe_blob

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(HERE, "uv_emu.py")
REVCHALL = os.path.join(HERE, "test/fixtures/revchall")
CHECK_ELF = os.path.join(HERE, "test/fixtures/check-elf")
CHECK_PE = os.path.join(HERE, "test/fixtures/check-pe.exe")
CRACKME = os.path.join(HERE, "test/fixtures/crackme-read")
ROOTFS = os.environ.get("UV_EMU_ROOTFS", "/opt/uv-emu/rootfs") + "/x8664_linux"
FLAG = b"Correct! flag{jump_table_in_the_ghost}"


class Daemon:
    def __init__(self) -> None:
        self.process = subprocess.Popen(
            [sys.executable, DAEMON],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.counter = 0

    def __call__(self, cmd: str, **args) -> dict:
        self.counter += 1
        self.process.stdin.write(json.dumps({"id": self.counter, "cmd": cmd, **args}) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        assert line, f"démon muet (stderr: {self.process.stderr.read()[:400]})"
        answer = json.loads(line)
        assert answer["id"] == self.counter
        return answer

    def close(self) -> None:
        try:
            self("quit")
        except Exception:  # noqa: BLE001
            pass
        self.process.wait(timeout=5)


@pytest.fixture()
def daemon():
    client = Daemon()
    yield client
    client.close()


def load(client: Daemon, binary: str = REVCHALL, stdin: bytes = b"AAAA\n", **extra) -> dict:
    return client(
        "load",
        binary=binary,
        rootfs=ROOTFS,
        base="0x1000000",
        stdin_b64=base64.b64encode(stdin).decode(),
        mode="process",
        **extra,
    )


def output(client: Daemon) -> bytes:
    chunks = client("output", after=0)["chunks"]
    return b"".join(base64.b64decode(chunk["b64"]) for chunk in chunks if chunk["fd"] == 1)


# --------------------------------------------------------------- fonction isolée
def test_function_mode_returns_value_and_decodes_imports(daemon):
    answer = daemon(
        "load",
        binary=CHECK_ELF,
        rootfs=ROOTFS,
        base="0x400000",
        mode="function",
        entry="0x401146",
        args=[{"type": "string", "value": "AAAA"}],
    )
    assert answer["ok"], answer
    state = answer["state"]
    assert state["status"] == "exited", state
    assert state["returnValue"] == "0x0", state
    assert state["mode"] == "function"
    assert state["args"][0]["type"] == "string"
    # La chaîne a bien été allouée dans le tas émulé (0x70000000).
    assert state["args"][0]["address"] >= 0x70000000

    events = daemon("events", after=0)["events"]
    names = [event["name"] for event in events]
    assert names[:3] == ["strlen", "strcmp", "puts"], names
    assert events[0]["text"] == 'strlen("AAAA") = 0x4', events[0]
    assert events[1]["result"] == "0x0", events[1]
    assert output(daemon) == b"ok\n"


def test_function_mode_wrong_string_returns_two(daemon):
    answer = daemon(
        "load",
        binary=CHECK_ELF,
        rootfs=ROOTFS,
        base="0x400000",
        mode="function",
        entry="0x401146",
        args=[{"type": "string", "value": "BBBB"}],
    )
    assert answer["state"]["returnValue"] == "0x2", answer["state"]


def test_function_mode_integer_argument(daemon):
    answer = daemon(
        "load",
        binary=CHECK_ELF,
        rootfs=ROOTFS,
        base="0x400000",
        mode="function",
        entry="0x401146",
        args=[{"type": "int", "value": 4}],
    )
    assert answer["state"]["status"] in ("exited", "faulted"), answer["state"]


def test_pe_in_process_mode_is_refused_with_a_clear_error(daemon):
    answer = daemon("load", binary=CHECK_PE, rootfs=ROOTFS, base="0x140000000", mode="process")
    assert not answer["ok"]
    assert answer["error"] == "emu_unsupported_format"
    assert "function" in answer["message"]


def test_pe_function_mode_runs_without_windows_environment(daemon):
    """D2a : PE en fonction isolée — sections mappées à la main, imports bouchonnés."""
    entry = pe_blob.export_address(CHECK_PE, "check")
    assert entry is not None
    answer = daemon(
        "load",
        binary=CHECK_PE,
        rootfs=ROOTFS,
        base="0x140000000",
        mode="function",
        entry=hex(entry),
        args=[{"type": "string", "value": "AAAA"}],
    )
    assert answer["ok"], answer
    state = answer["state"]
    assert state["status"] == "exited", state
    assert state["returnValue"] == "0x0", state
    # La sentinelle a bien été atteinte : la fonction est revenue.
    assert state["pc"] == "0xdead0000", state
    # Les bouchons ont remplacé la vraie DLL : aucun code Windows n'a tourné.
    texts = [event["text"] for event in daemon("events", after=0)["events"]]
    assert 'strlen("AAAA") = 0x4' in texts, texts
    assert 'strcmp("AAAA", "AAAA") = 0x0' in texts, texts
    assert 'puts("ok") = 0x3' in texts, texts
    assert output(daemon) == b"ok\n"


def test_pe_function_mode_reports_a_different_string(daemon):
    entry = pe_blob.export_address(CHECK_PE, "check")
    answer = daemon(
        "load",
        binary=CHECK_PE,
        rootfs=ROOTFS,
        base="0x140000000",
        mode="function",
        entry=hex(entry),
        args=[{"type": "string", "value": "BBBB"}],
    )
    # `strlen` = 4 mais `strcmp` != 0 → `check` renvoie 2.
    assert answer["state"]["returnValue"] == "0x2", answer["state"]


# ------------------------------------------------------------ écriture dans .text
def test_memwrite_in_text_is_executed_as_nop(daemon):
    load(daemon)
    assert daemon("runTo", address="0x1001846")["state"]["pc"] == "0x1001846"
    before = base64.b64decode(daemon("memRead", address="0x1001846", size=2)["bytes"])
    assert before == bytes.fromhex("0f85")
    assert daemon("memWrite", address="0x1001846", hex="9090")["ok"]
    after = base64.b64decode(daemon("memRead", address="0x1001846", size=2)["bytes"])
    assert after == bytes.fromhex("9090")
    # `90` = NOP (1 octet) : deux pas avancent de deux octets, sans saut.
    assert daemon("step")["state"]["pc"] == "0x1001847"
    assert daemon("step")["state"]["pc"] == "0x1001848"


# ------------------------------------------------------------------- journal
def test_events_decode_syscalls_and_imports(daemon):
    load(daemon)
    daemon("cont", limit=5_000_000)
    events = daemon("events", after=0)["events"]
    texts = [event["text"] for event in events]
    assert any(text.startswith("printf(") for text in texts), texts[:5]
    assert any("password: " in text for text in texts), texts[:5]
    # Les chaînes sont entre guillemets, les entiers en hexadécimal.
    printf = next(event for event in events if event["name"] == "printf")
    assert printf["args"][0] == '"password: "'
    assert printf["result"].startswith("0x")


# ------------------------------------------------------------- retour arrière
def test_history_survives_continue(daemon):
    load(daemon)
    daemon("bpSet", address="0x1001846")
    daemon("cont", limit=5_000_000)
    depth = daemon("step")["state"]["historyDepth"]
    assert depth > 0
    back = daemon("stepBack", count=1)["state"]
    assert back["status"] == "paused"


# ------------------------------------------------------------------ couverture
def test_coverage_accumulates_block_addresses(daemon):
    load(daemon)
    daemon("cont", limit=5_000_000)
    answer = daemon("coverage")
    addresses = answer["addresses"]
    assert len(addresses) > 10
    assert "0x1001846" in addresses or any(entry.startswith("0x10018") for entry in addresses)
    assert answer["limit"] == 200000


# ----------------------------------------------------------------------- trace
def test_trace_is_opt_in_and_bounded(daemon):
    load(daemon)
    assert daemon("trace", on=True)["on"] is True
    daemon("cont", limit=1000)
    lines = daemon("traceLines", after=0)
    assert lines["total"] > 0
    assert lines["limit"] == 1_000_000
    assert lines["rows"][0]["address"].startswith("0x")
    # Désactiver purge.
    assert daemon("trace", on=False)["lines"] == 0
    assert daemon("traceLines", after=0)["total"] == 0


def test_trace_records_changed_registers(daemon):
    load(daemon)
    daemon("trace", on=True)
    daemon("step", count=3)
    rows = daemon("traceLines", after=0)["rows"]
    assert rows
    assert any("rip" in row["changed"] for row in rows), rows


# ------------------------------------------------- valeurs de registre et drapeau
def test_flag_accepts_every_spelling(daemon):
    load(daemon)
    for value, expected in [(1, 1), ("1", 1), ("0x1", 1), (True, 1), (0, 0), ("0", 0), ("0x0", 0), (False, 0)]:
        answer = daemon("regSet", name="ZF", value=value)
        assert answer["ok"], (value, answer)
        assert answer["state"]["flags"]["ZF"] == expected, (value, answer["state"]["flags"])
    assert daemon("regSet", name="OF", value="0x1")["state"]["flags"]["OF"] == 1


def test_flag_rejects_anything_but_zero_or_one(daemon):
    load(daemon)
    before = daemon("regSet", name="ZF", value=1)["state"]["flags"]["ZF"]
    for value in ("0x2", 2, "oui", "true,false", "", [], {}):
        answer = daemon("regSet", name="ZF", value=value)
        assert not answer["ok"], (value, answer)
        assert answer["error"] == "emu_bad_value", (value, answer)
    # Rien n'a bougé.
    assert daemon("regSet", name="ZF", value=before)["state"]["flags"]["ZF"] == before


def test_register_accepts_decimal_and_hex(daemon):
    load(daemon)
    assert daemon("regSet", name="rcx", value="0x10")["state"]["regs"]["rcx"] == "0x10"
    assert daemon("regSet", name="rcx", value="16")["state"]["regs"]["rcx"] == "0x10"
    assert daemon("regSet", name="rcx", value=16)["state"]["regs"]["rcx"] == "0x10"


def test_register_rejects_non_numeric(daemon):
    load(daemon)
    for value in ("abc", "0xzz", "", [], {}):
        answer = daemon("regSet", name="rcx", value=value)
        assert not answer["ok"], (value, answer)
        assert answer["error"] == "emu_bad_value", (value, answer)


def test_trace_contains_the_instruction_text(daemon):
    """La colonne `instruction` est remplie par capstone, pas laissée vide."""
    load(daemon)
    daemon("trace", on=True)
    assert daemon("runTo", address="0x1001846")["state"]["pc"] == "0x1001846"
    rows = daemon("traceLines", after=0)["rows"]
    at_jump = [row for row in rows if row["address"] == "0x1001846"]
    if not at_jump:
        # `runTo` s'arrête sur un point d'arrêt temporaire : la ligne peut être
        # la dernière enregistrée juste avant. On regarde le voisinage.
        at_jump = [row for row in rows if row["address"].startswith("0x100184")]
    assert at_jump, rows[:5]
    text = at_jump[-1]["instruction"]
    assert text, at_jump[-1]
    assert text.split(" ")[0] in ("jne", "jnz", "nop"), at_jump[-1]


def test_trace_instruction_for_a_known_instruction(daemon):
    """Sur un pas isolé : `push rbp` à l'entrée de `main` (0x10017c0)."""
    load(daemon)
    daemon("trace", on=True)
    assert daemon("runTo", address="0x10017c0")["state"]["pc"] == "0x10017c0"
    assert daemon("step")["state"]["pc"] == "0x10017c1"
    rows = daemon("traceLines", after=0)["rows"]
    first = next((row for row in rows if row["address"] == "0x10017c0"), None)
    assert first is not None, rows[:5]
    assert first["instruction"] == "push rbp", first


# --------------------------------------------------------------- watchpoints
def test_watchpoints_are_objects(daemon):
    load(daemon)
    answer = daemon("watchSet", address="0x1001846", size=1, access="w")
    assert answer["ok"], answer
    assert answer["watchpoints"] == [{"address": "0x1001846", "size": 1, "access": "w"}], answer

    listed = daemon("watchList")
    assert listed["watchpoints"] == [{"address": "0x1001846", "size": 1, "access": "w"}], listed

    removed = daemon("watchDel", address="0x1001846")
    assert removed["watchpoints"] == [], removed
    assert daemon("watchList")["watchpoints"] == []


def test_watchpoint_sorted_and_multiple(daemon):
    load(daemon)
    daemon("watchSet", address="0x1001922", size=2, access="rw")
    daemon("watchSet", address="0x1001846", size=1, access="w")
    listed = daemon("watchList")["watchpoints"]
    assert [entry["address"] for entry in listed] == ["0x1001846", "0x1001922"], listed


def test_watchpoint_bad_access_and_size(daemon):
    load(daemon)
    bad_access = daemon("watchSet", address="0x1001846", size=1, access="x")
    assert not bad_access["ok"] and bad_access["error"] == "emu_bad_value", bad_access
    bad_size = daemon("watchSet", address="0x1001846", size=0, access="w")
    assert not bad_size["ok"] and bad_size["error"] == "emu_bad_address", bad_size


# ------------------------------------------------------- stdin : tty ou pipe
def test_stdin_tty_renders_one_line_per_read(daemon):
    """Le binaire lit le nom par `read(0, buf, 15)` brut.

    En `tty`, ce `read` ne doit rendre que `hello\n` : le `26556\n` reste pour
    le `scanf` suivant, et le hachage du nom vaut 0x67bc.
    """
    answer = daemon(
        "load",
        binary=CRACKME,
        rootfs=ROOTFS,
        base="0x400000",
        stdin_b64=base64.b64encode(b"hello\n26556\n").decode(),
        stdinMode="tty",
    )
    assert answer["ok"], answer
    stopped = daemon("runTo", address="0x4010e7")["state"]
    assert stopped["pc"] == "0x4010e7", stopped
    assert stopped["regs"]["rax"] == "0x67bc", stopped["regs"]
    final = daemon("cont", limit=2_000_000)["state"]
    assert final["status"] == "exited", final
    assert b"Good Job !" in output(daemon)


def test_stdin_pipe_keeps_the_old_behaviour(daemon):
    """En `pipe`, le premier `read` avale les 12 octets : le nom est faux."""
    daemon(
        "load",
        binary=CRACKME,
        rootfs=ROOTFS,
        base="0x400000",
        stdin_b64=base64.b64encode(b"hello\n26556\n").decode(),
        stdinMode="pipe",
    )
    stopped = daemon("runTo", address="0x4010e7")["state"]
    assert stopped["regs"]["rax"] == "0xd06c", stopped["regs"]
    final = daemon("cont", limit=2_000_000)["state"]
    assert final["status"] == "exited", final
    assert b"not the good password" in output(daemon)


def test_stdin_tty_is_the_default(daemon):
    """Sans `stdinMode`, c'est `tty` : le comportement du terminal."""
    daemon(
        "load",
        binary=CRACKME,
        rootfs=ROOTFS,
        base="0x400000",
        stdin_b64=base64.b64encode(b"hello\n26556\n").decode(),
    )
    stopped = daemon("runTo", address="0x4010e7")["state"]
    assert stopped["regs"]["rax"] == "0x67bc", stopped["regs"]


def test_stdin_mode_is_validated(daemon):
    answer = daemon(
        "load",
        binary=REVCHALL,
        rootfs=ROOTFS,
        base="0x1000000",
        stdin_b64="",
        stdinMode="cooked",
    )
    assert not answer["ok"]
    assert answer["error"] == "emu_bad_value", answer


def test_revchall_still_works_in_tty(daemon):
    """Le mode `tty` ne casse pas la recette : `fgets` lit sa ligne."""
    load(daemon)  # stdin "AAAA\n", tty par défaut
    daemon("bpSet", address="0x1001846")
    assert daemon("cont", limit=5_000_000)["state"]["pc"] == "0x1001846"
    daemon("regSet", name="ZF", value=1)
    daemon("bpSet", address="0x1001922", action={"set": {"ZF": 1}}, autoContinue=True)
    final = daemon("cont", limit=5_000_000)["state"]
    assert final["status"] == "exited", final
    assert FLAG in output(daemon)


def test_check_elf_unchanged_in_tty(daemon):
    answer = daemon(
        "load",
        binary=CHECK_ELF,
        rootfs=ROOTFS,
        base="0x400000",
        mode="function",
        entry="0x401146",
        args=[{"type": "string", "value": "AAAA"}],
        stdinMode="tty",
    )
    assert answer["state"]["returnValue"] == "0x0", answer["state"]


def test_stdin_stream_units(monkeypatch):
    """Le flux lui-même : une ligne en `tty`, tout en `pipe`, reste conservé."""
    import uv_emu

    tty = uv_emu.EmuInStream(0, "tty")
    tty.write(b"hello\n26556\n")
    assert tty.read(15) == b"hello\n"
    assert tty.read(15) == b"26556\n"
    assert tty.read(15) == b""

    tty2 = uv_emu.EmuInStream(0, "tty")
    tty2.write(b"hello\n26556\n")
    # `count` plus court que la ligne : on rend au plus `count` octets.
    assert tty2.read(3) == b"hel"
    assert tty2.read(15) == b"lo\n"

    pipe_stream = uv_emu.EmuInStream(0, "pipe")
    pipe_stream.write(b"hello\n26556\n")
    assert pipe_stream.read(15) == b"hello\n26556\n"
    assert pipe_stream.read(15) == b""
