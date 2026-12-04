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

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(HERE, "uv_emu.py")
REVCHALL = os.path.join(HERE, "test/fixtures/revchall")
CHECK_ELF = os.path.join(HERE, "test/fixtures/check-elf")
CHECK_PE = os.path.join(HERE, "test/fixtures/check-pe.exe")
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


def test_pe_function_mode_reports_the_exact_blocker(daemon):
    answer = daemon(
        "load",
        binary=CHECK_PE,
        rootfs=ROOTFS,
        base="0x140000000",
        mode="function",
        entry="0x140001530",
        args=[{"type": "string", "value": "AAAA"}],
    )
    assert not answer["ok"]
    assert answer["error"] == "emu_unsupported_format"
    # Qiling réclame l'environnement Windows : c'est la cause exacte, pas un
    # message générique.
    assert "registry" in answer["message"].lower() or "dll" in answer["message"].lower()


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
