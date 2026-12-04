"""Tests du démon d'émulation — contrat `docs/CONTRACT-emu.md`, bloc E1.

Le démon est piloté comme le fera le service : un processus, une ligne JSON par
commande, une réponse par commande. Aucun test ne suppose un état interne autre
que celui que le contrat expose.

Fixture : `test/fixtures/revchall` (ELF64 x86-64 non-PIE, base 0x1000000 relevée
en E0.3). Surchargeable par `UV_EMU_FIXTURE` pour ne pas dépendre du dépôt.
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
FIXTURE = os.environ.get("UV_EMU_FIXTURE", os.path.join(HERE, "test/fixtures/revchall"))
ROOTFS_ROOT = os.environ.get("UV_EMU_ROOTFS", "/opt/uv-emu/rootfs")
ROOTFS = os.path.join(ROOTFS_ROOT, "x8664_linux")
BASE = int(os.environ.get("UV_EMU_BASE", "0x1000000"), 16)
FLAG = b"Correct! flag{jump_table_in_the_ghost}"


class Daemon:
    """Client JSON-lines minimal, comme le service."""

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
        payload = {"id": self.counter, "cmd": cmd, **args}
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        assert line, f"démon muet (stderr: {self.process.stderr.read()[:500]})"
        answer = json.loads(line)
        assert answer["id"] == self.counter, answer
        return answer

    def close(self) -> None:
        try:
            self("quit")
        except Exception:  # noqa: BLE001 — le test ne doit pas échouer sur la fermeture
            pass
        self.process.wait(timeout=5)


@pytest.fixture()
def daemon():
    client = Daemon()
    yield client
    client.close()


def load(client: Daemon, stdin: bytes = b"AAAA\n", **extra) -> dict:
    return client(
        "load",
        binary=FIXTURE,
        rootfs=ROOTFS,
        base=hex(BASE),
        argv=[],
        env={},
        stdin_b64=base64.b64encode(stdin).decode(),
        mode="process",
        **extra,
    )


def output(client: Daemon, after: int = 0) -> bytes:
    chunks = client("output", after=after)["chunks"]
    return b"".join(base64.b64decode(chunk["b64"]) for chunk in chunks if chunk["fd"] == 1)


# --------------------------------------------------------------------- E1.3
def test_load_pauses_at_entry(daemon):
    answer = load(daemon)
    assert answer["ok"], answer
    assert answer["state"]["status"] == "paused"


def test_breakpoint_then_flip_zf_twice_prints_flag(daemon):
    load(daemon)
    assert daemon("bpSet", address="0x1001846")["ok"]
    # `0x1001922` est un `jnz` de boucle parcouru 12 fois : une action de point
    # d'arrêt appliquée à chaque passage, avec poursuite automatique (E0.4).
    assert daemon("bpSet", address="0x1001922", action={"set": {"ZF": 1}}, autoContinue=True)["ok"]

    state = daemon("cont")["state"]
    assert state["pc"] == "0x1001846", state
    assert state["reason"] == "breakpoint", state
    assert daemon("regSet", name="ZF", value=1 - state["flags"]["ZF"])["ok"]

    final = daemon("cont")["state"]
    assert final["status"] == "exited", final
    assert final["exitCode"] == 0, final
    assert FLAG in output(daemon)


def test_resume_from_breakpoint_does_not_retrigger(daemon):
    load(daemon)
    assert daemon("bpSet", address="0x1001846")["ok"]
    stop = daemon("cont")["state"]
    assert stop["pc"] == "0x1001846"
    # Reprendre depuis l'adresse du point d'arrêt doit avancer (enjamber le
    # point), sinon le démon boucle sur place — piège mesuré en E0.
    resumed = daemon("cont", limit=2000)["state"]
    assert resumed["pc"] != "0x1001846", resumed
    assert resumed["status"] in ("paused", "exited", "faulted"), resumed


def test_step_changes_pc_and_reports_changed(daemon):
    before = load(daemon)["state"]
    after = daemon("step")["state"]
    assert after["pc"] != before["pc"]
    assert "rip" in after["changed"]
    assert after["steps"] == before["steps"] + 1


def test_step_back_restores_registers(daemon):
    load(daemon)
    target = daemon("step", count=5)["state"]
    daemon("step", count=3)
    back = daemon("stepBack", count=3)["state"]
    assert back["pc"] == target["pc"], (back["pc"], target["pc"])
    assert back["regs"] == target["regs"]


def test_unknown_address_is_an_error_not_a_crash(daemon):
    load(daemon)
    answer = daemon("memRead", address="0xdeadbeef000", size=16)
    assert not answer["ok"]
    assert answer["error"] == "emu_bad_address"
    assert daemon("step")["ok"]  # le démon vit toujours


def test_instruction_limit(daemon):
    load(daemon)
    answer = daemon("cont", limit=10)
    assert answer["state"]["status"] == "paused"
    assert answer["state"]["reason"] == "limit"


# --------------------------------------------------------------------- E1.5
def test_run_to_stops_at_address(daemon):
    load(daemon)
    state = daemon("runTo", address="0x1001846")["state"]
    assert state["pc"] == "0x1001846", state
    assert state["status"] == "paused"


def test_step_over_skips_the_call(daemon):
    load(daemon)
    assert daemon("runTo", address="0x100183d")["state"]["pc"] == "0x100183d"
    state = daemon("stepOver")["state"]
    # `call strlen` est enjambé : on retombe juste après l'instruction.
    assert state["pc"] == "0x1001842", state


def test_step_out_returns_to_caller(daemon):
    load(daemon)
    before = daemon("runTo", address="0x100183d")["state"]
    assert before["pc"] == "0x100183d"
    state = daemon("stepOut")["state"]
    assert state["pc"] != before["pc"], state
    assert state["status"] in ("paused", "exited", "faulted"), state


def test_mem_write_then_read(daemon):
    load(daemon)
    assert daemon("memWrite", address="0x1000636", hex="41")["ok"]
    answer = daemon("memRead", address="0x1000636", size=1)
    assert base64.b64decode(answer["bytes"]) == b"A"


def test_watchpoint_on_write_pauses(daemon):
    state = load(daemon)["state"]
    sp = int(state["regs"]["rsp"], 16)
    assert daemon("watchSet", address=hex(sp - 0x400), size=0x400, access="w")["ok"]
    state = daemon("cont", limit=200000)["state"]
    assert state["status"] == "paused", state
    assert state["reason"] == "watch", state


def test_stack_returns_entries(daemon):
    load(daemon)
    answer = daemon("stack", count=4)
    assert answer["sp"].startswith("0x")
    assert len(answer["entries"]) == 4


def test_maps_returns_regions(daemon):
    load(daemon)
    regions = daemon("maps")["regions"]
    assert any(region["start"] == "0x1000000" for region in regions), regions[:3]


def test_stdin_write_feeds_the_program(daemon):
    load(daemon, stdin=b"")
    assert daemon("stdinWrite", b64=base64.b64encode(b"AAAA\n").decode())["ok"]
    assert daemon("runTo", address="0x1001846")["state"]["pc"] == "0x1001846"


def test_snapshot_then_restore(daemon):
    load(daemon)
    daemon("step", count=4)
    daemon("snapshot", name="s1")
    daemon("step", count=4)
    state = daemon("restore", name="s1")["state"]
    assert state["pc"] != "0x1001846"
    assert state["status"] == "paused"


def test_breakpoint_condition_is_honoured(daemon):
    load(daemon)
    assert daemon("bpSet", address="0x1001846", condition="ZF==1")["ok"]
    state = daemon("cont", limit=2000)["state"]
    # La condition est fausse au premier passage : on ne s'arrête pas là.
    assert state["pc"] != "0x1001846", state


def test_breakpoint_list_and_delete(daemon):
    load(daemon)
    daemon("bpSet", address="0x1001846")
    listed = daemon("bpList")["breakpoints"]
    assert any(item["address"] == "0x1001846" for item in listed), listed
    daemon("bpDel", address="0x1001846")
    assert daemon("bpList")["breakpoints"] == []


def test_events_records_breakpoint(daemon):
    load(daemon)
    daemon("bpSet", address="0x1001846")
    daemon("cont")
    events = daemon("events", after=0)["events"]
    assert any(event["kind"] == "bp" for event in events), events


def test_pause_reports_user_reason(daemon):
    load(daemon)
    state = daemon("pause")["state"]
    assert state["status"] == "paused"
    assert state["reason"] == "user"
