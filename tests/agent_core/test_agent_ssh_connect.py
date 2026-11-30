"""Agent path must connect the SSH channel to the scan host before the loop runs.

Live failure being guarded: after the gate finally ALLOWed nmap, the very first
ScanEngine.run_tool() raised SSHConnectionError ("SSH connection not
established, call connect() first") because nothing had connected the channel.
Legacy AuthorizedScanner.scan() connects explicitly before scanning; the agent
path did not. The runtime then fell back to legacy and told the user "agent
planning unavailable", although the planner and gate had worked.

These tests use the REAL ScanEngine.run_tool (command building, result
handling) over a fake SSH channel that behaves like the real one: it RAISES when
used before connect(). Real AuthorizedScanner on a temp db; fake planner. No
Kali, no Ollama, documentation IPs only.
"""
import asyncio

import pytest

from agent_core.eliana.mcp_server import ElianaMCPServer
from agent_core.guardrail import GuardrailGate
from agent_core.planning_loop import PlanningLoop
from app.bounty.authorized_scan import AuthorizedScanner
from app.bounty.scanner import ScanEngine

from tests.agent_core.test_authorization_key import (
    BARE, CHAT, _App, _Ctx, _Persister, _Planner, _Update, _init_db,
    _load_runtime_module, _typed_flow,
)


class SSHConnectionError(RuntimeError):
    """Mirror of eliana_core.services.ssh_channel.SSHConnectionError."""


class _Result:
    exit_code = 0
    stderr = ""
    stdout = ""


class FakeSSH:
    """Behaves like SSHChannel: execute_remote() before connect() raises."""

    def __init__(self, fail_connect=False, boom_on_execute=False):
        self._connected = False
        self.fail_connect = fail_connect
        self.boom_on_execute = boom_on_execute
        self.connect_calls = 0
        self.not_connected_errors = 0
        self.commands = []

    @property
    def is_connected(self):
        return self._connected

    async def connect(self):
        self.connect_calls += 1
        if self.fail_connect:
            raise OSError("scan host unreachable")
        self._connected = True

    async def execute_remote(self, command, timeout=5.0):
        if not self._connected:
            self.not_connected_errors += 1
            raise SSHConnectionError(
                "SSH 連線尚未建立，請先呼叫 connect()")
        if self.boom_on_execute:
            raise RuntimeError("boom")
        self.commands.append(command)
        return _Result()


def _build(tmp_path, monkeypatch, ssh, planner_unavailable=False):
    monkeypatch.setenv("ELIANA_AGENT__LOOP_ENABLED", "on")
    db = str(tmp_path / "bounty.db")
    _init_db(db)
    engine = ScanEngine(ssh_channel=ssh)           # real engine, fake channel
    scanner = AuthorizedScanner(db_path=db, scan_engine=engine)
    planner = _Planner(unavailable=planner_unavailable)
    loop = PlanningLoop(planner=planner, gate=GuardrailGate(),
                        tools=ElianaMCPServer(scan_engine=engine),
                        authorizer=scanner, memory=None, max_steps=4)
    tr = _load_runtime_module()
    rt = tr.TelegramRuntime(
        scanner=scanner, agent={"loop": loop, "persister": _Persister()})
    rt._app = _App()
    fallback_targets = []

    async def _fake_run_assessment(chat_id, target, scope, profile):
        fallback_targets.append(target)           # the legacy scan is not run here
    rt._run_assessment = _fake_run_assessment
    return rt, planner, fallback_targets


def _sent(rt):
    return list(rt._app.bot.sent)


# --------------------------------------------------------------------------- #
# The regression: connect before the first tool call
# --------------------------------------------------------------------------- #
def test_ssh_connected_before_first_tool_call(tmp_path, monkeypatch):
    ssh = FakeSSH()
    rt, planner, fallbacks = _build(tmp_path, monkeypatch, ssh)
    asyncio.run(_typed_flow(rt, BARE))
    assert ssh.not_connected_errors == 0, "tool ran on an unconnected SSH channel"
    assert ssh.connect_calls == 1
    assert len(ssh.commands) == 1
    assert ssh.commands[0].startswith("nmap") and ssh.commands[0].endswith(BARE)
    assert fallbacks == []                         # no fallback was needed
    assert not any("退回" in m for m in _sent(rt)), _sent(rt)


def test_already_connected_channel_is_not_reconnected(tmp_path, monkeypatch):
    ssh = FakeSSH()
    ssh._connected = True
    rt, planner, fallbacks = _build(tmp_path, monkeypatch, ssh)
    asyncio.run(_typed_flow(rt, BARE))
    assert ssh.connect_calls == 0
    assert len(ssh.commands) == 1


def test_connect_failure_is_reported_and_loop_never_runs(tmp_path, monkeypatch):
    ssh = FakeSSH(fail_connect=True)
    rt, planner, fallbacks = _build(tmp_path, monkeypatch, ssh)
    asyncio.run(_typed_flow(rt, BARE))
    assert planner._n == 0, "planning loop must not start without a scan host"
    assert ssh.commands == []
    assert fallbacks == [], "legacy fallback would fail on the same connection"
    msgs = _sent(rt)
    assert any("無法連線" in m and "scan host unreachable" in m for m in msgs), msgs
    assert CHAT not in rt._running_assessments


def test_no_ssh_channel_configured_is_tolerated(tmp_path, monkeypatch):
    rt, planner, fallbacks = _build(tmp_path, monkeypatch, FakeSSH())
    rt._scanner._engine = None                      # no engine / no channel
    asyncio.run(rt._ensure_ssh_connected())          # must simply return


# --------------------------------------------------------------------------- #
# Fallback wording: "planner unavailable" only for a real PlannerUnavailable
# --------------------------------------------------------------------------- #
def test_wording_real_planner_outage_says_planner_unavailable(tmp_path, monkeypatch):
    ssh = FakeSSH()
    rt, planner, fallbacks = _build(tmp_path, monkeypatch, ssh,
                                    planner_unavailable=True)
    asyncio.run(_typed_flow(rt, BARE))
    fallback_msgs = [m for m in _sent(rt) if "退回" in m]
    assert len(fallback_msgs) == 1 and "規劃不可用" in fallback_msgs[0], _sent(rt)
    assert fallbacks == [BARE]


def test_wording_other_exception_shows_actual_cause(tmp_path, monkeypatch):
    ssh = FakeSSH(boom_on_execute=True)             # connected, then the tool blows up
    rt, planner, fallbacks = _build(tmp_path, monkeypatch, ssh)
    asyncio.run(_typed_flow(rt, BARE))
    fallback_msgs = [m for m in _sent(rt) if "退回" in m]
    assert len(fallback_msgs) == 1, _sent(rt)
    msg = fallback_msgs[0]
    assert "規劃不可用" not in msg, msg              # the planner was fine
    assert "RuntimeError" in msg and "boom" in msg, msg
    assert fallbacks == [BARE]                      # still falls back, fail-closed
