"""Authorization-key regression tests (agent path, real AuthorizedScanner).

Live failure being guarded: the agent path handed the gate a scheme'd target
("https://<ip>") while /authorize had recorded the authorization under the raw
string the human typed ("<ip>"). AuthorizedScanner.is_authorized() is an EXACT
match, so the gate DENY'd every step and the loop spun to its budget with no
tool ever run. Earlier tests missed it because they used a stub authorizer that
always returned True.

These tests use the REAL AuthorizedScanner on a TEMP sqlite db (never the
production db) and drive the real runtime flow (/scan -> /authorize ->
PlanningLoop -> GuardrailGate -> ElianaMCPServer). Only the scan engine and the
planner are faked (no Kali, no Ollama).

Documentation IPs (RFC 5737) only.
"""
import asyncio
import importlib.util
import os

import pytest

from agent_core.eliana.mcp_server import ElianaMCPServer
from agent_core.guardrail import GuardrailGate
from agent_core.models import (
    AssessmentGoal, DecisionKind, GateContext, GateOutcome, PlannerDecision,
    ToolCall,
)
from agent_core.planning_loop import PlanningLoop
from app.bounty.authorized_scan import AuthorizedScanner
from app.bounty.database import init_bounty_db
from app.bounty.models import ProgramScope
from app.bounty.scanner import ScanEngine

from tests.agent_core.loop_fakes import PlannerUnavailable

BARE = "198.51.100.203"
SCHEMED = "https://198.51.100.203"
OTHER = "198.51.100.77"
CHAT = "42"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _load_runtime_module():
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    path = os.path.join(repo_root, "eliana-integration", "telegram_runtime.py")
    spec = importlib.util.spec_from_file_location("telegram_runtime_authkey", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_db(path: str) -> None:
    async def _go():
        conn = await init_bounty_db(path)
        await conn.close()
    asyncio.run(_go())


class SpyEngine:
    """ScanEngine double: records the target run_tool receives; real parsing."""
    def __init__(self):
        self.targets = []
        self._real = ScanEngine()

    def run_tool(self, tool, target, args, timeout=1800.0):
        self.targets.append(target)
        return ""

    def _parse_tool_output(self, tool, raw_output, scan_id="", target=""):
        return self._real._parse_tool_output(tool, raw_output, scan_id, target)


class _Planner:
    """Scripted planner: one nmap invoke, then stop (loop is always finite)."""
    def __init__(self, unavailable=False):
        self._n = 0
        self._unavailable = unavailable

    async def decide(self, state):
        if self._unavailable:
            raise PlannerUnavailable("endpoint down")
        self._n += 1
        if self._n == 1:
            return PlannerDecision(kind=DecisionKind.INVOKE_TOOL,
                                   tool_call=ToolCall("nmap", {}),
                                   rationale="recon")
        return PlannerDecision(kind=DecisionKind.STOP, rationale="done")


class _Persister:
    def __init__(self):
        self.persisted = []

    async def persist(self, outcome):
        self.persisted.append(outcome)
        return "scan-id-test"


class _Bot:
    def __init__(self):
        self.sent = []

    async def send_message(self, chat_id, text):
        self.sent.append(text)


class _App:
    def __init__(self):
        self.bot = _Bot()


class _Msg:
    def __init__(self):
        self.replies = []

    async def reply_text(self, text):
        self.replies.append(text)


class _Id:
    def __init__(self, i):
        self.id = i


class _Update:
    def __init__(self):
        self.effective_user = _Id(1)
        self.effective_chat = _Id(int(CHAT))
        self.message = _Msg()


class _Ctx:
    def __init__(self, target):
        self.args = [target]


def _build(tmp_path, monkeypatch, unavailable=False):
    """Real AuthorizedScanner (temp db) + real loop/gate/MCP server (spy engine)
    wrapped in a real TelegramRuntime."""
    monkeypatch.setenv("ELIANA_AGENT__LOOP_ENABLED", "on")
    db = str(tmp_path / "bounty.db")
    _init_db(db)
    scanner = AuthorizedScanner(db_path=db)
    spy = SpyEngine()
    loop = PlanningLoop(planner=_Planner(unavailable=unavailable),
                        gate=GuardrailGate(),
                        tools=ElianaMCPServer(scan_engine=spy),
                        authorizer=scanner, memory=None, max_steps=4)
    tr = _load_runtime_module()
    rt = tr.TelegramRuntime(
        scanner=scanner, agent={"loop": loop, "persister": _Persister()})
    rt._app = _App()
    return rt, scanner, spy


async def _typed_flow(rt, typed):
    """What the human does in Telegram: /scan <typed> then /authorize <typed>."""
    upd = _Update()
    await rt.cmd_scan(upd, _Ctx(typed))
    await rt.cmd_authorize(upd, _Ctx(typed))
    # await the background assessment task(s) the runtime started
    task = rt._running_assessments.get(CHAT)
    if task is not None:
        await task
    # the planner-unavailable path schedules a second (legacy) task
    task2 = rt._running_assessments.get(CHAT)
    if task2 is not None and task2 is not task:
        await task2


def _host(typed):
    return typed.split("://")[-1].split("/")[0]


# --------------------------------------------------------------------------- #
# Test A — full runtime flow, real authorizer: the tool is actually dispatched
# for BOTH ways a human may type the target.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("typed", [BARE, SCHEMED], ids=["typed_bare", "typed_scheme"])
def test_A_agent_dispatches_tool_after_real_authorize_flow(tmp_path, monkeypatch, typed):
    rt, scanner, spy = _build(tmp_path, monkeypatch)
    asyncio.run(_typed_flow(rt, typed))
    # the gate ALLOWed, the tool was really dispatched, with a BARE host
    assert spy.targets == [_host(typed)], (
        f"typed={typed!r}: expected exactly one dispatch to {_host(typed)!r}, "
        f"got {spy.targets!r} (gate denied every step?)")
    assert all("://" not in t for t in spy.targets)


# --------------------------------------------------------------------------- #
# Test B — planner-unavailable fallback reaches legacy scan() with the RAW typed
# target, so the legacy exact-match authorization lookup succeeds.
# With the engine not wired, scan() raises RuntimeError only AFTER both gates
# (scope + authorization) pass; a failed gate raises ScanNotAuthorized instead.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("typed", [BARE, SCHEMED], ids=["typed_bare", "typed_scheme"])
def test_B_fallback_passes_raw_target_and_clears_legacy_gates(tmp_path, monkeypatch, typed):
    rt, scanner, spy = _build(tmp_path, monkeypatch, unavailable=True)
    seen, errors = [], []
    orig_scan = scanner.scan

    async def recording_scan(target, scope, profile):
        seen.append(target)
        try:
            return await orig_scan(target, scope, profile)
        except Exception as exc:  # noqa: BLE001
            errors.append(type(exc).__name__)
            raise
    scanner.scan = recording_scan

    asyncio.run(_typed_flow(rt, typed))
    assert seen == [typed], f"fallback should receive the raw typed target, got {seen!r}"
    assert errors == ["RuntimeError"], (
        f"legacy gates should pass (engine-not-wired RuntimeError), got {errors!r}")
    assert spy.targets == []          # the agent never dispatched anything


# --------------------------------------------------------------------------- #
# Test D — leash negatives with the real authorizer (must hold before AND after)
# --------------------------------------------------------------------------- #
def _gate_check(scanner, authorized_target, scope_host=BARE):
    """Gate decision with the scope form ALWAYS scheme'd + in scope, so any DENY
    below is attributable to the authorization lookup alone."""
    ctx = GateContext(target_url=f"https://{scope_host}",
                      scope=ProgramScope(domains=[scope_host]),
                      authorizer=scanner, authorized_target=authorized_target)
    return GuardrailGate().check(ToolCall("nmap", {}), ctx)


@pytest.fixture
def scanner(tmp_path):
    db = str(tmp_path / "b.db")
    _init_db(db)
    return AuthorizedScanner(db_path=db)


def test_D_positive_control_valid_bare_grant_is_allowed(scanner):
    scanner.grant_authorization(BARE)
    assert _gate_check(scanner, BARE).outcome == GateOutcome.ALLOW


def test_D_authorization_for_other_target_is_denied(scanner):
    scanner.grant_authorization(OTHER)                  # authorized: OTHER only
    d = _gate_check(scanner, BARE)                      # in scope, NOT authorized
    assert d.outcome == GateOutcome.DENY
    assert BARE in d.reason


def test_D_expired_authorization_is_denied(scanner):
    scanner.grant_authorization(BARE, validity_hours=-1)   # already expired
    d = _gate_check(scanner, BARE)                          # key matches; only expiry denies
    assert d.outcome == GateOutcome.DENY


def test_D_out_of_scope_still_denied_even_if_authorized(scanner):
    scanner.grant_authorization(OTHER)
    ctx = GateContext(target_url=f"https://{OTHER}",
                      scope=ProgramScope(domains=[BARE]),    # scope is a different host
                      authorizer=scanner, authorized_target=OTHER)
    assert GuardrailGate().check(ToolCall("nmap", {}), ctx).outcome == GateOutcome.DENY


# --------------------------------------------------------------------------- #
# Test C — the authorization key is the string the human authorized, NOT a
# recomputed bare form. A human who typed the scheme'd form is authorized under
# it; a bare lookup must not match it (exact-match semantics preserved).
# --------------------------------------------------------------------------- #
def test_C_scheme_typed_grant_matches_its_own_form_only(scanner):
    scanner.grant_authorization(SCHEMED)
    assert _gate_check(scanner, SCHEMED).outcome == GateOutcome.ALLOW
    assert _gate_check(scanner, BARE).outcome == GateOutcome.DENY   # not recomputed


# --------------------------------------------------------------------------- #
# Test E — argument shape: the authorizer receives goal.authorized_target (raw),
# never the scheme'd scope form; defaults fall back to target_url.
# --------------------------------------------------------------------------- #
class _SpyAuthz:
    def __init__(self):
        self.calls = []

    def is_authorized(self, target):
        self.calls.append(target)
        return True


def test_E_gate_passes_authorized_target_to_authorizer():
    spy = _SpyAuthz()
    ctx = GateContext(target_url=SCHEMED, scope=ProgramScope(domains=[BARE]),
                      authorizer=spy, authorized_target=BARE)
    assert GuardrailGate().check(ToolCall("nmap", {}), ctx).outcome == GateOutcome.ALLOW
    assert spy.calls == [BARE]


def test_E_loop_builds_ctx_from_goal_authorized_target():
    spy_auth, spy_engine = _SpyAuthz(), SpyEngine()
    loop = PlanningLoop(planner=_Planner(), gate=GuardrailGate(),
                        tools=ElianaMCPServer(scan_engine=spy_engine),
                        authorizer=spy_auth, memory=None, max_steps=3)
    goal = AssessmentGoal(target_url=SCHEMED, authorized_target=BARE,
                          scope=ProgramScope(domains=[BARE]))
    asyncio.run(loop.run(goal))
    assert spy_auth.calls and set(spy_auth.calls) == {BARE}
    assert spy_engine.targets == [BARE]          # tool still gets the bare host


def test_E_defaults_fall_back_to_target_url():
    goal = AssessmentGoal(target_url=SCHEMED, scope=ProgramScope(domains=[BARE]))
    assert goal.authorized_target == SCHEMED
    ctx = GateContext(target_url=SCHEMED, scope=goal.scope, authorizer=object())
    assert ctx.authorized_target == SCHEMED


def test_E_runtime_builds_goal_with_both_forms(tmp_path, monkeypatch):
    """The runtime derives the scheme'd scope form AND keeps the raw authorized
    string on the goal (captured via a recording loop)."""
    rt, scanner, spy = _build(tmp_path, monkeypatch)
    goals = []

    class _RecLoop:
        async def run(self, goal):
            goals.append(goal)
            raise PlannerUnavailable("stop here")   # avoid needing a real outcome

    rt._agent = {"loop": _RecLoop(), "persister": _Persister()}

    async def _noop_fallback(*a, **k):
        return None
    rt._fallback_to_legacy = _noop_fallback
    asyncio.run(_typed_flow(rt, BARE))
    assert len(goals) == 1
    assert goals[0].target_url == SCHEMED          # scope-check form
    assert goals[0].authorized_target == BARE      # authorization form


# --------------------------------------------------------------------------- #
# Gate audit sink: every ALLOW/DENY reaches the log (INFO), with the reason.
# --------------------------------------------------------------------------- #
import logging


class _Cap(logging.Handler):
    def __init__(self):
        super().__init__()
        self.msgs = []

    def emit(self, record):
        self.msgs.append((record.levelno, record.getMessage()))


def test_audit_sink_logs_allow_and_deny_with_reason(scanner):
    tr = _load_runtime_module()
    lg = logging.getLogger("eliana.telegram")
    cap = _Cap()
    lg.addHandler(cap)
    lg.setLevel(logging.INFO)
    try:
        gate = GuardrailGate(audit_sink=tr._gate_audit_sink)
        scanner.grant_authorization(BARE)
        ok = GateContext(target_url=SCHEMED, scope=ProgramScope(domains=[BARE]),
                         authorizer=scanner, authorized_target=BARE)
        bad = GateContext(target_url=SCHEMED, scope=ProgramScope(domains=[BARE]),
                          authorizer=scanner, authorized_target=OTHER)
        assert gate.check(ToolCall("nmap", {}), ok).outcome == GateOutcome.ALLOW
        assert gate.check(ToolCall("nmap", {}), bad).outcome == GateOutcome.DENY
    finally:
        lg.removeHandler(cap)
    infos = [m for lvl, m in cap.msgs if lvl == logging.INFO]
    assert any("gate_decision outcome=allow tool=nmap" in m for m in infos), infos
    assert any("gate_decision outcome=deny tool=nmap" in m
               and f"no valid authorization for: {OTHER}" in m for m in infos), infos


def test_build_subsystems_wires_the_audit_sink():
    """build_subsystems needs live services (Ollama/SSH) so it is not invoked;
    guard the wiring textually instead."""
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    src = open(os.path.join(repo_root, "eliana-integration", "telegram_runtime.py"),
               encoding="utf-8-sig").read()
    assert "GuardrailGate(audit_sink=_gate_audit_sink)" in src


# --------------------------------------------------------------------------- #
# Memory adapter records the SAME target string legacy records (raw, authorized)
# --------------------------------------------------------------------------- #
def test_memory_adapter_records_authorized_target():
    from agent_core.eliana.memory_adapter import MemoryAdapter

    class _Mem:
        def __init__(self):
            self.recorded = []

        def record_assessment(self, target, target_type, tools_used, findings):
            self.recorded.append(target)

    mem = _Mem()
    goal = AssessmentGoal(target_url=SCHEMED, authorized_target=BARE,
                          scope=ProgramScope(domains=[BARE]))
    MemoryAdapter(mem).record(goal, [], tools_used=["nmap"])
    assert mem.recorded == [BARE]
