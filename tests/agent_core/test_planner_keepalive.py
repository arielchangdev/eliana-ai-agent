"""Planner keep_alive + PlannerUnavailable cause logging (regression tests).

Live failure being guarded (agent run, 2026-12-08): the planner called Ollama's
/api/chat without keep_alive, so Ollama unloaded llama3.2:3b after its 5 minute
default while each nmap ran (~7.6 min). Every planner call after a tool therefore
cold-loaded the model on CPU: 1m38s, 1m32s, then a request cut off at the 120 s
client timeout -> PlannerUnavailable -> fallback to legacy. The loop swallowed
the exception, so the journal had no trace of the actual cause.

These tests run the REAL LocalPlannerLLM._chat over real HTTP against a fake
Ollama endpoint that records request bodies (and can answer slowly). No real
Ollama, Kali or network beyond 127.0.0.1.
"""
import asyncio
import json
import logging
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_core.eliana.local_planner import LocalPlannerLLM, PlannerUnavailable
from agent_core.models import AssessmentGoal, PerceivedState, ToolSpec
from agent_core.planning_loop import PLANNER_UNAVAILABLE_REASON, PlanningLoop
from app.bounty.models import ProgramScope

from tests.agent_core.loop_fakes import FakeGate, FakeTools, StubAuthorizer

TARGET = "https://198.51.100.9"
OLLAMA_DEFAULT_KEEP_ALIVE_S = 300.0        # Ollama's documented default: 5m
TOOL_HARD_TIMEOUT_S = 1800.0               # scanner per-tool timeout (30 min)
# gaps between planner calls = how long a tool ran (observed on the VM)
OBSERVED_TOOL_GAPS_S = [460.0, 600.0, 1500.0]   # nmap ~7.6m, nuclei ~10m, slow ~25m


# --------------------------------------------------------------------------- #
# fake Ollama endpoint
# --------------------------------------------------------------------------- #
class FakeOllama:
    """Local HTTP server mimicking POST /api/chat. Records each JSON body."""

    def __init__(self, delay: float = 0.0):
        self.bodies = []
        outer = self

        class _H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                outer.bodies.append(json.loads(self.rfile.read(n) or b"{}"))
                if delay:
                    time.sleep(delay)
                reply = json.dumps({"message": {"role": "assistant", "content":
                    '{"action": "stop", "rationale": "fake"}'}}).encode()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(reply)))
                    self.end_headers()
                    self.wfile.write(reply)
                except OSError:          # client already gave up (timeout test)
                    pass

            def log_message(self, *a):   # silence
                pass

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self._srv.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()


def _keep_alive_seconds(value) -> float:
    """Ollama semantics: missing -> 5m default; number -> seconds; duration string
    (e.g. "35m", "90s", "2h"); negative -> keep loaded forever."""
    if value is None:
        return OLLAMA_DEFAULT_KEEP_ALIVE_S
    if isinstance(value, (int, float)):
        return float("inf") if value < 0 else float(value)
    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*(ms|s|m|h)?\s*", str(value))
    assert m, f"unparseable keep_alive: {value!r}"
    num = float(m.group(1))
    if num < 0:
        return float("inf")
    return num * {"ms": 0.001, None: 1.0, "s": 1.0, "m": 60.0, "h": 3600.0}[m.group(2)]


def _is_cold(gap_s: float, keep_alive) -> bool:
    return gap_s > _keep_alive_seconds(keep_alive)


def _state():
    goal = AssessmentGoal(target_url=TARGET, scope=ProgramScope(domains=["198.51.100.9"]),
                          description="assess", max_steps=3)
    return PerceivedState(goal=goal, findings_so_far=[], steps_taken=[],
                          available_tools=[ToolSpec("recon_scan", "recon")])


def _decide(planner):
    return asyncio.run(planner.decide(_state()))


# --------------------------------------------------------------------------- #
# keep_alive
# --------------------------------------------------------------------------- #
def test_every_chat_request_carries_keep_alive():
    with FakeOllama() as fake:
        planner = LocalPlannerLLM(base_url=fake.url)
        for _ in range(3):
            _decide(planner)
    assert len(fake.bodies) == 3
    for body in fake.bodies:
        assert "keep_alive" in body, f"request without keep_alive: {sorted(body)}"
        assert body["model"] == "llama3.2:3b"          # payload otherwise unchanged
        assert body["stream"] is False and body["format"] == "json"


def test_keep_alive_outlasts_every_observed_tool_gap():
    """With the keep_alive actually sent, the model must still be resident after
    each observed gap between planner calls (a tool run), up to the 30 min tool
    hard timeout. Without it Ollama's 5 minute default evicts it every time."""
    with FakeOllama() as fake:
        _decide(LocalPlannerLLM(base_url=fake.url))
    sent = fake.bodies[0].get("keep_alive")
    cold_gaps = [g for g in OBSERVED_TOOL_GAPS_S if _is_cold(g, sent)]
    assert cold_gaps == [], (
        f"model would be unloaded after tool gaps {cold_gaps} s "
        f"(keep_alive sent: {sent!r})")
    assert _keep_alive_seconds(sent) >= TOOL_HARD_TIMEOUT_S


def test_keep_alive_can_be_overridden_by_constructor():
    with FakeOllama() as fake:
        _decide(LocalPlannerLLM(base_url=fake.url, keep_alive="90m"))
    assert fake.bodies[0]["keep_alive"] == "90m"


def test_without_keep_alive_the_observed_gaps_would_be_cold():
    """Pins the model of the live failure itself: with Ollama's default, every
    observed gap is a cold reload."""
    assert all(_is_cold(g, None) for g in OBSERVED_TOOL_GAPS_S)


# --------------------------------------------------------------------------- #
# slow endpoint -> PlannerUnavailable (characterization; passes before and after)
# --------------------------------------------------------------------------- #
def test_slow_endpoint_raises_planner_unavailable_with_timeout_cause():
    with FakeOllama(delay=1.0) as fake:
        planner = LocalPlannerLLM(base_url=fake.url, timeout=0.3)
        with pytest.raises(PlannerUnavailable) as ei:
            _decide(planner)
    assert "timed out" in str(ei.value)


# --------------------------------------------------------------------------- #
# the loop must log the actual cause
# --------------------------------------------------------------------------- #
class _Cap(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append((record.levelno, record.getMessage()))


class _Raises:
    def __init__(self, exc):
        self._exc = exc

    async def decide(self, state):
        raise self._exc


def _loop(planner):
    return PlanningLoop(planner=planner, gate=FakeGate("allow"), tools=FakeTools(),
                        authorizer=StubAuthorizer(ok=True), memory=None, max_steps=3)


def _goal():
    return AssessmentGoal(target_url=TARGET, scope=ProgramScope(domains=["198.51.100.9"]),
                          max_steps=3)


@pytest.fixture
def loop_log():
    lg = logging.getLogger("eliana.agent_loop")
    cap = _Cap()
    lg.addHandler(cap)
    old = lg.level
    lg.setLevel(logging.INFO)
    yield cap
    lg.removeHandler(cap)
    lg.setLevel(old)


def test_loop_logs_the_actual_planner_unavailable_cause(loop_log):
    exc = PlannerUnavailable("local planner endpoint unreachable: timed out")
    outcome = asyncio.run(_loop(_Raises(exc)).run(_goal()))
    assert outcome.stopped_reason == PLANNER_UNAVAILABLE_REASON    # contract unchanged
    warns = [m for lvl, m in loop_log.records if lvl >= logging.WARNING]
    assert any("PlannerUnavailable" in m and "timed out" in m
               and "endpoint unreachable" in m for m in warns), loop_log.records


def test_end_to_end_slow_ollama_cause_reaches_the_log(loop_log):
    """Real planner + real HTTP + a too-slow endpoint: the journal line carries
    the real reason, so no timestamp archaeology is needed."""
    with FakeOllama(delay=1.0) as fake:
        planner = LocalPlannerLLM(base_url=fake.url, timeout=0.3)
        outcome = asyncio.run(_loop(planner).run(_goal()))
    assert outcome.stopped_reason == PLANNER_UNAVAILABLE_REASON
    msgs = [m for lvl, m in loop_log.records if lvl >= logging.WARNING]
    assert any("timed out" in m for m in msgs), loop_log.records


def test_other_planner_exceptions_still_propagate(loop_log):
    with pytest.raises(ValueError):
        asyncio.run(_loop(_Raises(ValueError("not a planner outage"))).run(_goal()))
    assert not [r for r in loop_log.records if "unavailable" in r[1].lower()]
