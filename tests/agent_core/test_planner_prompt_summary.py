"""Planner prompt: scan-tool names, bounded findings summary, wider num_ctx.

Live failure being guarded (agent run, 2026-12-08): every nmap step appended its
~60 findings to findings_so_far, and _build_user_prompt printed one dict per
finding. The prompt grew ~1,000 tokens per step (357 -> 1347 -> 2339 -> 3313 ->
4305), crossed Ollama's default 4096 context at step 4, was truncated (prefix
cache lost) and the call hit the 120 s client timeout -> PlannerUnavailable.
Separately, the prompt listed the four MCP-layer names (recon_scan, ...) instead
of the eight scan tools the gate actually accepts, so the planner never saw its
real options.

Invariants that must survive the fix (also tested here):
  * the planner never sees raw payload / title / endpoint text;
  * the planner keeps the final say over which tool to propose;
  * the loop's full findings list (outcome, memory record) is untouched.
"""
import asyncio
import re

from agent_core.eliana.local_planner import LocalPlannerLLM
from agent_core.eliana.mcp_server import ElianaMCPServer
from agent_core.models import (
    AssessmentGoal,
    DecisionKind,
    GateDecision,
    GateOutcome,
    Observation,
    PerceivedState,
    PlannerDecision,
    StepRecord,
    ToolCall,
)
from agent_core.planning_loop import PlanningLoop
from app.bounty.models import ProgramScope
from app.bounty.scanner import _AUTO_ORCHESTRATION_TOOLS

from tests.agent_core.loop_fakes import (
    FakeGate,
    FakeTools,
    RecordingMemory,
    StubAuthorizer,
)
from tests.agent_core.test_planner_keepalive import FakeOllama

TARGET = "https://198.51.100.9"
EIGHT_SCAN_TOOLS = ["dnsrecon", "gobuster", "nikto", "nmap", "nuclei",
                    "sslscan", "wafw00f", "whatweb"]
OLLAMA_DEFAULT_NUM_CTX = 4096
LEAK = "LEAKMARK"            # appears only in title / endpoint / raw excerpt


def _goal(max_steps=12):
    return AssessmentGoal(target_url=TARGET,
                          scope=ProgramScope(domains=["198.51.100.9"]),
                          description="assess", max_steps=max_steps)


def _nmap_findings():
    """One nmap run's projected findings (shape of mcp_server._project_finding):
    60 findings, 12 of them ATT&CK-classified. Titles/endpoints carry LEAKMARK
    so any leak of detail text into the prompt is detectable."""
    sev = ["high"] * 2 + ["medium"] * 3 + ["low"] * 10 + ["info"] * 45
    out = []
    for i, s in enumerate(sev):
        f = {"severity": s, "title": f"{LEAK}-TITLE-{i}",
             "affected_endpoint": f"198.51.100.9:{8000 + i}/{LEAK}-PATH-{i}",
             "tool": "nmap"}
        if i % 5 == 0:
            f["attack_technique_id"] = "T1046" if i % 10 == 0 else "T1190"
            f["attack_technique_name"] = f"{LEAK}-TECHNAME"
            f["attack_tactic"] = "TA0007 Discovery"
        out.append(f)
    return out


def _step(i, tool, findings):
    call = ToolCall(tool_name=tool, arguments={})
    return StepRecord(
        index=i,
        decision=PlannerDecision(kind=DecisionKind.INVOKE_TOOL, tool_call=call,
                                 rationale="r"),
        gate=GateDecision(outcome=GateOutcome.ALLOW, call=call, token=f"t{i}"),
        observation=Observation(tool_name=tool, findings=list(findings),
                                raw_excerpt=f"{LEAK}-RAW-EXCERPT"))


def _state_after_nmap_runs(runs, extra_steps=()):
    """PerceivedState exactly as the loop builds it after `runs` nmap steps that
    each returned the same 60 findings (the repeated-tool accumulation case)."""
    steps, findings = [], []
    for i in range(runs):
        f = _nmap_findings()
        steps.append(_step(i, "nmap", f))
        findings.extend(f)
    for tool, f in extra_steps:
        steps.append(_step(len(steps), tool, f))
        findings.extend(f)
    return PerceivedState(goal=_goal(), findings_so_far=findings,
                          steps_taken=steps,
                          available_tools=ElianaMCPServer().list_tools())


def _prompt(state):
    return LocalPlannerLLM()._build_user_prompt(state)


# --------------------------------------------------------------------------- #
# 1. prompt size must not grow linearly with repeated runs of the same tool
# --------------------------------------------------------------------------- #
def test_prompt_does_not_grow_linearly_with_repeated_tool_runs():
    lengths = [len(_prompt(_state_after_nmap_runs(n))) for n in range(1, 9)]
    growth = lengths[-1] - lengths[0]
    print("prompt chars by nmap run count 1..8:", lengths)
    # old code: ~3,000 chars per extra run (one dict per finding); the summary
    # only changes a few digits per run
    assert growth < 200, f"prompt grew {growth} chars over 7 extra runs: {lengths}"


def test_prompt_at_full_step_budget_fits_default_context_with_margin():
    # 12 steps (the loop budget) of nmap = 720 accumulated findings. Even with a
    # pessimistic 1 token per 3 chars the prompt must stay far below 4096.
    p = _prompt(_state_after_nmap_runs(12))
    assert len(p) / 3 < OLLAMA_DEFAULT_NUM_CTX / 4, f"{len(p)} chars"


# --------------------------------------------------------------------------- #
# 2. the eight real scan tools are named in the prompt
# --------------------------------------------------------------------------- #
def test_prompt_lists_all_eight_scan_tool_names():
    p = _prompt(_state_after_nmap_runs(0))
    missing = [t for t in EIGHT_SCAN_TOOLS if not re.search(rf"\b{t}\b", p)]
    assert not missing, f"scan tools missing from prompt: {missing}\n{p}"


def test_scan_tool_list_tracks_the_gate_allowlist():
    # the test's eight names must be exactly the allowlist the gate enforces,
    # and sqlmap (exploitation, excluded from autonomy) must not be offered
    assert sorted(t.value for t in _AUTO_ORCHESTRATION_TOOLS) == EIGHT_SCAN_TOOLS
    assert "sqlmap" not in _prompt(_state_after_nmap_runs(0)).lower()


# --------------------------------------------------------------------------- #
# 3. payload carries a wider num_ctx
# --------------------------------------------------------------------------- #
def test_payload_sets_num_ctx_above_ollama_default():
    with FakeOllama() as fake:
        planner = LocalPlannerLLM(base_url=fake.url)
        for n in (1, 3):
            asyncio.run(planner.decide(_state_after_nmap_runs(n)))
    assert len(fake.bodies) == 2
    for body in fake.bodies:
        num_ctx = (body.get("options") or {}).get("num_ctx")
        assert isinstance(num_ctx, int), f"no options.num_ctx in {body.keys()}"
        # the failed prompt was 4305 tokens; require at least 2x the default
        assert num_ctx >= 2 * OLLAMA_DEFAULT_NUM_CTX, num_ctx
        assert body.get("keep_alive"), "keep_alive must not be lost"


def test_num_ctx_can_be_overridden_by_constructor():
    with FakeOllama() as fake:
        asyncio.run(LocalPlannerLLM(base_url=fake.url, num_ctx=16384)
                    .decide(_state_after_nmap_runs(1)))
    assert fake.bodies[0]["options"]["num_ctx"] == 16384


# --------------------------------------------------------------------------- #
# summary content: per-tool counts the planner can act on
# --------------------------------------------------------------------------- #
def test_summary_counts_runs_findings_distinct_and_attack_per_tool():
    nikto = [{"severity": "low", "title": f"{LEAK}-N{i}", "affected_endpoint":
              f"{LEAK}-E{i}", "tool": "nikto"} for i in range(5)]
    p = _prompt(_state_after_nmap_runs(3, extra_steps=[("nikto", nikto)]))
    nmap_line = next(l for l in p.splitlines() if re.search(r"\bnmap:", l))
    nikto_line = next(l for l in p.splitlines() if re.search(r"\bnikto:", l))
    assert re.search(r"ran 3 time", nmap_line), nmap_line
    assert re.search(r"\b180 finding", nmap_line), nmap_line
    assert re.search(r"\b60 distinct", nmap_line), nmap_line
    assert re.search(r"\b36 with ATT&CK", nmap_line), nmap_line
    assert re.search(r"ran 1 time", nikto_line), nikto_line
    assert re.search(r"\b5 finding", nikto_line), nikto_line
    assert re.search(r"\b0 with ATT&CK", nikto_line), nikto_line


def test_summary_shows_severity_and_attack_ids_only():
    p = _prompt(_state_after_nmap_runs(2))
    assert "high=4" in p and "info=90" in p, p
    assert "T1046" in p and "T1190" in p, p


def test_no_findings_yet_is_still_stated():
    p = _prompt(_state_after_nmap_runs(0))
    assert "Findings so far: none yet." in p


# --------------------------------------------------------------------------- #
# invariants
# --------------------------------------------------------------------------- #
def test_prompt_never_contains_title_endpoint_or_raw_text():
    p = _prompt(_state_after_nmap_runs(4))
    assert LEAK not in p, [l for l in p.splitlines() if LEAK in l]


def test_planner_still_decides_any_tool_name_itself():
    """Showing a tool list must not turn into the planner layer choosing or
    filtering: whatever the model proposes is passed on for the gate to judge."""
    p = LocalPlannerLLM()
    st = _state_after_nmap_runs(2)
    for proposed in ("gobuster", "nmap", "not-a-listed-tool"):
        d = p._parse_decision(
            f'{{"action": "invoke_tool", "tool": "{proposed}"}}', st)
        assert d.kind == DecisionKind.INVOKE_TOOL
        assert d.tool_call.tool_name == proposed


class _CapturingPlanner(LocalPlannerLLM):
    """Real LocalPlannerLLM prompt + parsing; transport stubbed to always pick
    nmap. Records every user prompt it would have sent."""

    def __init__(self):
        super().__init__()
        self.prompts = []

    def _chat(self, payload):
        self.prompts.append(payload["messages"][1]["content"])
        return '{"action": "invoke_tool", "tool": "nmap", "rationale": "again"}'


def test_loop_keeps_full_findings_while_prompt_stays_bounded():
    planner = _CapturingPlanner()
    memory = RecordingMemory()
    loop = PlanningLoop(planner=planner, gate=FakeGate("allow"),
                        tools=FakeTools(findings_per_call=_nmap_findings(),
                                        tool_specs=ElianaMCPServer().list_tools()),
                        authorizer=StubAuthorizer(True), memory=memory,
                        max_steps=6)
    outcome = asyncio.run(loop.run(_goal(max_steps=6)))
    # full, unsummarised accumulation is preserved for outcome + memory
    assert len(outcome.findings) == 6 * 60
    assert memory.recorded is not None
    assert len(memory.recorded["findings"]) == 6 * 60
    assert any(LEAK in f["title"] for f in outcome.findings)
    # ...while what the planner saw stayed bounded
    lengths = [len(p) for p in planner.prompts]
    assert len(lengths) == 6
    assert lengths[-1] - lengths[1] < 200, lengths
