"""The agent scan engine with its three stages replaced. No model is loaded, no database is opened."""
from __future__ import annotations

import dataclasses
import threading

import pytest

from orion.agent import tools
from orion.agent.scan import engine, worklist
from orion.agent.scan.worklist import WorkItem
from orion.contracts import Lead, Verdict
from orion.graph import overlay_store
from tests.agent_scan_fakes import ENTRY_ITEM, FLOW_ITEM

SID = "s1"
m = object()
DB = object()
LEAD_FROM_FLOW = Lead(0, "AG", "sql injection in the query", "routes.js:42", "HIGH", source_uid="a", sink_uid="b",
                      file="routes.js", function="h", line=42, cwe="CWE-89")
SAME_PLACE_FROM_ENTRY = Lead(0, "AG", "the handler builds a query from input", "routes.js:42", "LOW",
                             file="routes.js", function="h", line=42, cwe="cwe-89")
OTHER = Lead(0, "AG", "missing check on /admin", "app.js:3", "LOW", file="app.js", line=3, cwe="CWE-862")
STEP = {"n": 1, "tool": "read_code", "args": {"file": "routes.js", "start": 40, "end": 44}, "result": {},
        "error": None}


@pytest.fixture
def REPO(tmp_path):
    (tmp_path / "routes.js").write_text("x\n")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "app.js").write_text("x\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("x\n")
    return str(tmp_path)


@pytest.fixture
def stages(monkeypatch):
    """`stages.items`, `stages.leads[item id]` and `stages.decision[text]` script the three stages; `calls` records."""
    class Stages:
        items = [FLOW_ITEM, ENTRY_ITEM]
        leads: dict = {}
        decision: dict = {}
        calls: list = []
        seen: dict = {}
    s = Stages()
    s.calls, s.leads, s.decision, s.seen = [], {}, {}, {}
    monkeypatch.setattr(overlay_store, "status", lambda scan_id: "complete")

    def build(ctx, **kw):
        s.seen["build"] = {"ctx": ctx, **kw}
        return list(s.items)

    def investigate(model, ctx, item, *, known_files, on_step=None, should_stop=None, **_):
        s.calls.append(("investigate", item.id))
        s.seen["known_files"] = known_files
        on_step(dict(STEP))
        out = s.leads.get(item.id, [])
        if isinstance(out, Exception):
            raise out
        if isinstance(out, dict):
            return [], {"steps": 1, "dropped": 0, "error": None, "stopped": False, "why_dropped": [], **out}
        return list(out), {"steps": 1, "dropped": 0, "error": None, "stopped": False, "why_dropped": []}

    def verify(model, ctx, lead, *, known_files=None, on_step=None, should_stop=None, **_):
        s.calls.append(("verify", lead.index))
        on_step(dict(STEP))
        out = s.decision.get(lead.text, "REJECT")
        if isinstance(out, Exception):
            raise out
        return Verdict(lead, out, "because")
    monkeypatch.setattr(worklist, "build", build)
    monkeypatch.setattr(engine.investigate_mod, "investigate", investigate)
    monkeypatch.setattr(engine.verify_mod, "verify", verify)
    return s


# ─────────────────────────────── dedup ───────────────────────────────
def test_flow_and_entry_reaching_one_bug_report_it_once():
    kept = engine.dedup([LEAD_FROM_FLOW, SAME_PLACE_FROM_ENTRY])
    assert len(kept) == 1 and kept[0].text == LEAD_FROM_FLOW.text


def test_dedup_keeps_the_first_by_place_then_text_and_renumbers():
    same_place_other_words = dataclasses.replace(LEAD_FROM_FLOW, text="worded differently", cwe="CWE-79")
    same_text = dataclasses.replace(OTHER, file="x.js", line=9)
    other_cwe = dataclasses.replace(SAME_PLACE_FROM_ENTRY, cwe="CWE-79", text="xss in the same line")
    no_place = Lead(0, "AG", "no place given", "e", "LOW")
    kept = engine.dedup([OTHER, LEAD_FROM_FLOW, same_place_other_words, same_text, other_cwe, no_place, no_place])
    assert [k.text for k in kept] == [OTHER.text, LEAD_FROM_FLOW.text, other_cwe.text, no_place.text]
    assert [k.index for k in kept] == [0, 1, 2, 3]
    assert engine.dedup([]) == []


def test_two_different_bugs_on_one_flow_are_both_kept():
    """Every lead of a flow item carries the flow's endpoints, so the flow alone does not make two leads one."""
    xss = dataclasses.replace(LEAD_FROM_FLOW, text="the reply echoes the input", file="app.js", line=7, cwe="CWE-79")
    assert [k.text for k in engine.dedup([LEAD_FROM_FLOW, xss])] == [LEAD_FROM_FLOW.text, xss.text]


def test_a_dropped_lead_does_not_shadow_a_later_one():
    # Same text as the first lead, so it is dropped; its place must not count as taken.
    dropped = dataclasses.replace(LEAD_FROM_FLOW, source_uid=None, sink_uid=None, file="b.js", line=2, cwe="CWE-79")
    later = Lead(0, "AG", "another bug entirely", "e", "LOW", file="b.js", line=2, cwe="CWE-79")
    assert [k.text for k in engine.dedup([LEAD_FROM_FLOW, dropped, later])] == [LEAD_FROM_FLOW.text, later.text]


@pytest.mark.parametrize("cwe", ["CWE-89: SQL Injection", "cwe-089", "89", "CWE 89", "Cwe-89 (sqli)"])
def test_one_cwe_written_two_ways_is_one_place(cwe):
    assert len(engine.dedup([LEAD_FROM_FLOW, dataclasses.replace(SAME_PLACE_FROM_ENTRY, cwe=cwe)])) == 1
    assert len(engine.dedup([LEAD_FROM_FLOW, dataclasses.replace(SAME_PLACE_FROM_ENTRY, cwe="CWE-79")])) == 2


# ─────────────────────────────── run ───────────────────────────────
def test_empty_work_list_gives_zero_verdicts_and_a_done_event(stages, REPO):
    stages.items = []
    events = []
    verdicts = engine.run(SID, REPO, events.append, model=m, db=DB)
    assert verdicts == [] and events[-1]["event"] == "done" and events[-1]["phase"] == "verify"
    assert "0 verdicts" in events[-1]["detail"] and not any(e["event"] in ("error", "warn") for e in events)
    assert all(e["shape"] == "AG" and set(e) == {"ts", "phase", "shape", "lead", "turn", "event", "detail"} for e in events)


def test_leads_are_deduped_then_each_is_verified(stages, REPO):
    stages.leads = {"F0": [LEAD_FROM_FLOW, OTHER], "E0": [SAME_PLACE_FROM_ENTRY]}
    stages.decision = {LEAD_FROM_FLOW.text: "CONFIRM"}
    events = []
    verdicts = engine.run(SID, REPO, events.append, model=m, db=DB, max_flows=7, max_entries=3, lm_signals={"F0": "flagged"})
    assert [(v.lead.index, v.lead.text, v.decision) for v in verdicts] == [
        (0, LEAD_FROM_FLOW.text, "CONFIRM"), (1, OTHER.text, "REJECT")]
    assert stages.calls == [("investigate", "F0"), ("investigate", "E0"), ("verify", 0), ("verify", 1)]
    build = stages.seen["build"]
    assert (build["max_flows"], build["max_entries"], build["lm_signals"]) == (7, 3, {"F0": "flagged"})
    assert build["ctx"].db is DB and build["ctx"].scan_id == SID and build["ctx"].repo_path == REPO
    assert stages.seen["known_files"] == {"routes.js", "lib/app.js"}
    kinds = [(e["phase"], e["event"]) for e in events]
    assert kinds[0] == ("discover", "start") and kinds[-1] == ("verify", "done")
    assert kinds.count(("discover", "lead")) == 2 and kinds.count(("verify", "verdict")) == 2
    assert kinds.index(("discover", "done")) < kinds.index(("verify", "start"))
    assert "1 CONFIRM, 1 REJECT, 0 INCONCLUSIVE, 0 ERROR" in events[-1]["detail"]
    assert "1 duplicates" in next(e["detail"] for e in events if (e["phase"], e["event"]) == ("discover", "done"))
    assert [e["turn"] for e in events if e["event"] == "tool" and e["phase"] == "discover"] == [1, 1, 2, 2]


def test_one_failing_item_does_not_stop_the_others(stages, REPO):
    stages.leads = {"F0": RuntimeError("boom"), "E0": [OTHER]}
    events = []
    verdicts = engine.run(SID, REPO, events.append, model=m, db=DB)
    assert [v.lead.text for v in verdicts] == [OTHER.text]
    errors = [e for e in events if e["event"] == "error"]
    assert len(errors) == 1 and errors[0]["phase"] == "discover" and "F0" in errors[0]["detail"] and "boom" in errors[0]["detail"]


def test_an_item_whose_model_failed_is_an_error_event_and_no_lead(stages, REPO):
    stages.leads = {"F0": {"error": "the model did not end properly"}, "E0": {"dropped": 2, "why_dropped": ["a", "b"]}}
    events = []
    assert engine.run(SID, REPO, events.append, model=m, db=DB) == []
    assert [e["detail"] for e in events if e["event"] == "error"] == ["F0 gave no result: the model did not end properly"]
    warns = [e["detail"] for e in events if e["event"] == "warn"]
    assert warns == ["E0: dropped 2 lead(s): a; b"]
    assert "2 dropped, 1 items failed" in next(e["detail"] for e in events if (e["phase"], e["event"]) == ("discover", "done"))


def test_a_failed_check_is_an_error_verdict_never_a_confirm(stages, REPO):
    stages.leads = {"F0": [LEAD_FROM_FLOW], "E0": [OTHER]}
    stages.decision = {LEAD_FROM_FLOW.text: RuntimeError("endpoint down"), OTHER.text: "ERROR"}
    events = []
    verdicts = engine.run(SID, REPO, events.append, model=m, db=DB)
    assert [v.decision for v in verdicts] == ["ERROR", "ERROR"] and "endpoint down" in verdicts[0].reason
    assert len([e for e in events if (e["phase"], e["event"]) == ("verify", "error")]) == 2


def test_stop_returns_what_was_done(stages, REPO):
    stop = threading.Event()
    stages.leads = {"F0": [LEAD_FROM_FLOW], "E0": [OTHER]}
    events = []

    def on_event(e):
        events.append(e)
        if e["event"] == "verdict":
            stop.set()                      # after the first check
    verdicts = engine.run(SID, REPO, on_event, model=m, db=DB, stop=stop)
    assert len(verdicts) == 1 and stages.calls[-1] == ("verify", 0)
    assert events[-1]["event"] == "done" and any("not checked" in e["detail"] for e in events if e["event"] == "warn")


def test_stop_before_the_first_item_does_nothing_and_says_so(stages, REPO):
    stop = threading.Event()
    stop.set()
    stages.leads = {"F0": [LEAD_FROM_FLOW]}
    events = []
    assert engine.run(SID, REPO, events.append, model=m, db=DB, stop=stop) == [] and stages.calls == []
    assert any("2 of 2 items were not finished" in e["detail"] for e in events if e["event"] == "warn")
    assert events[-1]["event"] == "done"


def test_a_stop_inside_an_item_ends_the_pass(stages, REPO):
    stages.leads = {"F0": {"stopped": True}, "E0": [OTHER]}
    events = []
    assert engine.run(SID, REPO, events.append, model=m, db=DB) == []
    assert stages.calls == [("investigate", "F0")]


def test_refuses_without_an_overlay(stages, REPO, monkeypatch):
    for state in ("missing", "error: build_overlay failed: x"):
        monkeypatch.setattr(overlay_store, "status", lambda scan_id, state=state: state)
        with pytest.raises(engine.EngineRefused, match="overlay") as exc:
            engine.run(SID, REPO, print, model=m, db=DB)
        assert state in str(exc.value) and "orion scan <repo> --engine agent" in str(exc.value)
    assert stages.calls == [] and "build" not in stages.seen


def test_refuses_when_the_scan_record_cannot_be_read(stages, REPO, monkeypatch):
    def down(scan_id):
        raise ConnectionError("neo4j is down")
    monkeypatch.setattr(overlay_store, "status", down)
    with pytest.raises(engine.EngineRefused, match="neo4j is down"):
        engine.check_ready(SID)


def test_refuses_when_the_work_list_cannot_be_built(stages, REPO, monkeypatch):
    def build(ctx, **kw):
        raise worklist.WorkListError("flows: this scan has no overlay; rebuild it with: orion scan <repo>")
    monkeypatch.setattr(worklist, "build", build)
    with pytest.raises(engine.EngineRefused, match="work list"):
        engine.run(SID, REPO, print, model=m, db=DB)


def test_every_step_reaches_on_step_with_its_pass(stages, REPO):
    stages.leads = {"F0": [LEAD_FROM_FLOW]}
    steps = []
    engine.run(SID, REPO, lambda e: None, model=m, db=DB, on_step=steps.append)
    assert [(s["pass"], s["item"]) for s in steps] == [("investigate", "F0"), ("investigate", "E0"), ("verify", "F0")]
    assert steps[2]["lead"] == 0 and all(s["tool"] == "read_code" for s in steps)


def test_a_remote_model_is_announced_before_the_first_item(stages, REPO):
    class Remote:
        name, remote = "gpt", True
    events = []
    engine.run(SID, REPO, events.append, model=Remote(), db=DB)
    kinds = [(e["event"], e["detail"][:12]) for e in events]
    warn = next(i for i, e in enumerate(events) if e["event"] == "warn")
    assert "not on this machine" in events[warn]["detail"] and events[warn]["phase"] == "discover"
    assert warn < next(i for i, k in enumerate(kinds) if k[0] == "tool")


def test_the_models_cache_is_dropped_before_every_run(stages, REPO):
    class Cached:
        name, remote, resets = "local", False, 0

        def reset_cache(self):
            self.resets += 1
    model = Cached()
    stages.leads = {"F0": [LEAD_FROM_FLOW]}
    engine.run(SID, REPO, lambda e: None, model=model, db=DB)
    assert model.resets == 3            # two items, one check


def test_it_opens_and_closes_its_own_database(stages, REPO, monkeypatch):
    import orion.graphdb as graphdb
    opened = []

    class FakeDB:
        def __init__(self):
            opened.append(self)
            self.closed = False

        def close(self):
            self.closed = True
    monkeypatch.setattr(graphdb, "GraphDB", FakeDB)
    engine.run(SID, REPO, lambda e: None, model=m)
    assert len(opened) == 1 and opened[0].closed and stages.seen["build"]["ctx"].db is opened[0]


# ─────────────────────────────── the judge model's signal ───────────────────────────────
def test_signals_from_a_judge_pass(monkeypatch):
    rows = [{"flow_id": f"F{n}", "source_uid": f"s{n}", "sink_uid": f"k{n}"} for n in range(3)]
    monkeypatch.setattr(tools, "call", lambda ctx, name, args: {"rows": rows[:args["limit"]], "row_count": 3, "truncated": False})
    ctx = tools.ToolContext(db=None, scan_id=SID, repo_path="")
    judged = [Lead(0, "LM", "t", "e", "HIGH", source_uid="s1", sink_uid="k1")]
    assert engine.signals_from_judge(ctx, judged, 3, complete=True) == {"F0": "not_flagged", "F1": "flagged", "F2": "not_flagged"}
    assert engine.signals_from_judge(ctx, judged, 3, complete=False) == {"F1": "flagged"}
    assert engine.signals_from_judge(ctx, judged, 1, complete=True) == {"F0": "not_flagged"}
    assert engine.signals_from_judge(ctx, judged, 0, complete=True) == {}
    monkeypatch.setattr(tools, "call", lambda ctx, name, args: {"error": "down"})
    assert engine.signals_from_judge(ctx, judged, 3, complete=True) == {}


def test_the_item_type_is_the_work_lists():
    assert isinstance(FLOW_ITEM, WorkItem)
