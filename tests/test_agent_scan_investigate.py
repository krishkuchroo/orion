"""The investigator pass, over a scripted model and a repo on disk. No model is loaded, no database is opened."""
from __future__ import annotations

import pytest

from orion.agent.scan import investigate as inv
from orion.agent.scan.investigate import investigate
from tests.agent_scan_fakes import (ENTRY_ITEM, FILES, FLOW_ITEM, READ_ROUTE, final, lead_json, make_repo, scripted)

FINAL_WITH_LEAD_AT_ROUTE_42 = final(leads=[lead_json()])
FINAL_WITH_LEAD_AT_OTHER_FILE = final(leads=[lead_json(file="app.js", line=15)])


@pytest.fixture
def ctx(tmp_path):
    return make_repo(tmp_path)


def test_a_grounded_lead_is_kept_with_its_flow_endpoints(ctx):
    leads, stats = investigate(scripted([READ_ROUTE, FINAL_WITH_LEAD_AT_ROUTE_42]), ctx, FLOW_ITEM, known_files=FILES)
    assert len(leads) == 1 and leads[0].shape == "AG" and leads[0].line == 42 and leads[0].file == "routes.js"
    assert (leads[0].source_uid, leads[0].sink_uid) == (FLOW_ITEM.payload["source_uid"], FLOW_ITEM.payload["sink_uid"])
    assert [p["role"] for p in leads[0].path] == ["source", "sink"] and leads[0].cwe == "CWE-89"
    assert leads[0].text == "user input reaches the query unescaped" and leads[0].confidence == "HIGH"
    assert stats["steps"] == 1 and stats["dropped"] == 0 and stats["error"] is None


def test_a_lead_at_a_line_no_tool_showed_is_dropped(ctx):
    leads, stats = investigate(scripted([FINAL_WITH_LEAD_AT_OTHER_FILE]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and stats["dropped"] == 1 and stats["error"] is None and len(stats["why_dropped"]) == 1


def test_a_lead_resting_only_on_text_that_was_not_shown_is_dropped(ctx):
    """The task message's own words are not evidence, and neither is what the model writes: only the item's tool
    result and the run's tool results are."""
    script = [READ_ROUTE, final(leads=[lead_json(line=45), lead_json(line=39), lead_json(line=44)])]
    leads, stats = investigate(scripted(script), ctx, FLOW_ITEM, known_files=FILES)
    assert [lead.line for lead in leads] == [44] and stats["dropped"] == 2


def test_what_the_item_itself_shows_grounds_a_lead(ctx):
    """The flow's sink line came from the `flow` tool when the work list was built, so it was shown."""
    leads, _ = investigate(scripted([READ_ROUTE, final(leads=[lead_json(line=50)])]), ctx, FLOW_ITEM, known_files=FILES)
    assert [lead.line for lead in leads] == [50]


def test_a_file_outside_the_repo_is_dropped_even_when_a_tool_showed_it(ctx):
    leads, stats = investigate(scripted([READ_ROUTE, FINAL_WITH_LEAD_AT_ROUTE_42]), ctx, FLOW_ITEM, known_files={"app.js"})
    assert leads == [] and stats["dropped"] == 1


@pytest.mark.parametrize("bad", [{"line": "forty"}, {"line": None}, {"line": 4.5}, {"line": True}, {"line": -1},
                                 {"claim": ""}, {"claim": None}, {"file": None}, {"file": "nope.js"},
                                 {"file": "../routes.js"}, {"file": "/etc/passwd"}])
def test_a_malformed_lead_is_dropped(ctx, bad):
    leads, stats = investigate(scripted([READ_ROUTE, final(leads=[lead_json(**bad), "x", 7])]), ctx, FLOW_ITEM,
                               known_files=FILES)
    assert leads == [] and stats["dropped"] == 3


def test_a_quoted_line_number_and_an_unknown_confidence_are_tolerated(ctx):
    raw = lead_json(line="42", confidence="certain", function=None, cwe=None, evidence=None)
    leads, _ = investigate(scripted([READ_ROUTE, final(leads=[raw])]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads[0].line == 42 and leads[0].confidence == "LOW" and leads[0].function is None and leads[0].evidence == ""


def test_an_entry_item_has_no_flow_endpoints(ctx):
    leads, _ = investigate(scripted([READ_ROUTE, FINAL_WITH_LEAD_AT_ROUTE_42]), ctx, ENTRY_ITEM, known_files=FILES)
    assert len(leads) == 1 and (leads[0].source_uid, leads[0].sink_uid, leads[0].path) == (None, None, None)


def test_a_broken_model_gives_no_leads_and_an_error(ctx):
    leads, stats = investigate(scripted(["{", "{", "{"]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and stats["error"]


def test_a_model_that_raises_gives_no_leads_and_an_error(ctx):
    leads, stats = investigate(scripted([RuntimeError("endpoint down")]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and "endpoint down" in stats["error"]


def test_leads_that_are_not_a_list_are_an_error(ctx):
    leads, stats = investigate(scripted([READ_ROUTE, final(leads="none")]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and "not a list" in stats["error"]


def test_an_empty_final_means_safe(ctx):
    leads, stats = investigate(scripted(['{"action":"final","leads":[]}']), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and stats["error"] is None and stats["dropped"] == 0


def test_prose_first_and_an_early_final_do_not_end_the_run(ctx):
    """What the base model was measured to do: prose, then a final before it looked anything up."""
    script = ["I will look at the route.", final(leads=[]), READ_ROUTE, FINAL_WITH_LEAD_AT_ROUTE_42]
    leads, stats = investigate(scripted(script), ctx, FLOW_ITEM, known_files=FILES)
    assert len(leads) == 1 and stats["error"] is None


def test_a_correction_turn_is_never_evidence(ctx):
    """The model names a place in an unusable reply; the loop quotes that reply back. The place stays unshown."""
    script = ["The flaw is at app.js:15, I am sure.", final(leads=[lead_json(file="app.js", line=15)])]
    model = scripted(script)
    leads, stats = investigate(model, ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and stats["dropped"] == 1
    assert any("app.js:15" in m["content"] for m in model.calls[-1] if m["role"] == "assistant")


def test_stop_gives_no_leads_and_says_so(ctx):
    leads, stats = investigate(scripted([READ_ROUTE]), ctx, FLOW_ITEM, known_files=FILES, should_stop=lambda: True)
    assert leads == [] and stats["stopped"] is True


def test_the_task_shows_the_item_and_the_hint_but_not_the_findings_tool(ctx):
    model = scripted([final(leads=[])])
    item = type(FLOW_ITEM)(**{**FLOW_ITEM.__dict__, "lm_signal": "flagged"})
    investigate(model, ctx, item, known_files=FILES)
    system, user = model.calls[0][0]["content"], model.calls[0][1]["content"]
    assert "RESULT: flow: {" in user and "HINT" in user and "Most items are safe" in system
    assert "findings" not in inv.TOOLS and "- findings(" not in system and "- read_code(" in system


def test_every_step_reaches_on_step(ctx):
    steps = []
    investigate(scripted([READ_ROUTE, final(leads=[])]), ctx, FLOW_ITEM, known_files=FILES, on_step=steps.append)
    assert [s["tool"] for s in steps] == ["read_code"]
