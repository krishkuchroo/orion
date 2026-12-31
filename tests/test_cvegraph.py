"""The CVE graph check (bench/cvegraph): its counting and its tables. No Joern, no Neo4j, no clone."""
from __future__ import annotations

import json

from bench.cvegraph import run


def _rec(pair_id, result="measured", site_calls=3, candidate=None, taint=None, **kw):
    return {"id": pair_id, "language": "js", "result": result, "site_calls": site_calls, "error": None,
            "layers": {"candidate": candidate, "taint": taint}, **kw}


def _layer(flows, through, gone, rank=None):
    return {"flows": flows, "flows_patched": flows, "through_fix": through, "gone_on_patched": gone,
            "unresolved": 0, "best_rank": rank, "categories_through_fix": []}


RECORDS = [
    _rec("A", candidate=_layer(40, 2, 1, 7), taint=_layer(4, 1, 1, 0)),
    _rec("B", candidate=_layer(10, 0, 0), taint=_layer(0, 0, 0)),
    _rec("C", site_calls=0, candidate=_layer(0, 0, 0), taint=None),        # a scan built before the taint layer
    _rec("D", result="build_failed", site_calls=None),
    _rec("E", result="not_checked", site_calls=None),
]


def test_summary_counts_only_pairs_that_built():
    s = run.summarise(RECORDS)
    assert (s["pairs"], s["built"], s["build_failed"], s["not_checked"]) == (5, 3, 1, 1)
    assert s["fix_site_has_calls"] == 2
    assert s["layers"]["candidate"] == {"scans_with_layer": 3, "flow_through_fix": 1, "flow_gone_on_patched": 1,
                                        "median_flows_per_scan": 10, "median_best_rank": 7, "best_rank_in_top_10": 1,
                                        "value_on_fix_line": 1, "value_on_fix_line_gone": 1}
    taint = s["layers"]["taint"]
    assert (taint["scans_with_layer"], taint["flow_through_fix"], taint["median_flows_per_scan"]) == (2, 1, 2.0)


def test_a_value_on_a_changed_line_is_counted_beside_the_strict_number():
    wide = {**_layer(4, 0, 0), "on_fix_line": 2, "on_fix_line_gone": 1, "on_fix_line_best_rank": 3}
    s = run.summarise([_rec("A", candidate=_layer(9, 0, 0), taint=wide)])
    assert (s["layers"]["taint"]["flow_through_fix"], s["layers"]["taint"]["value_on_fix_line"],
            s["layers"]["taint"]["value_on_fix_line_gone"]) == (0, 1, 1)
    assert "0/0/4 (2)" in run.report([_rec("A", candidate=_layer(9, 0, 0), taint=wide)])


def test_report_shows_each_pair_and_a_layer_no_scan_has():
    text = run.report(RECORDS)
    assert "pairs 5: built 3, build failed 1, not checked 1" in text and "1/3 (33%)" in text
    assert "2/1/40" in text and "1/1/4" in text
    none = run.report([_rec("A", candidate=_layer(1, 0, 0), taint=None)])
    assert "no scan has this layer" in none


def test_only_the_asked_split_is_loaded(tmp_path):
    pairs = tmp_path / "pairs.json"
    splits = tmp_path / "splits.json"
    pairs.write_text(json.dumps([{"id": "A"}, {"id": "B"}, {"id": "C"}]))
    splits.write_text(json.dumps({"assignment": {"A": "dev", "B": "train", "C": "dev"}}))
    assert set(run._load_pairs(str(pairs), str(splits), "dev")) == {"A", "C"}
    assert set(run._load_pairs(str(pairs), str(splits), None)) == {"A", "B", "C"}


def test_a_pair_outside_the_split_is_refused_before_anything_is_built(tmp_path, capsys, monkeypatch):
    pairs, splits, ids = tmp_path / "pairs.json", tmp_path / "splits.json", tmp_path / "ids.txt"
    pairs.write_text(json.dumps([{"id": "A"}, {"id": "B"}]))
    splits.write_text(json.dumps({"assignment": {"A": "dev", "B": "train"}}))
    ids.write_text("A\nB\n")
    monkeypatch.setattr(run, "measure_pair", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    code = run.main(["--out", str(tmp_path / "out.jsonl"), "--pairs", str(pairs), "--splits", str(splits),
                     "--ids-file", str(ids)])
    assert code == 2 and "B" in capsys.readouterr().err


def test_a_pair_that_was_not_checked_is_tried_again(tmp_path, monkeypatch):
    pairs, splits, ids, out = (tmp_path / n for n in ("pairs.json", "splits.json", "ids.txt", "out.jsonl"))
    pairs.write_text(json.dumps([{"id": "A"}, {"id": "B"}]))
    splits.write_text(json.dumps({"assignment": {"A": "dev", "B": "dev"}}))
    ids.write_text("A\nB\n")
    out.write_text(json.dumps(_rec("A")) + "\n" + json.dumps(_rec("B", result="not_checked")) + "\n")
    built = []
    monkeypatch.setattr(run, "measure_pair", lambda pair, **k: built.append(pair["id"]) or _rec(pair["id"]))
    assert run.main(["--out", str(out), "--pairs", str(pairs), "--splits", str(splits), "--ids-file", str(ids)]) == 0
    assert built == ["B"]
    assert [json.loads(line)["result"] for line in out.read_text().splitlines()] == ["measured", "measured"]
