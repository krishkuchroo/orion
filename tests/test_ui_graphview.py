"""Graph view models from read-only queries (stub DB: canned rows per query fragment)."""
import json

import pytest

from orion.ui import graphview

A, B, C = "a" * 40, "b" * 40, "c" * 40


class FakeDB:
    def __init__(self, routes):
        self.routes, self.queries = routes, []

    def run_cypher(self, scan_id, query, limit=50, **kw):
        self.queries.append(query)
        assert "$scan_id" in query
        for needle, rows in self.routes:
            if needle in query:
                rows = rows(query) if callable(rows) else rows
                if isinstance(rows, dict):
                    return rows
                return {"rows": rows[:limit], "row_count": len(rows[:limit])}
        return {"rows": [], "row_count": 0}


def _call(uid, line, method="pkg.f", entry=None, file="pkg/a.go", name="call"):
    return {"uid": uid, "name": name, "code": f"{name}(x{line})", "file": file, "line": line,
            "function": method, "reachable": True, "method": method, "method_name": method.split(".")[-1],
            "method_file": file, "method_line": 1, "entry_uid": entry, "entry_kind": "handler" if entry else None,
            "entry_exposure": "reachable" if entry else None}


def _flow_db():
    return FakeDB([
        ("f:CandidateFlow", [{"path_uids": json.dumps([A, B, C]), "sink_category": "code_exec", "rank": 3}]),
        ("c:CpgCall", [_call(C, 30, "pkg.sink"), _call(A, 10, "pkg.handler", entry="e" * 40), _call(B, 20, "pkg.handler", entry="e" * 40)]),
    ])


def test_attack_path_orders_roles():
    g = graphview.attack_path(_flow_db(), "scan", A, C)
    calls = [n["data"] for n in g["nodes"] if n["data"]["kind"] == "call"]
    assert [(n["id"], n["role"]) for n in calls] == [(A, "source"), (B, "hop"), (C, "sink")]
    assert [(e["data"]["source"], e["data"]["target"]) for e in g["edges"] if e["data"]["kind"] == "flow"] == [(A, B), (B, C)]
    assert g["kind"] == "attack_path" and g["sink_category"] == "code_exec" and g["rank"] == 3
    assert calls[0]["file"] == "pkg/a.go" and calls[0]["line"] == 10 and calls[0]["code"] == "call(x10)"


def test_attack_path_groups_calls_in_methods_and_links_entry_points():
    g = graphview.attack_path(_flow_db(), "scan", A, C)
    by_kind = {}
    for n in g["nodes"]:
        by_kind.setdefault(n["data"]["kind"], []).append(n["data"])
    assert {m["label"] for m in by_kind["method"]} == {"handler", "sink"}
    handler = next(m for m in by_kind["method"] if m["label"] == "handler")
    assert next(n for n in by_kind["call"] if n["id"] == A)["parent"] == handler["id"]
    assert len(by_kind["entry"]) == 1
    assert [(e["data"]["source"], e["data"]["target"]) for e in g["edges"] if e["data"]["kind"] == "enters"] == [
        (by_kind["entry"][0]["id"], handler["id"])]


def test_single_node_path_is_the_sink():
    db = FakeDB([("f:CandidateFlow", [{"path_uids": json.dumps([A]), "sink_category": "sql", "rank": 0}]),
                 ("c:CpgCall", [_call(A, 5)])])
    g = graphview.attack_path(db, "scan", A, A)
    assert [n["data"]["role"] for n in g["nodes"] if n["data"]["kind"] == "call"] == ["sink"]


@pytest.mark.parametrize("bad", ["x", A + "'", "A" * 40, "", None, A[:-1] + " "])
def test_attack_path_rejects_bad_uid(bad):
    db = FakeDB([])
    with pytest.raises(graphview.GraphError):
        graphview.attack_path(db, "scan", bad, A)
    assert db.queries == []


def test_attack_path_missing_flow_is_empty_with_reason():
    g = graphview.attack_path(FakeDB([]), "scan", A, C)
    assert g["nodes"] == [] and g["reason"] == "no candidate flow with these endpoints in this scan"


def test_uids_missing_from_graph_are_reported_not_drawn():
    db = FakeDB([("f:CandidateFlow", [{"path_uids": json.dumps([A, B, C]), "sink_category": "x", "rank": 1}]),
                 ("c:CpgCall", [_call(A, 1), _call(C, 3)])])
    g = graphview.attack_path(db, "scan", A, C)
    assert g["total"] == 3 and g["shown"] == 2 and g["missing"] == 1


def test_query_error_becomes_graph_error():
    db = FakeDB([("f:CandidateFlow", {"error": "neo4j down"})])
    with pytest.raises(graphview.GraphError) as e:
        graphview.attack_path(db, "scan", A, C)
    assert "neo4j down" in str(e.value)


def test_context_draws_calls_methods_and_callers():
    db = FakeDB([
        ("c.line = 300", [_call(A, 300, "egress.dial", file="pkg/e.go", name="Config")]),
        ("RESOLVES_TO", [{"method": "egress.dial", "uid": B, "name": "dial", "code": "dial()", "file": "pkg/s.go",
                          "line": 9, "function": "server.run", "reachable": True}]),
    ])
    g = graphview.context(db, "scan", [{"file": "pkg/e.go", "line": 300}, {"file": "pkg/none.go", "line": None}])
    kinds = sorted(n["data"]["kind"] for n in g["nodes"])
    assert kinds == ["call", "call", "method"] and g["kind"] == "context"
    assert next(n["data"] for n in g["nodes"] if n["data"]["id"] == A)["role"] == "location"
    assert next(n["data"] for n in g["nodes"] if n["data"]["id"] == B)["role"] == "caller"
    assert any(e["data"]["kind"] == "calls" and e["data"]["source"] == B for e in g["edges"])
    assert "'pkg/e.go'" in db.queries[0]


def test_context_escapes_file_names():
    db = FakeDB([])
    graphview.context(db, "scan", [{"file": "a'b\\c.go", "line": 1}])
    assert "'a\\'b\\\\c.go'" in db.queries[0]


def test_context_caps_nodes():
    many = [_call(f"{i:040x}", 7, f"pkg.f{i}") for i in range(200)]
    g = graphview.context(FakeDB([("c.line = 7", many)]), "scan", [{"file": "pkg/a.go", "line": 7}])
    assert len(g["nodes"]) <= graphview.MAX_NODES and g["shown"] < g["total"]


def test_context_without_locations():
    g = graphview.context(FakeDB([]), "scan", [])
    assert g["nodes"] == [] and g["reason"] == "this finding names no code location that exists in the scan"


def test_flows_shape():
    db = FakeDB([
        ("count(f)", [{"n": 300}]),
        ("f:CandidateFlow", [{"rank": 0, "sink_category": "code_exec", "source_uid": A, "sink_uid": C,
                               "path_uids": json.dumps([A, B, C])}]),
        ("c:CpgCall", [{"uid": A, "file": "pkg/a.go", "line": 10, "code": "src()", "function": "pkg.f"},
                       {"uid": C, "file": "pkg/b.go", "line": 30, "code": "sink()", "function": "pkg.g"}]),
    ])
    out = graphview.flows(db, "scan", limit=50, offset=0)
    assert out["total"] == 300
    assert out["flows"] == [{"rank": 0, "sink_category": "code_exec", "source_uid": A, "sink_uid": C, "hops": 3,
                             "source": {"file": "pkg/a.go", "line": 10, "code": "src()", "function": "pkg.f"},
                             "sink": {"file": "pkg/b.go", "line": 30, "code": "sink()", "function": "pkg.g"}}]


def test_scan_summary_counts_and_failures():
    db = FakeDB([("CpgMethod", [{"n": 12}]), ("CpgCall", {"error": "timeout"}), ("EntryPoint", [{"n": 3}]),
                 ("CandidateFlow", [{"n": 0}]), ("CpgFile", [{"n": 5}]), ("Dependency", [{"n": 1}])])
    assert graphview.scan_summary(db, "scan") == {"files": 5, "methods": 12, "calls": None, "entry_points": 3,
                                                  "candidate_flows": 0, "dependencies": 1}


def test_known_files_keeps_real_paths_only():
    db = FakeDB([("RETURN DISTINCT", [{"p": "pkg/a.go"}, {"p": "oidc"}, {"p": None}, {"p": "main.go"}])])
    assert graphview.known_files(db, "scan") == {"pkg/a.go", "main.go"}
