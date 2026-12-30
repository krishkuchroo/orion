"""Small synthetic segment records for the incremental-build tests. Test helper only."""
from __future__ import annotations

import json
from collections import Counter


def vertex(i, label, **props):
    return {"id": i, "label": label, "properties": props}


def edge(label, out, into, out_label="METHOD", in_label="CALL"):
    return {"label": label, "outV": out, "inV": into, "outVLabel": out_label, "inVLabel": in_label}


def segment(method_id, full_name, file_id, *, calls=(), external=False, extra=()):
    """One function: its METHOD, one CALL vertex per (call id, code, callee id) and a CONTAINS edge to each."""
    vertices = [vertex(method_id, "METHOD", FULL_NAME=full_name, NAME=full_name.split(":")[-1], IS_EXTERNAL=external)]
    edges = []
    for line, (call_id, code, _) in enumerate(calls, 2):
        vertices.append(vertex(call_id, "CALL", CODE=code, NAME=code.split("(")[0], LINE_NUMBER=line))
        edges.append(edge("CONTAINS", method_id, call_id))
    vertices += list(extra)
    return {"seg": 0, "method_id": method_id, "vertices": vertices, "edges": edges,
            "source_file": {"file_id": file_id},
            "callsites": [{"call_id": c, "callee_id": callee, "callee_full_name": code.split("(")[0], "args": {}}
                          for c, code, callee in calls if not code.startswith("<operator>")],
            "call_edges": [[c, callee] for c, _, callee in calls if callee is not None],
            "cross_rd": [], "closure_targets": []}


def write(path, files, segments):
    with open(path, "w") as fh:
        fh.write(json.dumps({"seg": -1, "files": files}) + "\n")
        for n, seg in enumerate(segments):
            fh.write(json.dumps({**seg, "seg": n}) + "\n")
    return str(path)


def full_segments(path):
    """a.js::main calls b.js::helper, an operator and a library function; b.js::helper calls an operator."""
    files = [vertex(1, "FILE", NAME="a.js"), vertex(2, "FILE", NAME="b.js")]
    return write(path, files, [
        segment(10, "a.js::main", 1, calls=[(11, "helper(x)", 20), (12, "<operator>.assignment(a)", 30),
                                            (13, "exec(x)", 31)]),
        segment(14, "a.js::other", 1),
        segment(20, "b.js::helper", 2, calls=[(21, "<operator>.assignment(b)", 30)]),
        segment(30, "<operator>.assignment", None, external=True),
        segment(31, "exec", None, external=True),
        segment(32, "unused.stub", None, external=True),
    ])


def reparsed_b(path, *, helper="b.js::helper"):
    """b.js parsed on its own: every id is different, and the operator stub is its own copy."""
    return write(path, [vertex(500, "FILE", NAME="b.js")], [
        segment(900, helper, 500, calls=[(921, "<operator>.assignment(b)", 950)]),
        segment(950, "<operator>.assignment", None, external=True),
    ])


def read(path):
    with open(path) as fh:
        rows = [json.loads(line) for line in fh]
    return rows[0], rows[1:]


def relation_multiset(path) -> Counter:
    """Everything a segments file says, with ids replaced by names."""
    preamble, segments = read(path)
    files = {f["id"]: f["properties"]["NAME"] for f in preamble["files"]}
    name = {}
    for s in segments:
        owner = next(v for v in s["vertices"] if v["id"] == s["method_id"])["properties"]["FULL_NAME"]
        for v in s["vertices"]:
            name[v["id"]] = (owner, v["label"], v["properties"].get("CODE"))
    out = Counter(("file", n) for n in files.values())
    for s in segments:
        out[("segment", name[s["method_id"]][0], files.get(s["source_file"]["file_id"]))] += 1
        out.update(("vertex", name[v["id"]], json.dumps(v["properties"], sort_keys=True)) for v in s["vertices"])
        out.update(("edge", e["label"], name[e["outV"]], name[e["inV"]]) for e in s["edges"])
        out.update(("call", name[a], name[b][0]) for a, b in s["call_edges"])
        out.update(("callsite", name[c["call_id"]], name[c["callee_id"]][0] if c["callee_id"] else None)
                   for c in s["callsites"])
    return out


def callee_full_name(path, call_in: str, code: str = "helper(x)"):
    _, segments = read(path)
    owner = {s["method_id"]: next(v for v in s["vertices"] if v["id"] == s["method_id"])["properties"]["FULL_NAME"]
             for s in segments}
    for s in segments:
        if owner[s["method_id"]] != call_in:
            continue
        codes = {v["id"]: v["properties"].get("CODE") for v in s["vertices"]}
        for call, callee in s["call_edges"]:
            if codes[call] == code:
                return owner[callee]
    return None
