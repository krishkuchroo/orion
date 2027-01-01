"""Splitting a segments file by source file and putting it together again (graph/incremental.py)."""
from __future__ import annotations

import pytest

from orion.graph import incremental
from tests import incremental_samples as S


@pytest.fixture
def full(tmp_path):
    return S.full_segments(tmp_path / "full.jsonl")


def test_split_groups_by_file(full):
    per_file = incremental.split_by_file(full)
    assert sorted(per_file) == ["", "a.js", "b.js"]
    assert per_file["a.js"]["file"]["properties"]["NAME"] == "a.js"
    assert [s["method_id"] for s in per_file["a.js"]["segments"]] == [10, 14]
    assert [s["method_id"] for s in per_file[""]["segments"]] == [30, 31, 32]
    assert [s["method_id"] for s in per_file["a.js"]["stubs"]] == [30, 31]
    assert per_file["a.js"]["callee_names"] == {"20": "b.js::helper", "30": "<operator>.assignment", "31": "exec"}


def test_split_then_assemble_keeps_every_relation(full, tmp_path):
    out = str(tmp_path / "out.jsonl")
    stats = incremental.assemble(incremental.split_by_file(full), out)
    assert S.relation_multiset(out) == S.relation_multiset(full)     # compared by names, not ids
    assert stats["segments"] == 6 and stats["files"] == 2 and stats["dropped_calls"] == 0


def test_a_call_into_a_reparsed_file_is_relinked_by_name(full, tmp_path):
    per_file = incremental.split_by_file(full)
    per_file["b.js"] = incremental.split_by_file(S.reparsed_b(tmp_path / "b.jsonl"))["b.js"]
    out = str(tmp_path / "out.jsonl")
    incremental.assemble(per_file, out)
    assert S.callee_full_name(out, call_in="a.js::main") == "b.js::helper"
    assert S.relation_multiset(out) == S.relation_multiset(full)      # one operator stub, not two


def test_a_call_whose_target_is_gone_is_dropped(full, tmp_path):
    per_file = incremental.split_by_file(full)
    per_file["b.js"] = incremental.split_by_file(S.reparsed_b(tmp_path / "b.jsonl", helper="b.js::renamed"))["b.js"]
    out = str(tmp_path / "out.jsonl")
    stats = incremental.assemble(per_file, out)
    assert S.callee_full_name(out, call_in="a.js::main") is None and stats["dropped_calls"] == 1
    _, segments = S.read(out)
    ids = {v["id"] for s in segments for v in s["vertices"]}
    assert all(callee in ids for s in segments for _, callee in s["call_edges"])


def test_a_stub_gives_way_to_the_one_function_of_that_name(tmp_path):
    """a.js parsed alone sees `b.js::helper` as a file-less stub; with b.js in the set, the call goes to b.js."""
    alone = S.write(tmp_path / "a.jsonl", [S.vertex(1, "FILE", NAME="a.js")], [
        S.segment(10, "a.js::main", 1, calls=[(11, "helper(x)", 40)]),
        S.segment(40, "b.js::helper", None, external=True)])
    per_file = incremental.split_by_file(alone)
    per_file["b.js"] = incremental.split_by_file(S.reparsed_b(tmp_path / "b.jsonl"))["b.js"]
    out = str(tmp_path / "out.jsonl")
    stats = incremental.assemble(per_file, out)
    preamble, segments = S.read(out)
    assert stats["dropped_stubs"] == 1 and stats["relinked"] >= 1
    assert S.callee_full_name(out, call_in="a.js::main") == "b.js::helper"
    files = {f["id"]: f["properties"]["NAME"] for f in preamble["files"]}
    helper = [s for s in segments if s["vertices"][0]["properties"]["FULL_NAME"] == "b.js::helper"]
    assert len(helper) == 1 and files[helper[0]["source_file"]["file_id"]] == "b.js"


def test_ids_are_unique_and_do_not_depend_on_other_files(full, tmp_path):
    per_file = incremental.split_by_file(full)
    one, two = str(tmp_path / "1.jsonl"), str(tmp_path / "2.jsonl")
    incremental.assemble(per_file, one)
    ids = [v["id"] for s in S.read(one)[1] for v in s["vertices"]] + [f["id"] for f in S.read(one)[0]["files"]]
    assert len(ids) == len(set(ids)) and all(0 <= i < 2 ** 63 for i in ids)
    per_file["b.js"] = incremental.split_by_file(S.reparsed_b(tmp_path / "b.jsonl", helper="b.js::other"))["b.js"]
    incremental.assemble(per_file, two)

    def a_ids(path):
        return [s["method_id"] for s in S.read(path)[1] if s["vertices"][0]["properties"]["FULL_NAME"].startswith("a.js")]
    assert a_ids(one) == a_ids(two)


def test_assembly_is_deterministic(full, tmp_path):
    per_file = incremental.split_by_file(full)
    one, two = tmp_path / "1.jsonl", tmp_path / "2.jsonl"
    incremental.assemble(per_file, str(one))
    incremental.assemble(dict(reversed(list(per_file.items()))), str(two))
    assert one.read_bytes() == two.read_bytes()
    names = [s["vertices"][0]["properties"]["FULL_NAME"] for s in S.read(str(one))[1]]
    assert names == ["a.js::main", "a.js::other", "b.js::helper", "<operator>.assignment", "exec", "unused.stub"]


def test_colliding_path_hashes_raise(full, tmp_path, monkeypatch):
    monkeypatch.setattr(incremental, "_path_hash", lambda rel: 7)
    with pytest.raises(incremental.IdCollision):
        incremental.assemble(incremental.split_by_file(full), str(tmp_path / "out.jsonl"))
    assert not (tmp_path / "out.jsonl").exists()


def test_the_assembled_file_goes_through_the_stream_consumer(full, tmp_path):
    """The consumer reads an assembled file exactly as it reads the producer's."""
    from orion.graph import profiles, stream_build
    work = tmp_path / "work"
    work.mkdir()
    incremental.assemble(incremental.split_by_file(full), str(work / "segments.jsonl"))
    envelope = stream_build.build_envelope("", work, profiles.GENERIC, resume=True)
    calls = [e for e in envelope["edges"] if e["label"] == "CALL"]
    assert len(calls) == 4 and {n["label"] for n in envelope["nodes"]} >= {"FILE", "METHOD", "CALL"}
