"""The taint layer of a legacy whole-graph build equals the streaming build's (Joern; no Neo4j)."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from orion.graph import joern_adapter as J, overlay, profiles, stream_build

CASES = Path(__file__).resolve().parents[1] / "bench" / "flowbench" / "cases"
SID = "parity"


def _layer(envelope: dict, tables: dict, profile, repo: str) -> tuple:
    envelope = {**envelope, "taint_tables": tables}
    plan = overlay.build_plan(J.normalize(envelope, SID), envelope, profile, repo)
    flows = sorted((p["source_uid"], p["sink_uid"], p["path_uids"], p["path_lines"], p["sink_category"],
                    p["sanitized"], p["rank"]) for label, p in plan.nodes if label == "TaintFlow")
    taints = sorted((e[2]["uid"], e[4]["uid"], tuple(sorted(e[5].items(), key=str)))
                    for e in plan.edges if e[0] == "TAINTS")
    return flows, taints, sorted(p["uid"] for p in plan.param_props)


@pytest.mark.slow
@pytest.mark.parametrize("case", ["js/through_callback", "js/through_helper", "python/through_helper", "java/direct"])
def test_a_legacy_build_gives_the_same_layer_as_the_streaming_build(case, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    shutil.copytree(CASES / case, repo, ignore=shutil.ignore_patterns("expected.json"))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    profile = profiles.select_profile(str(repo))
    frontend, _ = J.resolve_language(str(repo), None)
    cpg = J.ensure_cpg(str(repo), frontend)

    streamed: dict = {}
    stream_env = stream_build.build_envelope(str(cpg), tmp_path / "work", profile, taint_out=streamed)
    whole: dict = {}
    legacy_env = J._run_export(Path(cpg), tmp_path / "export", J._ensure_greadlink(dict(os.environ)), profile, whole)

    got, want = _layer(legacy_env, whole["tables"], profile, str(repo)), _layer(stream_env, streamed["tables"],
                                                                                 profile, str(repo))
    assert want[0], "the case has no taint flow: nothing would be compared"
    assert got == want
