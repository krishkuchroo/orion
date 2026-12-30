"""CLI seams the UI relies on: `--run-dir`, run.json / verdicts.json in the run dir, `orion ui`,
and fully-stamped verifier progress events."""
import json

import pytest

from orion import cli, verify
from orion.contracts import Lead
from tests.test_cli_engine import _fake_lead, _repo, _stub_env


def _lm_scan(monkeypatch, tmp_path, discover):
    _stub_env(monkeypatch)
    import orion.lm.engine as engine
    monkeypatch.setattr(cli, "_load_lm_model", lambda path: object())
    monkeypatch.setattr(engine, "discover_lm", discover)
    run_dir = tmp_path / "run"
    argv = ["scan", str(_repo(tmp_path)), "--scan-id", "prebuilt", "--engine", "lm", "--model", "m",
            "--quiet", "--run-dir", str(run_dir)]
    return run_dir, argv


def test_scan_run_dir_writes_run_json_and_verdicts(monkeypatch, tmp_path):
    run_dir, argv = _lm_scan(monkeypatch, tmp_path, lambda *a, **k: [_fake_lead()])
    assert cli.main(argv) == 0
    info = json.loads((run_dir / "run.json").read_text())
    assert info["status"] == "complete" and info["scan_id"] == "prebuilt" and info["engine"] == "lm"
    assert info["repo"].endswith("/repo") and info["started"] and info["finished"]
    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    assert [v["decision"] for v in verdicts] == ["INCONCLUSIVE"] and verdicts[0]["lead"]["file"] == "a.js"


def test_run_json_failed_on_exception(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise RuntimeError("model exploded")
    run_dir, argv = _lm_scan(monkeypatch, tmp_path, boom)
    with pytest.raises(RuntimeError):
        cli.main(argv)
    info = json.loads((run_dir / "run.json").read_text())
    assert info["status"] == "failed" and "model exploded" in info["error"]
    assert not (run_dir / "verdicts.json").exists()


def test_default_run_dir_still_gets_run_json(monkeypatch, tmp_path):
    run_dir, argv = _lm_scan(monkeypatch, tmp_path, lambda *a, **k: [])
    monkeypatch.chdir(tmp_path)
    assert cli.main(argv[:-2]) == 0
    found = list((tmp_path / ".orion" / "runs" / "prebuilt").glob("*/run.json"))
    assert len(found) == 1 and json.loads(found[0].read_text())["status"] == "complete"


def test_verify_events_have_ts_phase_lead():
    events = []
    lead = Lead(index=7, shape="B", text="claim", evidence="e", confidence="LOW")

    def run_agent(session_id, system, message, *, on_event, **kw):
        on_event({"event": "tool", "detail": "MATCH (n) RETURN n"})   # what claude_cli emits: no ts/phase
        return {"decision": "REJECT", "reason": "r", "evidence": "x"}

    verdict = verify.verify_lead("scan", lead, ".", events.append, run_agent)
    assert verdict.decision == "REJECT"
    assert [e["event"] for e in events] == ["start", "tool", "verdict"]
    for e in events:
        assert e["ts"] and e["phase"] == "verify" and e["lead"] == 7 and e["shape"] == "B", e
    assert events[1]["detail"] == "MATCH (n) RETURN n"


def test_ui_subcommand_parses():
    args = cli._build_parser().parse_args(["ui", "--port", "7811", "--no-open", "--models", "/m"])
    assert (args.cmd, args.port, args.no_open, args.models, args.host) == ("ui", 7811, True, "/m", "127.0.0.1")
    assert cli._build_parser().parse_args(["ui"]).port == 7700
