"""The CI files (Dockerfile, action.yml, docs/ci/) are well formed. They are not run here."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_the_image_pins_the_joern_version_the_segment_script_names():
    script = (ROOT / "orion" / "graph" / "joern_scripts" / "emit_segments.sc").read_text()
    pinned = re.search(r"ARG JOERN_VERSION=(\S+)", (ROOT / "Dockerfile").read_text())[1]
    assert f"Joern {pinned}" in script
    assert 'ENTRYPOINT ["orion"]' in (ROOT / "Dockerfile").read_text()


def test_the_action_has_the_inputs_and_takes_no_key():
    yaml = pytest.importorskip("yaml")
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert set(action["inputs"]) == {"base", "head", "fail-on", "llm-base-url", "llm-model"}
    assert action["runs"]["using"] == "composite"
    script = "\n".join(step.get("run", "") for step in action["runs"]["steps"])
    assert "${{" not in script                       # inputs reach the shell as environment variables only
    assert "-e ORION_LLM_API_KEY" in script and "ORION_LLM_API_KEY=" not in script


def test_the_example_workflow_is_not_a_live_workflow_and_fetches_full_history():
    yaml = pytest.importorskip("yaml")
    assert not (ROOT / ".github" / "workflows" / "github-actions.yml").exists()
    flow = yaml.safe_load((ROOT / "docs" / "ci" / "github-actions.yml").read_text())
    job = flow["jobs"]["review"]
    assert job["services"]["neo4j"]["image"].startswith("neo4j:5")
    steps = job["steps"]
    assert steps[0]["with"]["fetch-depth"] == 0
    assert any(s.get("uses", "").startswith("actions/cache@") and s["with"]["path"] == "~/.cache/orion" for s in steps)
    assert any("upload-sarif" in s.get("uses", "") for s in steps)
    assert any("gh pr comment" in s.get("run", "") for s in steps)


def test_the_readme_says_it_is_untested_on_github():
    assert "untested on GitHub" in (ROOT / "docs" / "ci" / "README.md").read_text()
