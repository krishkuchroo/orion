"""The agent scan engine's shape and build-profile rule. No database, no model."""
from __future__ import annotations

from orion import contracts
from orion.graph import scans


def test_agent_uses_the_lm_profile(tmp_path):
    assert scans.expected_profile("agent", str(tmp_path)) == scans.expected_profile("lm", str(tmp_path))
    assert scans.expected_profile("agent", str(tmp_path)).endswith("+lm")
    assert scans.expected_profile("claude", str(tmp_path)) == "generic"


def test_rebuild_hint_names_the_agent_engine():
    assert scans._rebuild_hint("agent", "r").endswith("orion scan r --engine agent")
    assert scans._rebuild_hint("lm", "r").endswith("orion scan r --engine lm --model <path>")
    assert scans._rebuild_hint("claude", "r").endswith("orion scan r")


def test_lead_accepts_the_agent_shape():
    assert contracts.Lead(0, "AG", "t", "e", "LOW").shape == "AG"
    assert "AG" in contracts.Shape.__args__
