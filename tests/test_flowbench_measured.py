"""The flow benchmark still gives the outcome pinned in bench/flowbench/measured.json.

This is not a gate on the pass rate: most cases fail, and are pinned as failing. A case that moves, up or down, fails
here so that somebody looks. If the change is meant, refresh the pin: python -m bench.flowbench.run --write-measured
"""
from __future__ import annotations

from pathlib import Path

import pytest

from bench.flowbench import run
from orion import config


@pytest.mark.slow
@pytest.mark.parametrize("lang,pattern", [(lang, p) for lang in run.LANGS for p in run.PATTERNS])
def test_outcome_is_the_measured_one(live_neo4j_writes, lang, pattern):
    if not Path(config.JOERN_HOME).exists():
        pytest.skip("Joern is not installed")
    facts, error = run.measure(lang, pattern)
    assert error is None
    now = run.outcome(run.compare(run.expected(lang, pattern), facts))
    assert now == run.measured()["cases"][f"{lang}/{pattern}"]
