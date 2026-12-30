"""A folder in the current directory must never be loaded as the embedding model: it is loaded with code execution."""
from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from orion import config, embed

NAME = "jinaai/jina-embeddings-v2-base-code"


@pytest.fixture
def loads(monkeypatch, tmp_path):
    """An empty current directory and a stand-in for sentence_transformers; yields the constructor's calls."""
    calls: list[tuple] = []

    def construct(*args, **kwargs):
        calls.append((args, kwargs))
        return "model"
    monkeypatch.setitem(sys.modules, "sentence_transformers", SimpleNamespace(SentenceTransformer=construct))
    monkeypatch.setattr(embed, "_patch_transformers_compat", lambda: None)
    monkeypatch.setattr(embed, "_model", None)
    monkeypatch.setattr(config, "EMBED_MODEL", NAME)
    monkeypatch.chdir(tmp_path)
    return calls


@pytest.mark.parametrize("folder, named", [(NAME, NAME), ("jinaai", "jinaai")])
def test_a_local_folder_with_the_models_name_is_refused(loads, tmp_path, monkeypatch, folder, named):
    (tmp_path / folder).mkdir(parents=True)
    monkeypatch.setitem(sys.modules, "sentence_transformers", None)     # importing it would fail differently
    with pytest.raises(RuntimeError, match="failed to load embedding model") as exc:
        embed._get_model()
    assert repr(named) in str(exc.value) and "absolute path" in str(exc.value)
    assert loads == [] and embed._model is None


def test_a_clean_directory_loads_the_model_as_before(loads):
    assert embed._get_model() == "model"
    assert loads == [((NAME,), {"trust_remote_code": True})]


def test_an_absolute_path_is_the_users_own_choice(loads, tmp_path, monkeypatch):
    (tmp_path / "jinaai").mkdir()
    monkeypatch.setattr(config, "EMBED_MODEL", str(tmp_path / "jinaai"))
    assert embed._get_model() == "model" and loads[0][0] == (str(tmp_path / "jinaai"),)
