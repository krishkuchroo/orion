"""Turning remote code off (orion/lm/model.py) changes no token id of Orion's own models.

Loads ONLY the tokenizer, the way `mlx_lm.load` does, once with remote code on and once off. Skips when
the `lm` extra or the model folders are absent; `ORION_TEST_MODELS_DIR` names the folder holding them.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from orion.lm import format as fmt
from orion.lm.model import encode_prompt

ROOT = Path(__file__).resolve().parents[1]
CODE = """app.get('/user', (req, res) => {
  const q = "SELECT * FROM users WHERE id = " + req.query.id;  // naïve — ünïcode
  db.query(q, (err, rows) => res.send(`<h1>${rows[0].name}</h1>`));
});
"""


def _model_dir(name: str) -> Path | None:
    env = os.environ.get("ORION_TEST_MODELS_DIR")
    bases = [Path(env)] if env else [ROOT / "models", ROOT.parent / "orion" / "models",
                                     ROOT.parent / "orion-train" / "models"]
    return next((b / name for b in bases if (b / name / "tokenizer.json").is_file()), None)


@pytest.mark.parametrize("name", ["orion-lm-base", "orion-lm"])
def test_token_ids_are_the_same_with_remote_code_off(name):
    tokenizer_utils = pytest.importorskip("mlx_lm.tokenizer_utils")
    folder = _model_dir(name)
    if folder is None:
        pytest.skip(f"{name} is not on this machine (set ORION_TEST_MODELS_DIR)")
    # The baseline loads with remote code on, so first make sure the folder asks for none.
    for file in ("config.json", "tokenizer_config.json"):
        assert "auto_map" not in (folder / file).read_text(encoding="utf-8"), file

    def ids(trust: bool):
        tok = tokenizer_utils.load(folder, {"trust_remote_code": trust})
        messages = [fmt.system_message(), {"role": "user", "content": CODE}]
        text = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True,
                                       enable_thinking=False)
        return encode_prompt(tok, text), list(tok.encode(CODE, add_special_tokens=False)), set(tok.eos_token_ids)

    on, off = ids(True), ids(False)
    assert on == off
    assert len(off[0]) > len(off[1]) > 0
    print(f"{name}: {len(off[0])} prompt ids and {len(off[1])} code ids identical")
