"""Chat transcripts (orion/agent/sessions.py): usable without the web extra, and the same class the UI uses."""
import os
import subprocess
import sys
from pathlib import Path

from orion.agent import sessions


def test_sessions_import_without_fastapi():
    code = ("import sys\n"
            "class Block:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name.split('.')[0] in ('fastapi', 'starlette', 'sse_starlette', 'uvicorn'):\n"
            "            raise ImportError(name + ' is blocked')\n"
            "sys.meta_path.insert(0, Block())\n"
            "from orion.agent.sessions import ChatSession, list_sessions\n"
            "print('ok')\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])})
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr


def test_ui_chat_reexports_the_same_classes():
    from orion.ui import chat
    assert chat.ChatSession is sessions.ChatSession and chat.list_sessions is sessions.list_sessions


def test_meta_is_written_once_and_extra_keys_are_kept(tmp_path):
    s = sessions.ChatSession(str(tmp_path), "s1")
    s.append({"role": "user", "text": "hi"}, meta={"sampling": {"seed": 3}, "model": {"name": "m", "remote": False}})
    s.append({"role": "assistant", "text": "yo"}, meta={"model": {"name": "other"}})
    meta = s.meta()
    assert meta["sampling"]["constrain"] is False and meta["sampling"]["seed"] == 3
    assert meta["model"] == {"name": "m", "remote": False} and "created" in meta
    assert [t["text"] for t in s.turns()] == ["hi", "yo"]
    assert sessions.list_sessions(str(tmp_path)) == [{"id": "s1", "turns": 2, "first": "hi"}]
