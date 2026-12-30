"""The per-file segment cache (graph/cache.py)."""
from __future__ import annotations

import gzip
import subprocess

from orion.graph import cache

ENTRY = {"file": {"id": 1, "label": "FILE", "properties": {"NAME": "a.js"}}, "segments": [{"method_id": 2}],
         "stubs": [], "callee_names": {"3": "x"}}


def _key(c, **over):
    args = {"repo_id": "r", "frontend": "jssrc", "joern_version": "4.0", "rel_path": "a.js",
            "content_sha256": "0" * 64, **over}
    return c.key(**args)


def test_put_then_get(tmp_path):
    c = cache.SegmentCache(str(tmp_path))
    k = _key(c)
    assert c.get(k) is None
    c.put(k, ENTRY)
    assert c.get(k) == ENTRY
    assert not [p for p in tmp_path.rglob("*") if p.name.startswith(".tmp-")]


def test_a_corrupt_cache_entry_is_a_miss(tmp_path):
    c = cache.SegmentCache(str(tmp_path))
    k = _key(c)
    c.put(k, ENTRY)
    path = c._path(k)
    whole = path.read_bytes()
    for broken in (whole[:len(whole) // 2], b"not gzip at all", b"",
                   gzip.compress(b"0" * 64 + b"\n" + b'{"file": null}'),      # the checksum does not match
                   gzip.compress(b"no newline")):
        path.write_bytes(broken)
        assert c.get(k) is None
    c.put(k, ENTRY)
    assert c.get(k) == ENTRY


def test_an_entry_that_is_not_an_object_is_a_miss(tmp_path):
    c = cache.SegmentCache(str(tmp_path))
    k = _key(c)
    c.put(k, ["a list"])
    assert c.get(k) is None


def test_key_changes_with_content_path_frontend_and_joern_version(tmp_path):
    c = cache.SegmentCache(str(tmp_path))
    keys = {_key(c), _key(c, content_sha256="1" * 64), _key(c, rel_path="b.js"), _key(c, frontend="pythonsrc"),
            _key(c, joern_version="4.1"), _key(c, repo_id="other")}
    assert len(keys) == 6
    assert _key(c) == _key(cache.SegmentCache(str(tmp_path / "elsewhere")))     # never the path on disk


def test_the_default_folder_follows_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("ORION_CACHE_DIR", str(tmp_path / "c"))
    assert cache.SegmentCache().root == tmp_path / "c"
    monkeypatch.delenv("ORION_CACHE_DIR")
    assert cache.SegmentCache().root.parts[-3:] == (".cache", "orion", "segments")


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                   check=True, capture_output=True)


def test_repo_id_is_the_root_commit_wherever_the_checkout_is(tmp_path, monkeypatch):
    monkeypatch.delenv("ORION_REPO_ID", raising=False)
    one = tmp_path / "one"
    one.mkdir()
    _git(one, "init", "-q")
    (one / "a.txt").write_text("a")
    _git(one, "add", "."), _git(one, "commit", "-qm", "first")
    first = cache.repo_id(str(one))
    (one / "a.txt").write_text("b")
    _git(one, "commit", "-qam", "second")
    subprocess.run(["git", "clone", "-q", str(one), str(tmp_path / "two")], check=True, capture_output=True)
    assert len(first) == 40 and cache.repo_id(str(one)) == first == cache.repo_id(str(tmp_path / "two"))


def test_repo_id_from_the_environment_or_the_path(tmp_path, monkeypatch):
    monkeypatch.delenv("ORION_REPO_ID", raising=False)
    plain = tmp_path / "plain"
    plain.mkdir()
    assert len(cache.repo_id(str(plain))) == 40 and cache.repo_id(str(plain)) != cache.repo_id(str(tmp_path))
    monkeypatch.setenv("ORION_REPO_ID", "org/name")
    assert cache.repo_id(str(plain)) == "org/name"
