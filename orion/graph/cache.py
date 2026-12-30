"""The per-file segment cache behind `orion scan --incremental` and `orion review`.

One entry is what Joern made of one source file (see `incremental.split_by_file`). The key is a stable repo
identity plus the file's path inside the repo and its content, never a path on disk, so a CI checkout in a
fresh directory finds the entries an earlier run left. An entry that cannot be read back whole is a miss.

No entry is ever removed: delete the folder to start over.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

CACHE_VERSION = 1


def repo_id(repo: str) -> str:
    """$ORION_REPO_ID, else the root commit sha, else sha1 of the absolute path. A repo with several root
    commits uses the smallest sha, so the answer does not depend on git's output order."""
    given = os.environ.get("ORION_REPO_ID")
    if given:
        return given
    try:
        out = subprocess.run(["git", "-C", repo, "rev-list", "--max-parents=0", "HEAD"],
                             capture_output=True, text=True, timeout=30)
        roots = sorted(out.stdout.split()) if out.returncode == 0 else []
        if roots:
            return roots[0]
    except (OSError, subprocess.SubprocessError):
        pass
    return hashlib.sha1(os.path.abspath(repo).encode("utf-8")).hexdigest()


def default_root() -> str:
    return os.environ.get("ORION_CACHE_DIR") or str(Path.home() / ".cache" / "orion" / "segments")


class SegmentCache:
    def __init__(self, root: str | None = None):
        self.root = Path(root or default_root())

    def key(self, repo_id: str, frontend: str, joern_version: str, rel_path: str, content_sha256: str) -> str:
        parts = [CACHE_VERSION, repo_id, frontend, joern_version, rel_path, content_sha256]
        return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()

    def _path(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json.gz"

    def get(self, key: str) -> dict | None:
        """The entry, or None on a miss or an entry that cannot be read back whole."""
        try:
            with gzip.open(self._path(key), "rt", encoding="utf-8") as fh:
                digest, _, body = fh.read().partition("\n")
            if hashlib.sha256(body.encode("utf-8")).hexdigest() != digest:
                return None
            entry = json.loads(body)
        except (OSError, EOFError, ValueError):        # missing, truncated, not gzip, not JSON
            return None
        return entry if isinstance(entry, dict) else None

    def put(self, key: str, entry: dict) -> None:
        """Atomic: a temp file in the same folder, then os.replace."""
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps(entry, separators=(",", ":"))
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".gz")
        try:
            with os.fdopen(fd, "wb") as raw, gzip.open(raw, "wt", encoding="utf-8") as fh:
                fh.write(hashlib.sha256(body.encode("utf-8")).hexdigest() + "\n" + body)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
