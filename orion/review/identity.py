"""Matching calls across two scans.

A call's `uid` hashes its scan_id, so it cannot be compared across scans. Here a base call is the head call
at the same file, diff-mapped line and name. Rules:

  - a base call matches the head call at `diffmap.map_line(file, line)` with the same `name`;
  - when several head calls share that file, line and name, equal `code` is preferred, then equal `column`;
  - a base call on a line the diff replaced (so the line has no place in head) is looked for inside the
    lines that replaced it, by name, equal `code` first;
  - each head call is matched at most once; a base call with no head call is unmatched.
"""
from __future__ import annotations

from collections import defaultdict

from ..graph import diffmap

_PAGE = 1000
_CALLS = ("MATCH (c:CpgCall {{scan_id:$scan_id}}) RETURN c.uid AS uid, c.file_path AS file, c.line AS line, "
          "c.column AS column, c.name AS name, c.code AS code ORDER BY uid SKIP {skip} LIMIT {page}")


def call_rows(db, scan_id: str) -> list[dict]:
    """Every call of a scan: {"uid", "file", "line", "column", "name", "code"}. Raises RuntimeError when the
    database refuses, so half a list is never compared."""
    rows: list[dict] = []
    while True:
        out = db.run_cypher(scan_id, _CALLS.format(skip=len(rows), page=_PAGE), limit=_PAGE)
        if "error" in out:
            raise RuntimeError(f"could not read the calls of scan {scan_id}: {out['error']}")
        rows += out["rows"]
        if len(out["rows"]) < _PAGE:
            return rows


def _order(row: dict) -> tuple:
    return (row.get("file") or "", row.get("line") or 0, row.get("column") or 0, row.get("code") or "",
            row.get("uid") or "")


def _pick(base: dict, candidates: list[dict], taken: set[str]) -> dict | None:
    free = [h for h in candidates if h["uid"] not in taken]
    if not free:
        return None
    return min(free, key=lambda h: (h.get("code") != base.get("code"), h.get("column") != base.get("column"),
                                    _order(h)))


def match_calls(base: list[dict], head: list[dict], hunks: list[dict]) -> dict[str, str]:
    """base uid -> head uid."""
    at: dict[tuple, list[dict]] = defaultdict(list)          # (file, line, name) -> head calls
    by_file: dict[tuple, list[dict]] = defaultdict(list)     # (file, name) -> head calls
    for h in head:
        at[(h["file"], h["line"], h["name"])].append(h)
        by_file[(h["file"], h["name"])].append(h)
    out: dict[str, str] = {}
    taken: set[str] = set()
    replaced: list[tuple[dict, dict]] = []
    # Exact code first, so two calls on one line pair up by their code whatever order they come in.
    for exact in (True, False):
        for b in sorted(base, key=_order):
            if b["uid"] in out:
                continue
            file, line = diffmap.map_line(hunks, b["file"], b["line"])
            if file is None:
                if not exact:
                    hunk = diffmap.hunk_at(hunks, b["file"], b["line"])
                    if hunk is not None and hunk["file"] is not None:
                        replaced.append((b, hunk))
                continue
            candidates = at.get((file, line, b["name"]), [])
            if exact:
                candidates = [h for h in candidates if h.get("code") == b.get("code")]
            found = _pick(b, candidates, taken)
            if found is not None:
                out[b["uid"]] = found["uid"]
                taken.add(found["uid"])
    for b, hunk in replaced:
        inside = [h for h in by_file.get((hunk["file"], b["name"]), [])
                  if hunk["new_start"] <= (h["line"] or 0) <= hunk["new_end"]]
        found = _pick(b, inside, taken)
        if found is not None:
            out[b["uid"]] = found["uid"]
            taken.add(found["uid"])
    return out


def function_key(row: dict, hunks: list[dict] | tuple = ()) -> tuple[str, str]:
    """(file after rename mapping, function name) of a row with `file` and `function`. Pass the diff's hunks for
    a base row. A full name that starts with its file's path has that path cut off, so a renamed file's
    functions keep their key."""
    file = row.get("file") or ""
    name = row.get("function") or ""
    if file and name.startswith(file):
        name = name[len(file):]
    if hunks and file:
        file = diffmap.renamed(list(hunks), file) or ""
    return file, name
