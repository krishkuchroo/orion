"""Verdicts -> the finding view models the UI renders.

Nothing here adds information. Ranking is `report.render`'s. A location is either the lead's own
structured field (Orion-LM leads) or a `file:line` mention found in the lead / verdict text AND
resolved to a file the scan knows; anything that does not resolve is dropped, never guessed.
"""
from __future__ import annotations

import re

from orion.report import _ORDER

_EXT = r"(?:go|py|js|jsx|mjs|cjs|ts|tsx|java|kt|cs|rb|php|c|h|cc|cpp|hpp|rs|swift|scala|mod|json|ya?ml|toml|xml)"
_FILE = re.compile(rf"(?<![\w./@-])((?:[\w@.-]+/)*[\w@-][\w@.-]*\.{_EXT})(?![\w/])")
_COLON_LINES = re.compile(r"^:(\d+)(?:\s*[-–]\s*(\d+))?((?:/\d+)*)")
_WORD_LINES = re.compile(r"\blines?\s*~?\s*(\d+)((?:\s*(?:[-–/,]|and)\s*~?\d+)*)", re.IGNORECASE)
_NUM = re.compile(r"\d+")
_LOOKAHEAD = 90          # how far after a file mention a "line N" phrase may sit
_CYPHER = re.compile(r"\b(?:OPTIONAL\s+)?MATCH\s*\(", re.IGNORECASE)
_CYPHER_END = re.compile(r"`|\s->\s|\s--\s|\s—\s|\s→\s|\n\n|\.\s+[A-Z]|;\s|\s+returned\b|\s+shows\b", re.IGNORECASE)
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z`'\"(])")


def rank(verdicts: list[dict]) -> list[dict]:
    """Same order as `report.render`: decision, then higher sink centrality, then lead index."""
    def key(v: dict):
        lead = v.get("lead") if isinstance(v.get("lead"), dict) else {}
        idx = lead.get("index")
        return (_ORDER.get(v.get("decision"), 9), -float(v.get("sink_centrality") or 0.0),
                idx if isinstance(idx, int) else 1 << 30)
    return sorted((v for v in verdicts if isinstance(v, dict)), key=key)


def _resolve(mention: str, known: set[str]) -> str | None:
    """`mention` as one of `known`: exact, or with a leading checkout prefix stripped, or (bare or
    partial path) the single known file that ends with it. Ambiguous -> None."""
    mention = mention.lstrip("./")
    if mention in known:
        return mention
    longer = [k for k in known if mention.endswith("/" + k)]
    if longer:
        return max(longer, key=len)
    shorter = [k for k in known if k.endswith("/" + mention)]
    return shorter[0] if len(shorter) == 1 else None


def extract_locations(text: str, known_files: set[str] | None, repo: str | None = None) -> list[dict]:
    """File mentions in `text` that resolve to a known file, with the line(s) written next to them:
    `a.go:12`, `a.go:12-20`, `a.go:12/15/19`, `a.go line 12`, `a.go (lines 12 and 19)`. A resolved
    file with no line is kept with `line: None`. Order of appearance, duplicates collapsed."""
    if not text or not known_files:
        return []
    out: list[dict] = []
    seen: set[tuple] = set()

    def add(file, line, raw, end=None):
        if (file, line) in seen:
            return
        seen.add((file, line))
        row = {"file": file, "line": line}
        if end is not None:
            row["end_line"] = end
        row["raw"] = raw
        out.append(row)

    mentions = list(_FILE.finditer(text))
    for i, m in enumerate(mentions):
        file = _resolve(m.group(1), known_files)
        if file is None:
            continue
        after = text[m.end():]
        colon = _COLON_LINES.match(after)
        if colon:
            raw = m.group(1) + colon.group(0)
            first = int(colon.group(1))
            add(file, first, raw, int(colon.group(2)) if colon.group(2) else None)
            for n in _NUM.findall(colon.group(3) or ""):
                add(file, int(n), raw)
            continue
        limit = min(_LOOKAHEAD, (mentions[i + 1].start() - m.end()) if i + 1 < len(mentions) else _LOOKAHEAD)
        words = _WORD_LINES.search(after[:max(limit, 0)])
        if words:
            raw = m.group(1) + after[:words.end()]
            rest = words.group(2) or ""
            if re.fullmatch(r"\s*[-–]\s*~?\d+", rest):          # "lines 280-303" is a range
                add(file, int(words.group(1)), raw, int(_NUM.search(rest).group()))
            else:
                add(file, int(words.group(1)), raw)
                for n in _NUM.findall(rest):
                    add(file, int(n), raw)
            continue
        if not any(f == file for f, _ in seen):
            add(file, None, m.group(1))
    return out


def extract_cypher(text: str) -> list[str]:
    """Cypher queries quoted in evidence prose: from MATCH to the closing backtick or the point
    where the prose resumes (`-> returned`, ` -- `, a new sentence)."""
    out: list[str] = []
    pos = 0
    while True:
        m = _CYPHER.search(text or "", pos)
        if not m:
            return out
        end = _CYPHER_END.search(text, m.end())
        stop = end.start() if end else len(text)
        query = text[m.start():stop].strip().rstrip(".,")
        if query and query not in out:
            out.append(query)
        pos = max(stop, m.end())


def _title(claim: str) -> str:
    first = _SENTENCE.split(claim.strip(), maxsplit=1)[0] if claim.strip() else ""
    return first if len(first) <= 140 else first[:139].rstrip() + "…"


def to_view(verdict: dict, n: int, known_files: set[str] | None, repo: str | None = None) -> dict:
    lead = verdict.get("lead") if isinstance(verdict.get("lead"), dict) else {}
    claim = str(lead.get("text") or "")
    lead_evidence = str(lead.get("evidence") or "")
    reason = str(verdict.get("reason") or "")
    verifier_evidence = str(verdict.get("evidence") or "")
    decision = verdict.get("decision") or "?"

    locations: list[dict] = []
    for origin, text in (("claim", claim), ("lead evidence", lead_evidence),
                         ("verifier", reason), ("verifier", verifier_evidence)):
        for loc in extract_locations(text, known_files, repo):
            if not any((l["file"], l["line"]) == (loc["file"], loc["line"]) for l in locations):
                locations.append(dict(loc, origin=origin))

    file, line = lead.get("file"), lead.get("line")
    structured = bool(file)
    if not structured:
        with_line = [l for l in locations if l["line"] is not None]
        first = (with_line or locations or [None])[0]
        file, line = (first["file"], first["line"]) if first else (None, None)

    cypher: list[str] = []
    for text in (lead_evidence, verifier_evidence, reason):
        for q in extract_cypher(text):
            if q not in cypher:
                cypher.append(q)

    return {
        "n": n, "index": lead.get("index"), "decision": decision, "reason": reason,
        "verifier_evidence": verifier_evidence, "claim": claim, "lead_evidence": lead_evidence,
        "title": _title(claim), "confidence": lead.get("confidence"), "shape": lead.get("shape"),
        "cwe": lead.get("cwe"), "file": file, "line": line, "function": lead.get("function"),
        "location_structured": structured, "path": lead.get("path"),
        "source_uid": lead.get("source_uid"), "sink_uid": lead.get("sink_uid"),
        "anchored": bool(lead.get("source_uid") and lead.get("sink_uid")),
        "sink_centrality": float(verdict.get("sink_centrality") or 0.0),
        # A verifier really decided this lead: not the lm engine's "unverified" placeholder, not a crash.
        "verified": decision in ("CONFIRM", "REJECT") or (decision == "INCONCLUSIVE"
                                                          and not reason.startswith("unverified (engine=")),
        "locations": locations, "cypher": cypher,
    }


def views(verdicts: list[dict], known_files: set[str] | None, repo: str | None = None) -> list[dict]:
    return [to_view(v, i, known_files, repo) for i, v in enumerate(rank(verdicts), start=1)]
