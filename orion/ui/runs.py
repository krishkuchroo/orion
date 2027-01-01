"""Run store: finished and live runs as the UI sees them.

A run is a directory holding `progress.jsonl` (one ProgressEvent per line), optionally `run.json`
(scan_id / repo / engine / status, written by `orion scan --run-dir`) and `verdicts.json`. Examples
under `examples/<name>/` are the same thing, plus one legacy shape: a plain-text `report.log` (the
CLI's printed progress lines, which carry no timestamps) with `findings.json` as the verdicts.

Rule for everything here: a number is either read from the run's files or it is None. Durations come
from recorded timestamps; a phase with fewer than two timestamps has no duration, and replay never
invents a gap for an event that recorded no time.
"""
from __future__ import annotations

import datetime
import json
import os
import re
from typing import Iterator

LOG_NAME = "progress.jsonl"
REPORT_LOG = "report.log"
UI_RUNS = "_ui"            # runs started from the UI live in <root>/_ui/<ts>/ (scan_id is in run.json)
MAX_REPLAY_GAP = 5.0       # seconds, after speed scaling: no dead air in a replay
NO_TS_STEP = 0.15          # seconds between events of a log that recorded no timestamps at all

_LINE = re.compile(r"^\[(?P<phase>[\w?]+)/(?P<event>[\w?]+)\](?P<rest>.*)$")
_KV = re.compile(r"\b(shape|lead|turn)=(\S+)")
_DURATION = re.compile(r"^(?P<label>.+?):\s*(?P<s>\d+(?:\.\d+)?)s$")
_TOTAL = re.compile(r"^TOTAL graph build:\s*(?P<s>\d+(?:\.\d+)?)s\s*\((?P<n>\d+) nodes,\s*(?P<e>\d+) edges\)")
_BUILDING = re.compile(r"^building graph for (?P<repo>.+)$")
_SCAN_ID = re.compile(r"^scan_id:\s*(\S+)")


# ---- reading -----------------------------------------------------------------------------------

def read_events(run_dir: str) -> tuple[list[dict], int]:
    """Events of `<run_dir>/progress.jsonl` in order, plus how many lines could not be parsed (a
    half-written last line while a scan is appending, or a corrupt one). Never raises on bad lines."""
    path = os.path.join(run_dir, LOG_NAME)
    if not os.path.exists(path):
        return [], 0
    events, skipped = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except ValueError:
                skipped += 1
                continue
            if isinstance(evt, dict):
                events.append(evt)
            else:
                skipped += 1
    return events, skipped


def import_report_log(path: str) -> list[dict]:
    """A printed CLI log (`[phase/event] shape=X lead=N turn=N - detail`, see monitor._format_event)
    as events with `ts: None`. Lines that are not progress lines (the header, the report body) are
    not events; continuation lines of a multi-line detail are appended to the event they belong to."""
    events: list[dict] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\n")
            m = _LINE.match(line)
            if not m:
                if line.startswith("=" * 20):   # the rendered report follows; not progress
                    break
                if events and line.strip() and not _SCAN_ID.match(line) and not line.startswith("run log:"):
                    events[-1]["detail"] += "\n" + line
                continue
            rest = m.group("rest")
            head, sep, detail = rest.partition(" - ")
            if not sep:
                head, detail = rest, ""
            kv = dict(_KV.findall(head))

            def _int(v):
                try:
                    return int(v)
                except (TypeError, ValueError):
                    return None
            # "?" is how the CLI printed a field the event did not carry: not recorded, so None.
            phase, event = (None if m.group(k) == "?" else m.group(k) for k in ("phase", "event"))
            events.append({"ts": None, "phase": phase, "event": event,
                           "shape": kv.get("shape"), "lead": _int(kv.get("lead")), "turn": _int(kv.get("turn")),
                           "detail": detail})
    return events


def _parse_ts(value) -> datetime.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        return None


# ---- derived views ------------------------------------------------------------------------------

def phase_timings(events) -> list[dict]:
    """One row per phase, in first-seen order. `seconds` = last timestamp - first timestamp of that
    phase's events (None with fewer than two). Events without a phase are not attributed to one."""
    order: list[str] = []
    rows: dict[str, dict] = {}
    for evt in events:
        if not isinstance(evt, dict):
            continue
        phase = evt.get("phase")
        if not isinstance(phase, str) or not phase:
            continue
        row = rows.get(phase)
        if row is None:
            row = rows[phase] = {"phase": phase, "started": None, "ended": None, "seconds": None,
                                 "events": 0, "status": "running", "_n_ts": 0}
            order.append(phase)
        row["events"] += 1
        if _parse_ts(evt.get("ts")) is not None:
            row["_n_ts"] += 1
            if row["started"] is None:
                row["started"] = evt["ts"]
            row["ended"] = evt["ts"]
        kind = evt.get("event")
        if kind == "error":
            row["status"] = "error"
        elif kind == "done" and row["status"] != "error":
            row["status"] = "done"
        elif kind == "start" and row["status"] == "done":
            row["status"] = "running"      # a phase can restart work after an inner `done` (build/index)
    out = []
    for i, phase in enumerate(order):
        row = rows[phase]
        n_ts = row.pop("_n_ts")
        if n_ts >= 2:
            row["seconds"] = (_parse_ts(row["ended"]) - _parse_ts(row["started"])).total_seconds()
        # A later phase having started means this one is over, whatever its last event was.
        if row["status"] == "running" and i < len(order) - 1:
            row["status"] = "done"
        out.append(row)
    return out


def build_stats(events) -> dict:
    """What the build's own `timing` events reported: step durations, the node/edge totals, and the
    remaining lines verbatim as `facts` (e.g. the reachability and pathfind counts)."""
    stats = {"nodes": None, "edges": None, "total_seconds": None, "steps": [], "facts": []}
    for evt in events:
        if not isinstance(evt, dict) or evt.get("event") != "timing":
            continue
        detail = str(evt.get("detail") or "").strip()
        total = _TOTAL.match(detail)
        if total:
            stats["total_seconds"] = float(total.group("s"))
            stats["nodes"], stats["edges"] = int(total.group("n")), int(total.group("e"))
            continue
        dur = _DURATION.match(detail)
        if dur:
            stats["steps"].append({"label": dur.group("label"), "seconds": float(dur.group("s"))})
        elif detail:
            stats["facts"].append(detail)
    return stats


def replay(events, speed: float | None) -> Iterator[tuple[float, dict]]:
    """(seconds to wait before emitting, event). Recorded gaps divided by `speed`, capped at
    MAX_REPLAY_GAP; an event with no timestamp follows its predecessor immediately; a log with no
    timestamps at all steps at NO_TS_STEP; `speed=None` emits everything at once."""
    events = [e for e in events if isinstance(e, dict)]
    any_ts = any(_parse_ts(e.get("ts")) is not None for e in events)
    last: datetime.datetime | None = None
    for i, evt in enumerate(events):
        if speed is None or i == 0:
            delay = 0
        elif not any_ts:
            delay = NO_TS_STEP
        else:
            ts = _parse_ts(evt.get("ts"))
            delay = 0 if ts is None or last is None else min(max((ts - last).total_seconds(), 0) / speed,
                                                              MAX_REPLAY_GAP)
        ts = _parse_ts(evt.get("ts"))
        if ts is not None:
            last = ts
        yield delay, evt


# ---- the store ---------------------------------------------------------------------------------

def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class RunStore:
    """Runs found under `roots` (each `<root>/<scan_id>/<ts>/`, or `<root>/_ui/<ts>/`) and examples
    under `examples_dir` (`<name>/` with a progress.jsonl or a report.log)."""

    def __init__(self, roots: list[str], examples_dir: str):
        self.roots = [os.path.abspath(r) for r in roots]
        self.examples_dir = os.path.abspath(examples_dir)

    # -- discovery
    def _dirs(self) -> dict[str, dict]:
        found: dict[str, dict] = {}
        for root in self.roots:
            if not os.path.isdir(root):
                continue
            for group in sorted(os.listdir(root)):
                gdir = os.path.join(root, group)
                if not os.path.isdir(gdir):
                    continue
                for ts in sorted(os.listdir(gdir)):
                    d = os.path.join(gdir, ts)
                    if not os.path.isdir(d):
                        continue
                    if not (os.path.exists(os.path.join(d, LOG_NAME)) or os.path.exists(os.path.join(d, "run.json"))):
                        continue
                    rid = f"ui-{ts}" if group == UI_RUNS else f"{group[:12]}-{ts}"
                    found[rid] = {"dir": d, "group": group, "ts": ts, "example": False}
        if os.path.isdir(self.examples_dir):
            for name in sorted(os.listdir(self.examples_dir)):
                d = os.path.join(self.examples_dir, name)
                if os.path.isdir(d) and (os.path.exists(os.path.join(d, LOG_NAME))
                                         or os.path.exists(os.path.join(d, REPORT_LOG))):
                    found[f"example-{name}"] = {"dir": d, "group": name, "ts": "", "example": True}
        return found

    def run_dir(self, run_id: str) -> str | None:
        ref = self._dirs().get(run_id)
        return ref["dir"] if ref else None

    # -- content
    def _events_in(self, d: str) -> tuple[list[dict], int]:
        if os.path.exists(os.path.join(d, LOG_NAME)):
            return read_events(d)
        if os.path.exists(os.path.join(d, REPORT_LOG)):
            return import_report_log(os.path.join(d, REPORT_LOG)), 0
        return [], 0

    def events(self, run_id: str) -> tuple[list[dict], int]:
        d = self.run_dir(run_id)
        return self._events_in(d) if d else ([], 0)

    def _verdicts_in(self, d: str) -> list[dict] | None:
        for name in ("verdicts.json", "findings.json"):
            data = _read_json(os.path.join(d, name))
            if isinstance(data, list):
                return [v for v in data if isinstance(v, dict)]
        return None

    def verdicts(self, run_id: str) -> list[dict] | None:
        d = self.run_dir(run_id)
        return self._verdicts_in(d) if d else None

    def _meta(self, run_id: str, ref: dict) -> dict:
        d = ref["dir"]
        events, skipped = self._events_in(d)
        info = _read_json(os.path.join(d, "run.json"))
        info = info if isinstance(info, dict) else {}
        verdicts = self._verdicts_in(d)

        scan_id = info.get("scan_id")
        if not scan_id and not ref["example"] and ref["group"] != UI_RUNS:
            scan_id = ref["group"]
        if not scan_id and os.path.exists(os.path.join(d, REPORT_LOG)):
            with open(os.path.join(d, REPORT_LOG), encoding="utf-8", errors="replace") as f:
                for _ in range(5):
                    m = _SCAN_ID.match(f.readline())
                    if m:
                        scan_id = m.group(1)
                        break
        repo = info.get("repo")
        if not repo:
            for evt in events:
                m = _BUILDING.match(str(evt.get("detail") or ""))
                if evt.get("phase") == "build" and m:
                    repo = m.group("repo").strip()
                    break
        status = info.get("status")
        if not status:
            last = events[-1] if events else {}
            status = "complete" if (last.get("phase"), last.get("event")) == ("report", "done") else "incomplete"
        stamps = [e["ts"] for e in events if _parse_ts(e.get("ts")) is not None]
        counts: dict[str, int] = {}
        for v in verdicts or []:
            dec = str(v.get("decision") or "?")
            counts[dec] = counts.get(dec, 0) + 1
        return {
            "id": run_id, "scan_id": scan_id, "repo": repo, "engine": info.get("engine"),
            "language": info.get("language"), "status": status, "error": info.get("error"),
            "started": info.get("started") or (stamps[0] if stamps else None),
            "finished": info.get("finished") or (stamps[-1] if stamps and status != "running" else None),
            "example": ref["example"], "name": ref["group"] if ref["example"] else None,
            "has_verdicts": verdicts is not None, "has_timestamps": bool(stamps),
            "counts": counts, "events": len(events), "skipped_lines": skipped, "sort": ref["ts"],
        }

    def get(self, run_id: str) -> dict | None:
        ref = self._dirs().get(run_id)
        return self._meta(run_id, ref) if ref else None

    def list(self) -> list[dict]:
        rows = [self._meta(rid, ref) for rid, ref in self._dirs().items()]
        # Examples first-seen order at the end; real runs newest first (the ts dir name sorts by time).
        runs = sorted((r for r in rows if not r["example"]), key=lambda r: r["sort"], reverse=True)
        return runs + [r for r in rows if r["example"]]
