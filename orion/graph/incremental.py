"""Parse only the files that changed (`orion scan --incremental`, `orion review`).

A full `segments.jsonl` (stream_build's producer output) is split into one entry per source file. Entries are
cached by file content. A later build parses only the files with no entry, in a mirror folder that holds just
those files, and `assemble` writes one `segments.jsonl` from cached plus new entries for the unchanged
two-pass consumer (`stream_build.build_envelope(..., resume=True)`).

Node ids differ between two Joern runs, so nothing that crosses a file may be kept by id. Calls are linked
again by the callee's FULL_NAME. Whether that reproduces a whole-repo parse is a per-language question that
only `tests/test_incremental_parity.py` answers; a language stays in PER_FILE_FRONTENDS only while it passes.
Any other language is parsed whole on every build (`fallback_reason` says so).

An entry (what `split_by_file` returns per path and the cache stores):

  {"file": <the FILE vertex, or None>, "segments": [<the file's function segments>],
   "stubs": [<segments of the file-less methods this file's calls point at: operators, library functions>],
   "callee_names": {<callee METHOD id, as a string>: <its FULL_NAME>}}

The entry under "" (STUBS) holds every file-less segment of a parse.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import joern_adapter, stream_build
from .cache import SegmentCache, repo_id

STUBS = ""
_LOW_BITS = 31          # of a new node id; the high bits are a 32-bit hash of the file's path
_STUB_PATH = "\x00stubs"

# Only frontends that passed tests/test_incremental_parity.py. None has (2026-12-30): Joern resolves calls and
# types across the whole repo, and a file parsed alone gets other names for them.
#   jssrc:     index.js alone links `new SessionHandler(db)` to a stub named `session`, not to
#              `app/routes/session.js::program:SessionHandler`, and loses the types of `app.get(...)`.
#   pythonsrc: apis.py alone names `main.ssrf_lab(x)` `introduction/playground/ssrf.py:<module>.main.ssrf_lab`,
#              not `introduction/playground/ssrf/main.py:<module>.ssrf_lab`.
# So every build parses the whole repo. See docs/notes/incremental-parity-2026-12-30.md.
PER_FILE_FRONTENDS: frozenset[str] = frozenset()
MAX_CHANGED_SHARE = 0.30
RESOLUTION_FILES = ("package.json", "tsconfig.json", "requirements.txt", "pyproject.toml", "setup.py", "pom.xml",
                    "build.gradle")
FULL_EVERY_DEFAULT = 20
# Files a frontend may read. Listing one it ignores costs a copy; missing one it reads would lose that file.
_EXTENSIONS = {"jssrc": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".ejs"), "pythonsrc": (".py",)}
_SKIP_DIRS = frozenset({".git", "node_modules", ".orion"})
_MANIFEST, _EXTRAS = "\x00manifest", "\x00extras"


class IdCollision(RuntimeError):
    """Two file paths hash to the same 32 bits, so their nodes would share ids."""


# ─────────────────────────────── split ───────────────────────────────
def _method(seg: dict) -> dict:
    return next(v for v in seg["vertices"] if v["id"] == seg["method_id"])


def _full_name(seg: dict) -> str:
    return _method(seg)["properties"].get("FULL_NAME") or ""


def _empty(file: dict | None = None) -> dict:
    return {"file": file, "segments": [], "stubs": [], "callee_names": {}}


def _callee_ids(seg: dict) -> list[int]:
    ids = [callee for _, callee in seg["call_edges"] if callee is not None]
    ids += [c["callee_id"] for c in seg["callsites"] if c.get("callee_id") is not None]
    return ids


def split_by_file(segments_path: str) -> dict[str, dict]:
    """rel_path -> entry, grouped by each segment's `source_file.file_id`; file-less segments under ""."""
    with open(segments_path) as fh:
        preamble = json.loads(fh.readline())
        segments = [json.loads(line) for line in fh if line.strip()]
    name_of_file = {f["id"]: f["properties"].get("NAME") or "" for f in preamble["files"]}
    out: dict[str, dict] = {STUBS: _empty()}
    for f in preamble["files"]:
        out[name_of_file[f["id"]]] = _empty(f)
    by_method = {s["method_id"]: s for s in segments}
    full_names = {mid: _full_name(s) for mid, s in by_method.items()}
    for seg in segments:
        out[name_of_file.get(seg["source_file"]["file_id"], STUBS)]["segments"].append(seg)
    for entry in out.values():
        seen: set[int] = set()
        for seg in entry["segments"]:
            for callee in _callee_ids(seg):
                if callee in full_names:
                    entry["callee_names"][str(callee)] = full_names[callee]
                if callee in seen or callee not in by_method:
                    continue
                seen.add(callee)
                if by_method[callee]["source_file"]["file_id"] is None and entry is not out[STUBS]:
                    entry["stubs"].append(by_method[callee])
    return out


# ─────────────────────────────── assemble ───────────────────────────────
def _path_hash(rel_path: str) -> int:
    return int.from_bytes(hashlib.sha1(rel_path.encode("utf-8")).digest()[:4], "big")


class _Ids:
    """New ids for one file (or for the stubs): the path's hash in the high bits, then the order of first sight."""

    def __init__(self, rel_path: str):
        self.base = _path_hash(rel_path) << _LOW_BITS
        self.map: dict[int, int] = {}

    def add(self, old: int) -> int:
        if old not in self.map:
            self.map[old] = self.base | len(self.map)
            if len(self.map) >= 1 << _LOW_BITS:
                raise IdCollision("more nodes in one file than its id range holds")
        return self.map[old]


def _register(ids: _Ids, seg: dict) -> None:
    for v in seg["vertices"]:
        ids.add(v["id"])


def _rewrite(seg: dict, ids: dict[int, int], resolve) -> tuple[dict, int]:
    """`seg` with every id replaced; (the new segment, how many call links were dropped). `resolve(old callee
    id)` gives the new callee id or None."""
    dropped = 0
    call_edges = []
    for call, callee in seg["call_edges"]:
        new = resolve(callee)
        if new is None or call not in ids:
            dropped += 1
        else:
            call_edges.append([ids[call], new])
    callsites = [{**c, "call_id": ids[c["call_id"]],
                  "callee_id": None if c.get("callee_id") is None else resolve(c["callee_id"]),
                  "args": {k: ids[a] for k, a in c["args"].items() if a in ids}}
                 for c in seg["callsites"] if c["call_id"] in ids]
    file_id = seg["source_file"]["file_id"]
    return {
        "seg": 0, "method_id": ids[seg["method_id"]],
        "vertices": [{**v, "id": ids[v["id"]]} for v in seg["vertices"]],
        "edges": [{**e, "outV": ids[e["outV"]], "inV": ids[e["inV"]]} for e in seg["edges"]
                  if e["outV"] in ids and e["inV"] in ids],
        "source_file": {"file_id": None if file_id is None else ids.get(file_id)},
        "callsites": callsites, "call_edges": call_edges,
        "cross_rd": [[ids[o], ids[i]] for o, i in seg["cross_rd"] if o in ids and i in ids],
        "closure_targets": [ids[t] for t in seg["closure_targets"] if t in ids],
    }, dropped


def assemble(per_file: dict[str, dict], out_path: str) -> dict:
    """Write one `segments.jsonl` from per-file entries and return what was done:
    {"files", "segments", "stubs", "relinked", "dropped_calls", "dropped_stubs"}.

    Every node gets a new id that depends only on its file's path and its order inside the file. A call whose
    callee is outside its own file is linked by the callee's FULL_NAME: to the one first-party method of that
    name when exactly one exists, else to the file-less stub of that name, else the link is dropped. A stub
    whose name one first-party method has is left out. Files are written in sorted path order."""
    paths = sorted(p for p in per_file if p != STUBS)
    owner: dict[int, str] = {_path_hash(_STUB_PATH): _STUB_PATH}
    for p in paths:
        clash = owner.setdefault(_path_hash(p), p)
        if clash != p:
            raise IdCollision(f"{p!r} and {clash!r} hash to the same node id range")

    # ids of every file's own nodes, and the repo's own methods by name
    file_ids: dict[str, _Ids] = {}
    first_party: dict[str, list[int]] = {}
    for p in paths:
        ids = file_ids[p] = _Ids(p)
        entry = per_file[p]
        if entry.get("file") is not None:
            ids.add(entry["file"]["id"])
        for seg in entry["segments"]:
            _register(ids, seg)
        for seg in entry["segments"]:
            if not _method(seg)["properties"].get("IS_EXTERNAL"):
                first_party.setdefault(_full_name(seg), []).append(ids.map[seg["method_id"]])

    # one stub per name: the file-less entry's first, then each file's in path order
    stub_ids = _Ids(_STUB_PATH)
    stubs: dict[str, tuple[dict, dict[int, int], dict]] = {}    # name -> (segment, its own id map, names)
    dropped_stubs = 0
    pools = [per_file[STUBS]] if STUBS in per_file else []
    pools += [per_file[p] for p in paths]
    for entry in pools:
        for seg in (entry["segments"] if entry is per_file.get(STUBS) else entry.get("stubs", [])):
            name = _full_name(seg)
            if name in stubs:
                continue
            stubs[name] = (seg, {}, entry["callee_names"])
    for name in sorted(stubs):
        if len(first_party.get(name, [])) == 1:
            dropped_stubs += 1
            del stubs[name]
            continue
        seg, own, _ = stubs[name]
        for v in seg["vertices"]:
            own[v["id"]] = stub_ids.add((name, v["id"]))        # ids of two parses must not meet

    relinked = 0

    def resolver(own_ids: dict[int, int], names: dict):
        def resolve(old):
            nonlocal relinked
            if old in own_ids:
                return own_ids[old]
            name = names.get(str(old))
            if name is None:
                return None
            mine = first_party.get(name, [])
            if len(mine) == 1:
                relinked += 1
                return mine[0]
            if name in stubs:
                seg, own, _ = stubs[name]
                return own[seg["method_id"]]
            return None
        return resolve

    files = [{**per_file[p]["file"], "id": file_ids[p].map[per_file[p]["file"]["id"]]}
             for p in paths if per_file[p].get("file") is not None]
    dropped = written = 0
    tmp = f"{out_path}.tmp"
    with open(tmp, "w") as fh:
        fh.write(json.dumps({"seg": -1, "files": files}, separators=(",", ":")) + "\n")

        def emit(seg: dict, ids: dict[int, int], names: dict) -> None:
            nonlocal dropped, written
            new, lost = _rewrite(seg, ids, resolver(ids, names))
            new["seg"] = written
            dropped += lost
            written += 1
            fh.write(json.dumps(new, separators=(",", ":")) + "\n")

        for p in paths:
            for seg in per_file[p]["segments"]:
                emit(seg, file_ids[p].map, per_file[p]["callee_names"])
        for name in sorted(stubs):
            seg, own, names = stubs[name]
            emit(seg, own, names)
    os.replace(tmp, out_path)
    return {"files": len(files), "segments": written, "stubs": len(stubs), "relinked": relinked,
            "dropped_calls": dropped, "dropped_stubs": dropped_stubs}


# ─────────────────────────────── which files to parse ───────────────────────────────
@dataclass
class FilePlan:
    cached: list[str]
    to_parse: list[str]
    fallback_reason: str | None
    # What the plan already read, so the build does not read it twice. Not part of the plan's meaning.
    entries: dict = field(default_factory=dict, repr=False, compare=False)
    hashes: dict = field(default_factory=dict, repr=False, compare=False)
    resolution: dict = field(default_factory=dict, repr=False, compare=False)
    manifest: dict | None = field(default=None, repr=False, compare=False)


def joern_version() -> str:
    """The installed Joern's version, read from its jar name (no JVM is started); "unknown" when not found."""
    lib = joern_adapter._joern_home() / "lib"
    try:
        for jar in sorted(lib.glob("io.joern.joern-cli-*.jar")):
            return jar.name[len("io.joern.joern-cli-"):-len(".jar")]
    except OSError:
        pass
    return "unknown"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _walk(repo: str, frontend: str) -> tuple[dict[str, str], dict[str, str]]:
    """({source file: sha256}, {resolution file: sha256}), paths relative to the repo, links not followed."""
    root = Path(repo)
    extensions = _EXTENSIONS.get(frontend, ())
    sources: dict[str, str] = {}
    resolution: dict[str, str] = {}
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not (Path(folder) / d).is_symlink())
        for name in sorted(names):
            path = Path(folder) / name
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if name in RESOLUTION_FILES:
                resolution[rel] = _sha256(path)
            if name.endswith(extensions) and extensions:
                sources[rel] = _sha256(path)
    return sources, resolution


def _full_every() -> int:
    try:
        return max(1, int(os.environ.get("ORION_INCREMENTAL_FULL_EVERY", FULL_EVERY_DEFAULT)))
    except ValueError:
        return FULL_EVERY_DEFAULT


def _keys(repo: str, frontend: str, cache: SegmentCache):
    rid, version = repo_id(repo), joern_version()
    return lambda rel, sha="": cache.key(rid, frontend, version, rel, sha)


def plan_files(repo: str, frontend: str, cache: SegmentCache) -> FilePlan:
    """Which source files have a cached entry and which must be parsed, or why the whole repo is parsed.
    A deleted file is in neither list."""
    if frontend not in PER_FILE_FRONTENDS:
        return FilePlan([], [], f"per-file parsing is not enabled for {frontend}")
    key = _keys(repo, frontend, cache)
    hashes, resolution = _walk(repo, frontend)
    manifest = cache.get(key(_MANIFEST))
    entries = {}
    if manifest is not None:
        for rel, sha in hashes.items():
            entry = cache.get(key(rel, sha))
            if entry is not None:
                entries[rel] = entry
    plan = FilePlan(sorted(entries), sorted(set(hashes) - set(entries)), None, entries=entries, hashes=hashes,
                    resolution=resolution, manifest=manifest)
    if manifest is None or not entries:
        plan.fallback_reason = "no cache yet"
    elif manifest.get("resolution") != resolution:
        before = manifest.get("resolution") or {}
        changed = sorted(f for f in set(before) | set(resolution) if before.get(f) != resolution.get(f))
        plan.fallback_reason = f"{changed[0]} changed"
    elif len(plan.to_parse) > MAX_CHANGED_SHARE * len(hashes):
        plan.fallback_reason = "too many files changed"
    elif int(manifest.get("builds", 0)) + 1 >= _full_every():
        plan.fallback_reason = "scheduled full rebuild"
    if plan.fallback_reason:
        plan.cached, plan.to_parse = [], sorted(hashes)
    return plan


# ─────────────────────────────── build ───────────────────────────────
def _parse(folder: str, frontend: str, out_jsonl: str) -> None:
    """Joern on `folder`, then the segment producer. A cpg.bin Joern wrote to a temp folder is removed."""
    cpg = Path(joern_adapter.ensure_cpg(folder, frontend))
    try:
        stream_build.run_producer(str(cpg), out_jsonl)
    finally:
        if cpg.parent.name.startswith("orion_cpg_") and Path(tempfile.gettempdir()).resolve() in cpg.resolve().parents:
            shutil.rmtree(cpg.parent, ignore_errors=True)


def _merge_extras(old: dict | None, parsed: dict[str, dict], sources: set[str]) -> dict:
    """What belongs to no source file: the file-less segments (one per name) and the FILE vertices Joern adds
    that are not files of the repo. A later parse adds to what earlier ones left."""
    extras = {"segments": list((old or {}).get("segments", [])), "callee_names": dict((old or {}).get("callee_names", {})),
              "files": dict((old or {}).get("files", {}))}
    have = {_full_name(s) for s in extras["segments"]}
    fresh = parsed.get(STUBS) or _empty()
    for seg in fresh["segments"]:
        if _full_name(seg) not in have:
            have.add(_full_name(seg))
            extras["segments"].append(seg)
            for callee in _callee_ids(seg):
                if str(callee) in fresh["callee_names"]:
                    extras["callee_names"][str(callee)] = fresh["callee_names"][str(callee)]
    for rel, entry in parsed.items():
        if rel != STUBS and rel not in sources and not entry["segments"]:
            extras["files"].setdefault(rel, entry)
    return extras


def build_segments(repo: str, frontend: str, cache: SegmentCache, work: str) -> tuple[str, dict]:
    """Write `<work>/segments.jsonl` for `repo` and return (its path, {"mode": "per_file" | "full",
    "files_parsed", "files_cached", "seconds", "fallback_reason"}).

    With a fallback the whole repo is parsed and the file is the producer's own output, so the graph is the
    one a build without `incremental` gives; the per-file entries are then stored for the next build."""
    t0 = time.monotonic()
    Path(work).mkdir(parents=True, exist_ok=True)
    out = str(Path(work) / "segments.jsonl")
    plan = plan_files(repo, frontend, cache)
    key = _keys(repo, frontend, cache)
    sources = set(plan.hashes)
    reason = plan.fallback_reason

    def stats(mode: str, parsed: int | None, cached: int) -> dict:
        return {"mode": mode, "files_parsed": parsed, "files_cached": cached,
                "seconds": round(time.monotonic() - t0, 1), "fallback_reason": reason}

    if reason is None:
        try:
            _per_file(repo, frontend, cache, work, out, plan, key)
            return out, stats("per_file", len(plan.to_parse), len(plan.cached))
        except IdCollision as exc:
            reason = str(exc)

    _parse(repo, frontend, out)
    if frontend in PER_FILE_FRONTENDS:
        try:
            parsed = split_by_file(out)
            # Joern must name files the way the repo walk does, or an entry could never be found again.
            if any(rel != STUBS and entry["segments"] and rel not in sources for rel, entry in parsed.items()):
                reason += "; cache not written: Joern's file names do not match the repo's paths"
            else:
                for rel, sha in plan.hashes.items():
                    cache.put(key(rel, sha), parsed.get(rel) or _empty())
                cache.put(key(_EXTRAS), _merge_extras(None, parsed, sources))
                cache.put(key(_MANIFEST), {"resolution": plan.resolution, "builds": 0})
        except OSError as exc:
            reason += f"; cache not written: {exc}"
    # For a frontend whose source files Orion does not list, how many were parsed is not known.
    return out, stats("full", len(plan.hashes) if frontend in _EXTENSIONS else None, 0)


def _per_file(repo, frontend, cache, work, out, plan: FilePlan, key) -> None:
    sources = set(plan.hashes)
    entries = dict(plan.entries)
    extras = cache.get(key(_EXTRAS))
    if plan.to_parse:
        mirror = Path(work) / "mirror"
        try:
            for rel in plan.to_parse:
                (mirror / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(Path(repo) / rel, mirror / rel)
            parsed_path = str(Path(work) / "parsed.jsonl")
            _parse(str(mirror), frontend, parsed_path)
            parsed = split_by_file(parsed_path)
            os.unlink(parsed_path)
        finally:
            shutil.rmtree(mirror, ignore_errors=True)
        for rel in plan.to_parse:
            entries[rel] = parsed.get(rel) or _empty()
        extras = _merge_extras(extras, parsed, sources)
    extras = extras or _merge_extras(None, {}, sources)
    per_file = {rel: e for rel, e in entries.items() if e.get("file") is not None}
    per_file.update(extras["files"])
    per_file[STUBS] = {"file": None, "segments": extras["segments"], "stubs": [],
                       "callee_names": extras["callee_names"]}
    assemble(per_file, out)
    # Stored only once the assembled file exists, so a failed build leaves the cache as it was.
    for rel in plan.to_parse:
        cache.put(key(rel, plan.hashes[rel]), entries[rel])
    cache.put(key(_EXTRAS), extras)
    cache.put(key(_MANIFEST), {"resolution": plan.resolution, "builds": int((plan.manifest or {}).get("builds", 0)) + 1})
