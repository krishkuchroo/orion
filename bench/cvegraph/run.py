"""Graph check on real CVE fixes: does the graph hold a flow through the code the fix changed?

  ./.venv/bin/python -m bench.cvegraph.run --pairs PAIRS.json --splits SPLITS.json --ids-file IDS.txt --out OUT.jsonl

No model runs. For each pair (one CVE, one fix commit) it clones a bare mirror, builds the commit before the fix and
the fix commit into Neo4j, reads both graphs, writes one JSON line and deletes both scans. `--summary` prints the
tables for a results file without building anything.

It only takes pairs of the `dev` split unless `--split` says otherwise: fixing the graph on what this shows is tuning,
and the test set (`eval/dataset/manifest.json`) is run once, at the end.

What is measured, per pair and per flow layer (`CandidateFlow`, and `TaintFlow` when the scan has it):

  site_calls       calls the graph has on the lines the fix changed (vulnerable commit)
  flows            flows in the whole vulnerable scan (the noise an agent has to read through)
  through_fix      flows that pass through one of those calls
  on_fix_line      flows with a step on the fix, or whose value is on a changed line between two steps
                   (TaintFlow.path_lines; a CandidateFlow has none, so for it this equals through_fix)
  gone_on_patched  of those, the ones with no counterpart on the patched commit (same source and sink by file,
                   diff-mapped line and call name)
  best_rank        the best rank of a flow through the fix (0 is the top of the list)

Nothing here is a label: a flow through the fix is evidence that the graph can show the bug, not that it is the bug.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

LAYERS = {"candidate": "CandidateFlow", "taint": "TaintFlow"}
_ALL = 10_000_000


def _load_pairs(pairs_path: str, splits_path: str | None, split: str | None) -> dict[str, dict]:
    pairs = json.loads(Path(pairs_path).read_text())
    assignment = json.loads(Path(splits_path).read_text())["assignment"] if splits_path else {}
    return {p["id"]: p for p in pairs if split is None or assignment.get(p["id"]) == split}


def _root_strip(path: str | None, root: str) -> str | None:
    from train.fixmap import norm_path
    return norm_path(path, root)


def _flows(db, scan_id: str, label: str, root: str) -> list[dict]:
    """Flows of one layer as {uid, rank, path_uids, source: (file, line, name), sink: (file, line, name)}.
    A layer the scan does not have gives []."""
    out = db.run_cypher(scan_id, f"MATCH (f:`{label}` {{scan_id:$scan_id}}) RETURN properties(f) AS p", limit=_ALL)
    if "error" in out:
        raise RuntimeError(out["error"])
    calls = {r["uid"]: (_root_strip(r["f"], root), r["l"], r["name"]) for r in db.run_cypher(
        scan_id, "MATCH (c:CpgCall {scan_id:$scan_id}) RETURN c.uid AS uid, c.file_path AS f, c.line AS l, "
                 "c.name AS name", limit=_ALL)["rows"]}
    flows = []
    for row in out["rows"]:
        p = row["p"]
        path = p.get("path_uids")
        path = json.loads(path) if isinstance(path, str) else list(path or [])
        source = calls.get(p.get("source_uid"))
        if source is None and p.get("source_file") is not None:      # a TaintFlow that starts at a parameter
            source = (_root_strip(p["source_file"], root), p.get("source_line"), p.get("source_name"))
        lines = p.get("path_lines")
        lines = json.loads(lines) if isinstance(lines, str) else []
        # (file, line) of every line the value is on between two steps: the file is the step's own.
        between = {(calls[uid][0], line) for uid, on in zip(path, lines) if uid in calls for line in on}
        flows.append({"uid": p.get("uid"), "rank": p.get("rank"), "path_uids": path, "source": source,
                      "sink": calls.get(p.get("sink_uid")), "category": p.get("sink_category"), "between": between})
    return flows


def _layer(db, label: str, vuln: dict, patched: dict, hunks: list[dict], site_uids: set[str]) -> dict | None:
    from train import fixmap
    if label == "TaintFlow":        # a scan built before the taint layer, or without the streaming build
        has = db.run_cypher(vuln["scan_id"], "MATCH (r:Repo {scan_id:$scan_id}) RETURN r.taint_layer AS t", limit=5)
        if not any(row.get("t") for row in has.get("rows", [])):
            return None
    v = _flows(db, vuln["scan_id"], label, vuln["root"])
    p = _flows(db, patched["scan_id"], label, patched["root"])
    on_patched = {(f["source"], f["sink"]) for f in p if f["source"] and f["sink"]}
    def by_rank(flows):
        return sorted(flows, key=lambda f: (f["rank"] is None, f["rank"] or 0))

    def changed(file, line) -> bool:
        return any((h.get("old_file") or h.get("file")) == file
                   and h["old_start"] <= line <= max(h["old_end"], h["old_start"]) for h in hunks)

    def gone_of(flows) -> tuple[int, int]:
        gone = unresolved = 0
        for f in flows:
            if not (f["source"] and f["sink"]):
                unresolved += 1
                continue
            (sf, sl), (kf, kl) = (fixmap.map_line(hunks, f["source"][0], f["source"][1]),
                                  fixmap.map_line(hunks, f["sink"][0], f["sink"][1]))
            if not any(((sf, a, f["source"][2]), (kf, b, f["sink"][2])) in on_patched for a in sl for b in kl):
                gone += 1
        return gone, unresolved

    through = by_rank(f for f in v if site_uids.intersection(f["path_uids"]))
    # Wider: a step is on the fix, or the value is on a changed line between two steps (TaintFlow only: a
    # CandidateFlow has no such lines, so for it the two counts are equal).
    on_line = by_rank(f for f in v if site_uids.intersection(f["path_uids"])
                      or any(changed(file, line) for file, line in f["between"]))
    gone, unresolved = gone_of(through)
    return {"flows": len(v), "flows_patched": len(p), "through_fix": len(through), "gone_on_patched": gone,
            "unresolved": unresolved, "best_rank": through[0]["rank"] if through else None,
            "categories_through_fix": sorted({f["category"] for f in through if f["category"]}),
            "on_fix_line": len(on_line), "on_fix_line_gone": gone_of(on_line)[0],
            "on_fix_line_best_rank": on_line[0]["rank"] if on_line else None}


def _build(mirror: str, sha: str, heap_gb: int, tmp_root: str | None) -> dict:
    """Export `sha`, build it (the lm profile: the wide sink list), delete the tree. The scan is kept."""
    from eval import lmbuild, repo
    side = {"sha": sha, "scan_id": None, "root": None, "ok": False, "seconds": None, "error": None, "nodes": None}
    work = tempfile.mkdtemp(prefix="cvegraph-", dir=tmp_root)
    tree = os.path.join(work, "tree")
    t0 = time.monotonic()
    try:
        repo.export_tree(mirror, sha, tree)
        side["root"] = os.path.realpath(tree)
        side["scan_id"] = lmbuild.lm_build(tree, lambda ev: None, scratch_dir=os.path.join(work, "tmp"),
                                           heap_gb=heap_gb)
        side["ok"] = True
    except Exception as exc:  # noqa: BLE001 -- one commit that fails must not stop the batch
        side["error"] = f"{type(exc).__name__}: {exc}"[:2000]
    finally:
        side["seconds"] = round(time.monotonic() - t0, 1)
        shutil.rmtree(work, ignore_errors=True)
    return side


def measure_pair(pair: dict, *, mirror_root: str, heap_gb: int = 6, tmp_root: str | None = None,
                 keep_mirror: bool = False) -> dict:
    """One pair's record. Never raises; both scans are deleted before it returns."""
    from eval import infra, repo
    from orion.graphdb import GraphDB
    from train import fixmap

    rec = {"id": pair["id"], "repo": pair.get("repo_canonical") or pair.get("repo"), "language": pair.get("language"),
           "cwe": pair.get("cwe"), "result": "not_checked", "error": None, "n_hunks": None, "n_sites": None,
           "site_calls": None, "vulnerable": None, "patched": None, "layers": {}}
    url = pair.get("repo_url") or f"https://github.com/{rec['repo']}"
    mirror = os.path.join(mirror_root, rec["repo"].replace("/", "__") + ".git")
    db = None
    scans = []
    try:
        os.makedirs(mirror_root, exist_ok=True)
        repo.mirror(url, mirror)
        fix = pair.get("fix_sha_full") or pair["fix_sha"]
        vulnerable = pair.get("vuln_sha") or repo.vulnerable_commit(fix, mirror)
        hunks = fixmap.fix_hunks(mirror, vulnerable, fix)
        rec["n_hunks"] = len(hunks)
        for kind, sha in (("vulnerable", vulnerable), ("patched", fix)):
            rec[kind] = _build(mirror, sha, heap_gb, tmp_root)
            if rec[kind]["scan_id"]:
                scans.append(rec[kind]["scan_id"])
            if not rec[kind]["ok"]:
                # The machine failing (Neo4j down, Joern missing) is not the commit failing: it stays not_checked.
                machine = infra.is_infra_text(rec[kind]["error"] or "")
                rec.update(result="not_checked" if machine else "build_failed", error=f"{kind}: {rec[kind]['error']}")
                return rec
        db = GraphDB()
        for kind in ("vulnerable", "patched"):
            rec[kind]["nodes"] = db.node_count(rec[kind]["scan_id"])
        vidx = fixmap._ScanIndex(db, rec["vulnerable"]["scan_id"], rec["vulnerable"]["root"])
        sites = fixmap._fix_sites(vidx, hunks, "vulnerable", rec["vulnerable"]["root"], 3)
        site_uids = fixmap._site_uids(sites)
        rec.update(n_sites=len(sites), site_calls=len(site_uids))
        for name, label in LAYERS.items():
            rec["layers"][name] = _layer(db, label, rec["vulnerable"], rec["patched"], hunks, site_uids)
        rec["result"] = "measured"
    except Exception as exc:  # noqa: BLE001 -- recorded, never fatal
        rec["error"] = f"{type(exc).__name__}: {exc}"[:2000]
    finally:
        for scan_id in scans:
            try:
                (db or GraphDB()).clear_scan(scan_id)
            except Exception as exc:  # noqa: BLE001
                rec["error"] = (rec["error"] or "") + f" | scan {scan_id} not deleted: {exc}"
        if db is not None:
            db.close()
        if not keep_mirror:
            shutil.rmtree(mirror, ignore_errors=True)
    return rec


# ─────────────────────────────── the tables ───────────────────────────────
def _share(n: int, of: int) -> str:
    return f"{n}/{of}" + (f" ({100 * n / of:.0f}%)" if of else "")


def summarise(records: list[dict]) -> dict:
    """The metrics of a results file, as plain numbers. Shares are of the pairs that built."""
    built = [r for r in records if r["result"] == "measured"]
    out = {"pairs": len(records), "built": len(built),
           "build_failed": sum(r["result"] == "build_failed" for r in records),
           "not_checked": sum(r["result"] == "not_checked" for r in records),
           "fix_site_has_calls": sum((r["site_calls"] or 0) > 0 for r in built), "layers": {}}
    for name in LAYERS:
        rows = [r["layers"].get(name) for r in built]
        have = [x for x in rows if x]
        ranks = [x["best_rank"] for x in have if x["best_rank"] is not None]
        out["layers"][name] = {
            "scans_with_layer": len(have),
            "flow_through_fix": sum(x["through_fix"] > 0 for x in have),
            "flow_gone_on_patched": sum(x["gone_on_patched"] > 0 for x in have),
            "median_flows_per_scan": statistics.median(x["flows"] for x in have) if have else None,
            "median_best_rank": statistics.median(ranks) if ranks else None,
            "best_rank_in_top_10": sum(r < 10 for r in ranks),
            # A record written before these two fields existed counts as its strict numbers.
            "value_on_fix_line": sum(x.get("on_fix_line", x["through_fix"]) > 0 for x in have),
            "value_on_fix_line_gone": sum(x.get("on_fix_line_gone", x["gone_on_patched"]) > 0 for x in have),
        }
    return out


def report(records: list[dict]) -> str:
    s = summarise(records)
    lines = [f"pairs {s['pairs']}: built {s['built']}, build failed {s['build_failed']}, not checked {s['not_checked']}",
             f"fix site has calls in the graph: {_share(s['fix_site_has_calls'], s['built'])}", ""]
    lines.append(f"{'layer':<10} {'flow through fix':>18} {'gone on patched':>17} {'flows/scan':>11} {'best rank':>10} "
                 f"{'top 10':>7} {'on a fix line':>15} {'gone':>13}")
    for name, m in s["layers"].items():
        if not m["scans_with_layer"]:
            lines.append(f"{name:<10} {'no scan has this layer':>18}")
            continue
        lines.append(f"{name:<10} {_share(m['flow_through_fix'], s['built']):>18} "
                     f"{_share(m['flow_gone_on_patched'], s['built']):>17} {m['median_flows_per_scan']:>11} "
                     f"{str(m['median_best_rank']):>10} {m['best_rank_in_top_10']:>7} "
                     f"{_share(m['value_on_fix_line'], s['built']):>15} "
                     f"{_share(m['value_on_fix_line_gone'], s['built']):>13}")
    lines += ["", f"{'pair':<22} {'lang':<5} {'result':<13} {'site calls':>10}  " + "  ".join(
        f"{n}: through/gone/all (on line)" for n in LAYERS)]
    for r in records:
        cells = []
        for name in LAYERS:
            x = (r.get("layers") or {}).get(name)
            wide = f" ({x['on_fix_line']})" if x and "on_fix_line" in x else ""
            cells.append(f"{x['through_fix']}/{x['gone_on_patched']}/{x['flows']}{wide}" if x else "-")
        lines.append(f"{r['id'][:22]:<22} {str(r['language']):<5} {r['result']:<13} {str(r['site_calls']):>10}  "
                     + "  ".join(f"{c:>26}" for c in cells))
    return "\n".join(lines)


def _read(path: str) -> list[dict]:
    if not Path(path).exists():
        return []
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="results, one JSON line per pair (appended; pairs in it are skipped)")
    ap.add_argument("--summary", action="store_true", help="print the tables for --out and build nothing")
    ap.add_argument("--pairs", help="pairs.json (train/data/pairs.json of a checkout that has it)")
    ap.add_argument("--splits", help="splits.json next to it")
    ap.add_argument("--split", default="dev", help="only pairs of this split (default dev); 'any' for all")
    ap.add_argument("--ids-file", help="one pair id per line")
    ap.add_argument("--mirror-root", default=os.path.join(tempfile.gettempdir(), "cvegraph-mirrors"))
    ap.add_argument("--keep-mirrors", action="store_true", help="keep the bare clones for another run")
    ap.add_argument("--heap-gb", type=int, default=6, help="Joern's heap")
    args = ap.parse_args(argv)
    if args.summary:
        print(report(_read(args.out)))
        return 0
    if not (args.pairs and args.ids_file):
        ap.error("--pairs and --ids-file are needed to build")
    pairs = _load_pairs(args.pairs, args.splits, None if args.split == "any" else args.split)
    ids = [line.strip() for line in Path(args.ids_file).read_text().splitlines() if line.strip()]
    unknown = [i for i in ids if i not in pairs]
    if unknown:
        print(f"not in the {args.split} split of {args.pairs}: {', '.join(unknown)}", file=sys.stderr)
        return 2
    # A pair that was not checked (the machine failed) is tried again; its old line is dropped.
    kept = [r for r in _read(args.out) if r["result"] != "not_checked"]
    done = {r["id"] for r in kept}
    Path(args.out).write_text("".join(json.dumps(r) + "\n" for r in kept))
    for n, pair_id in enumerate(ids, 1):
        if pair_id in done:
            continue
        rec = measure_pair(pairs[pair_id], mirror_root=args.mirror_root, heap_gb=args.heap_gb,
                           keep_mirror=args.keep_mirrors)
        with open(args.out, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        print(f"[{n}/{len(ids)}] {pair_id} {rec['result']} {rec['error'] or ''}", flush=True)
    print("\n" + report(_read(args.out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
