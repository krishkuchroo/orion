"""Guard benchmark: is the `guarded` of each route right? (`python -m bench.guardbench.run`)

Parses each pack's cases once with Joern, builds the overlay plan in memory (no Neo4j, no model) and
compares its Route nodes with the hand-written `expected.json`. Exit code 0 always: this measures.
"""
from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path

from orion.graph import joern_adapter, overlay, profiles, stream_build

CASES = Path(__file__).resolve().parent / "cases"
PACKS = ("express", "flask", "django", "spring")
# Joern puts a chained or annotated registration on the first or last line of its statement.
_LINE_SLACK = 4


def expected(pack: str) -> list[dict]:
    return json.loads((CASES / pack / "expected.json").read_text())["registrations"]


def routes(pack: str) -> list[dict]:
    """The Route rows Orion makes for a pack's cases. Runs Joern; works on a copy of the cases."""
    with tempfile.TemporaryDirectory(prefix="orion_guardbench_") as tmp:
        repo = Path(tmp) / pack
        shutil.copytree(CASES / pack, repo, ignore=shutil.ignore_patterns("expected.json"))
        profile = profiles.select_profile(repo)
        cpg = joern_adapter.ensure_cpg(repo)
        work = Path(tmp) / "work"
        work.mkdir()
        try:
            envelope = stream_build.build_envelope(str(cpg), work, profile)
        finally:
            shutil.rmtree(cpg.parent, ignore_errors=True)
        plan = overlay.build_plan(joern_adapter.normalize(envelope, "guardbench"), envelope, profile, str(repo))
    return [props for label, props in plan.nodes if label == "Route"]


def compare(registrations: list[dict], found: list[dict]) -> dict[str, list[str]]:
    """Every registration under one verdict, and Orion's extra routes that make a claim. A registration's
    Route has its file and method, its path when Orion has one, and the nearest line."""
    out: dict[str, list[str]] = {"right": [], "wrong_true": [], "wrong_false": [], "unknown": [], "unlisted": []}
    left = list(found)
    for r in registrations:
        near = [f for f in left if f["file_path"] == r["file"] and f["http_method"] == r["http_method"]
                and f["route"] in (None, r["route"]) and abs(f["line"] - r["line"]) <= _LINE_SLACK]
        best = min(near, key=lambda f: abs(f["line"] - r["line"]), default=None)
        if best is not None:
            left.remove(best)
        got = "unknown" if best is None else best["guarded"]
        verdict = ("right" if got == r["expect"] else "unknown" if got == "unknown" else f"wrong_{got}")
        out[verdict].append(f"{r['file']}:{r['line']} {r['http_method'] or '-'} {r['route']!r}: expected "
                            f"{r['expect']}, got {got if best is not None else 'no route'} ({r['note']})")
    out["unlisted"] = [f"{f['file_path']}:{f['line']} {f['http_method'] or '-'} {f['route']!r}: {f['guarded']}"
                       for f in left if f["guarded"] != "unknown"]
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pack", choices=PACKS, action="append", help="only this pack (repeatable)")
    args = parser.parse_args()
    print(f"{'pack':<8} {'cases':>5} {'right':>5} {'wrong-true':>10} {'wrong-false':>11} "
          f"{'unknown-where-answered':>22} {'unlisted':>8}")
    details = []
    for pack in args.pack or PACKS:
        cases = expected(pack)
        got = compare(cases, routes(pack))
        print(f"{pack:<8} {len(cases):>5} {len(got['right']):>5} {len(got['wrong_true']):>10} "
              f"{len(got['wrong_false']):>11} {len(got['unknown']):>22} {len(got['unlisted']):>8}")
        details += [f"  {pack} {kind}: {line}" for kind in ("wrong_true", "wrong_false", "unlisted", "unknown")
                    for line in got[kind]]
    if details:
        print("\n" + "\n".join(details))


if __name__ == "__main__":
    main()
