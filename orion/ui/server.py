"""`orion ui`: the local web app's HTTP server.

One process: reads run directories (RunStore) and the graph (read-only GraphDB), starts scans as child
processes (ScanManager), holds one chat model (ModelSlot), and serves the built frontend from
`orion/ui/static`. Binds to localhost by default; there is no auth because there is no remote use.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import threading
import time

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from orion import config
from orion.agent import tools as agent_tools
from orion.lm.slice import _lit

from . import chat as chat_mod
from . import code as code_mod
from . import findings as findings_mod
from . import graphview
from . import repo as repo_mod
from . import runs as runs_mod
from .scanproc import ENGINES, ScanBusy

SPEEDS = {"1": 1.0, "4": 4.0, "16": 16.0, "max": None}
REVIEW_ID = re.compile(r"^(?!\.+$)[A-Za-z0-9T._-]{1,64}$")
_DB_FAILURE = re.compile(r" failed: (ServiceUnavailable|SessionExpired|ConnectionError|OSError|DriverError)\b")
_END = object()


class InspectBody(BaseModel):
    input: str


class ScanBody(BaseModel):
    repo: str | None = None
    git_url: str | None = None
    engine: str
    language: str | None = None


class ChatBody(BaseModel):
    session: str
    message: str
    finding: int | None = None


def _sse(event: str, data) -> dict:
    return {"event": event, "data": json.dumps(data, default=str)}


async def chat_stream(slot, turn):
    """Run `turn(model, emit, should_stop)` on a worker thread and yield its events as SSE messages.

    The first message says whether the model has to be loaded first. Closing this generator (what a
    client disconnect does) raises the stop flag: the generation ends at the next token and the model
    lock is released for the next question."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()
    stop = threading.Event()

    def put(item) -> None:
        try:
            loop.call_soon_threadsafe(queue.put_nowait, item)
        except RuntimeError:
            pass        # the client is gone and its event loop with it; nothing is listening

    def emit(kind: str, payload) -> None:
        put((kind, payload))

    def should_stop() -> bool:
        return stop.is_set() or slot.cancelled()

    def work() -> None:
        done = False
        try:
            with slot.acquire() as model:
                emit("model", {"state": "ready", **slot.state()})

                def tracked(kind, payload):
                    nonlocal done
                    done = done or kind == "done"
                    emit(kind, payload)
                turn(model, tracked, should_stop)
        except BaseException as exc:  # noqa: BLE001 -- a load failure reaches the user as an event
            emit("error", {"text": f"{exc.__class__.__name__}: {exc}"})
        finally:
            if not done:
                emit("done", {"stopped": stop.is_set()})
            put(_END)

    state = slot.state()
    yield _sse("model", {"state": "ready" if state["loaded"] else "loading", **state})
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    try:
        first_ready = True
        while True:
            item = await queue.get()
            if item is _END:
                return
            kind, payload = item
            if kind == "model" and first_ready and state["loaded"]:
                first_ready = False
                continue                     # already announced as ready
            yield _sse(kind, payload)
    finally:
        stop.set()


def create_app(*, store, scans, db_factory, slot, static_dir: str, models_dir: str, repos_dir: str,
               reviews_dir: str = os.path.join(".orion", "reviews")) -> FastAPI:
    app = FastAPI(title="Orion", docs_url=None, redoc_url=None, openapi_url=None)
    state = {"db": None, "files": {}, "summary": {}}
    lock = threading.Lock()

    # ---- helpers --------------------------------------------------------------------------------
    def db():
        with lock:
            if state["db"] is None:
                state["db"] = db_factory()
            return state["db"]

    def neo4j_status() -> dict:
        try:
            db().ping()
            return {"ok": True, "detail": config.NEO4J_URI}
        except Exception as exc:  # noqa: BLE001
            with lock:
                state["db"] = None     # a dead driver is rebuilt on the next request
            return {"ok": False, "detail": f"{config.NEO4J_URI}: {exc}"}

    def meta_of(run_id: str) -> dict:
        meta = store.get(run_id)
        if meta is None:
            raise HTTPException(404, "run not found")
        if scans.is_running(run_id):
            meta["status"] = "running"
        elif meta["status"] == "running":
            meta["status"] = "incomplete"   # its process is gone and never recorded an end
        return meta

    def repo_of(meta: dict) -> str | None:
        repo = meta.get("repo")
        if not repo:
            return None
        return os.path.abspath(repo) if os.path.isdir(repo) else None

    def summary_of(meta: dict) -> dict | None:
        sid = meta.get("scan_id")
        if not sid:
            return None
        cached = state["summary"].get(sid)
        if cached is not None and meta["status"] != "running":
            return cached
        try:
            summary = graphview.scan_summary(db(), sid)
        except Exception:  # noqa: BLE001
            return None
        if any(v is not None for v in summary.values()) and meta["status"] != "running":
            state["summary"][sid] = summary
        return summary

    def known_files(meta: dict) -> set[str]:
        key = (meta.get("scan_id"), repo_of(meta))
        if key in state["files"]:
            return state["files"][key]
        files: set[str] = set()
        repo = repo_of(meta)
        if repo:
            files |= set(repo_mod.source_files(repo))
        elif meta.get("scan_id"):
            try:
                files |= graphview.known_files(db(), meta["scan_id"])
            except Exception:  # noqa: BLE001 -- no graph, no checkout: nothing resolves, nothing is linked
                pass
        if files:
            state["files"][key] = files
        return files

    def capabilities(meta: dict, summary: dict | None) -> dict:
        repo = repo_of(meta)
        source = ({"ok": True, "detail": repo} if repo else
                  {"ok": False, "detail": "The scanned source is not available on this machine."})
        if not meta.get("scan_id"):
            graph = {"ok": False, "detail": "This run recorded no scan id."}
        elif summary is None or all(v is None for v in summary.values()):
            graph = {"ok": False, "detail": "Neo4j is not reachable, so the graph cannot be read."}
        elif not summary.get("calls"):
            graph = {"ok": False, "detail": "This scan's graph is not in Neo4j on this machine."}
        else:
            graph = {"ok": True, "detail": None}
        model_ok, model_detail = slot.available()
        if scans.active() is not None:
            chat = {"ok": False, "detail": "A scan is running. The chat model is unloaded until it finishes."}
        elif not graph["ok"]:
            chat = {"ok": False, "detail": graph["detail"]}
        elif not source["ok"]:
            chat = {"ok": False, "detail": source["detail"]}
        elif not model_ok:
            chat = {"ok": False, "detail": model_detail}
        else:
            chat = {"ok": True, "detail": None}
        return {"source": source, "graph": graph, "chat": chat}

    def views_of(run_id: str, meta: dict) -> list[dict] | None:
        verdicts = store.verdicts(run_id)
        if verdicts is None:
            return None
        return findings_mod.views(verdicts, known_files(meta), repo_of(meta))

    def finding_of(run_id: str, meta: dict, n: int) -> dict:
        for view in views_of(run_id, meta) or []:
            if view["n"] == n:
                return view
        raise HTTPException(404, "finding not found")

    def graph_call(fn, *args):
        try:
            return fn(db(), *args)
        except graphview.GraphError as exc:
            msg = str(exc)
            raise HTTPException(400 if msg == "invalid node id" else 503, msg) from exc
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 -- driver errors (Neo4j down) are a 503 with the reason
            raise HTTPException(503, f"graph unavailable: {exc}") from exc

    # ---- system ---------------------------------------------------------------------------------
    @app.get("/api/health")
    def health():
        joern = os.path.join(config.JOERN_HOME, "joern-parse")
        scan_dir = os.path.join(models_dir, "orion-lm")
        # ---- chat: any configured model ----
        chat_state = slot.state()
        chat_detail = chat_state["path"] or f"{chat_state['name']} at {chat_state['host']}"
        # ---- end chat ----
        claude = shutil.which("claude")
        return {
            "neo4j": neo4j_status(),
            "joern": {"ok": os.path.exists(joern), "detail": joern},
            "models": {"chat": {"ok": slot.available()[0], "detail": chat_detail},
                       "scan": {"ok": os.path.isdir(scan_dir), "detail": scan_dir}},
            "claude_cli": {"ok": claude is not None, "detail": claude or "not on PATH"},
        }

    @app.get("/api/model")
    def model_state():
        return slot.state()

    # ---- connect + scan -------------------------------------------------------------------------
    @app.post("/api/repo/inspect")
    def inspect(body: InspectBody):
        text = body.input.strip()
        if repo_mod.is_git_url(text):
            return {"kind": "git", "url": text, "exists": None}
        return {"kind": "path", **repo_mod.inspect(text, models_dir)}

    @app.post("/api/scans")
    def start_scan(body: ScanBody):
        if body.engine not in ENGINES:
            raise HTTPException(400, f"unknown engine {body.engine!r}")
        if scans.active() is not None:
            raise HTTPException(409, "a scan is already running")
        repo = (body.repo or "").strip()
        if body.git_url:
            try:
                repo = repo_mod.clone(body.git_url, repos_dir)
            except repo_mod.RepoError as exc:
                raise HTTPException(400, str(exc)) from exc
        info = repo_mod.inspect(repo, models_dir)
        if not info["exists"]:
            raise HTTPException(400, f"repo path not found or not a directory: {repo}")
        engine = info["engines"][body.engine]
        frontend = body.language or info["frontend"]
        if body.engine == "lm" and body.language and frontend in repo_mod.LM_FRONTENDS \
                and os.path.isdir(os.path.join(models_dir, "orion-lm")):
            engine = {"available": True, "reason": None}   # an explicit, supported language override
        if not engine["available"]:
            raise HTTPException(400, engine["reason"])
        try:
            started = scans.start(info["path"], body.engine, body.language)
        except ScanBusy as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"run_id": started["run_id"], "repo": info["path"]}

    @app.post("/api/scans/{run_id}/stop")
    def stop_scan(run_id: str):
        return {"stopped": bool(scans.stop(run_id))}

    # ---- runs -----------------------------------------------------------------------------------
    @app.get("/api/runs")
    def list_runs():
        rows = store.list()
        for r in rows:
            if scans.is_running(r["id"]):
                r["status"] = "running"
            elif r["status"] == "running":
                r["status"] = "incomplete"
        return {"runs": rows, "active": scans.active()}

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str):
        meta = meta_of(run_id)
        events, skipped = store.events(run_id)
        summary = summary_of(meta)
        return {**meta, "phases": runs_mod.phase_timings(events), "build": runs_mod.build_stats(events),
                "summary": summary, "capabilities": capabilities(meta, summary)}

    @app.get("/api/runs/{run_id}/summary")
    def get_summary(run_id: str):
        return summary_of(meta_of(run_id)) or {}

    @app.get("/api/runs/{run_id}/events")
    async def run_events(run_id: str, request: Request, replay: int = 0, speed: str = "1"):
        meta = meta_of(run_id)
        if replay and speed not in SPEEDS:
            raise HTTPException(400, f"speed must be one of {', '.join(SPEEDS)}")

        async def stream():
            count = 0
            if scans.is_running(run_id):
                async for evt in scans.follow(run_id, run_dir=store.run_dir(run_id)):
                    yield _sse("progress", {"i": count, "event": evt})
                    count += 1
                status = (store.get(run_id) or meta)["status"]
                yield _sse("end", {"status": status, "count": count, "replay": False})
                return
            events, _ = store.events(run_id)
            if replay:
                for delay, evt in runs_mod.replay(events, SPEEDS[speed]):
                    if delay:
                        await asyncio.sleep(delay)
                    yield _sse("progress", {"i": count, "event": evt})
                    count += 1
            else:
                for evt in events:
                    yield _sse("progress", {"i": count, "event": evt})
                    count += 1
            yield _sse("end", {"status": meta["status"], "count": count, "replay": bool(replay)})

        return EventSourceResponse(stream())

    # ---- findings -------------------------------------------------------------------------------
    @app.get("/api/runs/{run_id}/findings")
    def get_findings(run_id: str):
        meta = meta_of(run_id)
        views = views_of(run_id, meta)
        counts: dict[str, int] = {}
        for v in views or []:
            counts[v["decision"]] = counts.get(v["decision"], 0) + 1
        return {"findings": views or [], "counts": counts, "has_verdicts": views is not None}

    @app.get("/api/runs/{run_id}/findings/{n}")
    def get_finding(run_id: str, n: int):
        return finding_of(run_id, meta_of(run_id), n)

    # ---- graph ----------------------------------------------------------------------------------
    @app.get("/api/runs/{run_id}/graph")
    def get_graph(run_id: str, finding: int | None = None, source: str | None = None, sink: str | None = None):
        meta = meta_of(run_id)
        sid = meta.get("scan_id")
        if not sid:
            raise HTTPException(503, "This run recorded no scan id.")
        if source is not None or sink is not None:
            return graph_call(graphview.attack_path, sid, source, sink)
        if finding is None:
            raise HTTPException(400, "pass finding=<n> or source=<uid>&sink=<uid>")
        view = finding_of(run_id, meta, finding)
        if view["anchored"]:
            return graph_call(graphview.attack_path, sid, view["source_uid"], view["sink_uid"])
        return graph_call(graphview.context, sid, view["locations"])

    @app.get("/api/runs/{run_id}/graph/node/{uid}")
    def get_node(run_id: str, uid: str):
        meta = meta_of(run_id)
        node = graph_call(graphview.node_detail, meta.get("scan_id") or "", uid)
        if node is None:
            raise HTTPException(404, "node not found")
        return node

    @app.get("/api/runs/{run_id}/flows")
    def get_flows(run_id: str, limit: int = Query(100, ge=1, le=300), offset: int = Query(0, ge=0)):
        meta = meta_of(run_id)
        if not meta.get("scan_id"):
            raise HTTPException(503, "This run recorded no scan id.")
        return graph_call(graphview.flows, meta["scan_id"], limit, offset)

    # ---- code -----------------------------------------------------------------------------------
    @app.get("/api/runs/{run_id}/code")
    def get_code(run_id: str, file: str, line: int | None = None, context: int = 40, uid: str | None = None):
        meta = meta_of(run_id)
        repo = repo_of(meta)
        try:
            win = code_mod.window(repo or "", file, line, context)
        except code_mod.CodeError as exc:
            raise HTTPException(exc.status, str(exc)) from exc
        win["drift"] = None
        if uid and line is not None and meta.get("scan_id"):
            try:
                node = graphview.node_detail(db(), meta["scan_id"], uid)
                if node:
                    win["drift"] = code_mod.drift(win["lines"], win["start"], line, node.get("code"))
            except Exception:  # noqa: BLE001 -- the drift check is a courtesy; the code still shows
                pass
        return win

    @app.get("/api/runs/{run_id}/files")
    def get_files(run_id: str, q: str = "", limit: int = Query(50, ge=1, le=200)):
        files = sorted(known_files(meta_of(run_id)))
        needle = q.strip().lower()
        if needle:
            files = [f for f in files if needle in f.lower()]
        return {"files": files[:limit], "total": len(files)}

    # ---- chat -----------------------------------------------------------------------------------
    @app.get("/api/runs/{run_id}/chat/suggestions")
    def chat_suggestions(run_id: str, finding: int | None = None):
        meta = meta_of(run_id)
        views = views_of(run_id, meta) or []
        pinned = next((v for v in views if v["n"] == finding), None) if finding is not None else None
        caps = capabilities(meta, summary_of(meta))
        # ---- chat: suggestions from the overlay ----
        overview = None
        if caps["graph"]["ok"]:
            from orion.agent import tools as agent_tools
            found = agent_tools.call(agent_tools.ToolContext(db=db(), scan_id=meta["scan_id"],
                                                             repo_path=repo_of(meta) or ""), "overview", {})
            overview = None if "error" in found else found      # no overlay: the questions are as before
        # ---- end chat ----
        return {"suggestions": chat_mod.suggestions(views, pinned, caps["graph"]["ok"], overview)}

    @app.get("/api/runs/{run_id}/chat")
    def chat_sessions(run_id: str):
        meta_of(run_id)
        return {"sessions": chat_mod.list_sessions(store.run_dir(run_id))}

    @app.get("/api/runs/{run_id}/chat/{session}")
    def chat_history(run_id: str, session: str):
        meta_of(run_id)
        try:
            s = chat_mod.ChatSession(store.run_dir(run_id), session)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"session": session, "meta": s.meta(), "turns": s.turns()}

    @app.post("/api/runs/{run_id}/chat")
    async def chat(run_id: str, body: ChatBody):
        def prepare():
            meta = meta_of(run_id)
            caps = capabilities(meta, summary_of(meta))
            if not caps["chat"]["ok"]:
                raise HTTPException(409, caps["chat"]["detail"])
            if not body.message.strip():
                raise HTTPException(400, "empty message")
            try:
                session = chat_mod.ChatSession(store.run_dir(run_id), body.session)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            pinned = finding_of(run_id, meta, body.finding) if body.finding is not None else None
            return meta, session, pinned, known_files(meta)

        meta, session, pinned, files = await asyncio.to_thread(prepare)
        graph, repo = db(), repo_of(meta)

        def turn(model, emit, should_stop):
            chat_mod.run_turn(model, graph, meta["scan_id"], repo, session, body.message.strip(), pinned,
                              emit, should_stop, known_files=files)

        return EventSourceResponse(chat_stream(slot, turn))

    # ---- new day: zoom levels, one flow, PR reviews (read-only) ----------------------------------
    def tool(run_id: str, name: str, args: dict) -> tuple[dict, object, str]:
        """One agent tool against this run's scan: (its result, the graph, the scan id). Neo4j down is a 503
        with the reason; a refused argument is a 400; any other {"error"} (no overlay, no such path or flow)
        is a 409 carrying the tool's own text."""
        meta = meta_of(run_id)
        if not meta.get("scan_id"):
            raise HTTPException(409, "This run recorded no scan id, so it has no graph to read.")

        def down(reason: str):
            with lock:
                state["db"] = None     # rebuilt on the next request
            return HTTPException(503, f"graph unavailable: {reason}")
        try:
            graph = db()
            graph.ping()
        except Exception as exc:  # noqa: BLE001
            raise down(str(exc)) from exc
        out = agent_tools.call(agent_tools.ToolContext(graph, meta["scan_id"], repo_of(meta) or ""), name, args)
        if "error" in out:
            text = str(out["error"])
            if "arguments" in out:
                raise HTTPException(400, text)
            if _DB_FAILURE.search(text):
                raise down(text)
            raise HTTPException(409, text)
        return out, graph, meta["scan_id"]

    def child_counts(graph, scan_id: str, children: list[dict]) -> None:
        """Give each child of an overview its own rolled-up counts, read in one query per kind. A child the
        graph reports nothing for gets `counts: None`, so the screen can say "not recorded"."""
        found: dict[tuple[str, str], dict] = {}
        for kind, label, prop in (("folder", "Folder", "path"), ("file", "CpgFile", "file_path")):
            paths = [c["path"] for c in children if c.get("kind") == kind and isinstance(c.get("path"), str)]
            if not paths:
                continue
            out = graph.run_cypher(
                scan_id, f"MATCH (c:{label} {{scan_id:$scan_id}}) WHERE c.{prop} IN [{', '.join(map(_lit, paths))}] "
                         f"RETURN c.{prop} AS path, [k IN keys(c) WHERE k STARTS WITH 'n_' | [k, c[k]]] AS counts",
                limit=len(paths))
            if "error" in out:
                raise RuntimeError(out["error"])
            for row in out.get("rows") or []:
                if row.get("counts"):
                    found[(kind, row["path"])] = {k: v for k, v in row["counts"]}
        for c in children:
            c["counts"] = found.get((c.get("kind"), c.get("path")))

    @app.get("/api/runs/{run_id}/overview")
    def get_overview(run_id: str, path: str = ""):
        out, graph, scan_id = tool(run_id, "overview", {"path": path})
        if isinstance(out.get("children"), list):
            try:
                child_counts(graph, scan_id, out["children"])
            except Exception:  # noqa: BLE001 -- the counts on the cards are extra; the overview still shows
                for c in out["children"]:
                    c["counts"] = None
        return out

    @app.get("/api/runs/{run_id}/flows/{flow_id}")
    def get_flow(run_id: str, flow_id: str):
        return tool(run_id, "flow", {"flow_id": flow_id})[0]

    def review_roots() -> list[str]:
        """Where reviews are looked for: the server's own folder, then `.orion/reviews` inside every repo a run
        was made on (`orion review` writes there by default)."""
        roots = [os.path.realpath(reviews_dir)]
        try:
            repos = [r.get("repo") for r in store.list()]
        except Exception:  # noqa: BLE001 - a broken run store must not hide the reviews that can be read
            repos = []
        for repo in repos:
            root = os.path.realpath(os.path.join(repo, ".orion", "reviews")) if repo else None
            if root and root not in roots:
                roots.append(root)
        return roots

    def read_review(review_id: str) -> dict | None:
        """The stored review, or None when it is missing, unreadable, or not really inside a reviews folder."""
        for root in review_roots():
            path = os.path.realpath(os.path.join(root, review_id, "review.json"))
            if not path.startswith(root + os.sep) or not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError, RecursionError):
                continue
            if isinstance(data, dict):
                return data
        return None

    @app.get("/api/reviews")
    def list_reviews():
        names: list[str] = []
        for root in review_roots():
            try:
                names += [n for n in os.listdir(root) if n not in names]
            except OSError:
                pass
        rows = []
        for name in names:
            data = read_review(name) if REVIEW_ID.match(name) else None
            if data is not None:
                rows.append({"id": name, **{k: data.get(k) for k in ("repo", "base", "head", "created", "counts")}})
        rows.sort(key=lambda r: (str(r["created"] or ""), r["id"]), reverse=True)
        return {"reviews": rows}

    @app.get("/api/reviews/{review_id}")
    def get_review(review_id: str):
        if not REVIEW_ID.match(review_id):
            raise HTTPException(400, "invalid review id")
        data = read_review(review_id)
        if data is None:
            raise HTTPException(404, "review not found")
        return data

    # ---- frontend -------------------------------------------------------------------------------
    @app.get("/api/{rest:path}")
    def api_not_found(rest: str):
        raise HTTPException(404, "not found")

    @app.get("/{path:path}")
    def spa(path: str):
        root = os.path.realpath(static_dir)
        target = os.path.realpath(os.path.join(root, path))
        if path and target.startswith(root + os.sep) and os.path.isfile(target):
            return FileResponse(target)
        index = os.path.join(root, "index.html")
        if not os.path.isfile(index):
            return JSONResponse({"detail": "The UI bundle is missing. Build it with `npm run build` in ui/."}, 503)
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


# ---- chat: any configured model ------------------------------------------------------------------
def _chat_config(models_dir: str, env=os.environ):
    """The chat model: what `orion.agent.config` says (ORION_LLM_* and the user's orion.toml). When nothing chose a
    local folder and the default one is not there, `<models_dir>/orion-lm-base` is used if it exists, as before."""
    import dataclasses

    from orion.agent import config as agent_config

    cfg = agent_config.load_config(env)
    legacy = os.path.join(models_dir, "orion-lm-base")
    if (cfg.provider == "local" and cfg.path == agent_config.default_path(env) and not os.path.isdir(cfg.path)
            and os.path.isdir(legacy)):
        cfg = dataclasses.replace(cfg, path=legacy)
    return cfg
# ---- end chat ------------------------------------------------------------------------------------


def main(args) -> int:
    import uvicorn

    from orion.graphdb import GraphDB

    from .scanproc import ScanManager

    here = os.path.dirname(os.path.abspath(__file__))
    project = os.path.dirname(os.path.dirname(here))
    examples = os.path.join(project, "examples") if os.path.isdir(os.path.join(project, "examples")) else "examples"
    models = os.path.abspath(args.models)
    runs_root = os.path.abspath(os.path.join(".orion", "runs"))

    # ---- chat: any configured model ----
    try:
        slot = chat_mod.ModelSlot(_chat_config(models))
    except ValueError as exc:
        print(f"orion ui: {exc}")
        return 2
    if slot.state()["remote"]:
        print(chat_mod.REMOTE_NOTICE.format(name=slot.state()["name"], host=slot.state()["host"]))
    # ---- end chat ----
    # The chat model leaves memory before Joern and the scan model arrive (16 GB machine).
    scans = ScanManager(runs_root, models, on_start=slot.unload)
    store = runs_mod.RunStore([runs_root], examples)
    app = create_app(store=store, scans=scans, db_factory=GraphDB, slot=slot,
                     static_dir=os.path.join(here, "static"), models_dir=models,
                     repos_dir=os.path.abspath(os.path.join(".orion", "repos")),
                     reviews_dir=os.path.abspath(os.path.join(".orion", "reviews")))

    url = f"http://{args.host}:{args.port}"
    print(f"Orion UI: {url}")
    if not args.no_open:
        import webbrowser
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    finally:
        scans.shutdown()
        slot.unload()
    return 0
