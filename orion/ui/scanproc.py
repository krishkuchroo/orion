"""Scans as child processes.

The UI never runs scan logic: it starts `python -m orion.cli scan … --run-dir DIR` and reads what
that process writes (progress.jsonl, run.json, verdicts.json). Running the CLI as a child means Stop
is a real kill (Joern, the model and the claude subprocesses die with the process group) and all of
the scan's memory is returned to the machine when it exits.

One scan at a time: on a 16 GB machine Joern, a model and Neo4j do not fit twice.
"""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import signal
import subprocess
import sys
import threading
import time
from typing import AsyncIterator, Callable

from .runs import UI_RUNS, read_events

ENGINES = ("lm", "claude", "agent")     # agent: its model comes from ORION_LLM_*, so it gets no --model
KILL_AFTER_S = 5.0
POLL_S = 0.1
ERROR_TAIL_LINES = 40


class ScanBusy(RuntimeError):
    """A scan is already running."""


def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    os.replace(tmp, path)


def _tail(path: str, lines: int) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return "".join(f.readlines()[-lines:]).strip()
    except OSError:
        return ""


class ScanManager:
    def __init__(self, runs_root: str, models_dir: str, argv_prefix: list[str] | None = None, *,
                 on_start: Callable[[], None] | None = None, on_exit: Callable[[], None] | None = None,
                 cwd: str | None = None):
        self.runs_root = os.path.abspath(runs_root)
        self.models_dir = models_dir
        self.argv_prefix = list(argv_prefix) if argv_prefix else [sys.executable, "-m", "orion.cli"]
        self.on_start, self.on_exit = on_start, on_exit
        self.cwd = cwd
        self._lock = threading.Lock()
        self._active: dict | None = None      # {run_id, run_dir, proc, pid, stopping, repo, engine}
        self._dirs: dict[str, str] = {}       # run_id -> run_dir, for runs this manager started

    # -- start ------------------------------------------------------------------------------------
    def start(self, repo: str, engine: str, language: str | None) -> dict:
        if engine not in ENGINES:
            raise ValueError(f"unknown engine {engine!r} (expected one of {', '.join(ENGINES)})")
        with self._lock:
            if self._active is not None:
                raise ScanBusy(f"a scan is already running ({self._active['run_id']})")
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            base, n = ts, 1
            while os.path.exists(os.path.join(self.runs_root, UI_RUNS, ts)):
                n += 1
                ts = f"{base}-{n}"
            run_dir = os.path.join(self.runs_root, UI_RUNS, ts)
            os.makedirs(run_dir)
            run_id = f"ui-{ts}"

            # An argv list, never a shell string: the repo path is user input.
            argv = [*self.argv_prefix, "scan", repo, "--engine", engine, "--run-dir", run_dir, "--quiet"]
            if engine == "lm":
                argv += ["--model", os.path.join(self.models_dir, "orion-lm")]
            if language:
                argv += ["--language", language]

            # Recorded before the child exists, so the run can be opened at once. The CLI rewrites this
            # file with the scan_id as soon as it has computed it.
            _write_json(os.path.join(run_dir, "run.json"),
                        {"run_dir": run_dir, "scan_id": None, "repo": repo, "engine": engine, "language": language,
                         "status": "running", "finished": None,
                         "started": datetime.datetime.now(datetime.timezone.utc).isoformat()})

            if self.on_start is not None:
                self.on_start()               # e.g. unload the chat model before Joern starts
            log = open(os.path.join(run_dir, "scan.log"), "wb")
            try:
                proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                        start_new_session=True, cwd=self.cwd)
            finally:
                log.close()
            self._active = {"run_id": run_id, "run_dir": run_dir, "proc": proc, "pid": proc.pid,
                            "stopping": False, "repo": repo, "engine": engine,
                            "started": time.time()}
            self._dirs[run_id] = run_dir
            threading.Thread(target=self._watch, args=(self._active,), daemon=True).start()
            return {"run_id": run_id, "run_dir": run_dir}

    def _watch(self, rec: dict) -> None:
        code = rec["proc"].wait()
        path = os.path.join(rec["run_dir"], "run.json")
        info = _read_json(path)
        if rec["stopping"]:
            info.update(status="stopped", exit_code=code)
        elif code != 0:
            # The CLI records its own failure when it gets far enough; a child that died before that
            # (bad path, missing Joern, a crash) is recorded here, with what it printed.
            info.setdefault("repo", rec["repo"])
            info.setdefault("engine", rec["engine"])
            if info.get("status") != "failed" or not info.get("error"):
                info["error"] = _tail(os.path.join(rec["run_dir"], "scan.log"), ERROR_TAIL_LINES) or f"exit code {code}"
            info.update(status="failed", exit_code=code)
        elif info.get("status") in (None, "running"):
            info.update(status="complete", exit_code=0)
        if not info.get("finished"):
            # A stopped or crashed child never wrote its end time; this is when its process ended.
            info["finished"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            _write_json(path, info)
        except OSError:
            pass
        with self._lock:
            if self._active is rec:
                self._active = None
        if self.on_exit is not None:
            try:
                self.on_exit()
            except Exception:  # noqa: BLE001 -- a broken callback must not kill the watcher silently mid-state
                pass

    # -- stop -------------------------------------------------------------------------------------
    def stop(self, run_id: str) -> bool:
        with self._lock:
            rec = self._active
            if rec is None or rec["run_id"] != run_id:
                return False
            rec["stopping"] = True
        self._signal(rec, signal.SIGTERM)

        def _escalate():
            try:
                rec["proc"].wait(timeout=KILL_AFTER_S)
            except subprocess.TimeoutExpired:
                self._signal(rec, signal.SIGKILL)
        threading.Thread(target=_escalate, daemon=True).start()
        return True

    @staticmethod
    def _signal(rec: dict, sig) -> None:
        try:
            os.killpg(os.getpgid(rec["pid"]), sig)   # the whole group: joern / claude children too
        except (ProcessLookupError, PermissionError):
            pass

    def shutdown(self) -> None:
        """Server exit: do not leave a scan running headless."""
        with self._lock:
            rec = self._active
        if rec is not None:
            rec["stopping"] = True
            self._signal(rec, signal.SIGKILL)
            try:
                rec["proc"].wait(timeout=KILL_AFTER_S)
            except subprocess.TimeoutExpired:
                pass

    # -- state ------------------------------------------------------------------------------------
    def active(self) -> dict | None:
        with self._lock:
            rec = self._active
            if rec is None:
                return None
            return {"run_id": rec["run_id"], "run_dir": rec["run_dir"], "pid": rec["pid"],
                    "repo": rec["repo"], "engine": rec["engine"], "stopping": rec["stopping"]}

    def is_running(self, run_id: str) -> bool:
        with self._lock:
            return self._active is not None and self._active["run_id"] == run_id

    def run_dir(self, run_id: str) -> str | None:
        return self._dirs.get(run_id)

    def status(self, run_id: str) -> str | None:
        if self.is_running(run_id):
            return "running"
        d = self._dirs.get(run_id)
        return _read_json(os.path.join(d, "run.json")).get("status") if d else None

    async def follow(self, run_id: str, from_index: int = 0, run_dir: str | None = None) -> AsyncIterator[dict]:
        """New events of the run's log as they are written; ends once the run is no longer running
        and the log is drained. A half-written last line is simply picked up on the next poll."""
        d = run_dir or self._dirs.get(run_id)
        if d is None:
            return
        sent = from_index
        while True:
            running = self.is_running(run_id)       # sampled BEFORE the read: no event is lost at exit
            events, _ = read_events(d)
            for evt in events[sent:]:
                yield evt
            sent = max(sent, len(events))
            if not running:
                return
            await asyncio.sleep(POLL_S)
