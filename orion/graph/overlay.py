"""The security overlay plan: facts laid over the canonical graph, as plain data.

`build_plan` reads a normalized `schema.Batch` and the Joern envelope it came from, and returns an
`OverlayPlan`: extra properties for existing nodes and edges, plus a few new nodes and edges. It is a
separate, add-only stage: it never changes the batch, and it never talks to a database.

  level 0  parameters, method end lines, the provenance of each FLOWS_TO edge
  level 1  call roles (source / sink / sanitizer), entry-point routes, and guards
  flows    what each CandidateFlow starts at, ends at and passes through
  zoom     Repo and Folder nodes, and counts that roll up from functions to the repo

Guards are evidence, not a verdict. `EntryPoint.guarded` is "true" when a route registration that
names the handler also names a guard, "false" when it names none, and "unknown" when no registration could
be tied to the entry point or something on it may be a guard we do not know. With several registrations,
one open way in makes it "false". What is missing is never reported as "false".
"""
from __future__ import annotations

import json
import os
import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field
from types import SimpleNamespace

from . import pathfind
from .joern_adapter import call_uid, param_uid
from .profiles import GuardPack, Profile, RoleVocab, role_vocab
from .schema import Batch, synthesize_uid


@dataclass
class OverlayPlan:
    scan_id: str
    method_props: list[dict] = field(default_factory=list)
    call_props: list[dict] = field(default_factory=list)
    file_props: list[dict] = field(default_factory=list)
    entry_props: list[dict] = field(default_factory=list)
    flow_props: list[dict] = field(default_factory=list)
    flows_to_props: list[dict] = field(default_factory=list)
    nodes: list[tuple[str, dict]] = field(default_factory=list)
    edges: list[tuple[str, str, dict, str, dict, dict]] = field(default_factory=list)


# ─────────────────────────────── call roles ───────────────────────────────
def _names_call(hint: str, name: str, code: str) -> bool:
    """True when `hint` names this call itself (any case): its last dotted segment, minus a trailing
    "(", is the call's name. A dotted hint also needs its qualifier in the code, so `needle.get(url)` is
    not `requests.get`. A hint ending in "." covers every function under it: `validator.isEmail(x)`."""
    hint, name, code = hint.lower(), name.lower(), code.lower()
    if not name:
        return False
    if hint.endswith("."):
        return hint + name in code
    return hint.rstrip("(").rsplit(".", 1)[-1] == name and ("." not in hint or hint in code)


def classify_sink(name: str, code: str, hints: dict[str, tuple[str, ...]]) -> tuple[str, str] | None:
    """(category, "name" | "text") for a call that looks like a sink, else None. "name" means the call
    itself is named by a hint; "text" is pathfind's generous substring match. The most severe category
    wins, and "name" wins a tie."""
    text = pathfind._classify_sink({"name": name, "code": code}, SimpleNamespace(sink_hints=hints))
    named = max((c for c, hs in hints.items() if any(_names_call(h, name, code) for h in hs)),
                key=pathfind._severity, default=None)
    if named is not None and (text is None or pathfind._severity(named) >= pathfind._severity(text)):
        return named, "name"
    return None if text is None else (text, "text")


def _call_props(calls: dict[str, dict], batch: Batch, vocab: RoleVocab) -> list[dict]:
    sources = {fk["uid"] for rtype, _, fk, _, tk, _ in batch.edges
               if rtype == "FLOWS_TO" and fk["uid"] == tk["uid"]}
    rows = []
    for uid in sorted(calls):
        name, code = calls[uid].get("name") or "", calls[uid].get("code") or ""
        category, match = classify_sink(name, code, vocab.sink_hints) or (None, None)
        rows.append({"uid": uid, "is_source": uid in sources, "sink_category": category,
                     "sink_match": match,
                     "is_sanitizer": any(_names_call(h, name, code) for h in vocab.sanitizer_hints)})
    return rows


# ─────────────────────────────── level 0 ───────────────────────────────
def _emit_params(out: Batch, methods: dict[str, dict], envelope: dict) -> None:
    pairs = {(n["props"].get("method_full_name"), param_uid(out.scan_id, n["props"]))
             for n in envelope["nodes"]
             if n["label"] == "METHOD_PARAMETER_IN" and n["props"].get("NAME") is not None
             and n["props"].get("method_full_name") in methods}
    for full, uid in sorted(pairs):
        out.emit_edge("HAS_PARAM", "CpgMethod", {"full_name": full}, "CpgParameter", {"uid": uid})


def _flows_to_props(uid_of: dict, envelope: dict) -> list[dict]:
    best: dict[tuple, str] = {}
    for e in envelope["edges"]:
        if e["label"] != "FLOWS_TO" or e["out"] not in uid_of or e["in"] not in uid_of:
            continue
        idx = e.get("arg_index")
        key = (uid_of[e["out"]], uid_of[e["in"]], idx if isinstance(idx, int) else None)
        # Two calls can share a uid; as in collapse_flows, one proven flow makes the edge proven.
        if best.get(key) != "proven":
            best[key] = e.get("provenance")
    return [{"src": s, "dst": d, "arg_index": i, "provenance": best[s, d, i]}
            for s, d, i in sorted(best, key=lambda k: (k[0], k[1], k[2] is not None, k[2] or 0))]


# ─────────────────────────────── reading call text ───────────────────────────────
_CLOSER = {"(": ")", "[": "]", "{": "}"}
_REGEX_MAY_FOLLOW = "(,=:[!&|?{};+"
_MAX_NESTING = 50       # templates inside templates, wrappers inside wrappers: repo text is untrusted
_STRING = re.compile(r"[rRbBuUfF]{0,2}['\"`]")
_PY_STRING = re.compile(r"[rRbBuUfF]{0,2}['\"]")
_DOTTED = re.compile(r"[\w$]+(?:\??\.[\w$]+)*")
_KEYWORD_ARG = re.compile(r"(\w+)\s*=(?![=>])\s*")
_INLINE_FUNCTION = re.compile(r"(?:async\b\s*)?(?:function\b|lambda\b|\([^()]*\)\s*(?::[^=]*)?=>|[\w$]+\s*=>)")


def _skip_quoted(text: str, i: int, depth: int = 0) -> int:
    """The index after the string or template literal opening at `i`; -1 when it never closes, or nests
    absurdly."""
    if depth > _MAX_NESTING:
        return -1
    quote, i = text[i], i + 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
        elif c == quote:
            return i + 1
        elif c == "\n" and quote != "`":
            return -1
        elif quote == "`" and text.startswith("${", i):
            i = _skip_group(text, i + 1, True, depth + 1)[0]
            if i < 0:
                return -1
        else:
            i += 1
    return -1


def _skip_regex(text: str, i: int) -> int:
    """The index after the JS regex literal opening at `i`; -1 when it never closes on its line."""
    in_class, i = False, i + 1
    while i < len(text) and text[i] != "\n":
        c = text[i]
        if c == "\\":
            i += 1
        elif c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            return i + 1
        i += 1
    return -1


def _skip_group(text: str, i: int, js: bool, depth: int = 0) -> tuple[int, list[int]]:
    """(index after the bracket group opening at `i`, positions of the group's own commas); index -1
    when the brackets do not balance. Strings are skipped; in JS so are comments and regexes."""
    stack, commas, last = [_CLOSER[text[i]]], [], text[i]
    i += 1
    while i < len(text):
        c = text[i]
        if js and text.startswith(("//", "/*"), i):
            end = text.find("\n" if text[i + 1] == "/" else "*/", i + 2)
            if end < 0:
                return -1, []
            i = end + (1 if text[i + 1] == "/" else 2)
            continue
        if c in "'\"" or (js and c == "`") or (js and c == "/" and last in _REGEX_MAY_FOLLOW):
            i = _skip_regex(text, i) if c == "/" else _skip_quoted(text, i, depth)
            if i < 0:
                return -1, []
            last = c
            continue
        if c in _CLOSER:
            stack.append(_CLOSER[c])
        elif c in ")]}":
            if stack.pop() != c:
                return -1, []
            if not stack:
                return i + 1, commas
        elif c == "," and len(stack) == 1:
            commas.append(i)
        if not c.isspace():
            last = c
        i += 1
    return -1, []


def _split_group(text: str, i: int, js: bool) -> tuple[int, list[str]]:
    """(index after the group opening at `i`, its top-level items); index -1 when unsplittable."""
    end, commas = _skip_group(text, i, js)
    if end < 0:
        return -1, []
    cuts = [i, *commas, end - 1]
    return end, [item for a, b in zip(cuts, cuts[1:]) if (item := text[a + 1:b].strip())]


def _split_call(code: str, js: bool) -> tuple[str, list[str]] | None:
    """`recv.f(a, b)` -> ("recv.f", ["a", "b"]): what comes before the last call's parentheses, and its
    top-level arguments. None when the text does not end in a call, was cut off, or nests absurdly."""
    code = code.strip().rstrip(";")
    i, found = 0, None
    while i < len(code):
        c = code[i]
        if c == "(":
            start, (i, args) = i, _split_group(code, i, js)
            if i < 0:
                return None
            found = (code[:start].strip(), args, i)
        elif c in _CLOSER:
            i = _skip_group(code, i, js)[0]
        elif c in "'\"" or (js and c == "`"):
            i = _skip_quoted(code, i)
        else:
            i += 1
        if i < 0:
            return None
    return found[:2] if found is not None and found[2] == len(code) else None


def _first_string(text: str) -> str | None:
    """The raw contents of the first string or template literal in `text`."""
    m = _STRING.search(text)
    end = -1 if m is None else _skip_quoted(text, m.end() - 1)
    return None if end < 0 else text[m.end():end - 1]


def _is_literal(text: str) -> bool:
    """A string, template or regex literal, or an expression that begins with one."""
    return text.startswith("/") or _STRING.match(text) is not None


def _last_segment(expr: str) -> str:
    return expr.rsplit(".", 1)[-1]


def _callee(expr: str) -> str:
    """The dotted name an expression starts with: `passport.authenticate('jwt')` -> "passport.authenticate"."""
    m = _DOTTED.match(expr)
    return m.group() if m else ""


_TOKEN = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def _names_guard(expr: str, words: tuple[str, ...]) -> bool:
    """True when a guard word appears whole in the callee's name, whatever its case style: "loggedin" is in
    `isLoggedIn` and "login_required" in `loginRequired`, but "auth" is not in `loadAuthor`. The word may be
    a plural or a past form (`checkPermissions`). Arguments and strings are never read."""
    forms = {re.sub(r"[^a-z0-9]", "", w.lower()) + end for w in words for end in ("", "s", "d", "ed")}
    longest = max(map(len, forms), default=0)
    tokens = [t.lower() for t in _TOKEN.findall(_callee(expr))]
    for i in range(len(tokens)):
        run = ""
        for token in tokens[i:]:
            run += token
            if run in forms:
                return True
            if len(run) > longest:
                break
    return False


# ─────────────────────────────── routes and guards ───────────────────────────────
_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch"})
_FUNCTION_TEXT = re.compile(r"(?:async\s+)?def\s+\w+\(")
_DECORATED = re.compile(r"(\w+) = .*\b(?:async\s+)?def \1\(", re.DOTALL)


# Decorators and view wrappers (last name segment) known not to check who is calling. Anything else that is
# not a guard we know may be one under another name, so it makes the registration "unknown".
_HARMLESS_DECORATORS = frozenset({
    "csrf_exempt", "csrf_protect", "requires_csrf_token", "ensure_csrf_cookie", "require_http_methods",
    "require_GET", "require_POST", "require_safe", "never_cache", "cache_page", "cache_control",
    "vary_on_headers", "vary_on_cookie", "gzip_page", "condition", "etag", "last_modified",
    "conditional_page", "xframe_options_exempt", "xframe_options_deny", "xframe_options_sameorigin",
    "sensitive_variables", "sensitive_post_parameters", "atomic", "non_atomic_requests",
    "staticmethod", "classmethod", "lru_cache",
})


def _http_method(name: str) -> str | None:
    return name.upper() if name.lower() in _HTTP_VERBS else None


@dataclass(frozen=True)
class _Guard:
    kind: str
    name: str
    file_path: str
    line: int


def combine_guarded(values) -> str:
    """One `guarded` for several registrations of one function: an open way in decides, then doubt."""
    values = set(values)
    return next((v for v in ("false", "unknown", "true") if v in values), "unknown")


@dataclass(frozen=True)
class _Registration:
    """One route registration: what it serves, what guards it, and the function it calls, if known."""
    file_path: str
    line: int
    column: int
    route: str | None
    http_method: str | None
    guards: tuple[_Guard, ...]
    understood: bool            # False: something on it that we cannot read may be a guard
    handler: str | None

    @property
    def guarded(self) -> str:
        return "true" if self.guards else "false" if self.understood else "unknown"

    def order(self) -> tuple:
        return (self.http_method is None, self.route is None, self.file_path, self.line, self.column,
                self.http_method or "", self.route or "", self.guarded, self.handler or "", str(self.guards))


@dataclass(frozen=True)
class _Decorator:
    """`head(inner)`: `head` is "login_required" or "app.route('/x')"."""
    head: str
    file_path: str
    line: int

    @property
    def name(self) -> str:
        return _callee(self.head)


@dataclass(frozen=True)
class _Chain:
    """A function's decorators, outermost first. `complete` is False when some could not be read."""
    items: tuple[_Decorator, ...] = ()
    complete: bool = True

    def guards(self, pack: GuardPack) -> tuple[_Guard, ...]:
        return tuple(_Guard(pack.kind, d.name, d.file_path, d.line)
                     for d in self.items if _names_guard(d.name, pack.guard_names))

    def understood(self, pack: GuardPack) -> bool:
        """Every decorator is a known guard, a known harmless one, or another route of the same pack."""
        return self.complete and all(
            _names_guard(d.name, pack.guard_names) or _last_segment(d.name) in _HARMLESS_DECORATORS
            or _last_segment(d.name) in pack.route_names for d in self.items)


def _peel(text: str, file_path: str, line_of) -> tuple[_Chain, str]:
    """`a(b(x))` -> (chain [a, b], "x"), for as long as each layer is a call with one argument.
    `line_of(layer text)` gives a layer's line. The chain is incomplete past _MAX_NESTING layers."""
    items: list[_Decorator] = []
    while not _FUNCTION_TEXT.match(text):
        split = _split_call(text, js=False)
        if split is None or len(split[1]) != 1:
            break
        if len(items) == _MAX_NESTING:
            return _Chain(tuple(items), False), text
        items.append(_Decorator(split[0], file_path, line_of(text)))
        text = split[1][0]
    return _Chain(tuple(items)), text


class _Routes:
    """Reads the route registrations of every active guard pack."""

    def __init__(self, calls: dict[str, dict], methods: dict[str, dict], entries: set[str],
                 sites: dict[str, dict]) -> None:
        self.calls, self.methods, self.entries, self.sites = calls, methods, entries, sites
        self.by_name: dict[str, list[str]] = {}
        for full in sorted(entries):
            self.by_name.setdefault(methods[full].get("name") or "", []).append(full)

    def registrations(self, packs: tuple[GuardPack, ...],
                      annotations: dict[str, list[str]]) -> list[_Registration]:
        """Every registration tied to an entry-point function."""
        out: list[_Registration] = []
        decorators = self._decorators() if any(p.kind == "decorator" for p in packs) else {}
        for pack in packs:
            if pack.kind == "annotation":
                out += self._annotated(pack, annotations)
                continue
            read = self._middleware_call if pack.kind == "middleware" else self._path_call
            for uid in sorted(self.calls):
                if self.calls[uid].get("name") in pack.route_names:
                    r = read(pack, self.calls[uid], self.sites.get(uid), decorators)
                    if r is not None:
                        out.append(r)
            if pack.kind == "decorator":
                out += self._route_decorators(pack, decorators)
        return sorted((r for r in out if r.handler in self.entries), key=_Registration.order)

    def _resolve(self, expr: str, file_path: str) -> str | None:
        """The one entry-point function a handler expression names, else None. Never a guess: only a bare
        name may be settled by being the one in the calling file; `users.index` lives somewhere else."""
        if not _DOTTED.fullmatch(expr):
            return None
        found = self.by_name.get(_last_segment(expr), [])
        if len(found) != 1 and "." not in expr:
            found = [f for f in found if self.methods[f].get("file_path") == file_path]
        return found[0] if len(found) == 1 else None

    def _handler(self, expr: str, call: dict, site: dict | None) -> str | None:
        """The handler's full name. The callback site names it exactly when the handler expression is the
        site's last function; an inline middleware before some other expression is not the handler."""
        if site is not None and (expr == site["arg_names"][-1] or _INLINE_FUNCTION.match(expr)):
            return site["method_refs"][-1]
        return self._resolve(expr, call["file_path"])

    def _middleware_call(self, pack: GuardPack, call: dict, site: dict | None,
                         _decorators) -> _Registration | None:
        """`app.get("/x", isAuth, handler)`: every argument between the path and the handler runs first."""
        split = _split_call(call["code"], js=True)
        if split is None:       # cut off: the handler is not in sight
            return None
        head, args = split
        receiver = head.rpartition(".")[0]
        path = None
        chained = _split_call(receiver, js=True)             # router.route("/x").get(isAuth, handler)
        if chained is not None and _last_segment(chained[0]) == "route":
            path = ", ".join(chained[1])
        elif args and (call["name"] != "use" or _is_literal(args[0])
                       or (args[0].startswith("[") and _is_literal(args[0][1:].lstrip()))):
            path = args.pop(0)
        if path is None:        # `app.use(mw)` installs middleware; it is not a route
            return None
        if call["name"] != "use" and not str(call.get("method_full_name")).startswith("express"):
            # `get` is also a cache's or an HTTP client's method: ask for something that is a route path.
            text = _first_string(path)
            if not (path.startswith("/") or (
                    text is not None and (text == "" or text.startswith(("/", "*", "${"))))):
                return None
        flat: list[str] = []
        for arg in args:
            flat += _split_group(arg, 0, True)[1] if arg.startswith("[") else [arg]
        if not flat:
            return None
        expr = flat.pop()
        handler = self._handler(expr, call, site)
        inline = [] if site is None else [
            n for n, full in zip(site["arg_names"], site["method_refs"]) if full != handler]
        # An inline function's body is not its name: the callback site names it.
        named = [a for a in flat if not _is_literal(a) and not _INLINE_FUNCTION.match(a)]
        guards = [_Guard(pack.kind, " ".join(n.split()), call["file_path"], call["line"])
                  for n in named + inline if _names_guard(n, pack.guard_names)]
        return _Registration(call["file_path"], call["line"], call["column"],
                             None if path.startswith("/") else _first_string(path), _http_method(call["name"]),
                             tuple(dict.fromkeys(guards)), not any(a.startswith("...") for a in flat), handler)

    # Joern's Python frontend writes a decorated function as `f = deco(app.route("/x")(def f(...)))`, an
    # assignment on the function's own line, with one CALL per decorator on the decorator's own line.
    def _decorators(self) -> dict[str, _Chain]:
        """Method full name -> its decorators."""
        at = {(m.get("file_path"), m.get("line"), m.get("name")): full
              for full, m in sorted(self.methods.items())}
        lines: dict[tuple, list[int]] = {}
        for c in self.calls.values():
            lines.setdefault((c["file_path"], c["code"]), []).append(c["line"])
        out: dict[str, _Chain] = {}
        for uid in sorted(self.calls):
            c = self.calls[uid]
            found = _DECORATED.match(c["code"]) if c["name"] == "<operator>.assignment" else None
            full = at.get((c["file_path"], c["line"], found.group(1))) if found else None
            if full is None:
                continue
            path, own = c["file_path"], c["line"]
            chain, rest = _peel(c["code"].split(" = ", 1)[1], path, lambda text: max(
                (n for n in lines.get((path, text), ()) if n <= own), default=own))
            out[full] = chain if _FUNCTION_TEXT.match(rest) else _Chain(chain.items, False)
        return out

    def _path_call(self, pack: GuardPack, call: dict, site: dict | None,
                   decorators: dict[str, _Chain]) -> _Registration | None:
        """`path("x/", login_required(views.show), name="x")`: guards wrap the view here, or decorate it."""
        split = _split_call(call["code"], js=False)
        if split is None or not split[1] or not _PY_STRING.match(split[1][0]):
            return None
        route, *rest = split[1]
        plain = [a for a in rest if not _KEYWORD_ARG.match(a)]
        views = [a[m.end():] for a in rest if (m := _KEYWORD_ARG.match(a)) and m.group(1) == "view"]
        view = next(iter(plain + views), None)
        if view is None:
            return None
        wrappers, expr = _peel(view, call["file_path"], lambda _: call["line"])
        # Past a wrapper we do not know, the view is not claimed either.
        handler = self._handler(expr, call, site) if wrappers.understood(pack) else None
        chain = _Chain(wrappers.items + decorators.get(handler, _Chain()).items,
                       wrappers.complete and handler is not None and decorators.get(handler, _Chain()).complete)
        return _Registration(call["file_path"], call["line"], call["column"], _first_string(route),
                             _http_method(call["name"]), chain.guards(pack), chain.understood(pack), handler)

    def _route_decorators(self, pack: GuardPack, decorators: dict[str, _Chain]) -> list[_Registration]:
        """`@app.route("/x")` registers what is below it, so only the decorators below it guard the route."""
        out = []
        for full in sorted(decorators):
            chain = decorators[full]
            for i, d in enumerate(chain.items):
                split = _split_call(d.head, js=False)
                name = _last_segment(d.name)
                if name in pack.route_names and split is not None and split[1] and _PY_STRING.match(split[1][0]):
                    below = _Chain(chain.items[i + 1:], chain.complete)
                    out.append(_Registration(d.file_path, d.line, 0, _first_string(split[1][0]),
                                             _http_method(name), below.guards(pack), below.understood(pack), full))
        return out

    def _annotated(self, pack: GuardPack, annotations: dict[str, list[str]]) -> list[_Registration]:
        """Annotation names only: the envelope carries no annotation arguments, so no route."""
        out = []
        for full in sorted(annotations.keys() & self.methods.keys()):
            path, line = self.methods[full].get("file_path") or "<unknown>", self.methods[full].get("line") or 0
            guards = tuple(_Guard(pack.kind, a, path, line)
                           for a in annotations[full] if _names_guard(a, pack.guard_names))
            out += [_Registration(path, line, 0, None, _http_method(a.removesuffix("Mapping")), guards, True, full)
                    for a in annotations[full] if a in pack.route_names]
        return out


def _emit_guards(out: Batch, entry_uid: dict[str, str], registrations: list[_Registration]) -> list[dict]:
    """Emit Guard nodes and GUARDS edges; return the EntryPoint rows. An entry point's route and method are
    those of the first registration that has its `guarded` value, so the row is true as written."""
    by_entry: dict[str, list[_Registration]] = {}
    for r in registrations:
        by_entry.setdefault(r.handler, []).append(r)
    nodes: dict[str, _Guard] = {}
    links: set[tuple[str, str]] = set()
    rows = []
    for full, uid in entry_uid.items():
        found = by_entry.get(full, [])
        for g in (g for r in found for g in r.guards):
            guard_uid = synthesize_uid(out.scan_id, "GUARD", g.file_path, g.line, 0, g.name)
            nodes.setdefault(guard_uid, g)
            links.add((guard_uid, uid))
        guarded = combine_guarded(r.guarded for r in found)
        first = next((r for r in found if r.guarded == guarded), None)
        rows.append({"uid": uid, "http_method": first and first.http_method,
                     "route": first and first.route, "guarded": guarded})
    for uid in sorted(nodes):
        g = nodes[uid]
        out.emit_node("Guard", {"uid": uid, "kind": g.kind, "name": g.name,
                                "file_path": g.file_path, "line": g.line})
    for guard_uid, uid in sorted(links):
        out.emit_edge("GUARDS", "Guard", {"uid": guard_uid}, "EntryPoint", {"uid": uid})
    return sorted(rows, key=lambda r: r["uid"])


# ─────────────────────────────── flow level ───────────────────────────────
def flow_level(flows: list[dict], call_props: dict[str, dict],
               entry_of: dict[str, dict]) -> tuple[list[dict], list[tuple]]:
    """(flow_props, edges) for candidate flows `{"uid", "source_uid", "sink_uid", "path_uids": [..]}`.
    `call_props` holds the call roles by call uid; `entry_of` maps a source call uid to the props of the
    entry point whose function contains it.

    Plain dicts in and out, so a build and a refresh from the graph share it. The edges have the shape
    of `schema.Batch.edges` but carry no scan_id: pass them through `Batch.emit_edge(*edge)`, which stamps
    it. A call missing from `call_props` gets no edge."""
    rows, edges = [], []
    for f in sorted(flows, key=lambda f: f["uid"]):
        source, sink, path = f["source_uid"], f["sink_uid"], f["path_uids"]
        rows.append({
            "uid": f["uid"],
            "sanitized": any(bool(call_props.get(u, {}).get("is_sanitizer")) for u in path[:-1]),
            "guarded": entry_of.get(source, {}).get("guarded") or "unknown",
            "sink_match": call_props.get(sink, {}).get("sink_match"),
            "source_kind": "tainted" if call_props.get(source, {}).get("is_source") else "entry",
        })
        ends = [("ENDS_AT", sink, {}), ("STARTS_AT", source, {}),
                *(("STEP", u, {"i": i}) for i, u in enumerate(path))]
        edges += [(rtype, "CandidateFlow", {"uid": f["uid"]}, "CpgCall", {"uid": u}, props)
                  for rtype, u, props in ends if u in call_props]
    return rows, edges


def _batch_flows(batch: Batch) -> list[dict]:
    """The CandidateFlows `pathfind` left in the batch, with `path_uids` decoded."""
    return [{"uid": p["uid"], "source_uid": p["source_uid"], "sink_uid": p["sink_uid"],
             "path_uids": json.loads(p["path_uids"])}
            for label, p in batch.nodes if label == "CandidateFlow"]


def _entry_of(batch: Batch, entry_uid: dict[str, str], entry_props: list[dict]) -> dict[str, dict]:
    """Call uid -> the props of the entry point whose function contains the call."""
    by_uid = {row["uid"]: row for row in entry_props}
    held = sorted((fk["full_name"], tk["uid"]) for rtype, _, fk, _, tk, _ in batch.edges
                  if rtype == "CONTAINS_CALL" and fk["full_name"] in entry_uid)
    out: dict[str, dict] = {}
    for full, call in held:
        out.setdefault(call, by_uid[entry_uid[full]])
    return out


# ─────────────────────────────── zoom levels ───────────────────────────────
SUMMARY_TEMPLATE = ("{n_functions} functions, {n_entry_points} entry points ({n_unguarded} unguarded, "
                    "{n_guard_unknown} unknown), {n_sinks} sinks, {n_flows} flows")
_COUNTS = ("n_functions", "n_entry_points", "n_unguarded", "n_guard_unknown", "n_sources", "n_sinks", "n_flows")


@dataclass
class _Tally:
    counts: Counter = field(default_factory=Counter)
    sinks: Counter = field(default_factory=Counter)     # category -> name-matched sink calls

    def add(self, other: _Tally) -> None:
        self.counts.update(other.counts)
        self.sinks.update(other.sinks)

    def props(self) -> dict:
        counts = {k: self.counts[k] for k in _COUNTS}
        return {**counts, "sink_counts": json.dumps(self.sinks, sort_keys=True),
                "summary": SUMMARY_TEMPLATE.format(**counts)}


def _relative(path: str, roots: tuple[str, ...]) -> str:
    """A CpgFile path relative to the repo, "/"-separated, with no leading slash. Joern already gives
    repo-relative paths for JS and Python; an absolute one under the repo loses the repo's prefix."""
    for root in roots:
        if path.startswith(root + "/"):
            path = path[len(root) + 1:]
            break
    return posixpath.normpath(path.lstrip("/") or ".")


def _tally(batch: Batch, calls: dict[str, dict], methods: dict[str, dict], call_props: list[dict],
           entry_uid: dict[str, str], entry_props: list[dict],
           flows: list[dict]) -> tuple[dict[str, _Tally], dict[str, _Tally]]:
    """(by function full name, by file path). A call counts at its function and at its own file, so one
    outside every function still counts at the file; a flow counts where its sink is."""
    holders: dict[str, set[str]] = {}
    for rtype, _, fk, _, tk, _ in batch.edges:
        if rtype == "CONTAINS_CALL":
            holders.setdefault(tk["uid"], set()).add(fk["full_name"])
    by_method: dict[str, _Tally] = {}
    by_file: dict[str, _Tally] = {}

    def at_method(full: str, one: _Tally) -> None:
        by_method.setdefault(full, _Tally()).add(one)

    def at_call(uid: str, one: _Tally) -> None:
        for full in holders.get(uid, ()):
            at_method(full, one)
        by_file.setdefault(calls[uid].get("file_path"), _Tally()).add(one)

    guarded = {row["uid"]: row["guarded"] for row in entry_props}
    for full, m in methods.items():
        if m.get("is_external"):
            continue
        one = _Tally(Counter(n_functions=1))
        if full in entry_uid:
            state = guarded[entry_uid[full]]
            one.counts.update(n_entry_points=1, n_unguarded=int(state == "false"),
                              n_guard_unknown=int(state == "unknown"))
        at_method(full, one)
        by_file.setdefault(m.get("file_path"), _Tally()).add(one)
    for row in call_props:
        named = row["sink_match"] == "name"
        if named or row["is_source"]:
            at_call(row["uid"], _Tally(Counter(n_sources=int(row["is_source"]), n_sinks=int(named)),
                                       Counter({row["sink_category"]: 1} if named else {})))
    for f in flows:
        if f["sink_uid"] in calls:
            at_call(f["sink_uid"], _Tally(Counter(n_flows=1)))
    return by_method, by_file


def _emit_zoom(out: Batch, batch: Batch, by_file: dict[str, _Tally], repo_path: str) -> list[dict]:
    """Emit the Repo, its Folders and the CONTAINS tree; return the CpgFile rows. A file at the repo root
    hangs off a Folder with path "", which holds only those files, so a folder's counts are always the sum
    of its children and the repo's the sum of its folders."""
    root = os.path.abspath(repo_path)
    roots = (root, os.path.realpath(root))      # the build resolves symlinks before it runs Joern
    repo, folders, rows = _Tally(), {}, []
    parent_of: dict[str, str | None] = {}       # folder path -> parent folder path, None for the Repo
    files = {p["uid"]: p["file_path"] for label, p in batch.nodes if label == "CpgFile"}
    file_folder: dict[str, str] = {}
    for uid in sorted(files):
        tally = by_file.get(files[uid], _Tally())
        rows.append({"uid": uid, **tally.props()})
        repo.add(tally)
        folder: str | None = posixpath.dirname(_relative(files[uid], roots))
        file_folder[uid] = folder
        while folder is not None:
            folders.setdefault(folder, _Tally()).add(tally)
            parent_of[folder] = posixpath.dirname(folder) or None
            folder = parent_of[folder]

    def folder_uid(path: str) -> str:
        return synthesize_uid(out.scan_id, "FOLDER", path, 0, 0, path)

    repo_uid = synthesize_uid(out.scan_id, "REPO", "", 0, 0, "")
    out.emit_node("Repo", {"uid": repo_uid, "name": os.path.basename(root), **repo.props()})
    for path in sorted(folders):
        out.emit_node("Folder", {"uid": folder_uid(path), "path": path, **folders[path].props()})
    for path in sorted(folders):
        parent = parent_of[path]
        above = ("Repo", {"uid": repo_uid}) if parent is None else ("Folder", {"uid": folder_uid(parent)})
        out.emit_edge("CONTAINS", *above, "Folder", {"uid": folder_uid(path)})
    for uid in sorted(files):
        out.emit_edge("CONTAINS", "Folder", {"uid": folder_uid(file_folder[uid])}, "CpgFile", {"uid": uid})
    return rows


def _method_props(methods: dict[str, dict], envelope: dict, by_method: dict[str, _Tally]) -> list[dict]:
    """End lines, and counts for the repo's own functions. A library function gets no counts: it is not
    part of the repo's totals."""
    ends = {n["props"].get("FULL_NAME"): n["props"]["LINE_NUMBER_END"] for n in envelope["nodes"]
            if n["label"] == "METHOD" and n["props"].get("LINE_NUMBER_END") is not None}
    return [{"full_name": full, "line_end": ends.get(full),
             **({} if methods[full].get("is_external") else by_method[full].props())}
            for full in sorted(methods)]


# ─────────────────────────────── the plan ───────────────────────────────
def build_plan(batch: Batch, envelope: dict, profile: Profile, repo_path: str) -> OverlayPlan:
    """The overlay for one scan. Pure over its inputs apart from reading the repo's framework markers;
    `batch` and `envelope` are only read. Every list is in a stable order."""
    vocab = role_vocab(profile, repo_path)
    calls: dict[str, dict] = {}
    methods: dict[str, dict] = {}
    for label, props in batch.nodes:
        if label == "CpgCall":
            calls[props["uid"]] = {**calls.get(props["uid"], {}), **props}
        elif label == "CpgMethod":
            methods[props["full_name"]] = {**methods.get(props["full_name"], {}), **props}
    entry_uid = {p["method_full_name"]: p["uid"] for label, p in batch.nodes if label == "EntryPoint"}
    uid_of = {n["id"]: call_uid(batch.scan_id, n["props"]) for n in envelope["nodes"] if n["label"] == "CALL"}
    sites = {uid_of[s["call"]]: s for s in envelope.get("callback_sites", ()) if s["call"] in uid_of}

    out = Batch(batch.scan_id)      # the overlay's own buffer, so its records are stamped like the graph's
    _emit_params(out, methods, envelope)
    registrations = _Routes(calls, methods, set(entry_uid), sites).registrations(
        vocab.packs, envelope.get("method_annotations", {}))
    entry_props = _emit_guards(out, entry_uid, registrations)
    call_props = _call_props(calls, batch, vocab)
    flows = _batch_flows(batch)
    flow_props, flow_edges = flow_level(flows, {r["uid"]: r for r in call_props},
                                        _entry_of(batch, entry_uid, entry_props))
    for edge in flow_edges:
        out.emit_edge(*edge)
    by_method, by_file = _tally(batch, calls, methods, call_props, entry_uid, entry_props, flows)
    file_props = _emit_zoom(out, batch, by_file, repo_path)
    return OverlayPlan(
        scan_id=batch.scan_id,
        method_props=_method_props(methods, envelope, by_method),
        call_props=call_props,
        file_props=file_props,
        entry_props=entry_props,
        flow_props=flow_props,
        flows_to_props=_flows_to_props(uid_of, envelope),
        nodes=out.nodes,
        edges=out.edges,
    )
