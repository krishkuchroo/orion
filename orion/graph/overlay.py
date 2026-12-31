"""The security overlay plan: facts laid over the canonical graph, as plain data.

`build_plan` reads a normalized `schema.Batch` and the Joern envelope it came from, and returns an
`OverlayPlan`: extra properties for existing nodes and edges, plus a few new nodes and edges. It is a
separate, add-only stage: it never changes the batch, and it never talks to a database.

  level 0  parameters, method end lines and aliases, the provenance of each FLOWS_TO edge
  level 1  call roles (source / sink / sanitizer), Route nodes, entry-point routes, and guards
  flows    what each CandidateFlow starts at, ends at and passes through
  zoom     Repo and Folder nodes, and counts that roll up from functions to the repo

Guards are evidence, not a verdict. `Route.guarded` is "true" when the registration names a guard, "false"
when it names none, and "unknown" when any part of it is not one of the shapes in _RECOGNISED. `EntryPoint.guarded`
combines the registrations tied to that function: one open way in makes it "false", and none at all makes
it "unknown". What is missing is never reported as "false".
"""
from __future__ import annotations

import json
import os
import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field
from types import SimpleNamespace

from . import pathfind, taintflow
from .joern_adapter import call_uid, param_uid
from .profiles import (
    GUARD_DEMANDS, GUARD_DOUBTS, GUARD_GLUE, GUARD_OPTIONAL_ARGS, GUARD_QUALIFIERS, GUARD_WEAK, GuardPack,
    Profile, RoleVocab, role_vocab)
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
    param_props: list[dict] = field(default_factory=list)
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


def names_stored(hint: str, name: str, code: str, full_name: str) -> bool:
    """True when `hint` (profiles.STORED_SOURCE_HINTS) names this call: as a sink hint does, or, for
    "store~name", a call called `name` whose full name or text mentions `store` (any case)."""
    if "~" in hint:
        store, wanted = hint.lower().split("~", 1)
        return name.lower() == wanted and store in f"{full_name} {code}".lower()
    return _names_call(hint, name, code) or _names_type(hint, full_name)


def _declaring_type(full_name: str) -> str:
    """The simple name of the type a call's method belongs to, from Joern's full name:
    `javax.xml.parsers.DocumentBuilder.parse:org.w3c.dom.Document(java.io.InputStream)` -> "DocumentBuilder",
    `java.io.File.<init>:void(java.lang.String)` -> "File". "" when the name has no such shape."""
    head = full_name.split(":", 1)[0]
    parts = head.split(".")
    return parts[-2] if len(parts) >= 2 and parts[-2][:1].isupper() else ""


def _names_type(hint: str, full_name: str) -> bool:
    """True when `hint` is the type the call's method belongs to: `new FileInputStream(p)` and
    `builder.parse(xml)` on a DocumentBuilder are named by their type, not by the method's own name."""
    last = hint.rstrip("(").rsplit(".", 1)[-1]
    return bool(last) and last[:1].isupper() and last == _declaring_type(full_name)


def classify_sink(name: str, code: str, hints: dict[str, tuple[str, ...]],
                  full_name: str = "") -> tuple[str, str] | None:
    """(category, "name" | "text") for a call that looks like a sink, else None. "name" means the call
    itself is named by a hint, or the type its method belongs to is (`full_name` is Joern's full name of the
    method); "text" is pathfind's generous substring match. A call a hint names is that
    kind of sink, whatever else its text holds: `db.execute(sql)` is "sql", though "exec" is in "execute".
    Among several names, and among text matches, the most severe category wins."""
    named = max((c for c, hs in hints.items()
                 if any(_names_call(h, name, code) or _names_type(h, full_name) for h in hs)),
                key=pathfind._severity, default=None)
    if named is not None:
        return named, "name"
    text = pathfind._classify_sink({"name": name, "code": code}, SimpleNamespace(sink_hints=hints))
    return None if text is None else (text, "text")


def _call_props(calls: dict[str, dict], batch: Batch, vocab: RoleVocab) -> list[dict]:
    sources = {fk["uid"] for rtype, _, fk, _, tk, _ in batch.edges
               if rtype == "FLOWS_TO" and fk["uid"] == tk["uid"]}
    rows = []
    for uid in sorted(calls):
        name, code = calls[uid].get("name") or "", calls[uid].get("code") or ""
        full = calls[uid].get("method_full_name") or ""
        category, match = classify_sink(name, code, vocab.sink_hints, full) or (None, None)
        rows.append({"uid": uid, "is_source": uid in sources, "reads_input": False, "sink_category": category,
                     "sink_match": match,
                     "is_sanitizer": any(_names_call(h, name, code) or _names_type(h, full)
                                         for h in vocab.sanitizer_hints)})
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
_LEADING_COMMENTS = re.compile(r"\A(?:/\*.*?\*/\s*|//[^\n]*(?:\n\s*|\Z))+", re.DOTALL)
_DISABLED = re.compile(r"(?:required|enabled)\W{1,3}false", re.IGNORECASE)
_DOTTED = re.compile(r"[\w$]+(?:\??\.[\w$]+)*")
_KEYWORD_ARG = re.compile(r"(\w+)\s*=(?![=>])\s*")
_FALSY_LITERALS = frozenset({"false", "0", "null", "undefined", "None"})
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
    when the brackets do not balance, with the commas seen before the text ran out. Strings are skipped;
    in JS so are comments and regexes."""
    stack, commas, last = [_CLOSER[text[i]]], [], text[i]
    i += 1
    while i < len(text):
        c = text[i]
        if js and text.startswith(("//", "/*"), i):
            end = text.find("\n" if text[i + 1] == "/" else "*/", i + 2)
            if end < 0:
                return -1, commas
            i = end + (1 if text[i + 1] == "/" else 2)
            continue
        if c in "'\"" or (js and c == "`") or (js and c == "/" and last in _REGEX_MAY_FOLLOW):
            i = _skip_regex(text, i) if c == "/" else _skip_quoted(text, i, depth)
            if i < 0:
                return -1, commas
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
    return -1, commas


def _split_group(text: str, i: int, js: bool) -> tuple[int, list[str]]:
    """(index after the group opening at `i`, its top-level items); index -1 when unsplittable."""
    end, commas = _skip_group(text, i, js)
    if end < 0:
        return -1, []
    cuts = [i, *commas, end - 1]
    items = [text[a + 1:b].strip() for a, b in zip(cuts, cuts[1:])]
    if js:
        items = [_LEADING_COMMENTS.sub("", item) for item in items]
    return end, [item for item in items if item]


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


def _cut_call(code: str) -> tuple[str, list[str]] | None:
    """`recv.f(a, b, (req) => { par...` -> ("recv.f", ["a", "b"]): the arguments that are whole in JS call
    text the frontend cut off (it ends in "..."). None when the text was not cut inside a call."""
    if not code.endswith("..."):
        return None
    i = 0
    while i < len(code):
        c = code[i]
        if c in _CLOSER:
            end, commas = _skip_group(code, i, True)
            if end < 0:
                cuts = [i, *commas]
                return None if c != "(" else (
                    code[:i].strip(), [code[a + 1:b].strip() for a, b in zip(cuts, cuts[1:])])
            i = end
        elif c in "'\"`":
            i = _skip_quoted(code, i)
            if i < 0:
                return None
        else:
            i += 1
    return None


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


def _tokens(name: str) -> list[str]:
    """The words of a camelCase, snake_case or dotted name, lower-cased."""
    return [t.lower() for t in _TOKEN.findall(name)]


def _guard_words(tokens: list[str], words: tuple[str, ...]) -> tuple[set[str], set[int]]:
    """(the guard words found whole in a name, the positions of the tokens they cover). A word may span
    tokens ("loggedin" in `isLoggedIn`) and may be a plural or a past form (`checkPermissions`)."""
    forms = {}
    for w in words:
        w = re.sub(r"[^a-z0-9]", "", w.lower())
        for end in ("ed", "d", "s", ""):
            forms.setdefault(w + end, w)
    longest = max(map(len, forms), default=0)
    found, covered = set(), set()
    for i in range(len(tokens)):
        run = ""
        for j in range(i, len(tokens)):
            run += tokens[j]
            if len(run) > longest:
                break
            if run in forms:
                found.add(forms[run])
                covered.update(range(i, j + 1))
    return found, covered


def _switched_off(arguments: str) -> bool:
    """`(false)`, `('admin', 0)`, `(strict=None)`: a falsy literal among a call's own arguments."""
    if not arguments.startswith("("):
        return False
    return any(_KEYWORD_ARG.sub("", a, count=1) in _FALSY_LITERALS for a in _split_group(arguments, 0, True)[1])


def _standing(name: str, words: tuple[str, ...], arguments: str = "") -> str:
    """What a middleware's or decorator's dotted name says: "guard", "plain", or "unknown" when it may be a
    guard. Only the last segment can make it a guard (`auth.validate` is not one), and `arguments` can only
    take that away."""
    *owner, last = re.split(r"\??\.", name)
    tokens = _tokens(last)
    found, covered = _guard_words(tokens, words)
    if found:
        whole = all(i in covered or t in GUARD_GLUE for i, t in enumerate(tokens))
        strong = bool(found - GUARD_WEAK) or not GUARD_DEMANDS.isdisjoint(tokens)
        optional = (not GUARD_OPTIONAL_ARGS.isdisjoint(_tokens(arguments))
                    or _DISABLED.search(arguments) or _switched_off(arguments))
        sure = whole and strong and not optional and GUARD_QUALIFIERS.isdisjoint(tokens)
        return "guard" if sure else "unknown"
    if not GUARD_DOUBTS.isdisjoint(tokens) or any(_guard_words(_tokens(o), words)[0] for o in owner):
        return "unknown"
    return "plain"


# The shapes a registration may be made of, per pack kind and position. A registration with any other part
# (`.bind(...)`, spread or computed arguments, `require(...).x`, `new X().y`, a call that makes a handler)
# is "unknown" as a whole: a wrong "true" would hide an open route.
_RECOGNISED: dict[tuple[str, str], frozenset[str]] = {
    # app.get(path, HERE, HERE, handler): isAuth | auth.isAuth | requireRole('admin') | function isAuth(..) {..}
    ("middleware", "before"): frozenset({"name", "dotted", "call", "named function"}),
    # app.get(path, ..., HERE): show | ctl.show | (req, res) => {..} | requireAuth(ctl.show)
    ("middleware", "handler"): frozenset({"name", "dotted", "function", "named function", "wrapper"}),
    # @HERE, or HERE(view): login_required | auth.login_required | roles_required('admin')
    ("decorator", "decorator"): frozenset({"name", "dotted", "call", "wrapper"}),
    # path(route, HERE): show | views.show | lambda request: .. | Show.as_view(), the last only behind a guard
    ("decorator", "view"): frozenset({"name", "dotted", "function", "view class"}),
    # @HERE
    ("annotation", "annotation"): frozenset({"name"}),
}
_NAMED_FUNCTION = re.compile(r"(?:async\s+)?function\s*\*?\s*([\w$]+)\s*\(")


def _shape(expr: str, js: bool) -> str:
    """The shape of one argument or decorator: a word of _RECOGNISED, or "other"."""
    if _DOTTED.fullmatch(expr):
        return "dotted" if "." in expr else "name"
    if _INLINE_FUNCTION.match(expr):
        if "function" in expr[:20] and not expr.endswith("}"):
            return "other"              # function (..) {..}.bind(this)
        return "named function" if _NAMED_FUNCTION.match(expr) else "function"
    split = _split_call(expr, js)
    if split is None or not _DOTTED.fullmatch(split[0]) or _last_segment(split[0]) in ("bind", "call", "apply"):
        return "other"
    if split[0] == "require":
        return "other"
    if not js and _last_segment(split[0]) == "as_view":
        return "view class"
    if len(split[1]) == 1 and _shape_is_function(split[1][0]):
        return "wrapper"
    return "call"


def _binds_itself(name: str, value: str) -> bool:
    """`this.show = this.show.bind(this)`: the same function under the same name."""
    return re.fullmatch(rf"(?:this\.)?{re.escape(name)}\.bind\([^()]*\);?", value) is not None


def _shape_is_function(expr: str) -> bool:
    """A dotted name or an inline function: what `requireAuth(...)` wraps, unlike a config or a db handle."""
    return bool(_INLINE_FUNCTION.match(expr)) or ("." in expr and _DOTTED.fullmatch(expr) is not None)


def _recognised(pack: GuardPack, position: str, expr: str) -> str | None:
    shape = _shape(expr, js=pack.kind == "middleware")
    return shape if shape in _RECOGNISED[pack.kind, position] else None


# ─────────────────────────────── routes and guards ───────────────────────────────
_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch"})
_ROUTER_WORDS = frozenset({"app", "router", "routes", "server", "express"})
_ASSIGNED = re.compile(r"\(?(?:(?:const|let|var|function)\s+)?([\w$.]+)\s*=(?![=>])\s*")
_REQUIRED = re.compile(r"require\([^()]*\)((?:\.[\w$]+)*)")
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
# The same for Java annotations on a handler method.
_HARMLESS_ANNOTATIONS = frozenset({
    "Override", "Deprecated", "SuppressWarnings", "ResponseBody", "ResponseStatus", "Transactional", "CrossOrigin",
    "Cacheable", "CacheEvict", "Async", "Operation", "ApiOperation", "ApiResponse", "ApiResponses", "Timed",
    "PermitAll",            # says the route is open: no guard, and no doubt
})
# Annotations whose argument decides (`@PreAuthorize("permitAll()")`). `_annotation_standing` reads it from
# the envelope's `method_annotation_text`; without the text they stay "unknown".
_UNREAD_ANNOTATIONS = frozenset({"PreAuthorize", "Secured"})
_OPEN_EXPRESSION = re.compile(r"permitAll|isAnonymous|IS_AUTHENTICATED_ANONYMOUSLY|ROLE_ANONYMOUS", re.I)
_AUTH_EXPRESSION = re.compile(
    r"hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|hasPermission|hasScope|isAuthenticated|"
    r"isFullyAuthenticated|isRememberMe|denyAll|principal|authentication|#oauth2|ROLE_|SCOPE_|IS_AUTHENTICATED", re.I)


def _annotation_standing(name: str, text: str | None) -> str:
    """What `@PreAuthorize(..)` or `@Secured(..)` says, from its source text: "guard", "open" (it lets
    everyone in, so it is no guard and no doubt either) or "unknown" (no text, an expression that mixes the
    two, or one in none of the known words: `@PreAuthorize("@acl.check(#id)")` may or may not check the
    caller)."""
    if not text or "(" not in text:
        return "unknown"
    argument = text[text.index("(") + 1:]
    is_open, checks = bool(_OPEN_EXPRESSION.search(argument)), bool(_AUTH_EXPRESSION.search(
        _OPEN_EXPRESSION.sub("", argument)))
    if is_open:
        return "unknown" if checks else "open"
    if checks:
        return "guard"
    # `@Secured("SUPERVISOR")`: any role name is a check. A PreAuthorize expression has to say so.
    return "guard" if name == "Secured" and re.search(r"[\"'][^\"']+[\"']", argument) else "unknown"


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
    """One route registration: what it serves, what guards it, and the function it calls, if known.
    `code` is its source text, for the uid."""
    code: str
    file_path: str
    line: int
    column: int
    route: str | None
    http_method: str | None
    guards: tuple[_Guard, ...]
    understood: bool            # False: some part of it is not a shape we recognise
    handler: str | None

    @property
    def guarded(self) -> str:
        return "unknown" if not self.understood else "true" if self.guards else "false"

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

    def read(self, pack: GuardPack) -> tuple[tuple[_Guard, ...], bool]:
        """(the guards on it, whether every decorator is a known guard, a known harmless one, or another
        route of the same pack)."""
        guards, understood = [], self.complete
        for d in self.items:
            last = _last_segment(d.name)
            if last in pack.route_names or last in _HARMLESS_DECORATORS:
                continue        # `@auth.route(...)` is a route on a blueprint called `auth`
            if (_recognised(pack, "decorator", d.head)
                    and _standing(d.name, pack.guard_names, d.head[len(d.name):]) == "guard"):
                guards.append(_Guard(pack.kind, d.name, d.file_path, d.line))
            else:
                understood = False
        return tuple(guards), understood


def _peel(text: str, file_path: str, line_of) -> tuple[_Chain, str]:
    """`a(b(x), k=1)` -> (chain [a, b], "x"), for as long as each layer is a call with one plain argument.
    `line_of(layer text)` gives a layer's line. The chain is incomplete past _MAX_NESTING layers."""
    items: list[_Decorator] = []
    while not _FUNCTION_TEXT.match(text):
        split = _split_call(text, js=False)
        inner = [] if split is None else [a for a in split[1] if not _KEYWORD_ARG.match(a)]
        if len(inner) != 1:
            break
        if len(items) == _MAX_NESTING:
            return _Chain(tuple(items), False), text
        # Keyword arguments stay with the wrapper: `login_required(view, optional=True)`.
        options = ", ".join(a for a in split[1] if a is not inner[0])
        items.append(_Decorator(split[0] + (f"({options})" if options else ""), file_path, line_of(text)))
        text = inner[0]
    return _Chain(tuple(items)), text


class _Routes:
    """Reads the route registrations of every active guard pack, and finds their handlers."""

    def __init__(self, calls: dict[str, dict], methods: dict[str, dict], entries: set[str],
                 sites: dict[str, dict]) -> None:
        self.calls, self.methods, self.entries, self.sites = calls, methods, entries, sites
        self.by_name: dict[str, list[str]] = {}         # every function of the repo itself
        self.unnamed: dict[tuple, list[str]] = {}       # (file, line) -> functions Joern calls <lambda>N
        for full in sorted(methods):
            m = methods[full]
            if m.get("is_external"):
                continue
            self.by_name.setdefault(m.get("name") or "", []).append(full)
            if (m.get("name") or "").startswith("<lambda"):
                self.unnamed.setdefault((m.get("file_path"), m.get("line")), []).append(full)
        self.variables: dict[tuple[str, str], list[tuple[str, int, str]]] = {}      # (file, name) -> values
        self.properties: dict[str, list[tuple[str, int, str]]] = {}                 # property -> values
        for uid in sorted(calls):
            c = calls[uid]
            m = _ASSIGNED.match(c["code"]) if c["name"] == "<operator>.assignment" else None
            if m is None:
                continue
            value = (c["file_path"], c["line"], c["code"][m.end():].strip())
            if "." in m.group(1):
                self.properties.setdefault(_last_segment(m.group(1)), []).append(value)
            else:
                self.variables.setdefault((c["file_path"], m.group(1)), []).append(value)

    def _assigned_functions(self, name: str) -> set[str | None]:
        """The functions assigned to a property of this name. Joern calls the function of
        `this.show = (req, res) => {...}` `<lambda>N`, so its name is only in the assignment, on its own
        line. None stands for a value that is not a function we can point at."""
        return {self._assigned_function(name, *given) for given in self.properties.get(name, ())
                if not _binds_itself(name, given[2])}

    def _assigned_function(self, name: str, path: str, line: int, value: str) -> str | None:
        """The same for one assignment."""
        here = self.unnamed.get((path, line), [])
        named = [f for f in self.by_name.get(name, ()) if self.methods[f].get("file_path") == path]
        if not _INLINE_FUNCTION.match(value):
            return named[0] if value == name and len(named) == 1 else None      # `exports.show = show`
        if len(own := [f for f in named if self.methods[f].get("line") == line]) == 1:
            return own[0]               # `exports.show = (..) => ..`: this one Joern does name `show`
        if here:
            outer = min(here, key=len)          # functions inside it carry its full name as a prefix
            return outer if all(f == outer or f.startswith(outer + ":") for f in here) else None
        return None

    def aliases(self) -> dict[str, str]:
        """`<lambda>N` full name -> the one property it is assigned to: "validateLogin" for the function of
        `this.validateLogin = (..) => {..}`. A function that two properties seem to name gets none. An alias is a
        name, not an identity: functions in different files may share one."""
        found: dict[str, set[str]] = {}
        for name, values in self.properties.items():
            for path, line, value in values:
                if _NAMED_FUNCTION.match(value):
                    continue            # it has its own name, so a <lambda>N on this line is another function
                full = self._assigned_function(name, path, line, value)
                if full is not None and self.methods[full]["name"].startswith("<lambda"):
                    found.setdefault(full, set()).add(name)
        return {full: names.pop() for full, names in found.items() if len(names) == 1}

    def _hides(self, expr: str, file_path: str, standing: str | None, words: tuple[str, ...], depth: int = 0) -> bool:
        """True when what a name was given may hold a guard its own name does not show, or may not be the guard
        it is named after: `const show = requireAuth(..)`, `const chain = [isAuth, load]`,
        `const isAuth = strict ? a : b`. `standing` is None for a handler's name."""
        if depth > 5:
            return True
        values = self.properties.get(_last_segment(expr), ()) if "." in expr else self.variables.get((file_path, expr), ())
        for path, _, value in values:
            if _INLINE_FUNCTION.match(value) or value == expr or _binds_itself(_last_segment(expr), value):
                continue
            imported = _REQUIRED.fullmatch(value)
            if imported is not None and not imported.group(1):
                continue
            source = "module" + imported.group(1) if imported is not None else value
            if _DOTTED.fullmatch(source):
                if standing is not None and _standing(source, words) not in (standing, "plain"):
                    return True
                if _last_segment(source) != _last_segment(expr) or "." not in expr:
                    if self._hides(source, path, standing, words, depth + 1):
                        return True
                continue
            if _is_literal(value) and not value.startswith("/"):
                continue
            made = _split_call(value, js=True)
            if (standing == "guard" and made is not None and _DOTTED.fullmatch(made[0])
                    and GUARD_QUALIFIERS.isdisjoint(_tokens(made[0]))
                    and GUARD_OPTIONAL_ARGS.isdisjoint(_tokens(value))
                    and not _DISABLED.search(value)):
                continue        # const requireAuth = jwt({ secret })
            return True
        return False

    def registrations(self, packs: tuple[GuardPack, ...], annotations: dict[str, list[str]],
                      texts: dict[str, dict[str, str]] | None = None) -> list[_Registration]:
        """Every registration, tied to a handler or not, in a stable order."""
        out: set[_Registration] = set()
        decorators = self._decorators() if any(p.kind == "decorator" for p in packs) else {}
        for pack in packs:
            if pack.kind == "annotation":
                out.update(self._annotated(pack, annotations, texts or {}))
            elif pack.kind == "middleware" or pack.name == "django":
                read = self._middleware_call if pack.kind == "middleware" else self._path_call
                for uid in sorted(self.calls):
                    if self.calls[uid].get("name") in pack.route_names:
                        r = read(pack, self.calls[uid], self.sites.get(uid), decorators)
                        if r is not None:
                            out.add(r)
            else:
                out.update(self._route_decorators(pack, decorators))
        return sorted(out, key=_Registration.order)

    def _resolve(self, expr: str, file_path: str) -> str | None:
        """The one function a handler expression names, else None. Never a guess: every function of the repo
        with that name is a candidate, and for `users.index` so is every value given to a property `index`.
        Only a bare name may be settled by being the one in the calling file."""
        if not _DOTTED.fullmatch(expr):
            return None
        name = _last_segment(expr)
        found: set[str | None] = set(self.by_name.get(name, ()))
        if "." in expr:
            found |= self._assigned_functions(name)
        elif len(found) != 1:
            found = {f for f in found if self.methods[f].get("file_path") == file_path}
        return next(iter(found)) if len(found) == 1 else None

    def _handler(self, expr: str, call: dict, site: dict | None) -> str | None:
        """The handler's full name. The callback site names it exactly when the handler expression is the
        site's last function; an inline middleware before some other expression is not the handler."""
        if site is not None and (expr == site["arg_names"][-1] or _INLINE_FUNCTION.match(expr)):
            full = site["method_refs"][-1]
            return full if full in self.methods else None
        return self._resolve(expr, call["file_path"])

    def _middleware_call(self, pack: GuardPack, call: dict, site: dict | None,
                         _decorators) -> _Registration | None:
        """`app.get("/x", isAuth, handler)`: every argument between the path and the handler runs first."""
        whole = _split_call(call["code"], js=True)
        split = whole or _cut_call(call["code"])
        if split is None or _last_segment(split[0]) != call["name"]:
            return None
        head, args = split
        receiver = head.rpartition(".")[0]
        path, after_all = self._chained_path(pack, receiver)
        if path is None and args and (call["name"] != "use" or _is_literal(args[0]) or (
                args[0].startswith("[") and _is_literal(args[0][1:].lstrip()))):
            path = args.pop(0)
        if path is None:        # `app.use(mw)` installs middleware; it is not a route
            return None
        flat: list[str] = []
        for arg in args:
            flat += _split_group(arg, 0, True)[1] if arg.startswith("[") and arg.endswith("]") else [arg]
        expr = None             # stays None when the text was cut off: the handler is not in sight
        if whole is not None:
            if not flat or flat[-1].startswith("{") or _is_literal(flat[-1]):
                return None     # `app.get("title")`, `client.get("/x", {...})`: nothing here handles a request
            expr = flat.pop()
        understood = expr is not None and not after_all
        guards: list[_Guard] = []

        def add(name: str) -> None:
            guards.append(_Guard(pack.kind, " ".join(name.split()), call["file_path"], call["line"]))

        for arg in flat:
            standing = self._middleware(pack, arg, call["file_path"])
            if standing == "guard":
                named = _NAMED_FUNCTION.match(arg)
                add(named.group(1) if named else arg)
            understood = understood and standing != "unknown"
        handler = None
        if expr is not None:
            shape = _recognised(pack, "handler", expr)
            last = self._middleware(pack, expr, call["file_path"])
            wraps = shape == "wrapper" and last == "guard" and not GUARD_DEMANDS.isdisjoint(_tokens(_callee(expr)))
            if last == "guard" and not wraps:
                if call["name"] in ("use", "all"):
                    return None         # `router.use("/api", requireAuth)` installs protection; it serves nothing
                understood = False      # a guard where the handler should be
            target = expr
            if wraps:                   # requireAuth(ctl.show)
                add(expr)
                target = _split_call(expr, js=True)[1][0]
            elif shape in (None, "wrapper"):
                understood = False
                bound = _split_call(expr, js=True)
                if bound is not None and _last_segment(bound[0]) == "bind":
                    target = bound[0].rpartition(".")[0]        # ctl.show.bind(ctl) is still ctl.show
            if _DOTTED.fullmatch(target) and self._hides(target, call["file_path"], None, pack.guard_names):
                understood = False
            # Only the call's own last argument is in its callback site.
            handler = self._handler(target, call, site if target is expr else None)
        if call["name"] == "use" and not guards:
            understood = False          # what is mounted may guard itself
        if not self._is_route_call(call, path, receiver, handler):
            return None
        return _Registration(call["code"], call["file_path"], call["line"], call["column"],
                             None if path.startswith("/") else _first_string(path), _http_method(call["name"]),
                             tuple(dict.fromkeys(guards)), understood, handler)

    @staticmethod
    def _chained_path(pack: GuardPack, receiver: str) -> tuple[str | None, bool]:
        """The path of `router.route("/x").get(a).post(b)`, read back through the verbs before this one, and
        whether an `.all(...)` among them may guard it."""
        after_all = False
        for _ in range(_MAX_NESTING):
            split = _split_call(receiver, js=True)
            if split is None:
                break
            name = _last_segment(split[0])
            if name == "route":
                return ", ".join(split[1]), after_all
            if name not in pack.route_names:
                break
            after_all = after_all or name == "all"
            receiver = split[0].rpartition(".")[0]
        return None, False

    def _middleware(self, pack: GuardPack, expr: str, file_path: str) -> str:
        """"guard", "plain" or "unknown" for one argument that runs before the handler."""
        shape = _recognised(pack, "before", expr)
        if shape is None and _shape(expr, js=True) == "wrapper":
            shape = "call"      # `limit(options.max)`: here it is a call like any other
        if shape is None:
            return "unknown"
        if shape == "named function":
            standing = _standing(_NAMED_FUNCTION.match(expr).group(1), pack.guard_names)
            return standing if standing == "guard" else "unknown"       # its body is not read
        name = _callee(expr)
        standing = _standing(name, pack.guard_names, expr[len(name):])
        if standing != "unknown" and shape != "call" and self._hides(expr, file_path, standing, pack.guard_names):
            return "unknown"
        return standing

    def _is_route_call(self, call: dict, path: str, receiver: str, handler: str | None) -> bool:
        """`get` is also a cache's or an HTTP client's method. A route call is typed as Express's, or it has
        something that is a route path and either a receiver named like an app or a router, or a handler that
        is an entry point."""
        if str(call.get("method_full_name")).startswith("express"):
            return True
        text = _first_string(path)
        if call["name"] != "use" and not path.startswith("/") and (
                text is None or (text != "" and not text.startswith(("/", "*", "${")))):
            return False
        return handler in self.entries or not _ROUTER_WORDS.isdisjoint(_tokens(_callee(receiver)))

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
        if view is None or _PY_STRING.match(view) or _last_segment(_callee(view)) == "include":
            return None         # not a view, or a list of routes kept elsewhere
        wrappers, expr = _peel(view, call["file_path"], lambda _: call["line"])
        guards, understood = wrappers.read(pack)
        shape = _recognised(pack, "view", expr)
        if shape is None:
            return self._path(call, route, guards, False, None)
        # Past a wrapper we do not know, the view is not claimed either.
        handler = self._handler(expr, call, site) if understood else None
        if handler is None:     # its own decorators are out of sight, but a guard around it is not
            return self._path(call, route, guards, understood and bool(guards), None)
        own, clear = decorators.get(handler, _Chain()).read(pack)
        return self._path(call, route, guards + own, clear and not self._rebound(handler), handler)

    @staticmethod
    def _path(call: dict, route: str, guards: tuple[_Guard, ...], understood: bool,
              handler: str | None) -> _Registration:
        return _Registration(call["code"], call["file_path"], call["line"], call["column"], _first_string(route),
                             _http_method(call["name"]), guards, understood, handler)

    def _rebound(self, full: str) -> bool:
        """True when a view's name is given another value in its file: `show = login_required(show)`."""
        m = self.methods[full]
        return any(not re.search(r"\bdef \w+\(", value)
                   for _, _, value in self.variables.get((m.get("file_path"), m.get("name")), ()))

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
                    out.append(_Registration(d.head, d.file_path, d.line, 0, _first_string(split[1][0]),
                                             _http_method(name), *below.read(pack), full))
        return out

    def _annotated(self, pack: GuardPack, annotations: dict[str, list[str]],
                   texts: dict[str, dict[str, str]]) -> list[_Registration]:
        """Annotation names, and for the annotations whose argument decides, their text (`texts`). No route
        path is read."""
        out = []
        for full in sorted(annotations.keys() & self.methods.keys()):
            path, line = self.methods[full].get("file_path") or "<unknown>", self.methods[full].get("line") or 0
            guards, understood = [], True
            for a in annotations[full]:
                if a in pack.route_names or a in _HARMLESS_ANNOTATIONS:
                    continue
                if a in _UNREAD_ANNOTATIONS:
                    standing = _annotation_standing(a, texts.get(full, {}).get(a))
                    if standing == "guard":
                        guards.append(_Guard(pack.kind, a, path, line))
                    elif standing == "unknown":
                        understood = False
                    continue
                if (a not in _UNREAD_ANNOTATIONS and _recognised(pack, "annotation", a)
                        and _standing(a, pack.guard_names) == "guard"):
                    guards.append(_Guard(pack.kind, a, path, line))
                else:
                    understood = False
            out += [_Registration(f"{full} {a}", path, line, 0, None, _http_method(a.removesuffix("Mapping")),
                                  tuple(guards), understood, full)
                    for a in annotations[full] if a in pack.route_names]
        return out


def _emit_routes(out: Batch, registrations: list[_Registration]) -> None:
    """Emit one Route per registration, with HANDLED_BY to its handler when that is known."""
    rows: dict[str, _Registration] = {}
    for r in registrations:
        rows.setdefault(_route_uid(out.scan_id, r), r)
    for uid in sorted(rows):
        r = rows[uid]
        out.emit_node("Route", {"uid": uid, "http_method": r.http_method, "route": r.route,
                                "guarded": r.guarded, "file_path": r.file_path, "line": r.line})
    for uid in sorted(rows):
        if rows[uid].handler is not None:
            out.emit_edge("HANDLED_BY", "Route", {"uid": uid}, "CpgMethod", {"full_name": rows[uid].handler})


def _route_uid(scan_id: str, r: _Registration) -> str:
    return synthesize_uid(scan_id, "ROUTE", r.file_path, r.line, r.column, r.code)


def _emit_guards(out: Batch, registrations: list[_Registration], entry_uid: dict[str, str]) -> None:
    """Emit each Guard once, with GUARDS to every Route it is on and to the EntryPoint behind it."""
    nodes: dict[str, _Guard] = {}
    links: set[tuple[str, str, str]] = set()
    for r in registrations:
        for g in r.guards:
            guard_uid = synthesize_uid(out.scan_id, "GUARD", g.file_path, g.line, 0, g.name)
            nodes.setdefault(guard_uid, g)
            links.add((guard_uid, "Route", _route_uid(out.scan_id, r)))
            if r.handler in entry_uid:
                links.add((guard_uid, "EntryPoint", entry_uid[r.handler]))
    for uid in sorted(nodes):
        g = nodes[uid]
        out.emit_node("Guard", {"uid": uid, "kind": g.kind, "name": g.name,
                                "file_path": g.file_path, "line": g.line})
    for guard_uid, label, uid in sorted(links):
        out.emit_edge("GUARDS", "Guard", {"uid": guard_uid}, label, {"uid": uid})


def _entry_props(entry_uid: dict[str, str], registrations: list[_Registration]) -> list[dict]:
    """The EntryPoint rows. An entry point's route and method are those of the first registration that has
    its `guarded` value, so the row is true as written."""
    by_handler: dict[str, list[_Registration]] = {}
    for r in registrations:
        if r.handler in entry_uid:
            by_handler.setdefault(r.handler, []).append(r)
    rows = []
    for full, uid in entry_uid.items():
        found = by_handler.get(full, [])
        guarded = combine_guarded(r.guarded for r in found)
        first = next((r for r in found if r.guarded == guarded), None)
        rows.append({"uid": uid, "http_method": first and first.http_method,
                     "route": first and first.route, "guarded": guarded})
    return sorted(rows, key=lambda r: r["uid"])


# ─────────────────────────────── flow level ───────────────────────────────
def flow_level(flows: list[dict], call_props: dict[str, dict],
               entry_of: dict[str, dict]) -> tuple[list[dict], list[tuple]]:
    """(flow_props, edges) for candidate flows `{"uid", "source_uid", "sink_uid", "path_uids": [..]}`.
    `call_props` holds the call roles by call uid; `entry_of` maps a source call uid to props with the
    `guarded` of the function that contains it: build it with `entry_of_calls`, in a refresh too.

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


def entry_of_calls(contains, entries: dict[str, dict], handled) -> dict[str, dict]:
    """`flow_level`'s `entry_of`: call uid -> props with the `guarded` of the function holding the call. The
    routes a function handles come first; one without routes uses its entry point.

      contains  (method full_name, call uid) pairs, from CONTAINS_CALL
      entries   method full_name -> the props of its EntryPoint
      handled   (method full_name, Route.guarded) pairs, one per HANDLED_BY edge

    A build and a refresh from the graph must both use this, so they agree on every flow."""
    states: dict[str, list[str]] = {}
    for full, guarded in handled:
        states.setdefault(full, []).append(guarded)
    out: dict[str, dict] = {}
    for full, call in sorted((f, c) for f, c in contains if f in states or f in entries):
        props = dict(entries.get(full, {}))
        if full in states:
            props["guarded"] = combine_guarded(states[full])
        out.setdefault(call, props)
    return out


# ─────────────────────────────── zoom levels ───────────────────────────────
SUMMARY_TEMPLATE = ("{n_functions} functions, {n_entry_points} entry points ({n_unguarded} unguarded, "
                    "{n_guard_unknown} unknown), {n_sinks} sinks, {n_flows} flows")
ROUTES_CLAUSE = ", {n_routes} routes ({n_routes_unguarded} unguarded, {n_routes_guard_unknown} unknown)"
_COUNTS = ("n_functions", "n_entry_points", "n_unguarded", "n_guard_unknown", "n_sources", "n_sinks", "n_flows",
           "n_routes", "n_routes_unguarded", "n_routes_guard_unknown")


@dataclass
class _Tally:
    counts: Counter = field(default_factory=Counter)
    sinks: Counter = field(default_factory=Counter)     # category -> name-matched sink calls

    def add(self, other: _Tally) -> None:
        self.counts.update(other.counts)
        self.sinks.update(other.sinks)

    def props(self) -> dict:
        counts = {k: self.counts[k] for k in _COUNTS}
        summary = SUMMARY_TEMPLATE.format(**counts)
        if counts["n_routes"]:
            summary += ROUTES_CLAUSE.format(**counts)
        return {**counts, "sink_counts": json.dumps(self.sinks, sort_keys=True), "summary": summary}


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
           flows: list[dict],
           registrations: list[_Registration]) -> tuple[dict[str, _Tally], dict[str, _Tally]]:
    """(by function full name, by file path). A call counts at its function and at its own file, so one
    outside every function still counts at the file; a flow counts where its sink is. A route counts at the
    file that registers it and at the function that handles it."""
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
    for r in {_route_uid(batch.scan_id, r): r for r in reversed(registrations)}.values():
        one = _Tally(Counter(n_routes=1, n_routes_unguarded=int(r.guarded == "false"),
                             n_routes_guard_unknown=int(r.guarded == "unknown")))
        by_file.setdefault(r.file_path, _Tally()).add(one)
        if r.handler is not None:
            at_method(r.handler, one)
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


def _method_props(methods: dict[str, dict], envelope: dict, by_method: dict[str, _Tally],
                  aliases: dict[str, str]) -> list[dict]:
    """End lines, and an alias and counts for the repo's own functions. A library function gets no counts: it
    is not part of the repo's totals. A None is not stored: Neo4j has no null properties."""
    ends = {n["props"].get("FULL_NAME"): n["props"]["LINE_NUMBER_END"] for n in envelope["nodes"]
            if n["label"] == "METHOD" and n["props"].get("LINE_NUMBER_END") is not None}
    return [{"full_name": full, "line_end": ends.get(full),
             **({} if methods[full].get("is_external") else
                {"alias": aliases.get(full), **by_method[full].props()})}
            for full in sorted(methods)]


# ─────────────────────────────── the plan ───────────────────────────────
def _taint_layer(out: Batch, batch: Batch, envelope: dict, tables: dict, uid_of: dict, calls: dict,
                 methods: dict, call_props: list[dict], entry_uid: dict[str, str], entry_props: list[dict],
                 registrations: list[_Registration], stored_hints: tuple[str, ...] = (),
                 sink_hints: dict[str, tuple[str, ...]] | None = None) -> list[dict]:
    """Emit the taint layer (graph/taintflow.py) into `out`, set `reads_input` on the call rows, and return
    the CpgParameter rows."""
    by_uid = {row["uid"]: row for row in entry_props}
    sink_hints = sink_hints or {}
    states: dict[str, list[str]] = {}
    for r in registrations:
        if r.handler is not None:
            states.setdefault(r.handler, []).append(r.guarded)
    guard_of = {full: by_uid[uid].get("guarded") or "unknown" for full, uid in entry_uid.items()}
    guard_of.update({full: combine_guarded(found) for full, found in states.items()})
    method_of_call = {}
    for rtype, _, fk, _, tk, _ in batch.edges:
        if rtype == "CONTAINS_CALL":
            method_of_call.setdefault(tk["uid"], fk["full_name"])
    layer = taintflow.plan(
        batch.scan_id, tables, envelope=envelope, uid_of=uid_of, param_uid=param_uid, calls=calls,
        call_rows=call_props, methods=methods, method_of_call=method_of_call,
        source_methods=set(entry_uid) | set(states), guard_of=guard_of,
        stored=frozenset(uid for uid, c in calls.items()
                         if any(names_stored(h, c.get("name") or "", c.get("code") or "",
                                             c.get("method_full_name") or "") for h in stored_hints)),
        typed_sinks=frozenset(
            row["uid"] for row in call_props
            if row.get("sink_match") == "name" and row.get("sink_category") in sink_hints
            and any(_names_type(h, calls[row["uid"]].get("method_full_name") or "")
                    for h in sink_hints[row["sink_category"]])))
    for row in call_props:
        row["reads_input"] = row["uid"] in layer["reads"]
    have_params = {p["uid"] for label, p in batch.nodes if label == "CpgParameter"}
    for from_label, src, dst, props in layer["taints"]:
        if from_label == "CpgCall" or src in have_params:
            out.emit_edge("TAINTS", from_label, {"uid": src}, "CpgCall", {"uid": dst}, props)
    for flow in layer["flows"]:
        out.emit_node("TaintFlow", flow)
    for rtype, flow_uid, to_label, to_uid, props in layer["edges"]:
        if to_label == "CpgCall" or to_uid in have_params:
            out.emit_edge(rtype, "TaintFlow", {"uid": flow_uid}, to_label, {"uid": to_uid}, props)
    return [row for row in layer["params"] if row["uid"] in have_params]


def build_plan(batch: Batch, envelope: dict, profile: Profile, repo_path: str) -> OverlayPlan:
    """The overlay for one scan. Pure over its inputs apart from reading the repo's framework markers;
    `batch` and `envelope` are only read. Every list is in a stable order.

    `envelope["taint_tables"]` (the streaming build's `taint_out["tables"]`, put there by `graph_build`) adds
    the taint layer: `reads_input`, TAINTS edges and TaintFlow nodes, and `taint_layer` on the Repo node.
    Without it, as in a legacy `--no-stream` build, the scan has none."""
    taint_tables = envelope.get("taint_tables")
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
    reader = _Routes(calls, methods, set(entry_uid), sites)
    registrations = reader.registrations(vocab.packs, envelope.get("method_annotations", {}),
                                         envelope.get("method_annotation_text"))
    _emit_guards(out, registrations, entry_uid)
    _emit_routes(out, registrations)
    entry_props = _entry_props(entry_uid, registrations)
    call_props = _call_props(calls, batch, vocab)
    flows = _batch_flows(batch)
    by_uid = {row["uid"]: row for row in entry_props}
    entry_of = entry_of_calls(
        ((fk["full_name"], tk["uid"]) for rtype, _, fk, _, tk, _ in batch.edges if rtype == "CONTAINS_CALL"),
        {full: by_uid[uid] for full, uid in entry_uid.items()},
        ((r.handler, r.guarded) for r in registrations if r.handler is not None))
    flow_props, flow_edges = flow_level(flows, {r["uid"]: r for r in call_props},
                                        entry_of)
    for edge in flow_edges:
        out.emit_edge(*edge)
    by_method, by_file = _tally(batch, calls, methods, call_props, entry_uid, entry_props, flows,
                                registrations)
    file_props = _emit_zoom(out, batch, by_file, repo_path)
    param_props: list[dict] = []
    if taint_tables is not None:
        param_props = _taint_layer(out, batch, envelope, taint_tables, uid_of, calls, methods, call_props,
                                   entry_uid, entry_props, registrations, vocab.stored_hints, vocab.sink_hints)
        for label, props in out.nodes:
            if label == "Repo":
                props["taint_layer"] = True
    return OverlayPlan(
        scan_id=batch.scan_id,
        method_props=_method_props(methods, envelope, by_method, reader.aliases()),
        call_props=call_props,
        file_props=file_props,
        entry_props=entry_props,
        flow_props=flow_props,
        flows_to_props=_flows_to_props(uid_of, envelope),
        param_props=param_props,
        nodes=out.nodes,
        edges=out.edges,
    )
