"""The overlay plan, levels 0 and 1: call roles, parameters, flow provenance, entry points, guards.

No JVM, no Neo4j: every envelope is hand-built in the shape `joern_adapter.project_graphson` returns,
and normalized by the real `normalize`. The JS and Python call texts are copied from the shapes Joern
gives for NodeGoat and PyGoat.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import time

import pytest

from orion.graph import joern_adapter, overlay, profiles, schema

SID = "s" * 40


class Env:
    """A small envelope builder. `call` ids count up from 1000 in the order written."""

    def __init__(self):
        self.nodes, self.edges, self.entries, self.sites, self.annotations = [], [], [], [], {}
        self._id = 0
        self._call = 1000

    def method(self, full, name, path, line=1, end=None, entry=True):
        self._id += 1
        props = {"FULL_NAME": full, "NAME": name, "IS_EXTERNAL": False, "FILENAME": path, "LINE_NUMBER": line}
        if end is not None:
            props["LINE_NUMBER_END"] = end
        self.nodes.append({"label": "METHOD", "id": self._id, "props": props})
        if entry:
            self.entries.append(full)
        return full

    def param(self, method_full, name, line=1):
        self._id += 1
        self.nodes.append({"label": "METHOD_PARAMETER_IN", "id": self._id, "props": {
            "NAME": name, "INDEX": 1, "LINE_NUMBER": line, "CODE": name, "method_full_name": method_full}})
        return self.nodes[-1]["props"]

    def call(self, name, code, path="routes.js", line=1, refs=(), full="<unknownFullName>"):
        """`refs` are (method full name, argument text) pairs: the call becomes a callback site."""
        self._call += 1
        self.nodes.append({"label": "CALL", "id": self._call, "props": {
            "NAME": name, "CODE": code, "METHOD_FULL_NAME": full, "LINE_NUMBER": line,
            "COLUMN_NUMBER": 1, "file_path": path}})
        if refs:
            self.sites.append({"call": self._call, "method_refs": [r for r, _ in refs],
                               "arg_names": [a for _, a in refs]})
        return self._call

    def flow(self, out, in_, arg_index, provenance):
        self.edges.append({"label": "FLOWS_TO", "out": out, "in": in_, "arg_index": arg_index,
                           "provenance": provenance})

    def build(self):
        return {"nodes": self.nodes, "edges": self.edges, "entry_methods": sorted(self.entries),
                "callback_sites": self.sites, "method_annotations": self.annotations}

    def uid(self, call_id):
        return joern_adapter.call_uid(SID, next(n["props"] for n in self.nodes if n["id"] == call_id))


def _plan(env, repo, profile=profiles.EXPRESS):
    envelope = env.build()
    return overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profile, str(repo))


def _entry(plan, full):
    uid = schema.synthesize_uid(SID, "ENTRYPOINT", full, 0, 0, "structural")
    return next(e for e in plan.entry_props if e["uid"] == uid)


def _guards(plan):
    return [p for label, p in plan.nodes if label == "Guard"]


@pytest.fixture
def express_repo(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "4"}}))
    return tmp_path


@pytest.fixture
def flask_repo(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==3.0\n")
    return tmp_path


@pytest.fixture
def django_repo(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==4.0\n")
    return tmp_path


@pytest.fixture
def spring_repo(tmp_path):
    (tmp_path / "pom.xml").write_text("<artifactId>spring-boot-starter-web</artifactId>")
    return tmp_path


def _express_env():
    """Two callback sites with inline named functions, one of them guarded."""
    e = Env()
    e.method("a.js::isAuth", "isAuth", "a.js", 2, 4)
    e.method("a.js::show", "show", "a.js", 6, 9)
    e.method("a.js::open", "open", "a.js", 11)
    e.param("a.js::show", "req", 6)
    e.call("get", 'app.get("/x", isAuth, show)', "a.js", 20,
           refs=[("a.js::isAuth", "isAuth"), ("a.js::show", "show")])
    e.call("post", 'app.post("/open", open)', "a.js", 21, refs=[("a.js::open", "open")])
    return e


ENVELOPE = _express_env().build()
BATCH = joern_adapter.normalize(ENVELOPE, SID)


# ─────────────────────────────── classify_sink ───────────────────────────────
def test_name_match_beats_text_match():
    hints = {"code_exec": ("exec",), "log": ("log",)}
    assert overlay.classify_sink("exec", "child.exec(cmd)", hints) == ("code_exec", "name")
    assert overlay.classify_sink("execute", "db.execute(q)", hints) == ("code_exec", "text")
    assert overlay.classify_sink("login", "login(user)", hints) == ("log", "text")
    assert overlay.classify_sink("render", "res.render(v)", hints) is None


def test_name_match_uses_the_last_segment_without_its_paren():
    hints = {"path": ("os.path.join", "open("), "log": ("log",)}
    assert overlay.classify_sink("JOIN", "OS.path.join(a)", hints) == ("path", "name")
    assert overlay.classify_sink("open", "open(p)", hints) == ("path", "name")


def test_a_name_match_beats_any_text_match():
    # The call is `log`; the `eval` inside it is a call of its own, with its own role.
    hints = {"log": ("log",), "code_exec": ("eval",)}
    assert overlay.classify_sink("log", "log(eval(x))", hints) == ("log", "name")
    # `execute` is an SQL call, though "exec" is in its name (gap 7).
    hints = {"code_exec": ("exec",), "sql": ("execute",)}
    assert overlay.classify_sink("execute", "db.execute(q)", hints) == ("sql", "name")
    hints = {"sql": ("query",), "nosql": ("find",)}
    assert overlay.classify_sink("find", "find(query)", hints) == ("nosql", "name")
    # Among several names the most severe kind wins.
    hints = {"log": ("run",), "code_exec": ("run",)}
    assert overlay.classify_sink("run", "run(x)", hints) == ("code_exec", "name")


def test_a_capitalised_hint_names_the_type_the_method_belongs_to():
    hints = {"xxe": ("DocumentBuilder",), "path": ("FileInputStream", "open(")}
    parse = "javax.xml.parsers.DocumentBuilder.parse:org.w3c.dom.Document(java.io.InputStream)"
    assert overlay.classify_sink("parse", "builder.parse(in)", hints, parse) == ("xxe", "name")
    init = "java.io.FileInputStream.<init>:void(java.lang.String)"
    assert overlay.classify_sink("<init>", "new FileInputStream(p)", hints, init) == ("path", "name")
    # The factory is another type, and a lower-case hint never names a type.
    factory = "javax.xml.parsers.DocumentBuilderFactory.newInstance:javax.xml.parsers.DocumentBuilderFactory()"
    assert overlay.classify_sink("newInstance", "DocumentBuilderFactory.newInstance()", hints, factory) == ("xxe", "text")
    assert overlay.classify_sink("read", "f.read()", hints, "pkg.open.read:void()") is None
    assert overlay._declaring_type("app.js::program:query") == ""


def test_a_dotted_hint_needs_its_qualifier_for_a_name_match():
    hints = {"ssrf": ("requests.get", "axios")}
    assert overlay.classify_sink("get", "requests.get(url)", hints) == ("ssrf", "name")
    assert overlay.classify_sink("get", "Requests.GET(url)", hints) == ("ssrf", "name")
    assert overlay.classify_sink("get", "needle.get(url)", hints) is None
    # The whole hint in the code is not enough: the call itself must have the hint's name.
    assert overlay.classify_sink("send", "send(requests.get(url))", hints) == ("ssrf", "text")
    # Without its qualifier the hint falls through to the text rule, which other hints may still meet.
    assert overlay.classify_sink("get", "axios.create().get(url)", hints) == ("ssrf", "text")
    assert overlay.classify_sink("get", "needle.get(url)", {"ssrf": ("requests.get",), "log": ("get",)}) == (
        "log", "name")


def test_a_hint_with_an_empty_last_segment_matches_no_name():
    assert overlay.classify_sink("", "x", {"path": ("validator.",)}) is None


# ─────────────────────────────── levels 0 and 1 ───────────────────────────────
def test_call_roles(tmp_path):
    e = Env()
    src = e.call("exec", "child.exec(cmd)", line=1)
    mid = e.call("parseInt", "parseInt(x)", line=2)
    other = e.call("frob", "frob(x)", line=3)
    e.flow(src, src, 1, "inferred")
    e.flow(src, mid, 1, "proven")
    rows = {r["uid"]: r for r in _plan(e, tmp_path).call_props}
    assert rows[e.uid(src)] == {"uid": e.uid(src), "is_source": True, "reads_input": False, "sink_category": "code_exec",
                                "sink_match": "name", "is_sanitizer": False}
    assert rows[e.uid(mid)]["is_source"] is False and rows[e.uid(mid)]["is_sanitizer"] is True
    assert rows[e.uid(other)] == {"uid": e.uid(other), "is_source": False, "reads_input": False, "sink_category": None,
                                  "sink_match": None, "is_sanitizer": False}


def test_sanitizer_is_a_name_match_only(tmp_path):
    e = Env()
    inside = e.call("frob", "frob(escape(x))")
    assert {r["uid"]: r["is_sanitizer"] for r in _plan(e, tmp_path).call_props} == {e.uid(inside): False}


@pytest.mark.parametrize("name, code, want", [
    ("clean", "bleach.clean(x)", True),
    ("clean", "form.clean()", False),
    ("clean", "Bleach.Clean(x)", True),
    ("Number", "Number(x)", True),                  # a trailing "(" is not a qualifier
    ("escape", "anything.escape(x)", True),         # an undotted hint needs none
    ("isEmail", "validator.isEmail(x)", True),      # "validator." covers all its functions
    ("isEmail", "form.isEmail(x)", False),
    ("save", "db.save(validator.trim(x))", False),  # the call itself is not validator's
])
def test_dotted_sanitizer_hints_need_their_qualifier(tmp_path, name, code, want):
    e = Env()
    e.call(name, code)
    assert [r["is_sanitizer"] for r in _plan(e, tmp_path).call_props] == [want]


def test_method_props_carry_the_end_line():
    plan = overlay.build_plan(BATCH, ENVELOPE, profiles.GENERIC, "/nonexistent")
    assert [{k: r[k] for k in ("full_name", "line_end")} for r in plan.method_props] == [
        {"full_name": "a.js::isAuth", "line_end": 4}, {"full_name": "a.js::open", "line_end": None},
        {"full_name": "a.js::show", "line_end": 9}]
    assert plan.scan_id == SID and plan.file_props == [] and plan.flow_props == []


@pytest.mark.parametrize("ends", [(9, None), (None, 9)])
def test_a_repeated_method_keeps_its_known_end_line(tmp_path, ends):
    e = Env()
    for end in ends:
        e.method("a.js::h", "h", "a.js", 1, end)
    assert [r["line_end"] for r in _plan(e, tmp_path).method_props] == [9]


def test_has_param_edges(tmp_path):
    e = Env()
    e.method("a.js::h", "h", "a.js")
    e.method("b.js::h", "h", "b.js")
    pa, pb = e.param("a.js::h", "req"), e.param("b.js::h", "req")
    orphan = e.param("gone.js::h", "req")
    edges = [x for x in _plan(e, tmp_path).edges if x[0] == "HAS_PARAM"]
    assert sorted(edges, key=str) == sorted((
        ("HAS_PARAM", "CpgMethod", {"full_name": full, "scan_id": SID},
         "CpgParameter", {"uid": joern_adapter.param_uid(SID, p), "scan_id": SID}, {"scan_id": SID})
        for full, p in (("a.js::h", pa), ("b.js::h", pb))), key=str)
    assert joern_adapter.param_uid(SID, orphan) not in str(edges)


def test_flow_provenance_is_copied_for_every_flows_to_edge(tmp_path):
    e = Env()
    a, b = e.call("a", "a()", line=1), e.call("b", "b(x)", line=2)
    e.flow(a, b, 1, "proven")
    e.flow(a, b, 2, "inferred")
    e.flow(b, b, None, "inferred")
    rows = _plan(e, tmp_path).flows_to_props
    ua, ub = e.uid(a), e.uid(b)
    assert sorted(rows, key=str) == sorted([
        {"src": ua, "dst": ub, "arg_index": 1, "provenance": "proven"},
        {"src": ua, "dst": ub, "arg_index": 2, "provenance": "inferred"},
        {"src": ub, "dst": ub, "arg_index": None, "provenance": "inferred"}], key=str)


# ─────────────────────────────── guards: callback sites ───────────────────────────────
def test_no_pack_means_guards_unknown(tmp_path):
    plan = overlay.build_plan(BATCH, ENVELOPE, profiles.GENERIC, str(tmp_path))
    assert {e["guarded"] for e in plan.entry_props} == {"unknown"}
    assert not [n for n in plan.nodes if n[0] == "Guard"]


def test_callback_site_guard(express_repo):
    plan = _plan(_express_env(), express_repo)
    show, open_ = _entry(plan, "a.js::show"), _entry(plan, "a.js::open")
    assert show == {"uid": show["uid"], "http_method": "GET", "route": "/x", "guarded": "true"}
    assert open_ == {"uid": open_["uid"], "http_method": "POST", "route": "/open", "guarded": "false"}
    assert _entry(plan, "a.js::isAuth")["guarded"] == "unknown"
    uid = schema.synthesize_uid(SID, "GUARD", "a.js", 20, 0, "isAuth")
    assert _guards(plan) == [{"uid": uid, "kind": "middleware", "name": "isAuth",
                              "file_path": "a.js", "line": 20, "scan_id": SID}]
    assert [x for x in plan.edges if x[0] == "GUARDS" and x[3] == "EntryPoint"] == [
        ("GUARDS", "Guard", {"uid": uid, "scan_id": SID},
         "EntryPoint", {"uid": show["uid"], "scan_id": SID}, {"scan_id": SID})]


def test_named_guard_before_an_inline_handler_is_seen(express_repo):
    """Only the inline function is a METHOD_REF, so the guard is visible in the call text alone."""
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.call("get", 'app.get("/x", isLoggedIn, function show(req, res) {\n  // don\'t, (ever\n  res.send("login");\n})',
           refs=[("a.js::show", "show")])
    plan = _plan(e, express_repo)
    assert _entry(plan, "a.js::show")["guarded"] == "true"
    assert [g["name"] for g in _guards(plan)] == ["isLoggedIn"]


def test_inline_guard_before_a_named_handler_is_not_taken_for_the_handler(express_repo):
    e = Env()
    e.method("a.js::requireAuth", "requireAuth", "a.js")
    e.method("a.js::show", "show", "a.js")
    e.call("get", 'app.get("/x", function requireAuth(q, r, n) { n(); }, ctl.show)',
           refs=[("a.js::requireAuth", "requireAuth")])
    plan = _plan(e, express_repo)
    assert _entry(plan, "a.js::show")["guarded"] == "true"
    assert _entry(plan, "a.js::requireAuth")["guarded"] == "unknown"
    assert [g["name"] for g in _guards(plan)] == ["requireAuth"]


def test_cut_off_call_text_never_says_unguarded(express_repo):
    """Joern's JS frontend cuts long call text at about 1000 characters."""
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.call("get", 'app.get("/x", isLoggedIn, function show(req, res) { const afterTax = par...',
           refs=[("a.js::show", "show")])
    row = _entry(_plan(e, express_repo), "a.js::show")
    assert (row["guarded"], row["route"]) == ("unknown", None)


# ─────────────────────────────── guards: named middleware ───────────────────────────────
def test_express_routes_with_named_middleware(express_repo):
    e = Env()
    for name in ("displayWelcomePage", "displayLoginPage", "prepareUserData"):
        e.method(f"app/routes/session.js::program:SessionHandler:{name}", name, "app/routes/session.js")
    e.call("get", 'app.get("/dashboard", isLoggedIn, sessionHandler.displayWelcomePage)',
           "app/routes/index.js", 44)
    e.call("get", 'app.get("/login", sessionHandler.displayLoginPage)', "app/routes/index.js", 33)
    plan = _plan(e, express_repo)
    pre = "app/routes/session.js::program:SessionHandler:"
    guarded, plain, lost = (_entry(plan, pre + n) for n in
                            ("displayWelcomePage", "displayLoginPage", "prepareUserData"))
    assert (guarded["guarded"], guarded["route"], guarded["http_method"]) == ("true", "/dashboard", "GET")
    # "/login" holds a guard word, but a route path is not a guard.
    assert (plain["guarded"], plain["route"], plain["http_method"]) == ("false", "/login", "GET")
    assert (lost["guarded"], lost["route"], lost["http_method"]) == ("unknown", None, None)
    uid = schema.synthesize_uid(SID, "GUARD", "app/routes/index.js", 44, 0, "isLoggedIn")
    assert [g["uid"] for g in _guards(plan)] == [uid]
    assert [(x[2]["uid"], x[4]["uid"]) for x in plan.edges
            if x[0] == "GUARDS" and x[3] == "EntryPoint"] == [(uid, guarded["uid"])]


def test_handler_needs_a_unique_name(express_repo):
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.method("b.js::show", "show", "b.js")
    e.call("get", 'app.get("/far", ctl.show)', "routes.js", 1)
    assert {x["guarded"] for x in _plan(e, express_repo).entry_props} == {"unknown"}
    e.call("get", 'app.get("/near", show)', "b.js", 2)       # same file makes it unique
    plan = _plan(e, express_repo)
    assert _entry(plan, "a.js::show")["guarded"] == "unknown"
    assert (_entry(plan, "b.js::show")["guarded"], _entry(plan, "b.js::show")["route"]) == ("false", "/near")


@pytest.mark.parametrize("name, code, want", [
    ("use", "app.use('/x', jwtCheck, show)", ("true", "/x", None, ["jwtCheck"])),
    ("use", "app.use(jwtCheck, show)", ("unknown", None, None, [])),    # middleware, not a route
    ("use", "app.use(show)", ("unknown", None, None, [])),
    ("all", "app.all('/x', show)", ("false", "/x", None, [])),
    ("get", "router.route('/x').get(isAdmin, show)", ("true", "/x", "GET", ["isAdmin"])),
    ("get", "app.get('/x', [isAuth, load], show)", ("true", "/x", "GET", ["isAuth"])),
    ("get", "app.get('/x', passport.authenticate('jwt', { session: false }), show)",
     ("true", "/x", "GET", ["passport.authenticate('jwt', { session: false })"])),
    ("get", "app.get(`/x/${ids[`a)`]}`, isAuth, show)", ("true", "/x/${ids[`a)`]}", "GET", ["isAuth"])),
    ("get", r"app.get(/^\/login\/(\d+),/, show)", ("false", None, "GET", [])),
    ("get", "app.get('/x', wrap(show))", ("unknown", None, None, [])),
    ("get", "app.get('/x', isAuth, show", ("unknown", None, None, [])),
    ("get", "cache.get(sessionKey, show)", ("unknown", None, None, [])),
    ("get", "needle.get('http://h/x', { token: t }, show)", ("unknown", None, None, [])),
    ("get", "app.get('/x')", ("unknown", None, None, [])),
    ("get", "app.get(" + "`${" * 5000 + "}`" * 5000 + ", show)", ("unknown", None, None, [])),
])
def test_middleware_call_shapes(express_repo, name, code, want):
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.call(name, code)
    plan = _plan(e, express_repo)
    row = _entry(plan, "a.js::show")
    assert (row["guarded"], row["route"], row["http_method"], [g["name"] for g in _guards(plan)]) == want


def test_a_typed_express_call_needs_no_path_literal(express_repo):
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.call("get", "router.get(routes.login, show)", full="express:Router:<returnValue>:get")
    row = _entry(_plan(e, express_repo), "a.js::show")
    assert (row["guarded"], row["route"], row["http_method"]) == ("false", None, "GET")


def test_one_open_route_leaves_the_handler_open(express_repo):
    """NodeGoat serves one handler at "/" (no guard) and at "/dashboard" (guarded): there is an open way in.
    The route shown is the one that decides the value."""
    e = Env()
    e.method("s.js::welcome", "welcome", "s.js")
    e.call("get", 'app.get("/a-dashboard", isLoggedIn, s.welcome)', line=4)
    e.call("post", 'app.post("/", s.welcome)', line=30)
    e.call("get", 'app.get("/later", s.welcome)', line=31)
    plan = _plan(e, express_repo)
    row = _entry(plan, "s.js::welcome")
    assert (row["guarded"], row["route"], row["http_method"]) == ("false", "/", "POST")
    assert [g["name"] for g in _guards(plan)] == ["isLoggedIn"]


def test_every_route_guarded_is_guarded(express_repo):
    e = Env()
    e.method("s.js::welcome", "welcome", "s.js")
    e.call("get", 'app.get("/b", isLoggedIn, s.welcome)', line=44)
    e.call("get", 'app.get("/a", isAdmin, s.welcome)', line=30)
    row = _entry(_plan(e, express_repo), "s.js::welcome")
    assert (row["guarded"], row["route"]) == ("true", "/a")


def test_a_dotted_handler_is_never_settled_by_the_calling_file(express_repo):
    e = Env()
    e.method("a.js::index", "index", "a.js")
    e.method("users.js::index", "index", "users.js")
    e.call("get", "app.get('/u', isAuth, users.index)", "a.js")
    plan = _plan(e, express_repo)
    assert {x["guarded"] for x in plan.entry_props} == {"unknown"}


@pytest.mark.parametrize("last", ["wrap(show)", "ctl.missing"])
def test_an_inline_middleware_is_not_the_handler_of_an_unresolved_route(express_repo, last):
    e = Env()
    e.method("a.js::mw", "mw", "a.js")
    e.call("get", "app.get('/x', function mw(q, r, n) { n() }, " + last + ")", refs=[("a.js::mw", "mw")])
    assert _entry(_plan(e, express_repo), "a.js::mw") == {
        "uid": schema.synthesize_uid(SID, "ENTRYPOINT", "a.js::mw", 0, 0, "structural"),
        "guarded": "unknown", "route": None, "http_method": None}


@pytest.mark.parametrize("middleware, guard", [
    ("isLoggedIn", True), ("requireAuth", True), ("checkPermissions", True),
    ("passport.authenticate('x')", True), ("ensure_authenticated", True), ("isJWTValid", True),
    ("requireRole('editor')", True), ("authorize(['a'])", True), ("mw.authorization", True),
    ("loadAuthor", False), ("rateLimit({message: 'login later'})", False), ("validate({token: String})", False),
    ("tokenize", False), ("badmin", False), ("log('auth')", False),
])
def test_guard_words_match_whole_words_of_the_callee(express_repo, middleware, guard):
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.call("get", f"app.get('/x', {middleware}, show)")
    assert _entry(_plan(e, express_repo), "a.js::show")["guarded"] == ("true" if guard else "false")


@pytest.mark.parametrize("middleware", [
    # the guard word is not in the last segment
    "authController.validate", "OAuth.check", "passport.initialize()",
    # a word that turns the meaning round, or names something else
    "loginLimiter", "optionalAuth", "redirectIfAuthenticated", "isNotLoggedIn", "csrfToken", "auth.optional",
    "validateLogin", "loadSession", "session({ secret })",
    # a guard told to let everyone in
    "passport.authenticate(['jwt', 'anonymous'])", "jwt({ secret, credentialsRequired: false })",
    "authorizedOnly({ enabled: false })", "authAny",
    # sounds like protection, but no pack lists it
    "ensureUser", "restrictTo('admin')",
    # names that cannot be read
    "require('./auth').isLoggedIn", "mw['isAuth']", "(isAuth)", "new Auth().check", "...before", "strict ? isAuth : skip",
    "(q, r, n) => check(q) && n()", "function mw(q, r, n) { n() }", "makeAuth()()", "isAuth.bind(this)",
])
def test_middleware_that_may_be_a_guard_is_unknown(express_repo, middleware):
    e = Env()
    e.method("a.js::show", "show", "a.js")
    e.call("get", f"app.get('/x', {middleware}, show)")
    e.call("get", f"app.get('/y', isAuth, {middleware}, show)", line=2)      # the whole registration is unknown
    plan = _plan(e, express_repo)
    assert _entry(plan, "a.js::show")["guarded"] == "unknown"
    assert {p["guarded"] for label, p in plan.nodes if label == "Route"} == {"unknown"}
    assert {g["name"] for g in _guards(plan)} == {"isAuth"}


# ─────────────────────────────── guards: decorators ───────────────────────────────
def _decorated(e, path, name, line, decorators, entry=True):
    """What Joern's Python frontend emits for a decorated function at `line`: one call per decorator,
    from the inside out, then `name = <outermost call>` on the function's own line. A decorator that is
    itself a call (`@app.route("/x")`) is a named call, and applying it is a call with no name."""
    full = e.method(f"{path}:<module>.{name}", name, path, line, entry=entry)
    text = f"def {name}(...)"
    for back, deco in enumerate(reversed(decorators), 1):
        inner, text = text, f"{deco}({text})"
        refs = [(full, inner)] if back == 1 else ()
        if "(" in deco:
            e.call(deco.split("(")[0].rsplit(".", 1)[-1], deco, path, line - back)
            e.call("", text, path, line - back, refs)
        else:
            e.call(deco.rsplit(".", 1)[-1], text, path, line - back, refs)
    e.call("<operator>.assignment", f"{name} = {text}", path, line, full="<operator>.assignment")
    return full


def test_flask_decorators(flask_repo):
    e = Env()
    guarded = _decorated(e, "app.py", "dash", 12, ["app.route('/dash')", "login_required"])
    plain = _decorated(e, "app.py", "login", 22, ["app.route('/login', methods = ['POST'])"])
    verb = _decorated(e, "app.py", "api", 32, ["bp.get('/api')", "roles_required('admin')"])
    # Flask registers what is BELOW the route decorator, so a guard above it protects nothing.
    above = _decorated(e, "app.py", "oops", 42, ["login_required", "app.route('/oops')"])
    lost = _decorated(e, "app.py", "helper", 52, ["login_required"])
    plan = _plan(e, flask_repo, profiles.GENERIC)
    got = {f: tuple(_entry(plan, f)[k] for k in ("guarded", "route", "http_method"))
           for f in (guarded, plain, verb, above, lost)}
    assert got == {guarded: ("true", "/dash", None), plain: ("false", "/login", None),
                   verb: ("true", "/api", "GET"), above: ("false", "/oops", None),
                   lost: ("unknown", None, None)}
    assert sorted((g["name"], g["line"], g["kind"], g["file_path"]) for g in _guards(plan)) == [
        ("login_required", 11, "decorator", "app.py"), ("roles_required", 31, "decorator", "app.py")]


def test_django_paths(django_repo):
    e = Env()
    profile = _decorated(e, "v.py", "profile_view", 69, ["login_required"])
    index = e.method("v.py:<module>.index", "index", "v.py", 12)
    wrapped = e.method("v.py:<module>.wrapped", "wrapped", "v.py", 80)
    custom = e.method("v.py:<module>.custom", "custom", "v.py", 90)
    lost = _decorated(e, "v.py", "lost", 99, ["login_required"])
    e.call("path", "path('profile/', views.profile_view, name = 'profile')", "urls.py", 9,
           refs=[(profile, "views.profile_view")])
    e.call("path", "path('', views.index, name = 'login_required')", "urls.py", 5)
    e.call("path", "path('w/', user_passes_test(f)(views.wrapped), {'a': 1}, name = 'w')", "urls.py", 6)
    e.call("path", "path('c/', staff_only(views.custom))", "urls.py", 7)      # unknown wrapper: no claim
    e.call("path", "path('d/', DoItFast.as_view(), name = 'd')", "urls.py", 8)
    plan = _plan(e, django_repo, profiles.GENERIC)
    got = {f: tuple(_entry(plan, f)[k] for k in ("guarded", "route", "http_method"))
           for f in (profile, index, wrapped, custom, lost)}
    assert got == {profile: ("true", "profile/", None), index: ("false", "", None),
                   wrapped: ("true", "w/", None), custom: ("unknown", None, None),
                   lost: ("unknown", None, None)}
    assert sorted((g["name"], g["file_path"], g["line"]) for g in _guards(plan)) == [
        ("login_required", "v.py", 68), ("user_passes_test", "urls.py", 6)]


def test_an_unknown_decorator_is_unknown_and_a_known_harmless_one_is_not(django_repo):
    e = Env()
    custom = _decorated(e, "v.py", "transfer", 20, ["authentication_decorator", "csrf_exempt"])
    plain = _decorated(e, "v.py", "hook", 30, ["csrf_exempt", "require_http_methods(['POST'])"])
    both = _decorated(e, "v.py", "both", 40, ["custom", "login_required"])
    wrapped = e.method("v.py:<module>.wrapped", "wrapped", "v.py", 80)
    for i, (path, view) in enumerate((("t", "views.transfer"), ("h", "views.hook"), ("b", "views.both"),
                                      ("w", "cache_page(60)(views.wrapped)"))):
        e.call("path", f"path('{path}', {view})", "urls.py", i + 1)
    plan = _plan(e, django_repo, profiles.GENERIC)
    assert {f: (_entry(plan, f)["guarded"], _entry(plan, f)["route"]) for f in (custom, plain, both, wrapped)} == {
        custom: ("unknown", "t"), plain: ("false", "h"), both: ("unknown", "b"), wrapped: ("false", "w")}


def test_an_unknown_flask_decorator_counts_only_below_the_route(flask_repo):
    e = Env()
    below = _decorated(e, "app.py", "below", 12, ["app.route('/b')", "custom"])
    above = _decorated(e, "app.py", "above", 22, ["custom", "app.route('/a')"])
    twice = _decorated(e, "app.py", "twice", 32, ["app.route('/1')", "app.route('/2')"])
    plan = _plan(e, flask_repo, profiles.GENERIC)
    assert [_entry(plan, f)["guarded"] for f in (below, above, twice)] == ["unknown", "false", "false"]


@pytest.mark.parametrize("blueprint", ["auth", "auth_bp"])
def test_a_blueprint_called_auth_is_not_a_guard(flask_repo, blueprint):
    e = Env()
    login = _decorated(e, "app.py", "login", 12, [f"{blueprint}.route('/login')", f"{blueprint}.route('/signin')"])
    plan = _plan(e, flask_repo, profiles.GENERIC)
    assert _entry(plan, login)["guarded"] == "false" and _guards(plan) == []


@pytest.mark.parametrize("decorator, guarded", [
    ("jwt_required()", "true"), ("jwt_required(optional=True)", "unknown"), ("auth.login_required", "true"),
    ("roles_required('admin')", "true"), ("decorators[0]", "unknown"), ("auth.verify_password", "unknown"),
])
def test_flask_decorator_shapes(flask_repo, decorator, guarded):
    e = Env()
    show = _decorated(e, "app.py", "show", 12, ["app.route('/x')", decorator])
    assert _entry(_plan(e, flask_repo, profiles.GENERIC), show)["guarded"] == guarded


def test_django_wrapper_options_and_rebound_views(django_repo):
    e = Env()
    show = e.method("v.py:<module>.show", "show", "v.py", 12)
    kept = e.method("v.py:<module>.kept", "kept", "v.py", 22)
    e.call("<operator>.assignment", "kept = def kept(...)", "v.py", 22, full="<operator>.assignment")
    late = e.method("v.py:<module>.late", "late", "v.py", 32)
    e.call("<operator>.assignment", "late = def late(...)", "v.py", 32, full="<operator>.assignment")
    e.call("<operator>.assignment", "late = login_required(late)", "v.py", 40, full="<operator>.assignment")
    e.call("path", "path('s', login_required(views.show, login_url = '/x'))", "urls.py", 1)
    e.call("path", "path('k', views.kept)", "urls.py", 2)
    e.call("path", "path('l', views.late)", "urls.py", 3)
    plan = _plan(e, django_repo, profiles.GENERIC)
    assert [_entry(plan, f)["guarded"] for f in (show, kept, late)] == ["true", "false", "unknown"]


# ─────────────────────────────── untrusted text ───────────────────────────────
def test_nested_templates_do_not_raise_in_a_python_pack(django_repo):
    e = Env()
    e.method("v.py:<module>.show", "show", "v.py")
    e.call("path", "path(" + "`${" * 5000 + ", show)", "urls.py")
    e.call("path", "path(" + "`${" * 5000 + "}`" * 5000 + ", show)", "urls.py", 3)
    e.call("path", "path('x', " + "`${" * 5000 + ", show)", "urls.py", 2)
    assert {x["guarded"] for x in _plan(e, django_repo, profiles.GENERIC).entry_props} == {"unknown"}


def test_deep_wrapping_is_unknown_and_cheap(django_repo):
    n = 3000
    e = Env()
    full = e.method("v.py:<module>.deep", "deep", "v.py", 9)
    show = e.method("v.py:<module>.show", "show", "v.py", 19)
    text = "csrf_exempt(" * n + "def deep(...)" + ")" * n
    e.call("<operator>.assignment", f"deep = {text}", "v.py", 9, full="<operator>.assignment")
    e.call("path", "path('d', views.deep)", "urls.py", 1)
    e.call("path", "path('s', " + "login_required(" * n + "views.show" + ")" * n + ")", "urls.py", 2)
    start = time.perf_counter()
    plan = _plan(e, django_repo, profiles.GENERIC)
    assert time.perf_counter() - start < 2
    assert _entry(plan, full)["guarded"] == _entry(plan, show)["guarded"] == "unknown"


# ─────────────────────────────── guards: annotations ───────────────────────────────
def test_spring_annotations(spring_repo):
    e = Env()
    for i, name in enumerate(("save", "list", "bare", "any", "pre", "own"), 1):
        e.method(f"A.{name}", name, "A.java", i * 10)
    e.annotations = {"A.save": ["PostMapping", "RolesAllowed"], "A.list": ["GetMapping", "ResponseBody"],
                     "A.bare": ["RolesAllowed"], "A.any": ["RequestMapping"],
                     "A.pre": ["GetMapping", "PreAuthorize"], "A.own": ["GetMapping", "AdminOnly"]}
    plan = _plan(e, spring_repo, profiles.GENERIC)
    assert {n: tuple(_entry(plan, f"A.{n}")[k] for k in ("guarded", "route", "http_method"))
            for n in ("save", "list", "bare", "any", "pre", "own")} == {
        "save": ("true", None, "POST"), "list": ("false", None, "GET"),
        "bare": ("unknown", None, None), "any": ("false", None, None),
        # `@PreAuthorize("permitAll()")` lets everyone in, and this envelope has no annotation text.
        "pre": ("unknown", None, "GET"), "own": ("unknown", None, "GET")}
    assert [(g["name"], g["kind"], g["file_path"], g["line"]) for g in _guards(plan)] == [
        ("RolesAllowed", "annotation", "A.java", 10)]


def test_the_argument_of_preauthorize_and_secured_decides(spring_repo):
    cases = {"role": ("PreAuthorize", """@PreAuthorize("hasRole('ADMIN')")""", "true"),
             "open": ("PreAuthorize", """@PreAuthorize("permitAll()")""", "false"),
             "anon": ("PreAuthorize", """@PreAuthorize("isAnonymous()")""", "false"),
             "both": ("PreAuthorize", """@PreAuthorize("permitAll() or hasRole('X')")""", "unknown"),
             "bean": ("PreAuthorize", """@PreAuthorize("@acl.check(#id)")""", "unknown"),
             "auth": ("PreAuthorize", """@PreAuthorize("isAuthenticated()")""", "true"),
             "sec": ("Secured", """@Secured("ROLE_ADMIN")""", "true"),
             "plain": ("Secured", """@Secured({"SUPERVISOR", "TELLER"})""", "true"),
             "secanon": ("Secured", """@Secured("IS_AUTHENTICATED_ANONYMOUSLY")""", "false"),
             "bare": ("Secured", "@Secured", "unknown")}
    e = Env()
    for i, name in enumerate(cases, 1):
        e.method(f"A.{name}", name, "A.java", i * 10)
    e.annotations = {f"A.{name}": ["GetMapping", a] for name, (a, _, _) in cases.items()}
    envelope = e.build()
    envelope["method_annotation_text"] = {f"A.{name}": {a: text} for name, (a, text, _) in cases.items()}
    plan = overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profiles.GENERIC, str(spring_repo))
    assert {name: _entry(plan, f"A.{name}")["guarded"] for name in cases} == {n: c[2] for n, c in cases.items()}
    assert sorted(g["name"] for g in _guards(plan)) == ["PreAuthorize", "PreAuthorize", "Secured", "Secured"]


# ─────────────────────────────── the plan as a whole ───────────────────────────────
def test_build_plan_leaves_its_inputs_alone(express_repo):
    envelope = _express_env().build()
    batch = joern_adapter.normalize(envelope, SID)
    before = copy.deepcopy((batch.scan_id, batch.nodes, batch.edges, envelope))
    plan = overlay.build_plan(batch, envelope, profiles.EXPRESS, str(express_repo))
    for _, props in plan.nodes:
        props["touched"] = True
    for edge in plan.edges:
        edge[2]["touched"] = edge[4]["touched"] = True
    assert (batch.scan_id, batch.nodes, batch.edges, envelope) == before


def test_plan_does_not_depend_on_input_order(express_repo):
    def shuffled(flip):
        e = _express_env()
        a, b = e.call("a", "a()", line=30), e.call("b", "b(x)", line=31)
        e.flow(a, b, 1, "proven")
        e.flow(b, b, None, "inferred")
        e.flow(b, b, 1, "inferred")
        envelope = e.build()
        if flip:
            for key in ("nodes", "edges", "entry_methods", "callback_sites"):
                envelope[key] = envelope[key][::-1]
        batch = joern_adapter.normalize(envelope, SID)
        return overlay.build_plan(batch, envelope, profiles.EXPRESS, str(express_repo))
    assert shuffled(False) == shuffled(True)


def test_overlay_module_does_not_load_neo4j():
    code = "import sys, orion.graph.overlay; sys.exit('neo4j' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
