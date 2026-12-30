"""Route nodes: one per registration, with its own guards and, when it can be resolved, its handler.

Hand-built envelopes, except the two slow tests at the end, which pin the measured NodeGoat and PyGoat
numbers from the fixtures' prebuilt cpg.bin.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from orion.graph import joern_adapter, overlay, pathfind, profiles, schema
from tests.test_overlay_roles import (  # noqa: F401 -- the *_repo names are fixtures
    SID, Env, _decorated, _entry, _guards, _plan, django_repo, express_repo, flask_repo, spring_repo)
from tests.test_stream_build import PYGOAT, pygoat_cpg_or_skip


def _routes(plan):
    return [p for label, p in plan.nodes if label == "Route"]


def _handled(plan):
    """route uid -> handler full name"""
    return {e[2]["uid"]: e[4]["full_name"] for e in plan.edges if e[0] == "HANDLED_BY"}


def _rows(plan):
    """(http_method, route, guarded, handler, guard names), in source order"""
    names = {g["uid"]: g["name"] for g in _guards(plan)}
    guards = {}
    for e in plan.edges:
        if e[0] == "GUARDS" and e[3] == "Route":
            guards.setdefault(e[4]["uid"], []).append(names[e[2]["uid"]])
    handled = _handled(plan)
    return [(r["http_method"], r["route"], r["guarded"], handled.get(r["uid"]), sorted(guards.get(r["uid"], [])))
            for r in sorted(_routes(plan), key=lambda r: (r["file_path"], r["line"], str(r["route"])))]


def _property(e, path, name, line, full, prefix="this"):
    """`this.name = (req, res) => {...}`: Joern names the function <lambda>N, on the assignment's line."""
    e.method(full, "<lambda>0", path, line, entry=False)
    e.call("<operator>.assignment", f"{prefix}.{name} = (req, res, next) => {{\n  res.end();\n}}", path, line,
           full="<operator>.assignment")
    return full


# ─────────────────────────────── Express ───────────────────────────────
def test_a_property_handler_resolves_by_its_one_match(express_repo):
    e = Env()
    show = _property(e, "s.js", "show", 5, "s.js::S:<lambda>0")
    login = _property(e, "s.js", "login", 9, "s.js::S:<lambda>1", prefix="module.exports")
    e.call("get", 'app.get("/show", isLoggedIn, s.show)', line=1)
    e.call("post", 'app.post("/login", s.login)', line=2)
    plan = _plan(e, express_repo)
    assert _rows(plan) == [("GET", "/show", "true", show, ["isLoggedIn"]), ("POST", "/login", "false", login, [])]
    assert plan.entry_props == []       # the EntryPoint set is not touched


def test_two_candidates_leave_the_handler_open_but_the_route_stands(express_repo):
    e = Env()
    _property(e, "a.js", "update", 5, "a.js::A:<lambda>0")
    _property(e, "b.js", "update", 5, "b.js::B:<lambda>0")
    e.call("post", 'app.post("/u", isLoggedIn, a.update)')
    assert _rows(_plan(e, express_repo)) == [("POST", "/u", "true", None, ["isLoggedIn"])]


def test_an_entry_point_and_a_property_of_one_name_are_two_candidates(express_repo):
    e = Env()
    e.method("a.js::show", "show", "a.js")
    _property(e, "b.js", "show", 5, "b.js::B:<lambda>0")
    e.call("get", 'app.get("/x", b.show)')
    plan = _plan(e, express_repo)
    assert _rows(plan) == [("GET", "/x", "false", None, [])]
    assert _entry(plan, "a.js::show")["guarded"] == "unknown"


def test_functions_nested_on_the_same_line_do_not_hide_the_handler(express_repo):
    e = Env()
    show = _property(e, "s.js", "show", 5, "s.js::S:<lambda>0")
    e.method(show + ":<lambda>1", "<lambda>1", "s.js", 5, entry=False)
    e.call("get", 'app.get("/x", s.show)')
    assert _rows(_plan(e, express_repo))[0][3] == show
    e.method("s.js::S:<lambda>7", "<lambda>7", "s.js", 5, entry=False)      # a second one beside it
    assert _rows(_plan(e, express_repo))[0][3] is None


def test_an_inline_handler_resolves_from_the_method_ref(express_repo):
    e = Env()
    full = e.method("r.js::<lambda>0", "<lambda>0", "routes.js", 1, entry=False)
    e.call("get", 'app.get("/learn", isLoggedIn, (req, res) => {\n  res.redirect(req.query.url);\n})',
           refs=[(full, "<lambda>0")])
    assert _rows(_plan(e, express_repo)) == [("GET", "/learn", "true", full, ["isLoggedIn"])]


def test_an_entry_point_handler_gets_both_edges_from_one_guard(express_repo):
    e = Env()
    show = e.method("a.js::show", "show", "a.js")
    e.call("get", 'app.get("/x", isAuth, ctl.show)', "r.js", 7)
    plan = _plan(e, express_repo)
    (guard,), (route,) = _guards(plan), _routes(plan)
    entry = _entry(plan, show)
    code = 'app.get("/x", isAuth, ctl.show)'
    assert route == {"uid": schema.synthesize_uid(SID, "ROUTE", "r.js", 7, 1, code), "http_method": "GET",
                     "route": "/x", "guarded": "true", "file_path": "r.js", "line": 7, "scan_id": SID}
    assert [e for e in plan.edges if e[0] in ("GUARDS", "HANDLED_BY")] == [
        ("GUARDS", "Guard", {"uid": guard["uid"], "scan_id": SID},
         "EntryPoint", {"uid": entry["uid"], "scan_id": SID}, {"scan_id": SID}),
        ("GUARDS", "Guard", {"uid": guard["uid"], "scan_id": SID},
         "Route", {"uid": route["uid"], "scan_id": SID}, {"scan_id": SID}),
        ("HANDLED_BY", "Route", {"uid": route["uid"], "scan_id": SID},
         "CpgMethod", {"full_name": show, "scan_id": SID}, {"scan_id": SID})]


@pytest.mark.parametrize("name, code, want", [
    # Any part that is not a recognised shape makes the whole registration unknown.
    ("get", 'app.get("/x", isAuth, make(1))', ("GET", "/x", "unknown")),
    ("get", 'app.get("/x", ctl.gone)', ("GET", "/x", "false")),
    ("get", 'app.get("/x", requireAuth(ctl.show))', ("GET", "/x", "true")),
    ("get", 'app.get("/x", wrap(ctl.show))', ("GET", "/x", "unknown")),         # `wrap` may be a guard
    ("get", 'app.get("/x", ...before, ctl.show)', ("GET", "/x", "unknown")),    # so may what is spread
    ("use", 'app.use("/admin", adminRouter)', (None, "/admin", "unknown")),     # its own routes may be guarded
    ("use", 'app.use("/admin", isAdmin, adminRouter)', (None, "/admin", "true")),
    ("get", 'adminRouter.route("/x").get(ctl.show)', ("GET", "/x", "false")),
    # The handler's own name is not a guard, whatever it says (C1).
    ("post", "router.post('/login', authController.login)", ("POST", "/login", "false")),
    ("post", "router.post('/login', authController.login.bind(authController))", ("POST", "/login", "unknown")),
    ("post", "router.post('/login', authController.login())", ("POST", "/login", "unknown")),
    ("post", "router.post('/login', sessionHandler.create(db))", ("POST", "/login", "unknown")),
    ("post", "router.post('/login', loginHandler(config.db))", ("POST", "/login", "unknown")),
    ("use", "app.use('/s', session({ secret: 'x' }))", (None, "/s", "unknown")),
    ("get", "app.get('/me', isAuthenticated)", ("GET", "/me", "unknown")),
    # An `.all` before a verb in the chain runs first.
    ("get", "router.route('/x').all(requireAuth).get(ctl.show)", ("GET", "/x", "unknown")),
    # A comment is not part of the argument after it.
    ("get", "app.get('/x', /* isAuth, */ ctl.show)", ("GET", "/x", "false")),
    ("get", "app.get('/x', // isAuth,\n  ctl.show)", ("GET", "/x", "false")),
    ("get", "app.get('/x', /* staff */ isAuth, ctl.show)", ("GET", "/x", "true")),
    # A guard called with a falsy literal may be switched off.
    ("get", "app.get('/x', requireAuth(false), ctl.show)", ("GET", "/x", "unknown")),
    ("get", "app.get('/x', requireRole('admin', 0), ctl.show)", ("GET", "/x", "unknown")),
    ("get", "app.get('/x', requireAuth(null), ctl.show)", ("GET", "/x", "unknown")),
    ("get", "app.get('/x', requireAuth(undefined), ctl.show)", ("GET", "/x", "unknown")),
    ("get", "app.get('/x', requireAuth(/* strict */ false), ctl.show)", ("GET", "/x", "unknown")),
    ("get", "app.get('/x', requireAuth(strict=None), ctl.show)", ("GET", "/x", "unknown")),
    ("get", "app.get('/x', requireRole('false'), ctl.show)", ("GET", "/x", "true")),
    ("get", "app.get('/x', requireRole(10), ctl.show)", ("GET", "/x", "true")),
    # Cut off at about 1000 characters: the handler is not in sight.
    ("get", 'app.get("/x", isAuth, (req, res) => { const a = "b...', ("GET", "/x", "unknown")),
    ("get", 'app.get("/x", (req, res) => { const a = par...', ("GET", "/x", "unknown")),
])
def test_route_shapes(express_repo, name, code, want):
    e = Env()
    e.call(name, code)
    assert [r[:3] for r in _rows(_plan(e, express_repo))] == [want]


@pytest.mark.parametrize("name, code, full", [
    ("use", "app.use(isAuth)", "express:<returnValue>:use"),
    ("get", "app.get('title')", "<unknownFullName>"),
    ("post", "axios.post('/api/login', data)", "<unknownFullName>"),
    ("get", "$.get('/x', function(d) { })", "<unknownFullName>"),
    ("get", "request(app).get('/x', done)", "<unknownFullName>"),
    ("get", "app.get('/x', { json: true })", "<unknownFullName>"),
    ("get", "needle.get(url, cb)", "needle:get"),
    ("all", "Promise.all([a, b])", "Promise.all"),
    # These install protection for what follows; they serve nothing.
    ("use", "router.use('/api', requireAuth)", "<unknownFullName>"),
    ("use", "router.use('/api', requireAuth({ strict: true }))", "<unknownFullName>"),
    ("all", "app.all('/api/*', requireAuth)", "<unknownFullName>"),
])
def test_calls_that_are_not_registrations_make_no_route(express_repo, name, code, full):
    e = Env()
    e.call(name, code, full=full)
    assert _routes(_plan(e, express_repo)) == []


def test_guards_never_take_the_handlers_name(express_repo):
    e = Env()
    login = e.method("a.js::login", "login", "a.js")
    e.call("post", "router.post('/login', authController.login.bind(authController))")
    plan = _plan(e, express_repo)
    assert _guards(plan) == [] and _rows(plan) == [("POST", "/login", "unknown", login, [])]
    assert _entry(plan, login)["guarded"] == "unknown"


def test_use_makes_no_claim_about_the_guard_it_installs(express_repo):
    e = Env()
    guard = e.method("a.js::requireAuth", "requireAuth", "a.js")
    show = e.method("a.js::show", "show", "a.js")
    e.call("use", "router.use('/api', requireAuth)", line=1)
    e.call("use", "router.use('/s', show)", line=2)
    plan = _plan(e, express_repo)
    assert _rows(plan) == [(None, "/s", "unknown", show, [])]
    assert _entry(plan, guard)["guarded"] == _entry(plan, show)["guarded"] == "unknown"


def test_every_verb_of_a_chain_is_a_route(express_repo):
    e = Env()
    fulls = [e.method(f"u.js::{n}", n, "u.js") for n in ("list", "create", "remove")]
    text = "router.route('/x').get(users.list)"
    e.call("get", text)
    text += ".post(isAuth, users.create)"
    e.call("post", text)
    e.call("delete", text + ".delete(isAdmin, users.remove)")
    assert sorted(_rows(_plan(e, express_repo)), key=str) == [
        ("DELETE", "/x", "true", fulls[2], ["isAdmin"]), ("GET", "/x", "false", fulls[0], []),
        ("POST", "/x", "true", fulls[1], ["isAuth"])]
    two = Env()
    two.call("get", "router.route('/y').get(users.list)")
    two.call("post", "router.route('/y').get(users.list).post(users.create)")
    assert sorted(r[:3] for r in _rows(_plan(two, express_repo))) == [("GET", "/y", "false"), ("POST", "/y", "false")]


def test_two_routes_on_one_line(express_repo):
    e = Env()
    e.call("get", "app.get('/a', isAuth, ctl.a)")
    e.call("get", "app.get('/b', ctl.b)")
    plan = _plan(e, express_repo)
    assert [r[1:3] for r in _rows(plan)] == [("/a", "true"), ("/b", "false")]
    assert len({r["uid"] for r in _routes(plan)}) == 2


def _assign(e, code, path, line):
    e.call("<operator>.assignment", code, path, line, full="<operator>.assignment")


@pytest.mark.parametrize("rival", [
    "function", "this.show = function show(req, res) { }", "exports.show = asyncHandler(async (q, r) => { })",
    "exports.show = other"])
def test_every_function_of_that_name_is_a_rival(express_repo, rival):
    e = Env()
    _property(e, "dao.js", "show", 5, "dao.js::D:<lambda>0")
    if rival == "function":
        e.method("ctl.js::show", "show", "ctl.js", 3, entry=False)
    else:
        _assign(e, rival, "ctl.js", 3)
    e.call("get", "app.get('/x', ctl.show)")
    assert _rows(_plan(e, express_repo))[0][3] is None


def test_an_entry_point_does_not_win_over_a_plain_function(express_repo):
    e = Env()
    save = e.method("dao.js::save", "save", "dao.js")
    e.method("ctl.js::save", "save", "ctl.js", entry=False)
    e.call("get", "app.get('/x', ctl.save)")
    plan = _plan(e, express_repo)
    assert _handled(plan) == {} and _entry(plan, save)["guarded"] == "unknown"


@pytest.mark.parametrize("alias", ["exports.show = show", "this.show = this.show.bind(this)"])
def test_an_alias_of_the_function_is_not_a_rival(express_repo, alias):
    e = Env()
    show = e.method("ctl.js::show", "show", "ctl.js", 3)
    _assign(e, alias, "ctl.js", 9)
    e.call("get", "app.get('/x', ctl.show)")
    assert _rows(_plan(e, express_repo)) == [("GET", "/x", "false", show, [])]


@pytest.mark.parametrize("given, code, want", [
    ("const chain = [isAuth, load]", "app.get('/x', chain, ctl.show)", "unknown"),
    ("const auth = [optional, load]", "app.get('/x', auth, ctl.show)", "unknown"),
    ("const isAuth = strict ? check : skip", "app.get('/x', isAuth, ctl.show)", "unknown"),
    ("const pre = auth.requireLogin", "app.get('/x', pre, ctl.show)", "unknown"),
    ("const requireAuth = jwt({ secret, credentialsRequired: false })", "app.get('/x', requireAuth, ctl.show)", "unknown"),
    ("const requireAuth = jwt({ secret })", "app.get('/x', requireAuth, ctl.show)", "true"),
    ("const isLoggedIn = handler.isLoggedInMiddleware", "app.get('/x', isLoggedIn, ctl.show)", "true"),
    ("const isAuth = require('./auth').isAuth", "app.get('/x', isAuth, ctl.show)", "true"),
    ("const show = requireAuth(async (q, r) => { })", "app.get('/x', show)", "unknown"),
    ("exports.show = requireAuth(async (q, r) => { })", "app.get('/x', ctl.show)", "unknown"),
    ("const load = (q, r, n) => { n() }", "app.get('/x', load, ctl.show)", "false"),
])
def test_what_a_name_was_given_counts(express_repo, given, code, want):
    e = Env()
    _assign(e, given, "routes.js", 1)
    e.call("get", code, "routes.js", 5)
    assert [r[2] for r in _rows(_plan(e, express_repo))] == [want]


@pytest.mark.parametrize("value", ["(req, res) => { }", "function show(req, res) { }"])
def test_an_exported_handler_is_one_candidate(express_repo, value):
    """Joern gives the function of `exports.show = (req, res) => {...}` the name `show`."""
    e = Env()
    show = e.method("users.js::show", "show", "users.js", 3)
    _assign(e, f"exports.show = {value}", "users.js", 3)
    e.call("get", "app.get('/x', users.show)")
    assert _rows(_plan(e, express_repo)) == [("GET", "/x", "false", show, [])]


def test_no_pack_no_routes(tmp_path):
    e = Env()
    e.call("get", 'app.get("/x", ctl.show)')
    assert _routes(_plan(e, tmp_path)) == []


# ─────────────────────────────── the other packs ───────────────────────────────
def test_flask_routes(flask_repo):
    e = Env()
    # `home` takes no argument, so it is no entry point; its route still exists.
    home = _decorated(e, "app.py", "home", 12, ["app.route('/')", "app.get('/home')"], entry=False)
    dash = _decorated(e, "app.py", "dash", 22, ["app.route('/dash')", "login_required"])
    custom = _decorated(e, "app.py", "custom", 32, ["app.route('/c')", "check_user"])
    e.call("get", "session.get('user', None)", "app.py", 40)
    e.call("get", "client.get('/x', headers)", "app.py", 41)
    assert _rows(_plan(e, flask_repo, profiles.GENERIC)) == [
        (None, "/", "false", home, []), ("GET", "/home", "false", home, []),
        (None, "/dash", "true", dash, ["login_required"]), (None, "/c", "unknown", custom, [])]


def test_django_routes(django_repo):
    e = Env()
    index = e.method("v.py:<module>.index", "index", "v.py", 12)
    for i, args in enumerate(("'', views.index", "'gone/', views.gone", "'cls/', Do.as_view()",
                              "'in/', login_required(Do.as_view())", "'inc/', include('other.urls')",
                              "'a', 'b'"), 1):
        e.call("path", f"path({args})", "urls.py", i)
    assert _rows(_plan(e, django_repo, profiles.GENERIC)) == [
        (None, "", "false", index, []),
        (None, "gone/", "unknown", None, []),       # its decorators are out of sight
        (None, "cls/", "unknown", None, []), (None, "in/", "true", None, ["login_required"])]


def test_spring_routes(spring_repo):
    e = Env()
    e.method("A.save", "save", "A.java", 10)
    e.method("A.list", "list", "A.java", 20, entry=False)
    e.annotations = {"A.save": ["PostMapping", "RolesAllowed"], "A.list": ["GetMapping"]}
    assert _rows(_plan(e, spring_repo, profiles.GENERIC)) == [
        ("POST", None, "true", "A.save", ["RolesAllowed"]), ("GET", None, "false", "A.list", [])]


# ─────────────────────────────── counts and flows ───────────────────────────────
def test_route_counts_and_the_summary_clause(express_repo):
    e = Env()
    for i, path in enumerate(("s.js", "r/index.js", "lib/none.js")):
        e.nodes.append({"label": "FILE", "id": 500 + i, "props": {"NAME": path}})
    show = _property(e, "s.js", "show", 5, "s.js::S:<lambda>0")
    e.call("get", 'app.get("/a", isAuth, s.show)', "r/index.js", 1)
    e.call("get", 'app.get("/b", s.show)', "r/index.js", 2)
    e.call("get", 'app.get("/c", wrap(s.show))', "r/index.js", 3)
    plan = _plan(e, express_repo)
    keys = ("n_routes", "n_routes_unguarded", "n_routes_guard_unknown")
    repo = next(p for label, p in plan.nodes if label == "Repo")
    folders = {p["path"]: p for label, p in plan.nodes if label == "Folder"}
    paths = {schema.synthesize_uid(SID, "FILE", p, 0, 0, p): p for p in ("s.js", "r/index.js", "lib/none.js")}
    files = {paths[r["uid"]]: r for r in plan.file_props}
    method = next(r for r in plan.method_props if r["full_name"] == show)
    # A route counts at the file that registers it, and at the function that handles it.
    assert [[row[k] for k in keys] for row in (repo, folders["r"], files["r/index.js"], files["s.js"], method)] == [
        [3, 1, 1], [3, 1, 1], [3, 1, 1], [0, 0, 0], [2, 1, 0]]
    assert repo["n_entry_points"] == repo["n_unguarded"] == repo["n_guard_unknown"] == 0
    assert repo["summary"] == ("1 functions, 0 entry points (0 unguarded, 0 unknown), 0 sinks, 0 flows, "
                               "3 routes (1 unguarded, 1 unknown)")
    assert files["s.js"]["summary"] == overlay.SUMMARY_TEMPLATE.format(**files["s.js"])


def test_entry_of_calls_uses_routes_first():
    entries = {"entry": {"uid": "e", "guarded": "true"}, "both": {"uid": "b", "guarded": "true"}}
    handled = [("both", "false"), ("mixed", "true"), ("mixed", "unknown"), ("open", "true"), ("open", "unknown"),
               ("open", "false"), ("safe", "true"), ("safe", "true")]
    held = [(m, f"call_{m}") for m in ("entry", "both", "mixed", "open", "safe", "neither")]
    got = overlay.entry_of_calls(held, entries, handled)
    assert {call: props["guarded"] for call, props in got.items()} == {
        "call_entry": "true", "call_both": "false", "call_mixed": "unknown", "call_open": "false",
        "call_safe": "true"}
    assert entries["both"]["guarded"] == "true"
    assert overlay.entry_of_calls(held[::-1], entries, handled[::-1]) == got


def test_a_flow_takes_the_guard_of_its_functions_route(express_repo):
    e = Env()
    show = _property(e, "s.js", "show", 5, "s.js::S:<lambda>0")
    call = e.call("eval", "eval(req.query.x)", "s.js", 6)
    e.flow(call, call, 1, "inferred")
    e.edges.append({"label": "CONTAINS", "out": 1, "in": call})
    e.call("get", 'app.get("/x", isLoggedIn, s.show)')
    envelope = e.build()
    batch = joern_adapter.normalize(envelope, SID)
    pathfind.pathfind(batch, profiles.EXPRESS)
    plan = overlay.build_plan(batch, envelope, profiles.EXPRESS, str(express_repo))
    assert show in _handled(plan).values()
    assert [r["guarded"] for r in plan.flow_props] == ["true"]


# ─────────────────────────────── aliases ───────────────────────────────
def _aliases(plan):
    return {r["full_name"]: r["alias"] for r in plan.method_props if r.get("alias") is not None}


def test_a_lambda_takes_the_name_of_the_property_it_is_assigned_to(express_repo):
    e = Env()
    one = _property(e, "a.js", "update", 5, "a.js::A:<lambda>0")
    two = _property(e, "b.js", "update", 5, "b.js::B:<lambda>0", prefix="module.exports")
    e.method(one + ":<lambda>1", "<lambda>1", "a.js", 5, entry=False)       # inside the first, on its line
    e.method("a.js::A:<lambda>2", "<lambda>2", "a.js", 9, entry=False)      # assigned to nothing
    plan = _plan(e, express_repo)
    assert _aliases(plan) == {one: "update", two: "update"}     # a name, not an identity: two may share it


@pytest.mark.parametrize("code", [
    "this.show = function show(req, res) { }",      # it has a name of its own; the lambda here is another one
    "this.show = wrap((req, res) => { })", "this.show = other", "const show = (req, res) => { }"])
def test_no_alias_when_the_lambda_is_not_what_is_assigned(express_repo, code):
    e = Env()
    e.method("a.js::A:<lambda>0", "<lambda>0", "a.js", 5, entry=False)
    _assign(e, code, "a.js", 5)
    assert _aliases(_plan(e, express_repo)) == {}


def test_no_alias_when_two_readings_compete(express_repo):
    e = Env()
    _property(e, "a.js", "show", 5, "a.js::A:<lambda>0")
    _assign(e, "this.index = (req, res) => { }", "a.js", 5)                 # two names, one function in sight
    _property(e, "b.js", "show", 5, "b.js::B:<lambda>0")
    e.method("b.js::B:<lambda>1", "<lambda>1", "b.js", 5, entry=False)      # one name, two functions
    assert _aliases(_plan(e, express_repo)) == {}


def test_a_function_joern_names_gets_no_alias(express_repo):
    e = Env()
    e.method("users.js::show", "show", "users.js", 3)
    _assign(e, "exports.show = (req, res) => { }", "users.js", 3)
    assert _aliases(_plan(e, express_repo)) == {}


# ─────────────────────────────── measured on the fixtures ───────────────────────────────
def _measure(repo, cpg, work):
    from orion.graph import stream_build
    profile = profiles.select_profile(repo)
    envelope = stream_build.build_envelope(cpg, work, profile)
    return overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profile, repo)


@pytest.mark.slow
def test_nodegoat_routes_measured(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    plan = _measure("fixtures/NodeGoat", cpg, tmp_path)
    rows = {(r[0], r[1]): r for r in _rows(plan) if r[1] != "/"}
    assert rows["GET", "/dashboard"][2:] == (
        "true", "app/routes/session.js::program:SessionHandler:<lambda>16", ["isLoggedIn"])
    assert rows["POST", "/login"][2:] == (
        "false", "app/routes/session.js::program:SessionHandler:<lambda>6", [])
    assert rows["POST", "/benefits"][2:] == ("true", None, ["isLoggedIn"])      # two `updateBenefits`
    assert Counter(r["guarded"] for r in _routes(plan)) == {"true": 12, "false": 8, "unknown": 1}
    assert len(_handled(plan)) == 19
    assert Counter(r["guarded"] for r in plan.entry_props) == {"unknown": 24}


@pytest.mark.slow
def test_pygoat_routes_measured(tmp_path):
    plan = _measure(PYGOAT, pygoat_cpg_or_skip(), tmp_path)
    rows = {r[1]: r for r in _rows(plan)}
    views = "dockerized_labs/sensitive_data_exposure/dataexposure/views.py:<module>."
    assert rows["profile/"][2:] == ("true", views + "profile_view", ["login_required"])
    assert rows["about/"][2:] == ("false", views + "about", [])
    assert Counter(r["guarded"] for r in _routes(plan)) == {"true": 2, "false": 81, "unknown": 44}
    assert len(_handled(plan)) == 123
    assert Counter(r["guarded"] for r in plan.entry_props) == {"true": 2, "false": 79, "unknown": 107}
