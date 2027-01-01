"""Language/framework profiles — the ONE place framework-specific knowledge lives.

Orion is agnostic by construction: the graph builder and the discovery prompts read a `Profile`
instead of hardcoding any one framework. A profile answers three questions the rest of the builder
must not answer itself:

  - what is an attacker-controlled SOURCE?  (request-object roots, or — generically — the
    parameters of entry-point methods)
  - what does an ENTRY POINT look like?     (a structural fallback works for any language; a
    framework profile can refine it)
  - what SOURCE/SINK/entry vocabulary should the discovery prompts speak?

Two profiles ship today:
  - EXPRESS — formalizes the exact behavior Orion had hardcoded (`req`/`request` field-access
    taint sources), so a JS/Express repo like NodeGoat builds byte-for-byte the same.
  - GENERIC — the language-agnostic fallback: no request-object names, sources come structurally
    from entry-point parameters. This is what makes an UNKNOWN stack work without anyone writing a
    profile for it.

`select_profile(repo)` sniffs the repo (manifest) and returns EXPRESS when it clearly is one, else
GENERIC. Adding Flask/Spring/etc. later is just another `Profile` literal + a detect rule here —
no change anywhere else in the builder.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path


@dataclass(frozen=True)
class Profile:
    name: str

    # --- taint sources ---
    # Root identifier names that ARE the attacker-controlled request object (req.body.*, etc.).
    # Empty for GENERIC — a framework-free repo has no such global object.
    request_source_names: frozenset[str] = frozenset()
    # When true, the parameters of detected entry-point methods are treated as taint sources.
    # This is the structural, language-agnostic source model the GENERIC profile relies on.
    entrypoint_params_are_sources: bool = False

    # --- discovery-prompt vocabulary (Phase 5: injected into strategies.py prompts) ---
    # Human-readable examples of where untrusted input enters, shown to the discovery agent.
    source_examples: tuple[str, ...] = ()
    # Category -> example sink call names, to steer shape-A/B without hardcoding them in prompts.
    sink_hints: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # One line describing how request handlers / entry points are wired in this stack.
    entrypoint_hint: str = ""


EXPRESS = Profile(
    name="express",
    request_source_names=frozenset({"req", "request"}),
    source_examples=("req.body.*", "req.query.*", "req.params.*", "req.headers.*", "req.cookies.*"),
    sink_hints={
        "code_exec": ("eval", "Function", "exec", "execSync"),
        "nosql": ("find", "findOne", "$where"),
        "redirect": ("redirect",),
        "render": ("render", "send"),
        "log": ("log",),
    },
    entrypoint_hint="Express route handlers registered via app.get/post/put/delete/use(path, handler).",
)

GENERIC = Profile(
    name="generic",
    request_source_names=frozenset(),
    entrypoint_params_are_sources=True,
    source_examples=(
        "the parameters of EntryPoint methods — query (:EntryPoint)-[:ENTERS_AT]->(:CpgMethod) and "
        "treat that method's parameters as untrusted input",
    ),
    sink_hints={
        "code_exec": ("eval", "exec", "system", "spawn"),
        "sql": ("execute", "query", "raw"),
        "redirect": ("redirect",),
    },
    entrypoint_hint=(
        "No framework assumed: entry points are first-party methods that nothing else in the code "
        "calls (call-graph roots) — request handlers, exported API, main. Their parameters are the "
        "untrusted inputs."
    ),
)

# Extended sink vocabulary for the Orion-LM track, seeded from CodeQL models-as-data call names
# (engineering, not labels). Opt-in: layered over ANY profile by `with_lm_sinks`, never part of the
# default profiles, so the default scan and FLOWS_TO are untouched. Matching is case-insensitive
# substring over a call's name/code (pathfind._classify_sink), so these are a generous candidate
# generator that a later stage re-checks; hints are qualified where a bare word would match nearly
# everything. JSON.parse is deliberately NOT a deserialize sink.
LM_SINK_HINTS: dict[str, tuple[str, ...]] = {
    "path": ("readFile", "createReadStream", "sendFile", "path.join", "path.resolve",
             "os.path.join", "FileInputStream", "Paths.get", "open("),
    "template": ("render_template_string", "Template(", "Handlebars.compile", "ejs.render",
                 "pug.compile", "Velocity.evaluate", "nunjucks.renderString", "Jinja2"),
    "deserialize": ("pickle.loads", "yaml.load", "unserialize", "ObjectInputStream", "readObject",
                    "marshal.loads", "node-serialize", "jsyaml.load"),
    "xxe": ("DocumentBuilder", "SAXParser", "XMLReader", "etree.fromstring", "etree.parse",
            "libxmljs", "parseXml", "XMLInputFactory", "xml2js"),
    "ssrf": ("fetch(", "axios", "http.get", "http.request", "requests.get", "requests.post",
             "urlopen", "HttpClient", "openConnection"),
    "prototype_pollution": ("merge", "extend", "deepMerge", "assign", "defaultsDeep", "setWith"),
}


def with_lm_sinks(profile: Profile) -> Profile:
    """`profile` plus the LM_SINK_HINTS categories. Only `name` and `sink_hints` change; sources and
    entry-point rules are untouched, so the taint graph (FLOWS_TO) is identical to the base profile's.
    The base profile's own categories win on a key clash."""
    return replace(profile, name=f"{profile.name}+lm",
                   sink_hints={**LM_SINK_HINTS, **profile.sink_hints})


def _package_json_requires(repo: Path, pkg: str) -> bool:
    """True if `pkg` appears in package.json dependencies/devDependencies."""
    pj = repo / "package.json"
    if not pj.exists():
        return False
    try:
        data = json.loads(pj.read_text())
    except (ValueError, OSError):
        return False
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        deps = data.get(key)
        if isinstance(deps, dict) and pkg in deps:
            return True
    return False


def select_profile(repo_path: str | Path, language: str | None = None) -> Profile:
    """Pick the best-fitting profile for a repo. EXPRESS when it clearly is a JS/Express app;
    otherwise the language-agnostic GENERIC fallback — never a hard failure on an unknown stack."""
    repo = Path(repo_path)
    if _package_json_requires(repo, "express"):
        return EXPRESS
    return GENERIC


# ---------------------------------------------------------------------------------------------
# Role vocabulary: the wider hint set the security overlay reads. Add-only — nothing above uses
# it, so profiles, scans and FLOWS_TO are unaffected.
# ---------------------------------------------------------------------------------------------

SQL_SINK_HINTS: tuple[str, ...] = (
    "query", "execute", "executemany", "executescript", "raw", "executeQuery", "executeUpdate",
    "createQuery", "createNativeQuery", "prepareStatement", "queryForObject", "queryForList",
    "$queryRawUnsafe", "$executeRawUnsafe",
)

# Calls that run a command. "exec", "system" and "spawn" are in the profiles already.
COMMAND_SINK_HINTS: tuple[str, ...] = (
    "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
    "os.popen", "execSync", "execFile", "execFileSync", "spawnSync",
)

# Sinks the role vocabulary knows beyond LM_SINK_HINTS (which the lm profile's CandidateFlows are built on, so
# it is not changed). A capitalised hint also matches the type a method belongs to: `new File(p)`,
# `builder.parse(xml)` on a DocumentBuilder.
ROLE_SINK_HINTS: dict[str, tuple[str, ...]] = {
    "path": ("File", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "Files", "FilePath",
             "writeFile", "writeFileSync", "readFileSync", "createWriteStream", "unlink", "unlinkSync", "mkdir",
             "mkdirSync", "rmdir", "readdir", "readdirSync", "stat", "statSync", "lstat", "symlink", "rename",
             "os.remove", "os.unlink", "shutil.rmtree", "shutil.copy", "send_file", "send_from_directory",
             "extract", "extractall"),
    "xxe": ("Unmarshaller", "unmarshal", "SAXBuilder", "SAXReader", "TransformerFactory", "SchemaFactory",
            "XMLStreamReader", "parseString", "XmlSlurper", "XmlParser", "Digester"),
    "ssrf": ("URL", "urllib.request.urlopen", "requests.request", "http.request", "https.request", "https.get",
             "got", "superagent", "RestTemplate", "WebClient", "OkHttpClient"),
    "deserialize": ("pickle.load", "yaml.unsafe_load", "XMLDecoder", "XStream", "fromXML", "readUnshared",
                    "jsonpickle.decode", "dill.loads"),
    "template": ("render_template_string", "Template", "compile", "renderString"),
}

# Calls whose result was stored or sent by someone else (second-order input): a database row, another service's
# answer, a file, the environment. The taint layer starts "stored" flows there, ranked after the others. Only
# names that say what they read: `get`, `find` and `query` are left out, unless the call also names the store:
# "mongo~find" is a call named `find` whose full name or text has "mongo" in it.
STORED_SOURCE_HINTS: tuple[str, ...] = (
    "fetchone", "fetchall", "fetchmany", "findOne", "findById", "findByPk", "find_one", "getResultList",
    "getSingleResult", "executeQuery", "queryForObject", "queryForList", "queryForMap", "ResultSet",
    "requests.get", "requests.post", "urlopen", "axios.get", "axios.post", "fetch", "getForObject",
    "getForEntity", "readEntity", "getInputStream",
    "readFile", "readFileSync", "read_text", "readlines", "readLine", "readAllBytes", "readAllLines", "readString",
    "getenv", "System.getenv",
    "mongo~find", "mongo~aggregate", "mongo~distinct", "collection~find", "collection~aggregate",
    "redis~get", "redis~hget", "redis~hgetall", "redis~lrange", "dynamo~get_item", "dynamo~scan", "dynamo~query",
)

_SANITIZER_HINTS: tuple[str, ...] = (
    "escape", "sanitize", "encodeURIComponent", "parseInt", "Number(", "validator.",
    "bleach.clean", "html.escape", "quote(", "PreparedStatement", "parameterize",
)


@dataclass(frozen=True)
class GuardPack:
    name: str
    kind: str  # "middleware" | "decorator" | "annotation"
    route_names: tuple[str, ...]
    guard_names: tuple[str, ...]


@dataclass(frozen=True)
class RoleVocab:
    sink_hints: dict[str, tuple[str, ...]]
    sanitizer_hints: tuple[str, ...]
    packs: tuple[GuardPack, ...]
    stored_hints: tuple[str, ...] = STORED_SOURCE_HINTS


_EXPRESS_PACK = GuardPack(
    "express", "middleware",
    ("get", "post", "put", "delete", "patch", "all", "use"),
    ("auth", "authenticate", "authenticated", "authentication", "authorize", "authorized", "authorization",
     "login", "loggedin", "admin", "permission", "role", "jwt", "token", "session", "passport"),
)
_FLASK_PACK = GuardPack(
    "flask", "decorator",
    ("route", "get", "post", "put", "delete"),
    ("login_required", "roles_required", "permission_required", "jwt_required", "auth",
     "authenticate", "authenticated", "authentication", "authorize", "authorized", "authorization"),
)
_DJANGO_PACK = GuardPack(
    "django", "decorator",
    ("path", "re_path", "url"),
    ("login_required", "permission_required", "user_passes_test", "staff_member_required"),
)
_SPRING_PACK = GuardPack(
    "spring", "annotation",
    ("GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"),
    ("PreAuthorize", "Secured", "RolesAllowed"),
)


# Reading a guard's NAME. A name is a guard only when every word in it is a guard word or one of
# GUARD_GLUE: `requireAuth` and `isLoggedInMiddleware` are, `validateLogin` and `authRouter` are not. A name
# that holds a guard word but fails that test may or may not protect the route: nobody claims either.
GUARD_GLUE = frozenset({
    "is", "has", "have", "be", "require", "required", "requires", "ensure", "ensures", "check", "checks", "verify",
    "needs", "must", "only", "with", "by", "the", "a", "all", "valid", "user", "users", "request",
    "middleware", "guard", "mw",
})
# These words also name data and login pages, so they need one of GUARD_DEMANDS: `isAdmin`, not `admin`.
GUARD_WEAK = frozenset({"login", "admin", "role", "session", "token", "passport"})
GUARD_DEMANDS = frozenset({
    "is", "has", "have", "be", "require", "required", "requires", "ensure", "ensures", "check", "checks", "verify",
    "needs", "must", "only",
})
# Words that turn a guard's meaning round or name something else: `isNotLoggedIn`, `optionalAuth`, `loginLimiter`.
GUARD_QUALIFIERS = frozenset({
    "not", "no", "non", "un", "if", "optional", "maybe", "skip", "guest", "anonymous", "public", "limit", "limiter",
    "csrf", "redirect",
})
# The same, in a guard's arguments: `jwt_required(optional=True)`, `authenticate('anonymous')`.
GUARD_OPTIONAL_ARGS = frozenset({"optional", "maybe", "skip", "guest", "anonymous", "public"})
# Words of middleware that may well protect a route, though no pack lists it: `ensureUser`, `restrictTo`.
GUARD_DOUBTS = frozenset({
    "access", "account", "acl", "allow", "allowed", "can", "check", "credential", "credentials", "deny", "ensure",
    "gate", "guard", "guarded", "identity", "key", "member", "only", "owner", "policy", "private", "privilege",
    "protect", "protected", "require", "required", "restrict", "restricted", "scope", "secure", "secured",
    "security", "signed", "user", "verified", "verify",
})


def _marker_text(path: Path) -> str:
    """A marker file's text, or "" if it is missing or unreadable."""
    try:
        if not path.is_file():
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _express_listed(repo: Path) -> bool:
    try:
        data = json.loads(_marker_text(repo / "package.json"))
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    return any(isinstance(data.get(key), dict) and "express" in data[key]
               for key in ("dependencies", "devDependencies", "peerDependencies"))


def _python_requires(repo: Path, pkg: str) -> bool:
    """True if `pkg` is a requirement line in requirements*.txt, or is named in pyproject.toml /
    setup.py. Exact package name: `flask-cors` alone does not count as `flask`."""
    line = re.compile(rf"^\s*{pkg}(?![\w.-])", re.IGNORECASE | re.MULTILINE)
    if any(line.search(_marker_text(p)) for p in repo.glob("requirements*.txt")):
        return True
    word = re.compile(rf"(?<![\w.-]){pkg}(?![\w.-])", re.IGNORECASE)
    return any(word.search(_marker_text(repo / name)) for name in ("pyproject.toml", "setup.py"))


def detect_packs(repo_path: str | Path) -> tuple[GuardPack, ...]:
    """Guard packs whose framework the repo's root markers name, always in the order
    express, flask, django, spring."""
    repo = Path(repo_path)
    found = (
        (_EXPRESS_PACK, _express_listed(repo)),
        (_FLASK_PACK, _python_requires(repo, "flask")),
        (_DJANGO_PACK, _python_requires(repo, "django")),
        (_SPRING_PACK, any("spring" in _marker_text(repo / name).lower()
                           for name in ("pom.xml", "build.gradle"))),
    )
    return tuple(pack for pack, present in found if present)


def role_vocab(profile: Profile, repo_path: str | Path) -> RoleVocab:
    """The profile's sinks widened with the LM, generic and SQL categories, plus sanitizer hints and
    the repo's guard packs. The profile wins a clash, except "sql" and "code_exec", which are unions for
    every profile: its own hints first, then the rest of SQL_SINK_HINTS, or of the generic profile's and
    COMMAND_SINK_HINTS."""
    sql = tuple(dict.fromkeys((*profile.sink_hints.get("sql", ()), *SQL_SINK_HINTS)))
    code_exec = tuple(dict.fromkeys((*profile.sink_hints.get("code_exec", ()),
                                     *GENERIC.sink_hints["code_exec"], *COMMAND_SINK_HINTS)))
    base = {**LM_SINK_HINTS, **GENERIC.sink_hints, **profile.sink_hints, "sql": sql, "code_exec": code_exec}
    for category, more in ROLE_SINK_HINTS.items():
        base[category] = tuple(dict.fromkeys((*base.get(category, ()), *more)))
    return RoleVocab(
        sink_hints=base,
        sanitizer_hints=_SANITIZER_HINTS,
        packs=detect_packs(repo_path),
    )
