"""Writes the three design directions for the findings list and the finding detail.

Usage: python directions.py <docs/mockups/new-day>
Static pages with the same example content as the first round; nothing is wired up.
"""
import html
import os
import sys

OUT = sys.argv[1]
e = html.escape

REPO = "apiserver"
COMMIT = "b04d089"
SCANNED = "20 Sep 2026"
MODEL = "qwen3.5-4b-4bit-local"

FINDINGS = [
    ("CONFIRM", "TLS client config for the egress selector sets no minimum version",
     "pkg/server/egressselector/egress_selector.go:300",
     "tls.Config has Certificates, RootCAs and ServerName but no MinVersion, unlike secure_serving.go:46."),
    ("CONFIRM", "Bearer tokens are compared without a constant-time check",
     "pkg/authentication/token/tokenfile/tokenfile.go:93",
     "No use of crypto/subtle.ConstantTimeCompare anywhere in the repo; tokens are looked up by map key."),
    ("CONFIRM", "Dependency go-flowrate is pinned to a 2014 commit with no releases",
     "go.mod:189",
     "github.com/mxk/go-flowrate at v0.0.0-20140419014527; used by pkg/util/proxy/streamtranslator.go:26."),
    ("CONFIRM", "Dependency goautoneg is pinned to a 2019 commit",
     "go.mod:44",
     "github.com/munnerz/goautoneg has had no tagged release; it parses the Accept header of every request."),
    ("CONFIRM", "Two more dependencies are pinned to multi-year-old commits",
     "go.mod:200",
     "github.com/xiang90/probing and one other have no tagged releases."),
    ("REJECT", "Insecure serving path skips authentication",
     "pkg/server/deprecated_insecure_serving.go:88",
     "The verifier found it is never wired into a server in this module; it is dead configuration."),
    ("REJECT", "Unsafe delete of corrupt objects bypasses admission",
     "pkg/endpoints/handlers/delete.go",
     "Gated by a feature flag and a dedicated authorization check; the verifier could not reach it without both."),
    ("REJECT", "CEL regex patterns are compiled from user input",
     "pkg/cel/library/regex.go:152",
     "The cited lines were wrong (148, 172); Go's RE2 engine also has no catastrophic backtracking."),
]
WORD = {"CONFIRM": "Confirmed", "REJECT": "Rejected", "INCONCLUSIVE": "Unclear", "ERROR": "Check failed"}
CONFIRMED = [f for f in FINDINGS if f[0] == "CONFIRM"]
REJECTED = [f for f in FINDINGS if f[0] == "REJECT"]

TITLE = FINDINGS[0][1]
LOC = FINDINGS[0][2]
FILE = "pkg/server/egressselector/egress_selector.go"
REASON = ("egress_selector.go:300 builds a tls.Config with only Certificates, RootCAs and ServerName "
          "and no MinVersion field. By contrast secure_serving.go:46 sets MinVersion: tls.VersionTLS12 "
          "with a comment about POODLE, BEAST and RC4. go.mod asks for Go 1.27, where the default floor "
          "is already TLS 1.2, so this is a hardening gap and not an active exploit.")
PATH = [
    ("Source", "source", FILE + ":262", "func (u *udsGRPCConnector) getTLSConfig(t *apiserver.TLSConfig)"),
    ("Step", "step", FILE + ":281", "clientCerts, err := tls.LoadX509KeyPair(clientCert, clientKey)"),
    ("Sink", "sink", FILE + ":300", "return &tls.Config{Certificates: ..., RootCAs: certPool, ServerName: t.TLSServerName}"),
]
CODE = [
    (292, "\t\tok := certPool.AppendCertsFromPEM(certBytes)"),
    (293, "\t\tif !ok {"),
    (294, '\t\t\treturn nil, fmt.Errorf("failed to append CA cert to the cert pool")'),
    (295, "\t\t}"),
    (296, "\t} else {"),
    (297, "\t\t// Use host's root CA set instead of providing our own"),
    (298, "\t\tcertPool = nil"),
    (299, "\t}"),
    (300, "\treturn &tls.Config{"),
    (301, "\t\tCertificates: []tls.Certificate{clientCerts},"),
    (302, "\t\tRootCAs:      certPool,"),
    (303, "\t\tServerName:   t.TLSServerName,"),
    (304, "\t}, nil"),
    (305, "}"),
]
HIT = 300


def code_lines(lines=CODE):
    out = []
    for no, src in lines:
        cls = "ln hit" if no == HIT else "ln"
        out.append(f'<div class="{cls}"><span class="no">{no}</span><span class="src">{e(src)}</span></div>')
    return "".join(out)


def split_loc(loc):
    """('pkg/server/egressselector/', 'egress_selector.go:300')"""
    d, _, f = loc.rpartition("/")
    return (d + "/" if d else ""), f


FONTS = """
@font-face{font-family:"Figtree";src:url("../../fonts/figtree-latin-wght-normal.woff2") format("woff2");font-weight:300 900;font-display:swap}
@font-face{font-family:"JetBrains Mono";src:url("../../fonts/jetbrains-mono-latin-wght-normal.woff2") format("woff2");font-weight:100 800;font-display:swap}
@font-face{font-family:"Bricolage Grotesque";src:url("../../fonts/bricolage-grotesque-latin-wght-normal.woff2") format("woff2");font-weight:200 800;font-display:swap}
@font-face{font-family:"Newsreader";src:url("../../fonts/newsreader-latin-wght-normal.woff2") format("woff2");font-weight:200 800;font-display:swap}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-width:1024px;font-family:"Figtree",system-ui,sans-serif;font-size:17px;line-height:1.5;-webkit-font-smoothing:antialiased}
h1,h2,h3,p,ol,ul{margin:0;padding:0}
ol,ul{list-style:none}
a{color:inherit}
code,.mono{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:15px}
:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
.ln{display:flex;white-space:pre;tab-size:4;font-family:"JetBrains Mono",ui-monospace,monospace;font-size:15px;line-height:1.6}
.ln .no{flex:none;width:4.2em;padding-right:1.2em;text-align:right;user-select:none}
.ln .src{flex:1}
.code-head span{white-space:nowrap}.code-head code{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mocknote{padding:28px 40px 40px;font-size:15px;opacity:.75}
"""


def page(direction, title, body, body_class=""):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} - Orion (mockup, direction {direction.upper()})</title>
<link rel="stylesheet" href="style.css">
</head>
<body class="{body_class}">
{body}
<p class="mocknote">Mockup, direction {direction.upper()}. Example content from a recorded scan; nothing here is wired up. <a href="../../index.html">Compare the three directions</a></p>
</body>
</html>
"""


# ───────────────────────── Direction A: Briefing ─────────────────────────

A_CSS = FONTS + """
:root{--ink:#0E1A33;--band:#0E1A33;--band2:#182848;--paper:#EDF0F6;--card:#FFFFFF;--line:#D5DBE8;--muted:#56627D;
--hot:#FF5A36;--hot-ink:#B8300F;--cool:#8D9AB8;--amber:#F2B01E;--link:#2447D6;--focus:#2447D6}
body{background:var(--paper);color:var(--ink)}
.band{background:var(--band);color:#fff;padding:0 56px}
.top{display:flex;align-items:center;gap:40px;height:76px}
.brand{font-weight:800;font-size:24px;letter-spacing:-.02em;text-decoration:none}
.nav{display:flex;gap:6px;flex:1}
.nav a{padding:8px 16px;border-radius:999px;text-decoration:none;color:#C5CEE2;font-weight:550}
.nav a[aria-current]{background:#fff;color:var(--ink)}
.nav a:hover{color:#fff}.nav a[aria-current]:hover{color:var(--ink)}
.model{color:#C5CEE2;font-size:15px;text-decoration:none}
.model,.scan{white-space:nowrap}
@media (max-width:1200px){.model{display:none}.hero{grid-template-columns:minmax(0,1fr) 340px;gap:40px}.hero h1{font-size:68px}.dhero h1{font-size:46px}.band{padding:0 36px}.sheet,.route{margin-left:36px;margin-right:36px}.below{margin-left:36px;margin-right:36px;gap:32px}}
.scan{background:var(--hot);color:#1A0A04;font-weight:700;padding:10px 20px;border-radius:999px;text-decoration:none}
.hero{padding:56px 0 132px;display:grid;grid-template-columns:minmax(0,1fr) 420px;gap:64px;align-items:end}
.hero h1{font-size:84px;line-height:.98;font-weight:800;letter-spacing:-.035em;max-width:11ch}
.hero .sub{margin-top:24px;font-size:20px;color:#C5CEE2;max-width:46ch}
.hero .sub b{color:#fff;font-weight:650}
.tally{display:grid;gap:14px}
.blocks{display:grid;grid-template-columns:repeat(8,1fr);gap:8px}
.blocks a{height:120px;border-radius:10px;display:block;transition:transform .12s}
.blocks a:hover{transform:translateY(-6px)}
.blocks .CONFIRM{background:var(--hot)}
.blocks .REJECT{background:transparent;border:2px solid var(--cool)}
.legend{display:grid;grid-template-columns:1fr 1fr;gap:6px 24px;font-size:17px;color:#C5CEE2}
.legend b{color:#fff;font-size:22px;font-weight:750;margin-right:8px;font-variant-numeric:tabular-nums}
.legend .sw{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:10px}
.legend .sw.hot{background:var(--hot)}.legend .sw.cool{border:2px solid var(--cool)}.legend .sw.none{border:2px dashed #55627F}
.sheet{margin:-84px 56px 0;background:var(--card);border-radius:20px;box-shadow:0 24px 60px -30px rgba(14,26,51,.45);overflow:hidden}
.sheet-head{display:flex;align-items:baseline;justify-content:space-between;padding:28px 36px 20px}
.sheet-head h2{font-size:26px;font-weight:750;letter-spacing:-.015em}
.sheet-head a{color:var(--link);font-weight:600}
.rows>li+li{border-top:1px solid var(--line)}
.row{display:grid;grid-template-columns:72px minmax(0,1fr) 148px;gap:8px 24px;padding:26px 36px;text-decoration:none;align-items:start}
.row:hover{background:#F6F8FC}
.rank{font-size:44px;font-weight:800;line-height:1;letter-spacing:-.04em;color:var(--hot-ink);font-variant-numeric:tabular-nums}
.row h3{font-size:23px;line-height:1.25;font-weight:700;letter-spacing:-.012em}
.row .why{margin-top:6px;color:var(--muted);max-width:74ch}
.row .loc{margin-top:12px;display:inline-block;background:var(--paper);border-radius:6px;padding:3px 10px;color:var(--ink)}
.row .loc span{color:var(--muted)}
.tag{justify-self:end;font-weight:700;padding:6px 14px;border-radius:999px;font-size:16px;white-space:nowrap}
.tag.CONFIRM{background:var(--hot);color:#1A0A04}
.tag.REJECT{border:2px solid var(--cool);color:var(--muted)}
.group{padding:22px 36px 14px;background:#F6F8FC;border-top:1px solid var(--line);font-size:19px;font-weight:700}
.group span{font-weight:450;color:var(--muted)}
.rows.quiet .rank{color:var(--cool)}
.rows.quiet h3{font-weight:600;color:#33405C}
/* detail */
.dhero{padding:36px 0 150px}
.back{color:#C5CEE2;font-weight:600}
.dhero .tag{display:inline-block;margin-top:28px}
.dhero h1{margin-top:18px;font-size:56px;line-height:1.04;font-weight:800;letter-spacing:-.03em;max-width:22ch}
.dhero .where{margin-top:20px;color:#C5CEE2;font-size:17px}
.dhero .where code{color:#fff;font-size:16px}
.dgrid{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:40px;align-items:end}
.ask{background:#fff;color:var(--ink);font-weight:700;padding:14px 26px;border-radius:999px;text-decoration:none;white-space:nowrap}
.route{margin:-104px 56px 0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;background:var(--card);border-radius:20px;box-shadow:0 24px 60px -30px rgba(14,26,51,.45);overflow:hidden}
.stop{padding:26px 30px 28px;position:relative;min-width:0}
.stop+.stop{border-left:1px solid var(--line)}
.stop .role{font-weight:800;font-size:20px;letter-spacing:-.01em;display:flex;align-items:center;gap:12px}
.stop .dot{width:18px;height:18px;border-radius:50%;border:4px solid var(--ink);background:#fff;flex:none}
.stop.sink{background:#FFF1EC}
.stop.sink .dot{border-color:var(--hot);background:var(--hot)}
.stop.sink .role{color:var(--hot-ink)}
.stop .loc{margin-top:10px;color:var(--muted);display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.stop .loc b{color:var(--ink);font-weight:600}
.stop .snip{margin-top:10px;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.stop+.stop::before{content:"";position:absolute;left:-13px;top:28px;width:24px;height:24px;background:var(--card);border:1px solid var(--line);border-radius:50%;
 background-image:linear-gradient(var(--ink),var(--ink));background-size:10px 2px;background-repeat:no-repeat;background-position:center}
.below{margin:40px 56px 0;display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:48px;align-items:start}
.below h2{font-size:26px;font-weight:750;letter-spacing:-.015em}
.reason{margin-top:14px;font-size:20px;line-height:1.55;max-width:60ch}
.facts{margin-top:28px;border-top:2px solid var(--ink)}
.facts div{display:flex;justify-content:space-between;padding:12px 0;border-bottom:1px solid var(--line)}
.facts dt{color:var(--muted)}.facts dd{margin:0;font-weight:650}
.more{display:inline-block;margin-top:20px;color:var(--link);font-weight:600}
.code{background:var(--band);color:#DCE3F2;border-radius:20px;overflow:hidden}
.code-head{display:flex;justify-content:space-between;gap:16px;padding:16px 24px;background:var(--band2);color:#C5CEE2;font-size:15px}
.code-head code{color:#fff}
.code-body{padding:18px 0;overflow-x:auto}
.code .no{color:#6F7C99}
.code .hit{background:rgba(255,90,54,.2);box-shadow:inset 5px 0 0 var(--hot)}
.code .hit .no{color:#FFB29F}.code .hit .src{color:#fff}
"""


def a_row(i, f, total=len(FINDINGS)):
    v, title, loc, why = f
    d, name = split_loc(loc)
    return f"""<li><a class="row" href="finding.html">
  <span class="rank">{i}</span>
  <span><h3>{e(title)}</h3><p class="why">{e(why)}</p><code class="loc"><span>{e(d)}</span>{e(name)}</code></span>
  <span class="tag {v}">{WORD[v]}</span>
</a></li>"""


def a_top(current="Findings"):
    items = "".join(
        f'<a href="{"findings.html" if n == "Findings" else "#"}"{" aria-current=\"page\"" if n == current else ""}>{n}</a>'
        for n in ["Findings", "Ask", "Graph", "Review", "Settings"])
    return f"""<header class="top">
    <a class="brand" href="findings.html">Orion</a>
    <nav class="nav" aria-label="Sections">{items}</nav>
    <a class="model" href="#">Local model: {MODEL}</a>
    <a class="scan" href="#">Scan a repo</a>
  </header>"""


def a_findings():
    blocks = "".join(f'<a class="{f[0]}" href="finding.html" title="{e(f[1])}" aria-label="{i}. {e(f[1])}, {WORD[f[0]]}"></a>'
                     for i, f in enumerate(FINDINGS, 1))
    conf = "".join(a_row(i, f) for i, f in enumerate(CONFIRMED, 1))
    rej = "".join(a_row(i, f) for i, f in enumerate(REJECTED, len(CONFIRMED) + 1))
    return f"""<div class="band">
  {a_top()}
  <section class="hero">
    <div>
      <h1>5 of 8 findings held up.</h1>
      <p class="sub"><b>{REPO}</b> at {COMMIT}, Go, scanned {SCANNED}. A separate verifier checked every finding before it was listed here.</p>
    </div>
    <div class="tally" aria-label="Findings by verdict">
      <div class="blocks">{blocks}</div>
      <div class="legend">
        <span><i class="sw hot"></i><b>5</b>confirmed</span>
        <span><i class="sw cool"></i><b>3</b>rejected</span>
        <span><i class="sw none"></i><b>0</b>unclear</span>
        <span><i class="sw none"></i><b>0</b>check failed</span>
      </div>
    </div>
  </section>
</div>
<main class="sheet">
  <div class="sheet-head"><h2>Confirmed, most serious first</h2><a href="#">Ask about this repo</a></div>
  <ol class="rows">{conf}</ol>
  <div class="group">Rejected by the verifier <span>(kept so you can see what was ruled out, and why)</span></div>
  <ol class="rows quiet">{rej}</ol>
</main>"""


def a_finding():
    stops = ""
    for role, cls, loc, snip in PATH:
        d, name = split_loc(loc)
        stops += f"""<li class="stop {cls}"><div class="role"><i class="dot"></i>{role}</div>
      <code class="loc"><b>{e(name)}</b></code><code class="snip">{e(snip)}</code></li>"""
    return f"""<div class="band">
  {a_top()}
  <section class="dhero">
    <a class="back" href="findings.html">All findings</a>
    <div class="dgrid">
      <div>
        <span class="tag CONFIRM">Confirmed</span>
        <h1>{e(TITLE)}</h1>
        <p class="where">Finding 1 of 8, in <code>{e(LOC)}</code></p>
      </div>
      <a class="ask" href="#">Ask about this finding</a>
    </div>
  </section>
</div>
<ol class="route" aria-label="Path from source to sink">{stops}</ol>
<main class="below">
  <section>
    <h2>Why it was confirmed</h2>
    <p class="reason">{e(REASON)}</p>
    <a class="more" href="#">Show the full reasoning and evidence</a>
    <dl class="facts">
      <div><dt>Confidence</dt><dd>Low</dd></div>
      <div><dt>CWE</dt><dd>Not recorded</dd></div>
      <div><dt>Checked by</dt><dd>Separate verifier</dd></div>
    </dl>
  </section>
  <section class="code" aria-label="Code">
    <div class="code-head"><code>{e(FILE)}</code><span>lines 292 to 305 of 415</span></div>
    <div class="code-body">{code_lines()}</div>
  </section>
</main>"""


# ───────────────────────── Direction B: Workbench ─────────────────────────

B_CSS = FONTS + """
:root{--ink:#0A0A0A;--paper:#FFFFFF;--wash:#F2F2F0;--line:#D9D9D4;--muted:#5B5B57;--mark:#FFE14A;--mark2:#FFF3A8;
--red:#D42A20;--link:#0A0A0A;--focus:#1D4ED8}
body{background:var(--paper);color:var(--ink);height:100vh;overflow:hidden}
h1,h2,h3,.disp{font-family:"Bricolage Grotesque","Figtree",sans-serif}
.bench{display:grid;grid-template-columns:208px 440px minmax(0,1fr);height:100vh}
.rail{background:var(--ink);color:#fff;padding:28px 20px;display:flex;flex-direction:column;gap:28px}
.brand{font-family:"Bricolage Grotesque";font-weight:800;font-size:30px;letter-spacing:-.03em;text-decoration:none;padding:0 12px}
.rail nav a{display:block;padding:9px 12px;border-radius:8px;text-decoration:none;font-size:19px;font-weight:550;color:#B9B9B4}
.rail nav a:hover{color:#fff}
.rail nav a[aria-current]{background:var(--mark);color:var(--ink);font-weight:700}
.rail .foot{margin-top:auto;padding:0 12px;font-size:15px;color:#B9B9B4;display:grid;gap:14px}
.rail .foot b{display:block;color:#fff;font-weight:600;font-size:16px}
.rail .scan{display:block;text-align:center;border:2px solid #fff;border-radius:8px;padding:9px;text-decoration:none;color:#fff;font-weight:700;font-size:16px}
.list{border-right:2px solid var(--ink);display:flex;flex-direction:column;min-height:0}
.list-head{padding:28px 28px 0}
.list-head h1{font-size:44px;line-height:1;font-weight:800;letter-spacing:-.035em}
.list-head p{margin-top:8px;color:var(--muted);font-size:16px}
.tabs{display:flex;gap:4px;margin-top:20px;border-bottom:2px solid var(--ink)}
.tabs a{white-space:nowrap;padding:8px 12px;text-decoration:none;font-weight:650;font-size:16px;border-radius:8px 8px 0 0;color:var(--muted)}
.tabs a[aria-current]{background:var(--ink);color:#fff}
.items{overflow-y:auto;flex:1}
.item{display:grid;grid-template-columns:10px minmax(0,1fr);gap:0 16px;padding:18px 28px 18px 18px;text-decoration:none;border-bottom:1px solid var(--line)}
.item .bar{grid-row:1/4;border-radius:5px}
.item.CONFIRM .bar{background:var(--red)}
.item.REJECT .bar{background:repeating-linear-gradient(135deg,#BDBDB7 0 3px,transparent 3px 6px)}
.item h3{font-size:18.5px;line-height:1.25;font-weight:700;letter-spacing:-.012em}
.item .loc{margin-top:6px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}
.item .v{margin-top:6px;font-size:15px;font-weight:650}
.item.CONFIRM .v{color:var(--red)}.item.REJECT .v{color:var(--muted)}
.item.REJECT h3{font-weight:550;color:#3A3A37}
.item:hover{background:var(--wash)}
.item[aria-current]{background:var(--mark)}
.item[aria-current] .loc{color:#3A3A37}
.pane{overflow-y:auto;min-width:0}
.pane-in{padding:36px 48px 20px;max-width:1040px}
.crumb{display:flex;justify-content:space-between;align-items:center;font-size:16px;color:var(--muted)}
.crumb b{color:var(--red);font-weight:700}
.btn{display:inline-block;background:var(--ink);color:#fff;text-decoration:none;font-weight:700;padding:11px 20px;border-radius:8px}
.pane h1{margin-top:18px;font-size:46px;line-height:1.04;font-weight:800;letter-spacing:-.035em;max-width:20ch}
.lede{margin-top:18px;font-size:20px;line-height:1.5;max-width:62ch}
.lede mark{background:var(--mark);padding:1px 3px;border-radius:3px}
.more{display:inline-block;margin-top:10px;font-weight:650}
.track{margin-top:34px;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));position:relative}
.track::before{content:"";position:absolute;left:14px;right:33%;top:13px;height:4px;background:var(--ink)}
.node{position:relative;padding-right:24px;min-width:0;text-decoration:none;display:block}
.node i{display:block;width:30px;height:30px;border-radius:50%;background:#fff;border:4px solid var(--ink);position:relative}
.node.sink i{background:var(--red);border-color:var(--red);box-shadow:0 0 0 6px var(--mark)}
.node .role{margin-top:12px;font-family:"Bricolage Grotesque";font-weight:800;font-size:22px;letter-spacing:-.02em}
.node.sink .role{color:var(--red)}
.node .loc{display:block;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.node .loc b{color:var(--ink);font-weight:650}
.code{margin-top:22px;border:2px solid var(--ink);border-radius:12px;overflow:hidden}
.code-head{display:flex;justify-content:space-between;gap:16px;padding:12px 18px;border-bottom:2px solid var(--ink);font-size:15px;color:var(--muted);background:var(--wash)}
.code-head code{color:var(--ink);font-weight:600}
.code-body{padding:14px 0;overflow-x:auto}
.code .no{color:#8C8C86}
.code .hit{background:var(--mark)}
.code .hit .no{color:var(--ink);font-weight:700}
.facts{margin-top:24px;display:flex;gap:40px;font-size:16px;color:var(--muted)}
.facts b{display:block;color:var(--ink);font-size:19px;font-weight:700}
.mocknote{padding:20px 0 28px}
@media (max-width:1280px){.bench{grid-template-columns:150px 330px minmax(0,1fr)}.rail{padding:24px 10px}.list-head{padding:24px 18px 0}.list-head h1{font-size:36px}.tabs a{padding:8px 7px;font-size:15px}.item{padding:16px 16px 16px 12px}.pane-in{padding:28px 28px 16px}.pane h1{font-size:36px}.ov h1{font-size:44px}.lede{font-size:18px}.crumb .btn{white-space:nowrap}}
/* overview pane */
.ov h1{font-size:64px;max-width:14ch}
.bars{margin-top:36px;display:grid;gap:14px;max-width:760px}
.barrow{display:grid;grid-template-columns:150px minmax(0,1fr);gap:20px;align-items:center;font-size:19px;font-weight:650}
.barrow .t{height:44px;background:var(--wash);border-radius:8px;position:relative}
.barrow .f{position:absolute;inset:0 auto 0 0;border-radius:8px;display:flex;align-items:center;padding-left:14px;font-family:"Bricolage Grotesque";font-weight:800;font-size:24px;min-width:44px}
.barrow .f.c{background:var(--red);color:#fff}
.barrow .f.r{background:#BDBDB7}
.barrow .f.z{background:transparent;color:var(--muted)}
.first{margin-top:40px;display:block;text-decoration:none;background:var(--mark);border-radius:12px;padding:24px 28px;max-width:760px}
.first small{font-size:16px;font-weight:650}
.first strong{display:block;margin-top:4px;font-family:"Bricolage Grotesque";font-size:28px;line-height:1.15;letter-spacing:-.02em}
.first code{display:block;margin-top:8px}
"""


def b_shell(pane, selected=None):
    nav = "".join(f'<a href="{"findings.html" if n == "Findings" else "#"}"{" aria-current=\"page\"" if n == "Findings" else ""}>{n}</a>'
                  for n in ["Findings", "Ask", "Graph", "Review", "Settings"])
    items = ""
    for i, (v, title, loc, why) in enumerate(FINDINGS):
        cur = ' aria-current="true"' if selected == i else ""
        items += f"""<li><a class="item {v}" href="finding.html"{cur}><span class="bar"></span>
      <h3>{e(title)}</h3><code class="loc">{e(loc)}</code><span class="v">{WORD[v]}</span></a></li>"""
    return f"""<div class="bench">
  <aside class="rail">
    <a class="brand" href="findings.html">Orion</a>
    <nav aria-label="Sections">{nav}</nav>
    <div class="foot">
      <div><b>{REPO}</b>at {COMMIT}, Go<br>scanned {SCANNED}</div>
      <div><b>Local model</b>{MODEL}</div>
      <a class="scan" href="#">Scan a repo</a>
    </div>
  </aside>
  <section class="list" aria-label="Findings">
    <div class="list-head">
      <h1>8 findings</h1>
      <p>Most serious first. Each was checked by a separate verifier.</p>
      <div class="tabs"><a href="#" aria-current="true">All 8</a><a href="#">Confirmed 5</a><a href="#">Rejected 3</a><a href="#">Unclear 0</a></div>
    </div>
    <ol class="items">{items}</ol>
  </section>
  <main class="pane"><div class="pane-in">{pane}
    <p class="mocknote">Mockup, direction B. Example content from a recorded scan; nothing here is wired up. <a href="../../index.html">Compare the three directions</a></p>
  </div></main>
</div>"""


def b_page(title, body):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} - Orion (mockup, direction B)</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
{body}
</body>
</html>
"""


def b_findings():
    def bar(label, n, cls):
        w = f"{n / 8 * 100:.1f}%" if n else "44px"
        return f'<div class="barrow"><span>{label}</span><div class="t"><div class="f {cls}" style="width:{w}">{n}</div></div></div>'
    pane = f"""<div class="ov">
      <div class="crumb"><span>{REPO} at {COMMIT}</span><a class="btn" href="#">Ask about this repo</a></div>
      <h1>5 confirmed, 3 ruled out.</h1>
      <p class="lede">Pick a finding on the left to see the path the data takes, the code with the line marked, and the verifier's reason.</p>
      <div class="bars" aria-label="Findings by verdict">
        {bar("Confirmed", 5, "c")}{bar("Rejected", 3, "r")}{bar("Unclear", 0, "z")}{bar("Check failed", 0, "z")}
      </div>
      <a class="first" href="finding.html"><small>Start with the most serious</small>
        <strong>{e(TITLE)}</strong><code>{e(LOC)}</code></a>
    </div>"""
    return b_shell(pane)


def b_finding():
    nodes = ""
    for role, cls, loc, snip in PATH:
        d, name = split_loc(loc)
        nodes += f'<a class="node {cls}" href="#" title="{e(snip)}"><i></i><div class="role">{role}</div><code class="loc"><b>{e(name)}</b></code></a>'
    pane = f"""<div class="crumb"><span><b>Confirmed</b>, finding 1 of 8</span><a class="btn" href="#">Ask about this finding</a></div>
      <h1>{e(TITLE)}</h1>
      <p class="lede">The config is built with <mark>no MinVersion field</mark>, while secure_serving.go:46 sets TLS 1.2 as the floor. go.mod asks for Go 1.27, where the default floor is already TLS 1.2, so this is a hardening gap and not an active exploit.</p>
      <a class="more" href="#">Show the full reasoning and evidence</a>
      <div class="track" aria-label="Path from source to sink">{nodes}</div>
      <section class="code" aria-label="Code">
        <div class="code-head"><code>{e(FILE)}</code><span>lines 292 to 305 of 415</span></div>
        <div class="code-body">{code_lines()}</div>
      </section>
      <div class="facts"><span><b>Low</b>confidence</span><span><b>Not recorded</b>CWE</span><span><b>Separate verifier</b>checked by</span></div>"""
    return b_shell(pane, selected=0)


# ───────────────────────── Direction C: Case file ─────────────────────────

C_CSS = FONTS + """
:root{--ink:#16130F;--paper:#FFFFFF;--wash:#F3F1EC;--line:#DEDAD1;--muted:#5F5A50;--red:#B81F14;--red2:#8F150C;--green:#17594A;--amber:#E8A417;
--link:#16130F;--focus:#1D4ED8}
body{background:var(--paper);color:var(--ink);font-size:18px}
h1,h2,h3,.serif{font-family:"Newsreader",Georgia,serif;font-weight:500}
.top{display:flex;align-items:center;gap:36px;padding:0 48px;height:68px;border-bottom:1px solid var(--line)}
.brand{font-family:"Newsreader";font-size:30px;font-weight:600;letter-spacing:-.02em;text-decoration:none}
.nav{display:flex;gap:28px;flex:1}
.nav a{text-decoration:none;color:var(--muted);font-weight:550;padding:22px 0 19px;border-bottom:3px solid transparent}
.nav a[aria-current]{color:var(--ink);border-color:var(--ink)}
.meta{font-size:15px;color:var(--muted);text-align:right;line-height:1.35}
.meta b{color:var(--ink);font-weight:650}
.scan{white-space:nowrap;border:2px solid var(--ink);border-radius:4px;padding:8px 16px;text-decoration:none;font-weight:700;font-size:16px}
.board{display:grid;grid-template-columns:minmax(0,2.1fr) minmax(0,1fr);min-height:calc(100vh - 68px)}
.col{min-width:0}
.col-head{padding:40px 48px 36px;color:#fff;display:flex;align-items:flex-end;gap:24px}
.col.c .col-head{background:var(--red)}
.col.r .col-head{background:var(--green)}
.col-head .n{font-family:"Newsreader";font-size:168px;line-height:.74;font-weight:500;letter-spacing:-.04em}
.col-head h2{font-size:38px;line-height:1.05;letter-spacing:-.015em}
.col-head p{margin-top:8px;font-size:17px;opacity:.9;max-width:34ch}
.cards{padding:12px 48px 32px}
.col.c .cards{display:grid;grid-template-columns:1fr 1fr;column-gap:48px}
.col.c .cards li:first-child{grid-column:1/-1}
.col.r{background:var(--wash)}
.card{display:block;text-decoration:none;padding:26px 0;border-bottom:1px solid var(--line);height:100%}
.card h3{font-size:25px;line-height:1.18;letter-spacing:-.012em}
.card:hover h3{text-decoration:underline;text-decoration-thickness:2px;text-underline-offset:4px}
.cards li:first-child .card h3{font-size:44px;line-height:1.06;letter-spacing:-.022em;max-width:20ch}
.col.r .cards li:first-child .card h3{font-size:25px;line-height:1.18;letter-spacing:-.012em}
.card p{margin-top:10px;color:var(--muted);font-size:17px}
.cards li:first-child .card p{font-size:19px;max-width:60ch}
.col.r .cards li:first-child .card p{font-size:17px}
.card code{display:block;margin-top:12px;overflow-wrap:anywhere}
.col.c .card code{color:var(--red2)}
.col.r .card code{color:var(--green)}
.zero{margin:8px 48px 0;padding-top:20px;font-size:17px;color:var(--muted)}
.zero b{color:var(--ink)}
/* detail */
.verdict{background:var(--red);color:#fff;padding:36px 48px 52px}
.verdict-in{max-width:1180px;margin:0 auto}
.verdict a.back{font-weight:600;font-size:17px}
.verdict .line{margin-top:34px;font-size:19px;font-weight:650}
.verdict h1{margin-top:10px;font-size:68px;line-height:1.0;letter-spacing:-.028em;max-width:19ch}
.story{max-width:1180px;margin:0 auto;padding:52px 48px 0;display:grid;grid-template-columns:minmax(0,1fr) 280px;gap:72px;align-items:start}
.story h2{font-size:34px;letter-spacing:-.015em}
.reason{margin-top:14px;font-size:21px;line-height:1.6;max-width:62ch}
.more{display:inline-block;margin-top:14px;font-weight:650}
.path{margin-top:48px}
.steps{margin-top:22px;border-left:3px solid var(--ink);margin-left:11px}
.steps>li{position:relative;padding:0 0 34px 36px}
.steps>li:last-child{padding-bottom:0}
.steps>li::before{content:"";position:absolute;left:-13px;top:2px;width:23px;height:23px;border-radius:50%;background:#fff;border:3px solid var(--ink)}
.steps>li.sink::before{background:var(--red);border-color:var(--red)}
.steps .role{font-family:"Newsreader";font-size:26px;line-height:1.1}
.steps .sink .role{color:var(--red)}
.steps .loc{display:block;margin-top:4px;color:var(--muted);overflow-wrap:anywhere}
.steps .snip{display:block;margin-top:10px;background:var(--wash);padding:12px 16px;border-radius:4px;overflow-x:auto;white-space:pre}
.code{margin-top:12px;border:1px solid var(--line);border-radius:4px;overflow:hidden}
.code-head{padding:10px 16px;font-size:15px;color:var(--muted);background:var(--wash);border-bottom:1px solid var(--line)}
.code-body{padding:12px 0;overflow-x:auto}
.code .no{color:#99927F}
.code .hit{background:#FBE4E1;box-shadow:inset 4px 0 0 var(--red)}
.code .hit .no{color:var(--red2);font-weight:700}
.side{position:sticky;top:32px;display:grid;gap:24px}
.ask{display:block;text-align:center;background:var(--ink);color:#fff;text-decoration:none;font-weight:700;padding:14px;border-radius:4px}
.facts div{padding:14px 0;border-top:1px solid var(--line)}
.facts dt{color:var(--muted);font-size:16px}
.facts dd{margin:2px 0 0;font-family:"Newsreader";font-size:26px;line-height:1.15}
.next{border-top:3px solid var(--ink);padding-top:14px;text-decoration:none;display:block}
.next small{color:var(--muted);font-size:16px}
.next span{display:block;margin-top:4px;font-family:"Newsreader";font-size:22px;line-height:1.2}
"""


def c_top():
    nav = "".join(f'<a href="{"findings.html" if n == "Findings" else "#"}"{" aria-current=\"page\"" if n == "Findings" else ""}>{n}</a>'
                  for n in ["Findings", "Ask", "Graph", "Review", "Settings"])
    return f"""<header class="top">
  <a class="brand" href="findings.html">Orion</a>
  <nav class="nav" aria-label="Sections">{nav}</nav>
  <div class="meta"><b>{REPO}</b> at {COMMIT}, scanned {SCANNED}<br>Local model: {MODEL}</div>
  <a class="scan" href="#">Scan a repo</a>
</header>"""


def c_card(f):
    v, title, loc, why = f
    return f'<li><a class="card" href="finding.html"><h3>{e(title)}</h3><p>{e(why)}</p><code>{e(loc)}</code></a></li>'


def c_findings():
    return f"""{c_top()}
<main class="board">
  <section class="col c">
    <div class="col-head"><span class="n">5</span><div><h2>confirmed</h2><p>Checked by a separate verifier and still standing. Most serious first.</p></div></div>
    <ol class="cards">{"".join(c_card(f) for f in CONFIRMED)}</ol>
  </section>
  <section class="col r">
    <div class="col-head"><span class="n">3</span><div><h2>rejected</h2><p>Reported, then ruled out. The reason is on each one.</p></div></div>
    <ol class="cards">{"".join(c_card(f) for f in REJECTED)}</ol>
    <p class="zero"><b>0</b> unclear and <b>0</b> where the check failed.</p>
  </section>
</main>"""


def c_finding():
    steps = ""
    for role, cls, loc, snip in PATH:
        if cls == "sink":
            body = f"""<section class="code" aria-label="Code"><div class="code-head">lines 292 to 305 of 415</div><div class="code-body">{code_lines()}</div></section>"""
        else:
            body = f'<code class="snip">{e(snip)}</code>'
        label = {"source": "It starts here", "step": "Passes through", "sink": "Ends here, with no minimum version"}[cls]
        steps += f'<li class="{cls}"><div class="role">{label}</div><code class="loc">{e(loc)}</code>{body}</li>'
    return f"""{c_top()}
<section class="verdict"><div class="verdict-in">
  <a class="back" href="findings.html">All findings</a>
  <p class="line">Confirmed, finding 1 of 8</p>
  <h1>{e(TITLE)}</h1>
</div></section>
<main class="story">
  <article>
    <h2>Why it was confirmed</h2>
    <p class="reason">{e(REASON)}</p>
    <a class="more" href="#">Show the full reasoning and evidence</a>
    <section class="path">
      <h2>How the data gets there</h2>
      <ol class="steps">{steps}</ol>
    </section>
  </article>
  <aside class="side">
    <a class="ask" href="#">Ask about this finding</a>
    <dl class="facts">
      <div><dt>Confidence</dt><dd>Low</dd></div>
      <div><dt>CWE</dt><dd>Not recorded</dd></div>
      <div><dt>Checked by</dt><dd>Separate verifier</dd></div>
    </dl>
    <a class="next" href="finding.html"><small>Next confirmed finding</small><span>{e(FINDINGS[1][1])}</span></a>
  </aside>
</main>"""


def write(rel, text):
    p = os.path.join(OUT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)


write("directions/a/style.css", A_CSS)
write("directions/a/findings.html", page("a", "Findings", a_findings()))
write("directions/a/finding.html", page("a", "Finding", a_finding()))
write("directions/b/style.css", B_CSS)
write("directions/b/findings.html", b_page("Findings", b_findings()))
write("directions/b/finding.html", b_page("Finding", b_finding()))
write("directions/c/style.css", C_CSS)
write("directions/c/findings.html", page("c", "Findings", c_findings()))
write("directions/c/finding.html", page("c", "Finding", c_finding()))
print("written")
