"""Writes directions D, E and F (round three) for the findings list and the finding detail.

Usage: python build2.py <docs/mockups/new-day>
Each direction borrows layout ideas from shipped products (see ../research.md).
Static pages with example content; nothing is wired up.
"""
import html
import os
import sys

OUT = sys.argv[1]
e = html.escape

REPO, COMMIT, SCANNED, MODEL = "apiserver", "b04d089", "20 Sep 2026", "qwen3.5-4b-4bit-local"
F = "pkg/server/egressselector/egress_selector.go"
# (verdict, title, location, why, path steps or None)
FINDINGS = [
    ("CONFIRM", "TLS client config for the egress selector sets no minimum version", F + ":300",
     "tls.Config has Certificates, RootCAs and ServerName but no MinVersion, unlike secure_serving.go:46.", 3),
    ("CONFIRM", "Bearer tokens are compared without a constant-time check",
     "pkg/authentication/token/tokenfile/tokenfile.go:93",
     "No use of crypto/subtle.ConstantTimeCompare anywhere in the repo; tokens are looked up by map key.", None),
    ("CONFIRM", "Dependency go-flowrate is pinned to a 2014 commit with no releases", "go.mod:189",
     "github.com/mxk/go-flowrate at v0.0.0-20140419014527; used by pkg/util/proxy/streamtranslator.go:26.", None),
    ("CONFIRM", "Dependency goautoneg is pinned to a 2019 commit", "go.mod:44",
     "github.com/munnerz/goautoneg has had no tagged release; it parses the Accept header of every request.", None),
    ("CONFIRM", "Two more dependencies are pinned to multi-year-old commits", "go.mod:200",
     "github.com/xiang90/probing and one other have no tagged releases.", None),
    ("REJECT", "Insecure serving path skips authentication", "pkg/server/deprecated_insecure_serving.go:88",
     "The verifier found it is never wired into a server in this module; it is dead configuration.", None),
    ("REJECT", "Unsafe delete of corrupt objects bypasses admission", "pkg/endpoints/handlers/delete.go",
     "Gated by a feature flag and a dedicated authorization check; the verifier could not reach it without both.", None),
    ("REJECT", "CEL regex patterns are compiled from user input", "pkg/cel/library/regex.go:152",
     "The cited lines were wrong (148, 172); Go's RE2 engine also has no catastrophic backtracking.", None),
]
WORD = {"CONFIRM": "Confirmed", "REJECT": "Rejected"}
TITLE, LOC = FINDINGS[0][1], FINDINGS[0][2]
REASON = ("egress_selector.go:300 builds a tls.Config with only Certificates, RootCAs and ServerName "
          "and no MinVersion field. By contrast secure_serving.go:46 sets MinVersion: tls.VersionTLS12 "
          "with a comment about POODLE, BEAST and RC4. go.mod asks for Go 1.27, where the default floor "
          "is already TLS 1.2, so this is a hardening gap and not an active exploit.")
PATH = [
    ("Source", "source", 262, "func (u *udsGRPCConnector) getTLSConfig(t *apiserver.TLSConfig)", "t *apiserver.TLSConfig"),
    ("Step", "step", 281, "clientCerts, err := tls.LoadX509KeyPair(clientCert, clientKey)", "clientCerts"),
    ("Sink", "sink", 300, "return &tls.Config{", "&tls.Config{"),
]
CODE = [
    (292, "\t\tok := certPool.AppendCertsFromPEM(certBytes)"), (293, "\t\tif !ok {"),
    (294, '\t\t\treturn nil, fmt.Errorf("failed to append CA cert to the cert pool")'), (295, "\t\t}"),
    (296, "\t} else {"), (297, "\t\t// Use host's root CA set instead of providing our own"),
    (298, "\t\tcertPool = nil"), (299, "\t}"), (300, "\treturn &tls.Config{"),
    (301, "\t\tCertificates: []tls.Certificate{clientCerts},"), (302, "\t\tRootCAs:      certPool,"),
    (303, "\t\tServerName:   t.TLSServerName,"), (304, "\t}, nil"), (305, "}"),
]

ICONS = {
    "alert": '<path d="M8 1.5 2.5 3.6v4.1c0 3.2 2.2 5.7 5.5 6.8 3.3-1.1 5.5-3.6 5.5-6.8V3.6L8 1.5Z"/><path d="M8 5.2v3.3M8 10.6v.1"/>',
    "ruled": '<circle cx="8" cy="8" r="6"/><path d="m3.8 12.2 8.4-8.4"/>',
    "check": '<circle cx="8" cy="8" r="6"/><path d="m5.4 8.2 1.8 1.8 3.4-3.8"/>',
    "list": '<path d="M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.1M2.5 8h.1M2.5 12h.1"/>',
    "ask": '<path d="M2.5 3.5h11v7.5H7l-3 2.5V11H2.5V3.5Z"/>',
    "graph": '<circle cx="3.5" cy="8" r="1.7"/><circle cx="12.5" cy="3.8" r="1.7"/><circle cx="12.5" cy="12.2" r="1.7"/><path d="m5 7.3 6-2.8M5 8.7l6 2.8"/>',
    "review": '<circle cx="4" cy="3.8" r="1.6"/><circle cx="4" cy="12.2" r="1.6"/><circle cx="12" cy="12.2" r="1.6"/><path d="M4 5.4v5.2M12 10.6V7.5c0-1.6-1-2.6-2.6-2.6H8"/>',
    "gear": '<circle cx="8" cy="8" r="2.1"/><path d="M8 1.8v1.7M8 12.5v1.7M1.8 8h1.7M12.5 8h1.7M3.6 3.6l1.2 1.2M11.2 11.2l1.2 1.2M12.4 3.6l-1.2 1.2M4.8 11.2l-1.2 1.2"/>',
    "search": '<circle cx="7" cy="7" r="4.3"/><path d="m10.3 10.3 3.2 3.2"/>',
    "chev": '<path d="m6 3.5 4.5 4.5L6 12.5"/>',
    "down": '<path d="m3.5 6 4.5 4.5L12.5 6"/>',
    "file": '<path d="M4 1.8h5l3 3v9.4H4V1.8Z"/><path d="M9 1.8v3h3"/>',
    "flow": '<circle cx="3" cy="4" r="1.5"/><circle cx="13" cy="12" r="1.5"/><path d="M4.5 4H9c1.4 0 2 .8 2 2v2c0 1.200.6 2 2 2"/>',
    "copy": '<rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.500 5.5V3.800c0-.700-.600-1.300-1.300-1.300H3.800c-.700 0-1.300.600-1.300 1.300v5.400c0 .700.600 1.300 1.300 1.300h1.700"/>',
    "commit": '<circle cx="8" cy="8" r="2.4"/><path d="M1.500 8h4.100M10.400 8h4.100"/>',
    "cpu": '<rect x="4" y="4" width="8" height="8" rx="1.500"/><path d="M6.500 1.800V4M9.500 1.800V4M6.500 12v2.200M9.500 12v2.200M1.800 6.500H4M1.800 9.500H4M12 6.500h2.200M12 9.500h2.200"/>',
    "plus": '<path d="M8 3v10M3 8h10"/>',
}


def ic(name, size=16, cls=""):
    return (f'<svg class="ic {cls}" width="{size}" height="{size}" viewBox="0 0 16 16" fill="none" stroke="currentColor" '
            f'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


def split_loc(loc):
    d, _, f = loc.rpartition("/")
    return (d + "/" if d else ""), f


def loc_html(loc):
    d, n = split_loc(loc)
    return f'<span class="dir">{e(d)}</span><span class="fn">{e(n)}</span>'


def line(no, src, cls="", marker=""):
    return f'<div class="ln {cls}"><span class="no">{no}</span>{marker}<span class="src">{src}</span></div>'


def font(name, file, weights):
    return f'@font-face{{font-family:"{name}";src:url("../../fonts/{file}") format("woff2");font-weight:{weights};font-display:swap}}\n'


BASE = (font("Inter", "inter-latin-wght-normal.woff2", "100 900")
        + font("Geist", "geist-latin-wght-normal.woff2", "100 900")
        + font("Geist Mono", "geist-mono-latin-wght-normal.woff2", "100 900")
        + font("JetBrains Mono", "jetbrains-mono-latin-wght-normal.woff2", "100 800") + """
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-width:1024px;font-size:15px;line-height:1.5;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
h1,h2,h3,p,ol,ul,dl,dd{margin:0;padding:0}
ol,ul{list-style:none}
a{color:inherit;text-decoration:none}
button,input{font:inherit;color:inherit}
.ic{flex:none;vertical-align:-3px}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:4px}
.ln{display:flex;white-space:pre;tab-size:4;font-family:var(--mono);font-size:15px;line-height:1.65}
.ln .no{flex:none;width:3.6em;padding-right:1em;text-align:right;user-select:none}
.ln .src{flex:1;padding-right:20px}
.mocknote{font-size:15px;color:var(--muted)}
.mocknote a{text-decoration:underline}
""")


def doc(letter, title, body):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} - Orion (mockup, direction {letter})</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
{body}
</body>
</html>
"""


def note(letter):
    return (f'<p class="mocknote">Mockup, direction {letter}. Example content from a recorded scan; nothing here is wired up. '
            f'<a href="../../index.html">Compare the directions</a></p>')


# ═══════════════ D. Triage: GitHub code scanning + Sentry ═══════════════

D_CSS = BASE + """
:root{--mono:"JetBrains Mono",ui-monospace,monospace;--bg:#F5F6F8;--card:#FFFFFF;--line:#E2E5EB;--line2:#EEF0F4;--ink:#161A22;--text:#2B313D;--muted:#657084;
--brand:#5746D9;--brand-d:#4335B8;--brand-t:#EFEDFD;--red:#C9283A;--red-t:#FCEBED;--red-l:#F3C2C8;--green:#1F7A4D;--green-t:#E7F4EC;--amber:#9A6700;--focus:#5746D9;
--sh:0 1px 2px rgba(22,26,34,.05),0 1px 1px rgba(22,26,34,.03);--sh2:0 8px 24px -12px rgba(22,26,34,.18),0 1px 2px rgba(22,26,34,.06)}
body{font-family:"Inter",system-ui,sans-serif;background:var(--bg);color:var(--text);font-feature-settings:"cv11","ss01"}
.hd{background:var(--card);border-bottom:1px solid var(--line)}
.hd-in,.wrap{max-width:1296px;margin:0 auto;padding:0 32px}
.hd-top{display:flex;align-items:center;gap:14px;height:60px}
.logo{display:grid;place-items:center;width:30px;height:30px;border-radius:8px;background:var(--ink);color:#fff;font-weight:700;font-size:16px}
.crumbs{display:flex;align-items:center;gap:8px;font-size:16px;color:var(--muted)}
.crumbs b{color:var(--ink);font-weight:600}
.sp{flex:1}
.modelchip{display:inline-flex;align-items:center;gap:8px;height:34px;padding:0 12px;border:1px solid var(--line);border-radius:8px;color:var(--text);background:var(--card)}
.dot{width:8px;height:8px;border-radius:50%;background:#2DA160;box-shadow:0 0 0 3px #DDF3E6}
.btn{display:inline-flex;align-items:center;gap:8px;height:34px;padding:0 14px;border-radius:8px;border:1px solid var(--line);background:var(--card);font-weight:550;color:var(--ink);box-shadow:var(--sh);white-space:nowrap}
.btn.pri{background:var(--brand);border-color:var(--brand-d);color:#fff;box-shadow:0 1px 2px rgba(67,53,184,.4),inset 0 1px 0 rgba(255,255,255,.18)}
.tabs{display:flex;gap:4px;margin-top:2px}
.tabs a{display:inline-flex;align-items:center;gap:8px;padding:10px 12px 12px;color:var(--muted);font-weight:500;border-bottom:2px solid transparent;margin-bottom:-1px}
.tabs a[aria-current]{color:var(--ink);border-color:var(--brand);font-weight:600}
.cnt{display:inline-block;min-width:22px;padding:0 7px;border-radius:999px;background:var(--line2);color:var(--text);font-size:15px;font-weight:600;text-align:center;line-height:22px}
.wrap{padding-top:28px;padding-bottom:36px}
.ph{display:flex;align-items:flex-end;gap:32px}
.ph h1{font-size:26px;line-height:1.2;font-weight:650;color:var(--ink);letter-spacing:-.015em}
.ph p{margin-top:4px;color:var(--muted)}
.ph p code{font-family:var(--mono);color:var(--text)}
.stats{display:flex;gap:0;background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--sh)}
.stat{padding:12px 22px 12px;min-width:132px}
.stat+.stat{border-left:1px solid var(--line)}
.stat span{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:15px}
.stat b{display:block;margin-top:2px;font-size:28px;line-height:1.1;font-weight:650;color:var(--ink);letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.stat.c span{color:var(--red)}.stat.c b{color:var(--red)}
.stat.z b{color:#A3ABBA}
.prop{display:flex;height:6px;border-radius:999px;overflow:hidden;margin-top:20px;gap:2px}
.prop i{display:block;height:100%}.prop .c{background:var(--red);flex:5}.prop .r{background:#B8BFCC;flex:3}
.table{margin-top:20px;background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--sh);overflow:hidden}
.tbar{display:flex;align-items:center;gap:10px;padding:10px 14px;background:#FAFBFC;border-bottom:1px solid var(--line)}
.seg{display:inline-flex;padding:3px;background:var(--line2);border-radius:9px}
.seg a{display:inline-flex;gap:7px;align-items:center;padding:4px 12px;border-radius:7px;color:var(--muted);font-weight:550}
.seg a[aria-current]{background:var(--card);color:var(--ink);box-shadow:var(--sh)}
.find{display:flex;align-items:center;gap:8px;height:34px;padding:0 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--muted);width:300px}
.grp{display:flex;align-items:center;gap:8px;padding:9px 18px;background:#FAFBFC;border-bottom:1px solid var(--line);font-weight:600;color:var(--ink)}
.grp.r{border-top:1px solid var(--line)}
.grp small{font-weight:450;color:var(--muted);font-size:15px}
.row{display:grid;grid-template-columns:22px minmax(0,1fr) auto 16px;gap:4px 14px;align-items:center;padding:14px 18px;border-bottom:1px solid var(--line2)}
.row:hover{background:#FAFAFE}
.rows>li:last-child .row{border-bottom:0}
.row .st{grid-row:1/3;align-self:start;margin-top:3px}
.st.c{color:var(--red)}.st.r{color:#8792A6}
.row h3{font-size:16px;line-height:1.35;font-weight:600;color:var(--ink);display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.row .sub{grid-column:2;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .sub code,.loc{font-family:var(--mono)}
.row .sub .fn{color:var(--text)}
.row .side{grid-row:1/3;grid-column:3;display:flex;gap:8px;align-items:center}
.row .go{grid-row:1/3;grid-column:4;color:#A3ABBA}
.pill{display:inline-flex;align-items:center;gap:6px;padding:1px 9px;border-radius:999px;border:1px solid;font-size:15px;font-weight:550;line-height:22px;white-space:nowrap}
.pill.c{color:var(--red);border-color:var(--red-l);background:var(--red-t)}
.pill.r{color:var(--muted);border-color:var(--line);background:#F7F8FA}
.pill.n{color:var(--text);border-color:var(--line);background:var(--card)}
.rows.r h3{font-weight:500;color:var(--text)}
.foot{margin-top:20px}
/* detail */
.bc{display:flex;gap:8px;align-items:center;color:var(--muted)}
.bc a{color:var(--brand);font-weight:500}
.dh{display:flex;gap:24px;align-items:flex-start;margin-top:10px}
.dh h1{font-size:28px;line-height:1.22;font-weight:650;color:var(--ink);letter-spacing:-.018em;max-width:30ch}
.status{display:flex;align-items:center;gap:12px;margin-top:12px;color:var(--muted)}
.badge{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 13px 0 10px;border-radius:999px;background:var(--red);color:#fff;font-weight:600}
.acts{display:flex;gap:8px;margin-left:auto}
.cols{display:grid;grid-template-columns:minmax(0,1fr) 296px;gap:36px;margin-top:24px;align-items:start}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--sh);overflow:hidden}
.card+.card{margin-top:20px}
.ch{display:flex;align-items:center;gap:10px;padding:10px 16px;background:#FAFBFC;border-bottom:1px solid var(--line);font-family:var(--mono)}
.ch .dir{color:var(--muted)}.ch .fn{color:var(--ink);font-weight:600}
.ch .r{margin-left:auto;font-family:"Inter";color:var(--muted);display:flex;gap:12px;align-items:center;white-space:nowrap}
.ch>span:not(.r){min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
@media (max-width:1180px){.stat{min-width:0;padding:12px 16px}.stat span{white-space:nowrap}.find{width:200px}.cols{grid-template-columns:minmax(0,1fr) 250px;gap:24px}.hd-in,.wrap{padding-left:24px;padding-right:24px}.acts .btn:not(.pri){display:none}}
.code{padding:8px 0;overflow-x:auto}
.code .no{color:#9AA3B2}
.code .hit{background:var(--red-t)}.code .hit .no{color:var(--red);font-weight:600}
.code .hit mark{background:#F7C6CC;color:inherit;border-radius:3px;padding:1px 0}
.msg{margin:0;border-top:1px solid var(--red-l);border-bottom:1px solid var(--line);border-left:3px solid var(--red);padding:14px 18px 14px 20px;background:#FFFCFC}
.msg p{color:var(--ink);font-weight:500;font-size:16px}
.msg .mt{display:flex;gap:18px;margin-top:10px;font-weight:550}
.msg .mt a{color:var(--muted);padding-bottom:6px;border-bottom:2px solid transparent}
.msg .mt a[aria-current]{color:var(--brand);border-color:var(--brand)}
.steps{margin-top:4px}
.steps li{display:grid;grid-template-columns:26px 64px 54px minmax(0,1fr);gap:10px;align-items:center;padding:7px 0;border-top:1px solid var(--line2)}
.steps li:first-child{border-top:0}
.num{display:grid;place-items:center;width:24px;height:24px;border-radius:50%;background:var(--line2);font-weight:600;font-size:15px;color:var(--text)}
.steps .sink .num{background:var(--red);color:#fff}
.steps .role{font-weight:600;color:var(--ink)}
.steps .at{font-family:var(--mono);color:var(--muted)}
.steps code{font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text)}
.kv{display:grid;grid-template-columns:repeat(3,auto) 1fr;gap:4px 40px;padding:14px 18px;border-bottom:1px solid var(--line)}
.kv dt{color:var(--ink);font-weight:600}.kv dd{color:var(--muted)}
.why{padding:16px 18px 6px;font-size:16px;line-height:1.6;color:var(--text);max-width:78ch}
.more{display:flex;justify-content:center;gap:6px;align-items:center;padding:10px;color:var(--brand);font-weight:550;border-top:1px solid var(--line2);margin-top:12px}
.rail section{padding:14px 0;border-bottom:1px solid var(--line)}
.rail section:first-child{padding-top:0}
.rail h2{font-size:15px;font-weight:600;color:var(--muted)}
.rail .v{margin-top:6px;color:var(--ink);display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.rail .v.m{font-family:var(--mono);overflow-wrap:anywhere;display:block}
.rail .hint{margin-top:4px;color:var(--muted)}
.nextc{margin-top:16px;padding:14px;border:1px solid var(--line);border-radius:12px;background:var(--card);box-shadow:var(--sh);display:block}
.nextc small{color:var(--muted);font-size:15px}
.nextc b{display:block;margin-top:2px;color:var(--ink);font-weight:600;line-height:1.35}
"""


def d_head(count=True):
    tabs = [("Findings", "list", '<span class="cnt">8</span>'), ("Ask", "ask", ""), ("Graph", "graph", ""),
            ("Review", "review", ""), ("Settings", "gear", "")]
    t = "".join(f'<a href="{"findings.html" if n == "Findings" else "#"}"{" aria-current=\"page\"" if n == "Findings" else ""}>{ic(i)}{n}{c}</a>'
                for n, i, c in tabs)
    return f"""<header class="hd"><div class="hd-in">
  <div class="hd-top">
    <a class="logo" href="findings.html" aria-label="Orion">O</a>
    <div class="crumbs"><span>Orion</span><span>/</span><b>{REPO}</b></div>
    <span class="sp"></span>
    <a class="modelchip" href="#"><i class="dot"></i>Local model: {MODEL}</a>
    <a class="btn" href="#">{ic("plus")}Scan a repo</a>
  </div>
  <nav class="tabs" aria-label="Sections">{t}</nav>
</div></header>"""


def d_row(i, f):
    v, title, loc, why, steps = f
    c = "c" if v == "CONFIRM" else "r"
    path = f'<span class="pill n">{ic("flow", 14)}{steps} steps</span>' if steps else ""
    return f"""<li><a class="row" href="finding.html">
  <span class="st {c}">{ic("alert" if c == "c" else "ruled", 18)}</span>
  <h3>{e(title)}</h3>
  <span class="sub">#{i} {WORD[v].lower()} by the verifier, in <code>{loc_html(loc)}</code></span>
  <span class="side">{path}<span class="pill {c}">{WORD[v]}</span></span>
  <span class="go">{ic("chev")}</span>
</a></li>"""


def d_findings():
    conf = "".join(d_row(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "CONFIRM")
    rej = "".join(d_row(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "REJECT")
    return f"""{d_head()}
<main class="wrap">
  <div class="ph">
    <div><h1>Findings</h1><p>Scan of <code>{COMMIT}</code> on {SCANNED}. A separate verifier checked every finding.</p></div>
    <span class="sp"></span>
    <div class="stats" aria-label="Findings by verdict">
      <div class="stat c"><span>{ic("alert", 15)}Confirmed</span><b>5</b></div>
      <div class="stat"><span>Rejected</span><b>3</b></div>
      <div class="stat z"><span>Unclear</span><b>0</b></div>
      <div class="stat z"><span>Check failed</span><b>0</b></div>
    </div>
  </div>
  <div class="prop" aria-hidden="true"><i class="c"></i><i class="r"></i></div>
  <section class="table">
    <div class="tbar">
      <div class="seg"><a href="#" aria-current="true">All <span class="cnt">8</span></a><a href="#">Confirmed <span class="cnt">5</span></a><a href="#">Rejected <span class="cnt">3</span></a><a href="#">Unclear <span class="cnt">0</span></a></div>
      <span class="sp"></span>
      <label class="find">{ic("search")}<span>Search findings</span></label>
      <a class="btn" href="#">Most serious first{ic("down", 14)}</a>
    </div>
    <div class="grp"><span class="st c">{ic("alert")}</span>Confirmed <span class="cnt">5</span></div>
    <ol class="rows">{conf}</ol>
    <div class="grp r"><span class="st r">{ic("ruled")}</span>Rejected <span class="cnt">3</span><small>ruled out by the verifier; the reason is on each one</small></div>
    <ol class="rows r">{rej}</ol>
  </section>
  <div class="foot">{note("D")}</div>
</main>"""


def d_finding():
    pre = "".join(line(n, e(s)) for n, s in CODE if 296 <= n < 300)
    hit = line(300, "\treturn <mark>&amp;tls.Config{</mark>", "hit")
    post = "".join(line(n, e(s)) for n, s in CODE if n > 300)
    steps = "".join(
        f'<li class="{cls}"><span class="num">{i}</span><span class="role">{role}</span><span class="at">:{ln}</span><code>{e(src)}</code></li>'
        for i, (role, cls, ln, src, _) in enumerate(PATH, 1))
    return f"""{d_head()}
<main class="wrap">
  <nav class="bc" aria-label="Breadcrumb"><a href="findings.html">Findings</a><span>/</span><span>#1</span></nav>
  <div class="dh">
    <div>
      <h1>{e(TITLE)}</h1>
      <div class="status"><span class="badge">{ic("alert")}Confirmed</span><span>by the verifier, in scan <code class="loc">{COMMIT}</code>, {SCANNED}</span></div>
    </div>
    <div class="acts"><a class="btn" href="#">Previous</a><a class="btn" href="#">Next</a><a class="btn pri" href="#">{ic("ask")}Ask about this finding</a></div>
  </div>
  <div class="cols">
    <div>
      <section class="card" aria-label="Code">
        <div class="ch">{ic("file")}<span>{loc_html(LOC)}</span><span class="r">lines 296 to 305 of 415 {ic("copy")}</span></div>
        <div class="code">{pre}{hit}</div>
        <div class="msg">
          <p>This tls.Config is returned with no MinVersion field.</p>
          <div class="mt"><a href="#" aria-current="true">Path, 3 steps</a><a href="#">Verifier's note</a></div>
          <ol class="steps">{steps}</ol>
        </div>
        <div class="code">{post}</div>
      </section>
      <section class="card">
        <dl class="kv"><div><dt>Checked by</dt><dd>Separate verifier</dd></div><div><dt>Confidence</dt><dd>Low</dd></div><div><dt>Weakness</dt><dd>CWE not recorded</dd></div></dl>
        <p class="why">{e(REASON)}</p>
        <a class="more" href="#">Show the full reasoning and evidence {ic("down", 14)}</a>
      </section>
      <div class="foot">{note("D")}</div>
    </div>
    <aside class="rail">
      <section><h2>Verdict</h2><div class="v"><span class="pill c">{ic("alert", 14)}Confirmed</span></div><p class="hint">Finding 1 of 8, most serious first</p></section>
      <section><h2>Confidence</h2><div class="v">Low</div></section>
      <section><h2>Weakness</h2><div class="v">CWE not recorded</div></section>
      <section><h2>Location</h2><div class="v m">{e(LOC)}</div></section>
      <section><h2>Path</h2><div class="v"><span class="pill n">{ic("flow", 14)}3 steps in 1 file</span></div><p class="hint"><a href="#" style="color:var(--brand);font-weight:500">Open in Graph</a></p></section>
      <section><h2>Scan</h2><div class="v">{ic("commit")}<span class="loc">{COMMIT}</span> on {SCANNED}</div></section>
      <a class="nextc" href="finding.html"><small>Next confirmed</small><b>{e(FINDINGS[1][1])}</b></a>
    </aside>
  </div>
</main>"""


# ═══════════════ E. Data flow: Snyk Code + Semgrep ═══════════════

E_CSS = BASE + """
:root{--mono:"Geist Mono","JetBrains Mono",ui-monospace,monospace;--bg:#F7F7F5;--card:#FFFFFF;--line:#E4E3DE;--line2:#EFEEEA;--ink:#14161A;--text:#2E3238;--muted:#696E78;
--brand:#0B6B5F;--brand-d:#085248;--brand-t:#E3F3F0;--src:#1D5FD1;--src-t:#E4EEFD;--sink:#C8321F;--sink-t:#FDE9E5;--mid:#7A5AF5;--mid-t:#EFEAFE;--focus:#0B6B5F;
--sh:0 1px 2px rgba(20,22,26,.05);--sh2:0 12px 32px -16px rgba(20,22,26,.22),0 1px 2px rgba(20,22,26,.06)}
body{font-family:"Geist",system-ui,sans-serif;background:var(--bg);color:var(--text)}
.app{display:grid;grid-template-columns:236px minmax(0,1fr);min-height:100vh}
.side{background:var(--card);border-right:1px solid var(--line);padding:16px 12px;display:flex;flex-direction:column;gap:18px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:10px;padding:4px 8px;font-weight:650;font-size:18px;color:var(--ink);letter-spacing:-.01em}
.mark{display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:var(--brand);color:#fff;font-size:15px;font-weight:700}
.repo{display:block;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--bg)}
.repo b{display:flex;justify-content:space-between;align-items:center;color:var(--ink);font-weight:600}
.repo span{display:block;color:var(--muted);font-family:var(--mono)}
.nav a{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;color:var(--text);font-weight:500}
.nav a:hover{background:var(--bg)}
.nav a[aria-current]{background:var(--brand-t);color:var(--brand-d);font-weight:600}
.nav .n{margin-left:auto;font-variant-numeric:tabular-nums}
.side .bot{margin-top:auto;display:grid;gap:10px}
.modelc{padding:10px 12px;border:1px solid var(--line);border-radius:10px}
.modelc small{display:flex;gap:7px;align-items:center;color:var(--muted);font-size:15px}
.modelc b{display:block;margin-top:2px;color:var(--ink);font-weight:550;font-family:var(--mono);overflow-wrap:anywhere}
.dot{width:8px;height:8px;border-radius:50%;background:#22A06B}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:36px;padding:0 14px;border-radius:9px;border:1px solid var(--line);background:var(--card);font-weight:550;color:var(--ink);white-space:nowrap;box-shadow:var(--sh)}
.btn.pri{background:var(--brand);border-color:var(--brand-d);color:#fff}
.main{min-width:0;padding:28px 36px 36px}
.ph{display:flex;align-items:flex-end;gap:24px}
.ph h1{font-size:28px;line-height:1.15;font-weight:650;color:var(--ink);letter-spacing:-.02em}
.ph p{margin-top:6px;color:var(--muted);font-size:16px}
.sp{flex:1}
.sum{display:flex;gap:10px;margin-top:20px}
.tile{flex:1;display:flex;align-items:center;gap:14px;padding:14px 16px;border:1px solid var(--line);border-radius:12px;background:var(--card);box-shadow:var(--sh)}
.tile .sq{display:grid;place-items:center;width:40px;height:40px;border-radius:10px;background:var(--line2);color:var(--muted)}
.tile b{display:block;font-size:24px;line-height:1.1;font-weight:650;color:var(--ink);font-variant-numeric:tabular-nums}
.tile span{color:var(--muted)}
.tile.c{border-color:#F2BDB4;background:linear-gradient(180deg,#FFF8F6,#fff)}
.tile.c .sq{background:var(--sink);color:#fff}
.tile.sel{box-shadow:0 0 0 2px var(--brand)}
.body{display:grid;grid-template-columns:212px minmax(0,1fr);gap:28px;margin-top:24px;align-items:start}
.filters h2{font-size:15px;font-weight:600;color:var(--ink);padding:10px 0 6px}
.filters section{border-bottom:1px solid var(--line);padding-bottom:10px}
.filters label{display:flex;align-items:center;gap:9px;padding:4px 0;color:var(--text)}
.filters label span{margin-left:auto;color:var(--muted);font-variant-numeric:tabular-nums}
.box{width:16px;height:16px;border-radius:4px;border:1.5px solid #B9BBC2;display:grid;place-items:center}
.box.on{background:var(--brand);border-color:var(--brand);color:#fff}
.lhead{display:flex;align-items:center;gap:12px;margin-bottom:12px;color:var(--muted)}
.lhead b{color:var(--ink);font-weight:600}
.fc{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:var(--sh);overflow:hidden}
.fc+.fc{margin-top:12px}
.fc.open{box-shadow:var(--sh2);border-top:3px solid var(--sink)}
.fh{display:grid;grid-template-columns:32px minmax(0,1fr) auto;gap:2px 14px;align-items:center;padding:14px 18px}
.sev{grid-row:1/3;display:grid;place-items:center;width:32px;height:32px;border-radius:8px;color:#fff;background:var(--sink)}
.sev.r{background:#EDEDEA;color:#7C808A}
.fh h3{font-size:17px;line-height:1.3;font-weight:600;color:var(--ink);letter-spacing:-.008em}
.fh .loc{grid-column:2;font-family:var(--mono);color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fh .loc .fn{color:var(--text)}
.fh .right{grid-row:1/3;grid-column:3;display:flex;gap:10px;align-items:center;color:var(--muted)}
.tag{display:inline-flex;align-items:center;gap:6px;padding:2px 9px;border-radius:6px;font-weight:550;white-space:nowrap}
.tag.c{background:var(--sink-t);color:var(--sink)}
.tag.r{background:var(--line2);color:var(--muted)}
.tag.p{background:var(--mid-t);color:#5B3FD6}
.prev{margin:0 18px;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:#FCFCFB}
.prev .ln .no{color:#A3A6AD}
.prev .hit{background:var(--sink-t)}
.prev .hit .no{color:var(--sink);font-weight:600}
.say{margin:14px 18px 0;padding-left:14px;border-left:3px solid var(--sink);font-size:16px;line-height:1.55;color:var(--text);max-width:86ch}
.say .s,.sent .s{color:var(--src);font-weight:600;font-style:italic}
.say .k,.sent .k{color:var(--sink);font-weight:600;font-style:italic}
.ff{display:flex;align-items:center;gap:10px;padding:14px 18px}
.ff .meta{color:var(--muted);display:flex;gap:8px;align-items:center}
.fc.rej h3{font-weight:500;color:var(--text)}
.fc .why{grid-column:2;color:var(--muted);margin-top:2px}
.sect{margin:22px 0 12px;display:flex;gap:10px;align-items:center;color:var(--muted)}
.sect b{color:var(--ink);font-weight:600}
.foot{margin-top:22px}
/* detail */
.bc{display:flex;gap:8px;align-items:center;color:var(--muted)}
.bc a{color:var(--brand);font-weight:550}
.panel{margin-top:14px;background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:var(--sh2);overflow:hidden}
.pt{display:flex;align-items:center;gap:16px;padding:18px 22px;border-bottom:1px solid var(--line)}
.pt .sev{width:40px;height:40px;border-radius:10px;grid-row:auto}
.pt h1{font-size:22px;line-height:1.25;font-weight:650;color:var(--ink);letter-spacing:-.015em}
.pt .under{display:flex;gap:8px;margin-top:6px;align-items:center;color:var(--muted)}
.swt{display:inline-flex;padding:3px;border-radius:999px;background:var(--line2)}
.swt a{padding:6px 16px;border-radius:999px;font-weight:550;color:var(--muted);white-space:nowrap}
.swt a[aria-current]{background:var(--sink);color:#fff}
.split{display:grid;grid-template-columns:minmax(360px,5fr) minmax(0,8fr)}
.left{padding:22px;border-right:1px solid var(--line);min-width:0}
.sent{font-size:17px;line-height:1.55;color:var(--ink)}
.dfh{display:flex;align-items:baseline;gap:10px;margin-top:24px}
.dfh h2{font-size:16px;font-weight:650;color:var(--ink)}
.dfh span{color:var(--muted)}
.dff{display:flex;align-items:center;gap:8px;margin-top:10px;padding:8px 12px;border:1px solid var(--line);border-bottom:0;border-radius:10px 10px 0 0;background:var(--bg);font-family:var(--mono);color:var(--text)}
.dff span{margin-left:auto;font-family:"Geist";color:var(--muted)}
.df{border:1px solid var(--line);border-radius:0 0 10px 10px;overflow:hidden}
.df li{display:grid;grid-template-columns:52px minmax(0,1fr) auto 26px;gap:10px;align-items:center;padding:10px 12px;border-top:1px solid var(--line2)}
.df li:first-child{border-top:0}
.df .at{font-family:var(--mono);color:var(--muted)}
.df code{font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink)}
.rt{font-size:15px;font-weight:650;padding:0 7px;border-radius:5px;line-height:22px}
.rt.source{background:var(--src-t);color:var(--src)}.rt.sink{background:var(--sink-t);color:var(--sink)}
.n{display:grid;place-items:center;width:24px;height:24px;border-radius:50%;font-weight:650;font-size:15px}
.n.source{background:var(--src);color:#fff}.n.step{background:var(--mid-t);color:#5B3FD6}.n.sink{background:var(--sink);color:#fff}
.df li.cur{background:#FFF8F6;box-shadow:inset 3px 0 0 var(--sink)}
.vn{margin-top:22px;padding:16px;border-radius:12px;background:var(--bg);border:1px solid var(--line)}
.vn h2{font-size:16px;font-weight:650;color:var(--ink);display:flex;gap:8px;align-items:center}
.vn p{margin-top:8px;line-height:1.6}
.vn dl{display:flex;gap:28px;margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}
.vn dt{color:var(--muted)}.vn dd{color:var(--ink);font-weight:600}
.vn a{display:inline-block;margin-top:10px;color:var(--brand);font-weight:550}
.right2{min-width:0;background:#FCFCFB}
.cf{display:flex;align-items:center;gap:8px;padding:12px 18px;border-bottom:1px solid var(--line);font-family:var(--mono);color:var(--text);background:var(--card)}
.cf .dir{color:var(--muted)}.cf .fn{font-weight:600;color:var(--ink)}
.cf span.r{margin-left:auto;font-family:"Geist";color:var(--muted)}
.cb{padding:10px 0;overflow-x:auto}
.cb .no{color:#A3A6AD}
.cb .ln{position:relative}
.cb .mk{position:absolute;left:10px;top:1px;width:22px;height:22px}
.cb .ln .no{width:6.2em}
.cb .ln.source{background:var(--src-t)}.cb .source mark{background:#BFD6FB}
.cb .ln.step{background:var(--mid-t)}.cb .step mark{background:#D9CEFD}
.cb .ln.sink{background:var(--sink-t)}.cb .sink mark{background:#F8C3BA}
.cb .mk.step{background:#7A5AF5;color:#fff}
.cb mark{color:inherit;border-radius:3px;padding:1px 0}
.gap{display:flex;align-items:center;gap:10px;padding:5px 18px;margin:4px 0;background:var(--line2);color:var(--muted);font-size:15px}
.pb{display:flex;align-items:center;gap:10px;padding:14px 22px;border-top:1px solid var(--line)}
.cf>span:not(.r){min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.cf .r{white-space:nowrap}
@media (max-width:1240px){.app{grid-template-columns:200px minmax(0,1fr)}.main{padding:24px}.body{grid-template-columns:minmax(0,1fr)}.filters{display:none}.fc.open .fh{grid-template-columns:32px minmax(0,1fr)}.fc.open .fh .right{grid-row:auto;grid-column:2;margin-top:6px}.tile{padding:12px}.tile span{white-space:nowrap}.split{grid-template-columns:minmax(300px,5fr) minmax(0,7fr)}.left{padding:18px}.pt{flex-wrap:wrap}}
"""


def e_shell(main):
    nav = [("Findings", "list", "8"), ("Ask", "ask", ""), ("Graph", "graph", ""), ("Review", "review", ""), ("Settings", "gear", "")]
    n = "".join(f'<a href="{"findings.html" if a == "Findings" else "#"}"{" aria-current=\"page\"" if a == "Findings" else ""}>{ic(i)}{a}<span class="n">{c}</span></a>'
                for a, i, c in nav)
    return f"""<div class="app">
  <aside class="side">
    <a class="brand" href="findings.html"><span class="mark">O</span>Orion</a>
    <a class="repo" href="#"><b>{REPO}{ic("down", 14)}</b><span>{COMMIT}, Go</span></a>
    <nav class="nav" aria-label="Sections">{n}</nav>
    <div class="bot">
      <div class="modelc"><small><i class="dot"></i>Local model</small><b>{MODEL}</b></div>
      <a class="btn" href="#">{ic("plus")}Scan a repo</a>
    </div>
  </aside>
  <main class="main">{main}<div class="foot">{note("E")}</div></main>
</div>"""


def e_small(i, f):
    v, title, loc, why, steps = f
    rej = v == "REJECT"
    return f"""<li class="fc {"rej" if rej else ""}"><a class="fh" href="finding.html">
    <span class="sev {"r" if rej else ""}">{ic("ruled" if rej else "alert", 18)}</span>
    <h3>{e(title)}</h3>
    <span class="loc">{loc_html(loc)}</span>
    <span class="why">{e(why)}</span>
    <span class="right"><span class="tag {"r" if rej else "c"}">{WORD[v]}</span>{ic("chev")}</span>
  </a></li>"""


def e_findings():
    def chk(label, n, on):
        return f'<label><i class="box {"on" if on else ""}">{ic("check", 12) if False else ""}</i>{label}<span>{n}</span></label>'
    prev = "".join(line(n, e(s), "hit" if n == 300 else "") for n, s in CODE if 298 <= n <= 302)
    rest_c = "".join(e_small(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "CONFIRM" and i > 1)
    rej = "".join(e_small(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "REJECT")
    main = f"""<div class="ph">
      <div><h1>Findings</h1><p>{REPO} at {COMMIT}, scanned {SCANNED}. A separate verifier checked every finding.</p></div>
      <span class="sp"></span><a class="btn pri" href="#">{ic("ask")}Ask about this repo</a>
    </div>
    <div class="sum" aria-label="Findings by verdict">
      <div class="tile c"><span class="sq">{ic("alert", 20)}</span><div><b>5</b><span>Confirmed</span></div></div>
      <div class="tile"><span class="sq">{ic("ruled", 20)}</span><div><b>3</b><span>Rejected</span></div></div>
      <div class="tile"><span class="sq">?</span><div><b>0</b><span>Unclear</span></div></div>
      <div class="tile"><span class="sq">!</span><div><b>0</b><span>Check failed</span></div></div>
    </div>
    <div class="body">
      <aside class="filters" aria-label="Filters">
        <section><h2>Verdict</h2>{chk("Confirmed", 5, True)}{chk("Rejected", 3, True)}{chk("Unclear", 0, False)}{chk("Check failed", 0, False)}</section>
        <section><h2>Path</h2>{chk("Has a recorded path", 1, False)}{chk("No recorded path", 7, False)}</section>
        <section><h2>Where</h2>{chk("pkg/", 5, False)}{chk("go.mod", 3, False)}</section>
      </aside>
      <div>
        <div class="lhead"><span><b>8 of 8</b> findings</span><span class="sp"></span><span>Sorted by</span><a class="btn" href="#">Most serious{ic("down", 14)}</a></div>
        <ol>
          <li class="fc open">
            <div class="fh">
              <span class="sev">{ic("alert", 18)}</span>
              <h3>{e(TITLE)}</h3>
              <span class="loc">{loc_html(LOC)}</span>
              <span class="right"><span class="tag p">{ic("flow", 14)}3 steps in 1 file</span><span class="tag c">Confirmed</span></span>
            </div>
            <div class="prev">{prev}</div>
            <p class="say">The config built in <span class="s">getTLSConfig</span> is returned as <span class="k">tls.Config</span> with no MinVersion field, unlike secure_serving.go:46.</p>
            <div class="ff"><span class="meta">Confidence low</span><span class="sp"></span><a class="btn" href="#">{ic("ask")}Ask</a><a class="btn pri" href="finding.html">Full details</a></div>
          </li>
          {rest_c}
        </ol>
        <div class="sect">{ic("ruled")}<b>Rejected by the verifier</b><span>kept so you can see what was ruled out</span></div>
        <ol>{rej}</ol>
      </div>
    </div>"""
    return e_shell(main)


def e_finding():
    df = "".join(
        f'<li class="{"cur" if cls == "sink" else ""}"><span class="at">{ln}</span><code>{e(expr)}</code>'
        f'{f"<span class=\"rt {cls}\">{role}</span>" if cls != "step" else "<span></span>"}<span class="n {cls}">{i}</span></li>'
        for i, (role, cls, ln, src, expr) in enumerate(PATH, 1))

    def mk(i, cls):
        return f'<span class="n {cls} mk">{i}</span>'
    code = (line(262, "func (u *udsGRPCConnector) getTLSConfig(<mark>t *apiserver.TLSConfig</mark>)", "source", mk(1, "source"))
            + '<div class="gap">18 lines not shown</div>'
            + line(281, "\t<mark>clientCerts</mark>, err := tls.LoadX509KeyPair(clientCert, clientKey)", "step", mk(2, "step"))
            + '<div class="gap">10 lines not shown</div>'
            + "".join(line(n, e(s)) for n, s in CODE if n < 300)
            + line(300, "\treturn <mark>&amp;tls.Config{</mark>", "sink", mk(3, "sink"))
            + "".join(line(n, e(s)) for n, s in CODE if n > 300))
    main = f"""<nav class="bc" aria-label="Breadcrumb"><a href="findings.html">Findings</a>{ic("chev", 14)}<span>Finding 1 of 8</span></nav>
    <section class="panel">
      <div class="pt">
        <span class="sev">{ic("alert", 22)}</span>
        <div><h1>{e(TITLE)}</h1><div class="under"><span class="tag c">Confirmed</span><span>CWE not recorded</span></div></div>
        <span class="sp"></span>
        <div class="swt"><a href="#" aria-current="true">Data flow</a><a href="#">Full reasoning</a></div>
      </div>
      <div class="split">
        <div class="left">
          <p class="sent">The TLS settings passed into <span class="s">getTLSConfig</span> end up in <span class="k">tls.Config</span>, which is returned with no minimum version set.</p>
          <div class="dfh"><h2>Data flow</h2><span>3 steps in 1 file</span></div>
          <div class="dff">{ic("file")}egress_selector.go<span>3 steps</span></div>
          <ol class="df">{df}</ol>
          <div class="vn">
            <h2>{ic("check")}Why the verifier confirmed it</h2>
            <p>{e(REASON)}</p>
            <dl><div><dt>Confidence</dt><dd>Low</dd></div><div><dt>Checked by</dt><dd>Separate verifier</dd></div></dl>
          </div>
        </div>
        <div class="right2" aria-label="Code">
          <div class="cf">{ic("file")}<span>{loc_html(F)}</span><span class="r">415 lines</span></div>
          <div class="cb">{code}</div>
        </div>
      </div>
      <div class="pb"><a class="btn" href="#">Previous</a><a class="btn" href="#">Next</a><span class="sp"></span><a class="btn" href="#">{ic("graph")}Open in Graph</a><a class="btn pri" href="#">{ic("ask")}Ask about this finding</a></div>
    </section>"""
    return e_shell(main)


# ═══════════════ F. Console: Linear + Vercel + Aikido ═══════════════

F_CSS = BASE + """
:root{--mono:"Geist Mono","JetBrains Mono",ui-monospace,monospace;--bg:#0B0C10;--panel:#111318;--raise:#171A21;--line:#22252E;--line2:#1A1D25;--ink:#F2F3F7;--text:#C9CCD6;--muted:#8B90A0;
--accent:#8E9BFF;--accent-d:#5E6AD2;--red:#FF6369;--red-t:rgba(255,99,105,.13);--green:#4CC38A;--amber:#F1B13B;--focus:#8E9BFF}
body{font-family:"Inter",system-ui,sans-serif;background:var(--bg);color:var(--text);font-feature-settings:"cv11","ss01"}
.app{display:grid;grid-template-columns:244px minmax(0,1fr);min-height:100vh}
.side{border-right:1px solid var(--line);padding:12px 10px;display:flex;flex-direction:column;gap:14px;position:sticky;top:0;height:100vh;background:var(--bg)}
.ws{display:flex;align-items:center;gap:10px;padding:6px 8px;border-radius:8px;color:var(--ink);font-weight:600}
.ws:hover{background:var(--raise)}
.av{display:grid;place-items:center;width:24px;height:24px;border-radius:6px;background:linear-gradient(135deg,#8E9BFF,#5E6AD2);color:#0B0C10;font-weight:700;font-size:15px}
.ws .ic{margin-left:auto;color:var(--muted)}
.nav a{display:flex;align-items:center;gap:10px;padding:6px 8px;border-radius:7px;color:var(--text);font-weight:500}
.nav a .ic{color:var(--muted)}
.nav a:hover{background:var(--raise)}
.nav a[aria-current]{background:var(--raise);color:var(--ink)}
.nav a[aria-current] .ic{color:var(--ink)}
.nav .n{margin-left:auto;color:var(--muted);font-variant-numeric:tabular-nums}
.sl{padding:4px 8px;color:var(--muted);font-weight:500}
.run{display:flex;align-items:center;gap:10px;padding:6px 8px;border-radius:7px;font-family:var(--mono);color:var(--text)}
.run span{margin-left:auto;font-family:"Inter";color:var(--muted)}
.run[aria-current]{background:var(--raise);color:var(--ink)}
.bot{margin-top:auto;display:grid;gap:8px}
.mdl{display:flex;gap:10px;align-items:center;padding:8px 10px;border:1px solid var(--line);border-radius:9px;background:var(--panel);color:var(--muted)}
.mdl b{display:block;color:var(--ink);font-weight:500;font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mdl>div{min-width:0}
.dot{flex:none;width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 0 3px rgba(76,195,138,.18)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:32px;padding:0 12px;border-radius:8px;border:1px solid var(--line);background:var(--raise);font-weight:500;color:var(--ink);white-space:nowrap}
.btn.pri{background:var(--accent-d);border-color:#7380E6;color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.16)}
.kbd{font-family:var(--mono);font-size:15px;padding:0 6px;border:1px solid var(--line);border-radius:5px;color:var(--muted);line-height:20px}
.main{min-width:0;display:flex;flex-direction:column}
.bar{display:flex;align-items:center;gap:10px;height:52px;padding:0 24px;border-bottom:1px solid var(--line)}
.bar .c{color:var(--muted)}.bar b{color:var(--ink);font-weight:550}
.sp{flex:1}
.srch{display:flex;align-items:center;gap:8px;height:32px;padding:0 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--muted);width:260px}
.srch .kbd{margin-left:auto}
.pg{padding:24px}
.cards{display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:12px}
.kc{padding:16px 18px;border:1px solid var(--line);border-radius:12px;background:linear-gradient(180deg,var(--panel),#0E1015)}
.kc .t{display:flex;align-items:center;gap:8px;color:var(--muted)}
.kc b{display:block;margin-top:6px;font-size:32px;line-height:1.1;font-weight:600;color:var(--ink);letter-spacing:-.025em;font-variant-numeric:tabular-nums}
.kc b small{font-size:16px;font-weight:450;color:var(--muted);letter-spacing:0;margin-left:8px}
.kc.c{border-color:rgba(255,99,105,.35);background:linear-gradient(180deg,rgba(255,99,105,.1),var(--panel) 70%)}
.kc.c .t{color:var(--red)}
.seg8{display:grid;grid-template-columns:repeat(8,1fr);gap:4px;margin-top:14px}
.seg8 i{height:8px;border-radius:3px;background:#2A2E39}.seg8 i.c{background:var(--red)}
.kc p{margin-top:8px;color:var(--muted)}
.tool{display:flex;align-items:center;gap:8px;margin:20px 0 0}
.chip{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 11px;border:1px solid var(--line);border-radius:999px;color:var(--text);background:var(--panel)}
.chip[aria-current]{border-color:#3A3F4E;background:var(--raise);color:var(--ink)}
.chip .n{color:var(--muted)}
.list{margin-top:12px;border:1px solid var(--line);border-radius:12px;overflow:hidden;background:var(--panel)}
.gh{display:flex;align-items:center;gap:9px;padding:8px 16px;background:var(--raise);color:var(--ink);font-weight:550;border-bottom:1px solid var(--line)}
.gh.r{border-top:1px solid var(--line)}
.gh span{color:var(--muted);font-weight:450}
.row{display:grid;grid-template-columns:30px 18px minmax(0,1fr) minmax(0,300px) 96px;gap:12px;align-items:center;height:48px;padding:0 16px;border-bottom:1px solid var(--line2)}
.list li:last-child .row{border-bottom:0}
.row:hover{background:#151821}
.row.sel{background:#171B27;box-shadow:inset 2px 0 0 var(--accent)}
.row .id{font-family:var(--mono);color:var(--muted)}
.c .st{color:var(--red)}.r .st{color:var(--muted)}
.row .t{color:var(--ink);font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row.r .t{color:var(--text);font-weight:450}
.row .loc{font-family:var(--mono);color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:rtl;text-align:left}
.row .p{display:inline-flex;align-items:center;gap:6px;color:var(--accent);justify-self:end;white-space:nowrap}
.row .p.none{color:#565B6B}
.foot{margin-top:20px}
/* detail */
.det{display:grid;grid-template-columns:minmax(0,1fr) 300px;flex:1}
.doc{padding:28px 40px 32px;min-width:0}
.doc-in{max-width:880px;margin:0 auto}
.doc h1{font-size:26px;line-height:1.25;font-weight:600;color:var(--ink);letter-spacing:-.018em}
.vl{display:flex;align-items:center;gap:10px;margin-top:12px;color:var(--muted)}
.vb{display:inline-flex;align-items:center;gap:7px;height:28px;padding:0 11px 0 9px;border-radius:7px;background:var(--red-t);color:var(--red);font-weight:600;border:1px solid rgba(255,99,105,.3)}
.why{margin-top:22px;font-size:16px;line-height:1.65;color:var(--text);max-width:74ch}
.lnk{display:inline-block;margin-top:8px;color:var(--accent);font-weight:500}
.h2{margin-top:28px;display:flex;align-items:center;gap:10px;color:var(--ink);font-weight:600;font-size:16px}
.h2 span{color:var(--muted);font-weight:450;font-size:15px}
.trk{margin-top:12px;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border:1px solid var(--line);border-radius:12px;background:var(--panel);overflow:hidden}
.stp{padding:14px 16px 14px;position:relative;min-width:0}
.stp+.stp{border-left:1px solid var(--line)}
.stp .top{display:flex;align-items:center;gap:8px;color:var(--ink);font-weight:550}
.pin{flex:none;width:20px;height:20px;border-radius:50%;display:grid;place-items:center;font-size:15px;font-weight:600;background:#2A2E39;color:var(--ink);font-size:13px}
.stp .top span{margin-left:auto;font-family:var(--mono);color:var(--muted);font-weight:450}
.stp code{display:block;margin-top:8px;font-family:var(--mono);color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.stp::after{content:"";position:absolute;left:0;right:0;top:0;height:2px;background:#2A2E39}
.stp.sink{background:linear-gradient(180deg,rgba(255,99,105,.1),transparent)}
.stp.sink::after{background:var(--red)}.stp.sink .pin{background:var(--red);color:#0B0C10}.stp.sink .top{color:var(--red)}
.stp.source::after{background:var(--accent)}.stp.source .pin{background:var(--accent);color:#0B0C10}
.cp{margin-top:12px;border:1px solid var(--line);border-radius:12px;background:#0D0F14;overflow:hidden}
.cph{display:flex;align-items:center;gap:8px;padding:9px 14px;border-bottom:1px solid var(--line);background:var(--panel);font-family:var(--mono);color:var(--muted)}
.cph .fn{color:var(--ink)}
.cph .r{margin-left:auto;font-family:"Inter"}
.cb{padding:8px 0;overflow-x:auto;color:#D5D8E2}
.cb .no{color:#565B6B}
.cb .hit{background:var(--red-t);box-shadow:inset 2px 0 0 var(--red)}
.cb .hit .no{color:var(--red)}
.cb .hit mark{background:rgba(255,99,105,.3);color:#fff;border-radius:3px;padding:1px 0}
.cb .cm{color:#6F7689}
.askb{margin-top:24px;border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:12px 14px}
.askb .ph{color:var(--muted);min-height:44px}
.askb .r{display:flex;align-items:center;gap:8px;margin-top:6px;color:var(--muted)}
.props{border-left:1px solid var(--line);padding:20px 18px}
.props h2{font-size:15px;font-weight:500;color:var(--muted);margin-bottom:8px}
.pr{display:grid;grid-template-columns:104px minmax(0,1fr);gap:8px;align-items:center;min-height:34px}
.pr dt{color:var(--muted)}
.pr dd{color:var(--ink);display:flex;align-items:center;gap:8px;min-width:0}
.pr dd.m{font-family:var(--mono);display:block;overflow-wrap:anywhere;padding:6px 0}
.props hr{border:0;border-top:1px solid var(--line);margin:14px 0}
.nx{display:block;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
.nx small{color:var(--muted);font-size:15px}
.nx b{display:block;color:var(--ink);font-weight:500;line-height:1.4;margin-top:2px}
.nx+.nx{margin-top:8px}
.cph>span:not(.r){min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.cph .r{white-space:nowrap}
@media (max-width:1240px){.app{grid-template-columns:204px minmax(0,1fr)}.row{grid-template-columns:30px 18px minmax(0,1fr) minmax(0,170px) 76px}.det{grid-template-columns:minmax(0,1fr) 240px}.doc{padding:24px}.pr{grid-template-columns:92px minmax(0,1fr)}.srch{width:180px}.cards{grid-template-columns:1.2fr 1fr 1fr}}
"""


def f_shell(bar, main):
    nav = [("Findings", "list", "8"), ("Ask", "ask", ""), ("Graph", "graph", ""), ("Review", "review", ""), ("Settings", "gear", "")]
    n = "".join(f'<a href="{"findings.html" if a == "Findings" else "#"}"{" aria-current=\"page\"" if a == "Findings" else ""}>{ic(i)}{a}<span class="n">{c}</span></a>'
                for a, i, c in nav)
    return f"""<div class="app">
  <aside class="side">
    <a class="ws" href="#"><span class="av">a</span>{REPO}{ic("down", 14)}</a>
    <nav class="nav" aria-label="Sections">{n}</nav>
    <div>
      <div class="sl">Runs</div>
      <a class="run" href="#" aria-current="true">{ic("commit")}{COMMIT}<span>{SCANNED}</span></a>
    </div>
    <div class="bot">
      <div class="mdl"><i class="dot"></i><div>Local model<b>{MODEL}</b></div></div>
      <a class="btn" href="#">{ic("plus")}Scan a repo</a>
    </div>
  </aside>
  <div class="main">
    <header class="bar">{bar}</header>
    {main}
  </div>
</div>"""


def f_row(i, f):
    v, title, loc, why, steps = f
    c = "c" if v == "CONFIRM" else "r"
    p = f'<span class="p">{ic("flow", 14)}{steps} steps</span>' if steps else '<span class="p none">No path</span>'
    return f"""<li><a class="row {c}{" sel" if i == 1 else ""}" href="finding.html">
  <span class="id">#{i}</span><span class="st">{ic("alert" if c == "c" else "ruled")}</span>
  <span class="t">{e(title)}</span><span class="loc"><bdi>{e(loc)}</bdi></span>{p}</a></li>"""


def f_findings():
    conf = "".join(f_row(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "CONFIRM")
    rej = "".join(f_row(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "REJECT")
    bar = f"""<b>Findings</b><span class="sp"></span>
      <label class="srch">{ic("search")}Search<span class="kbd">/</span></label>
      <a class="btn pri" href="#">{ic("ask")}Ask about this repo</a>"""
    seg = "".join(f'<i class="{"c" if f[0] == "CONFIRM" else ""}"></i>' for f in FINDINGS)
    main = f"""<div class="pg">
      <div class="cards" aria-label="Findings by verdict">
        <div class="kc c"><div class="t">{ic("alert")}Confirmed</div><b>5<small>of 8 findings</small></b><div class="seg8" aria-hidden="true">{seg}</div></div>
        <div class="kc"><div class="t">{ic("ruled")}Rejected</div><b>3</b><p>Ruled out by the verifier</p></div>
        <div class="kc"><div class="t">Unclear and failed checks</div><b>0<small>unclear</small></b><p>0 where the check failed</p></div>
      </div>
      <div class="tool">
        <a class="chip" href="#" aria-current="true">All <span class="n">8</span></a><a class="chip" href="#">Confirmed <span class="n">5</span></a><a class="chip" href="#">Rejected <span class="n">3</span></a><a class="chip" href="#">Unclear <span class="n">0</span></a>
        <span class="sp"></span><a class="chip" href="#">Most serious first{ic("down", 14)}</a>
      </div>
      <div class="list">
        <div class="gh c"><span class="st" style="color:var(--red)">{ic("alert")}</span>Confirmed <span>5</span></div>
        <ol>{conf}</ol>
        <div class="gh r"><span class="st">{ic("ruled")}</span>Rejected <span>3, ruled out by the verifier</span></div>
        <ol>{rej}</ol>
      </div>
      <div class="foot">{note("F")}</div>
    </div>"""
    return f_shell(bar, main)


def f_finding():
    stops = "".join(
        f'<li class="stp {cls}"><div class="top"><i class="pin">{i}</i>{role}<span>:{ln}</span></div><code>{e(src)}</code></li>'
        for i, (role, cls, ln, src, _) in enumerate(PATH, 1))
    code = ("".join(line(n, (f'<span class="cm">{e(s)}</span>' if "//" in s else e(s))) for n, s in CODE if n < 300)
            + line(300, "\treturn <mark>&amp;tls.Config{</mark>", "hit")
            + "".join(line(n, e(s)) for n, s in CODE if n > 300))
    bar = f"""<a class="c" href="findings.html">Findings</a>{ic("chev", 14)}<b>#1</b><span class="sp"></span>
      <span class="c">1 of 8</span><a class="btn" href="#">Previous <span class="kbd">K</span></a><a class="btn" href="#">Next <span class="kbd">J</span></a>"""
    main = f"""<div class="det">
      <article class="doc"><div class="doc-in">
        <h1>{e(TITLE)}</h1>
        <div class="vl"><span class="vb">{ic("alert")}Confirmed</span><span>by a separate verifier</span></div>
        <p class="why">{e(REASON)}</p>
        <a class="lnk" href="#">Show the full reasoning and evidence</a>
        <div class="h2">{ic("flow")}Path <span>3 steps in 1 file</span><span class="sp"></span><a class="btn" href="#">{ic("graph")}Open in Graph</a></div>
        <ol class="trk">{stops}</ol>
        <section class="cp" aria-label="Code">
          <div class="cph">{ic("file")}<span>{loc_html(LOC)}</span><span class="r">lines 292 to 305 of 415</span></div>
          <div class="cb">{code}</div>
        </section>
        <div class="askb"><div class="ph">Ask about this finding, for example: is the default floor really TLS 1.2 here?</div>
          <div class="r">{ic("cpu")}Answered by the local model<span class="sp"></span><a class="btn pri" href="#">Ask <span class="kbd" style="border-color:rgba(255,255,255,.3);color:#fff">Enter</span></a></div></div>
        <div class="foot">{note("F")}</div>
      </div></article>
      <aside class="props">
        <h2>Details</h2>
        <dl>
          <div class="pr"><dt>Verdict</dt><dd style="color:var(--red)">{ic("alert")}Confirmed</dd></div>
          <div class="pr"><dt>Confidence</dt><dd>Low</dd></div>
          <div class="pr"><dt>Weakness</dt><dd style="color:var(--muted)">CWE not recorded</dd></div>
          <div class="pr"><dt>Path</dt><dd style="color:var(--accent)">{ic("flow")}3 steps</dd></div>
          <div class="pr"><dt>Scan</dt><dd>{ic("commit")}<span style="font-family:var(--mono)">{COMMIT}</span></dd></div>
          <div class="pr"><dt>Scanned</dt><dd>{SCANNED}</dd></div>
        </dl>
        <hr>
        <h2>Location</h2>
        <dl><div class="pr" style="grid-template-columns:1fr"><dd class="m">{e(LOC)}</dd></div></dl>
        <hr>
        <h2>Up next</h2>
        <a class="nx" href="finding.html"><small>#2 confirmed</small><b>{e(FINDINGS[1][1])}</b></a>
        <a class="nx" href="finding.html"><small>#3 confirmed</small><b>{e(FINDINGS[2][1])}</b></a>
      </aside>
    </div>"""
    return f_shell(bar, main)


def write(rel, text):
    p = os.path.join(OUT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)


for letter, css, a, b in [("d", D_CSS, d_findings, d_finding), ("e", E_CSS, e_findings, e_finding), ("f", F_CSS, f_findings, f_finding)]:
    write(f"directions/{letter}/style.css", css)
    write(f"directions/{letter}/findings.html", doc(letter.upper(), "Findings", a()))
    write(f"directions/{letter}/finding.html", doc(letter.upper(), "Finding", b()))
print("written")
