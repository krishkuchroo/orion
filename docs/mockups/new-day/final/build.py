"""Writes the chosen direction: E (Data flow), dark, with an always-visible Ask dock and labelled
highlights in the code. All seven screens, into <out>/final/.

Usage: python build3.py <docs/mockups/new-day>
Static pages with example content; nothing is wired up.
"""
import html
import os
import sys

OUT = sys.argv[1]
e = html.escape

REPO, COMMIT, SCANNED, MODEL = "apiserver", "b04d089", "20 Sep 2026", "qwen3.5-4b-4bit-local"
F = "pkg/server/egressselector/egress_selector.go"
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
# role, class, line, expression, label shown on the code line
PATH = [
    ("Source", "source", 262, "t *apiserver.TLSConfig", "TLS settings come in here"),
    ("Step", "step", 281, "clientCerts", "Client certificate is loaded from them"),
    ("Sink", "sink", 300, "&tls.Config{", "The config is built and returned here"),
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
    "chev": '<path d="m6 3.5 4.5 4.5L6 12.5"/>',
    "down": '<path d="m3.5 6 4.5 4.5L12.5 6"/>',
    "file": '<path d="M4 1.8h5l3 3v9.4H4V1.8Z"/><path d="M9 1.8v3h3"/>',
    "folder": '<path d="M1.8 4h4.4l1.4 1.6h6.6v7.200H1.8V4Z"/>',
    "flow": '<circle cx="3" cy="4" r="1.5"/><circle cx="13" cy="12" r="1.5"/><path d="M4.5 4H9c1.4 0 2 .8 2 2v2c0 1.200.6 2 2 2"/>',
    "plus": '<path d="M8 3v10M3 8h10"/>',
    "send": '<path d="M8 13V3M3.500 7.500 8 3l4.500 4.500"/>',
    "runs": '<circle cx="8" cy="8" r="6"/><path d="M8 4.500V8l2.400 1.600"/>',
    "warn": '<path d="M8 2 1.800 13h12.400L8 2Z"/><path d="M8 6.500v3M8 11.400v.1"/>',
    "tool": '<path d="m3 13 5.200-5.200M9 3.200a3 3 0 0 0 3.800 3.800l-2-.4-1.400-1.400-.4-2Z"/>',
}


def ic(name, size=16, cls=""):
    return (f'<svg class="ic {cls}" width="{size}" height="{size}" viewBox="0 0 16 16" fill="none" stroke="currentColor" '
            f'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


def loc_html(loc):
    d, _, n = loc.rpartition("/")
    return f'<span class="dir">{e(d + "/" if d else "")}</span><span class="fn">{e(n)}</span>'


def line(no, src, cls="", marker=""):
    return f'<div class="ln {cls}"><span class="no">{no}</span>{marker}<span class="src">{src}</span></div>'


def font(name, file, weights):
    return f'@font-face{{font-family:"{name}";src:url("../fonts/{file}") format("woff2");font-weight:{weights};font-display:swap}}\n'


CSS = (font("Geist", "geist-latin-wght-normal.woff2", "100 900")
       + font("Geist Mono", "geist-mono-latin-wght-normal.woff2", "100 900") + """
:root{--mono:"Geist Mono",ui-monospace,monospace;
--bg:#0C0E11;--side:#0F1115;--card:#14171C;--raise:#1A1E25;--line:#252A33;--line2:#1C2027;--ink:#F2F4F7;--text:#C5CAD3;--muted:#8A919E;
--brand:#2FC7B3;--brand-ink:#04211D;--brand-t:rgba(47,199,179,.14);
--src:#6FA8FF;--src-t:rgba(111,168,255,.14);--src-m:rgba(111,168,255,.34);
--mid:#B39DFF;--mid-t:rgba(179,157,255,.13);--mid-m:rgba(179,157,255,.32);
--sink:#FF6B5E;--sink-t:rgba(255,107,94,.14);--sink-m:rgba(255,107,94,.36);
--gap:#F6B94B;--gap-t:rgba(246,185,75,.12);--ok:#4CC38A;--focus:#2FC7B3;
--sh:0 1px 0 rgba(255,255,255,.03) inset,0 1px 2px rgba(0,0,0,.4);--sh2:0 1px 0 rgba(255,255,255,.04) inset,0 18px 40px -20px rgba(0,0,0,.8)}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;color-scheme:dark}
body{margin:0;min-width:1024px;font-family:"Geist",system-ui,sans-serif;font-size:15px;line-height:1.5;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
h1,h2,h3,p,ol,ul,dl,dd{margin:0;padding:0}
ol,ul{list-style:none}
a{color:inherit;text-decoration:none}
code,.mono{font-family:var(--mono)}
.ic{flex:none;vertical-align:-3px}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:4px}
.sp{flex:1}
.app{display:grid;grid-template-columns:236px minmax(0,1fr);min-height:100vh}
.side{background:var(--side);border-right:1px solid var(--line);padding:16px 12px;display:flex;flex-direction:column;gap:18px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:10px;padding:4px 8px;font-weight:650;font-size:18px;color:var(--ink);letter-spacing:-.01em}
.mark{display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:var(--brand);color:var(--brand-ink);font-size:15px;font-weight:700}
.repo{display:block;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--card)}
.repo b{display:flex;justify-content:space-between;align-items:center;color:var(--ink);font-weight:600}
.repo span{display:block;color:var(--muted);font-family:var(--mono)}
.nav a{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;color:var(--text);font-weight:500}
.nav a .ic{color:var(--muted)}
.nav a:hover{background:var(--raise)}
.nav a[aria-current]{background:var(--brand-t);color:var(--brand);font-weight:600}
.nav a[aria-current] .ic{color:var(--brand)}
.nav .n{margin-left:auto;font-variant-numeric:tabular-nums;color:var(--muted)}
.nav a[aria-current] .n{color:var(--brand)}
.nav hr{border:0;border-top:1px solid var(--line);margin:10px 0}
.side .bot{margin-top:auto;display:grid;gap:10px}
.modelc{display:block;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--card)}
.modelc small{display:flex;gap:8px;align-items:center;color:var(--muted);font-size:15px}
.modelc b{display:block;margin-top:2px;color:var(--ink);font-weight:500;font-family:var(--mono);overflow-wrap:anywhere}
.dot{flex:none;width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px rgba(76,195,138,.18)}
.dot.off{background:var(--sink);box-shadow:0 0 0 3px rgba(255,107,94,.18)}
.dot.idle{background:#5B6270;box-shadow:none}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:36px;padding:0 14px;border-radius:9px;border:1px solid var(--line);background:var(--raise);font-weight:550;color:var(--ink);white-space:nowrap;box-shadow:var(--sh)}
.btn:hover{border-color:#3A414E}
.btn.pri{background:var(--brand);border-color:var(--brand);color:var(--brand-ink);font-weight:650}
.btn.danger{color:var(--sink);border-color:rgba(255,107,94,.4)}
.btn.sm{height:30px;padding:0 10px}
.col{min-width:0;display:flex;flex-direction:column;min-height:100vh}
.main{flex:1;min-width:0;padding:28px 36px 28px}
.ph{display:flex;align-items:flex-end;gap:24px}
.ph h1{font-size:28px;line-height:1.15;font-weight:650;color:var(--ink);letter-spacing:-.02em}
.ph p{margin-top:6px;color:var(--muted);font-size:16px;max-width:80ch}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:var(--sh)}
.mocknote{margin-top:22px;color:var(--muted)}
.mocknote a{text-decoration:underline}
.tag{display:inline-flex;align-items:center;gap:6px;padding:2px 9px;border-radius:6px;font-weight:550;white-space:nowrap}
.tag.c{background:var(--sink-t);color:var(--sink)}
.tag.r{background:var(--raise);color:var(--muted)}
.tag.p{background:var(--mid-t);color:var(--mid)}
.tag.g{background:var(--gap-t);color:var(--gap)}
.tag.b{background:var(--src-t);color:var(--src)}
.tag.o{background:rgba(76,195,138,.14);color:var(--ok)}
.ln{display:flex;white-space:pre;tab-size:4;font-family:var(--mono);font-size:15px;line-height:1.65;position:relative}
.ln .no{flex:none;width:3.6em;padding-right:1em;text-align:right;user-select:none;color:#5E6572}
.ln .src{flex:1;padding-right:20px;color:#D3D7DF}
/* ask dock: always visible */
.dock{position:sticky;bottom:0;z-index:5;padding:0 36px 16px;background:linear-gradient(180deg,rgba(12,14,17,0),var(--bg) 34%)}
.dock-in{border:1px solid #333A46;border-radius:14px;background:var(--raise);box-shadow:0 -1px 0 rgba(255,255,255,.04) inset,0 18px 40px -12px rgba(0,0,0,.9);padding:10px 10px 10px 14px}
.dock-row{display:flex;align-items:center;gap:10px}
.dock .ctx{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 10px;border-radius:8px;background:var(--brand-t);color:var(--brand);font-weight:600;white-space:nowrap}
.dock .field{flex:1;min-width:0;color:var(--muted);font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dock .hint{color:var(--muted);white-space:nowrap}
.sugg{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
.sugg a{display:inline-flex;align-items:center;height:30px;padding:0 11px;border:1px solid var(--line);border-radius:999px;color:var(--text);background:var(--card);white-space:nowrap}
.sugg a:hover{border-color:var(--brand);color:var(--ink)}
/* findings */
.sum{display:flex;gap:10px;margin-top:20px}
.tile{flex:1;display:flex;align-items:center;gap:14px;padding:14px 16px;border:1px solid var(--line);border-radius:12px;background:var(--card);box-shadow:var(--sh);min-width:0}
.tile .sq{flex:none;display:grid;place-items:center;width:40px;height:40px;border-radius:10px;background:var(--raise);color:var(--muted)}
.tile b{display:block;font-size:24px;line-height:1.1;font-weight:650;color:var(--ink);font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);white-space:nowrap}
.tile.c{border-color:rgba(255,107,94,.4);background:linear-gradient(180deg,rgba(255,107,94,.1),var(--card) 80%)}
.tile.c .sq{background:var(--sink);color:#200704}
.body{display:grid;grid-template-columns:212px minmax(0,1fr);gap:28px;margin-top:24px;align-items:start}
.filters h2{font-size:15px;font-weight:600;color:var(--ink);padding:10px 0 6px}
.filters section{border-bottom:1px solid var(--line);padding-bottom:10px}
.filters label{display:flex;align-items:center;gap:9px;padding:4px 0;color:var(--text)}
.filters label span{margin-left:auto;color:var(--muted);font-variant-numeric:tabular-nums}
.box{width:16px;height:16px;border-radius:4px;border:1.5px solid #4A515E}
.box.on{background:var(--brand);border-color:var(--brand)}
.lhead{display:flex;align-items:center;gap:12px;margin-bottom:12px;color:var(--muted)}
.lhead b{color:var(--ink);font-weight:600}
.fc{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:var(--sh);overflow:hidden}
.fc+.fc{margin-top:12px}
.fc.open{box-shadow:var(--sh2);border-color:#333A46;border-top:3px solid var(--sink)}
.fh{display:grid;grid-template-columns:32px minmax(0,1fr) auto;gap:2px 14px;align-items:center;padding:14px 18px}
a.fh:hover{background:var(--raise)}
.sev{grid-row:1/3;display:grid;place-items:center;width:32px;height:32px;border-radius:8px;color:#200704;background:var(--sink)}
.sev.r{background:var(--raise);color:var(--muted)}
.fh h3{font-size:17px;line-height:1.3;font-weight:600;color:var(--ink);letter-spacing:-.008em}
.fh .loc{grid-column:2;font-family:var(--mono);color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fh .loc .fn{color:var(--text)}
.fh .right{grid-row:1/3;grid-column:3;display:flex;gap:10px;align-items:center;color:var(--muted)}
.fc .why{grid-column:2;color:var(--muted);margin-top:2px}
.fc.rej h3{font-weight:500;color:var(--text)}
.prev{margin:0 18px;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:#0F1216}
.prev .hit{background:var(--sink-t);box-shadow:inset 3px 0 0 var(--sink)}
.prev .hit .no{color:var(--sink);font-weight:600}
.prev .hit mark,.cb mark{color:#fff;border-radius:3px;padding:1px 0}
.prev .hit mark{background:var(--sink-m)}
.prev .lab{flex:none;margin-right:12px;align-self:center}
.say{margin:14px 18px 0;padding-left:14px;border-left:3px solid var(--sink);font-size:16px;line-height:1.55;color:var(--text);max-width:86ch}
.s{color:var(--src);font-weight:600}.k{color:var(--sink);font-weight:600}.m{color:var(--gap);font-weight:600}
.ff{display:flex;align-items:center;gap:10px;padding:14px 18px}
.ff .meta{color:var(--muted)}
.sect{margin:22px 0 12px;display:flex;gap:10px;align-items:center;color:var(--muted)}
.sect b{color:var(--ink);font-weight:600}
/* finding detail */
.bc{display:flex;gap:8px;align-items:center;color:var(--muted)}
.bc a{color:var(--brand);font-weight:550}
.panel{margin-top:14px;background:var(--card);border:1px solid #2E343F;border-radius:16px;box-shadow:var(--sh2);overflow:hidden}
.pt{display:flex;align-items:center;gap:16px;padding:18px 22px;border-bottom:1px solid var(--line)}
.pt .sev{width:40px;height:40px;border-radius:10px;flex:none}
.pt h1{font-size:22px;line-height:1.25;font-weight:650;color:var(--ink);letter-spacing:-.015em}
.pt .under{display:flex;gap:10px;margin-top:6px;align-items:center;color:var(--muted);flex-wrap:wrap}
.swt{display:inline-flex;padding:3px;border-radius:999px;background:var(--bg);border:1px solid var(--line);flex:none}
.swt a{padding:5px 15px;border-radius:999px;font-weight:550;color:var(--muted);white-space:nowrap}
.swt a[aria-current]{background:var(--sink);color:#200704}
.split{display:grid;grid-template-columns:minmax(360px,5fr) minmax(0,8fr)}
.left{padding:22px;border-right:1px solid var(--line);min-width:0}
.sent{font-size:17px;line-height:1.55;color:var(--ink)}
.wrong{margin-top:18px;padding:14px 16px;border-radius:12px;background:var(--gap-t);border:1px solid rgba(246,185,75,.4)}
.wrong h2{display:flex;gap:8px;align-items:center;font-size:16px;font-weight:650;color:var(--gap)}
.wrong p{margin-top:6px;color:var(--ink);line-height:1.55}
.dfh{display:flex;align-items:baseline;gap:10px;margin-top:24px}
.dfh h2{font-size:16px;font-weight:650;color:var(--ink)}
.dfh span{color:var(--muted)}
.dff{display:flex;align-items:center;gap:8px;margin-top:10px;padding:8px 12px;border:1px solid var(--line);border-bottom:0;border-radius:10px 10px 0 0;background:var(--raise);font-family:var(--mono);color:var(--text)}
.dff span{margin-left:auto;font-family:"Geist";color:var(--muted)}
.df{border:1px solid var(--line);border-radius:0 0 10px 10px;overflow:hidden;background:#0F1216}
.df li{display:grid;grid-template-columns:26px 44px minmax(0,1fr);gap:2px 10px;align-items:center;padding:10px 12px;border-top:1px solid var(--line2)}
.df li:first-child{border-top:0}
.df .at{font-family:var(--mono);color:var(--muted)}
.df code{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink)}
.df .lb{grid-column:2/4;color:var(--muted)}
.df .lb b{font-weight:600}
.df .source .lb b{color:var(--src)}.df .step .lb b{color:var(--mid)}.df .sink .lb b{color:var(--sink)}.df .gapr .lb b{color:var(--gap)}
.n{display:grid;place-items:center;width:24px;height:24px;border-radius:50%;font-weight:700;font-size:15px;color:#0C0E11}
.n.source{background:var(--src)}.n.step{background:var(--mid)}.n.sink{background:var(--sink)}.n.gapn{background:var(--gap)}
.df li.sink{background:var(--sink-t);box-shadow:inset 3px 0 0 var(--sink)}
.df li.gapr{background:var(--gap-t);box-shadow:inset 3px 0 0 var(--gap)}
.vn{margin-top:22px;padding:16px;border-radius:12px;background:var(--raise);border:1px solid var(--line)}
.vn h2{font-size:16px;font-weight:650;color:var(--ink);display:flex;gap:8px;align-items:center}
.vn p{margin-top:8px;line-height:1.6}
.vn dl{display:flex;gap:28px;margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}
.vn dt{color:var(--muted)}.vn dd{color:var(--ink);font-weight:600}
.right2{min-width:0;background:#0F1216}
.cf{display:flex;align-items:center;gap:8px;padding:12px 18px;border-bottom:1px solid var(--line);font-family:var(--mono);color:var(--text);background:var(--card)}
.cf>span:not(.r){min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cf .dir{color:var(--muted)}.cf .fn{font-weight:600;color:var(--ink)}
.cf .r{margin-left:auto;font-family:"Geist";color:var(--muted);white-space:nowrap}
.legend{display:flex;gap:14px;padding:10px 18px;border-bottom:1px solid var(--line);color:var(--muted);flex-wrap:wrap}
.legend span{display:inline-flex;gap:7px;align-items:center}
.sw{width:12px;height:12px;border-radius:3px}
.cb{padding:10px 0 14px;overflow-x:auto}
.cb .ln .no{width:5.8em}
.cb .mk{position:absolute;left:10px;top:1px;width:22px;height:22px}
.note{display:flex;align-items:center;gap:8px;padding:5px 18px 5px 5.8em;font-size:15px;font-weight:600;white-space:nowrap}
.note span{font-weight:450;color:var(--text)}
.note.source{color:var(--src);background:var(--src-t);box-shadow:inset 3px 0 0 var(--src)}
.note.step{color:var(--mid);background:var(--mid-t);box-shadow:inset 3px 0 0 var(--mid)}
.note.sink{color:var(--sink);background:var(--sink-t);box-shadow:inset 3px 0 0 var(--sink)}
.note.gapn{color:var(--gap);background:var(--gap-t);box-shadow:inset 3px 0 0 var(--gap);white-space:normal;align-items:flex-start;padding-top:8px;padding-bottom:8px;position:relative}
.note.gapn .mk{top:8px}
.note .mk{color:#0C0E11;font-weight:700}
.cb .ln.source{background:var(--src-t);box-shadow:inset 3px 0 0 var(--src)}.cb .source mark{background:var(--src-m)}
.cb .ln.step{background:var(--mid-t);box-shadow:inset 3px 0 0 var(--mid)}.cb .step mark{background:var(--mid-m)}
.cb .ln.sink{background:var(--sink-t);box-shadow:inset 3px 0 0 var(--sink)}.cb .sink mark{background:var(--sink-m)}
.cb .ln.inb{background:rgba(255,107,94,.06);box-shadow:inset 3px 0 0 rgba(255,107,94,.5)}
.cb .ln.source .no{color:var(--src)}.cb .ln.step .no{color:var(--mid)}.cb .ln.sink .no{color:var(--sink)}
.gapl{display:flex;align-items:center;gap:10px;padding:5px 18px;margin:4px 0;background:var(--line2);color:var(--muted);font-size:15px}
.pb{display:flex;align-items:center;gap:10px;padding:14px 22px;border-top:1px solid var(--line)}
/* ask page */
.chat{max-width:900px;margin:22px auto 0}
.q{margin-left:auto;max-width:70%;width:fit-content;padding:12px 16px;border-radius:14px 14px 4px 14px;background:var(--brand-t);border:1px solid rgba(47,199,179,.3);color:var(--ink);font-size:16px}
.ans{margin-top:18px;padding:18px 20px}
.stepsh{display:flex;align-items:center;gap:8px;color:var(--muted);font-weight:550}
.tsteps{margin-top:10px;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:#0F1216}
.tsteps li{display:grid;grid-template-columns:20px minmax(0,1fr) auto;gap:2px 10px;padding:9px 12px;border-top:1px solid var(--line2);align-items:center}
.tsteps li:first-child{border-top:0}
.tsteps .ic{color:var(--ok)}
.tsteps b{color:var(--ink);font-weight:500}
.tsteps small{color:var(--muted);font-size:15px;white-space:nowrap}
.tsteps code{grid-column:2/4;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.prose{margin-top:16px;font-size:16px;line-height:1.65;color:var(--ink);max-width:76ch}
.prose p+p{margin-top:10px}
.based{margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
.based h3{font-size:15px;font-weight:600;color:var(--muted)}
.cites{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
.cite{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 11px;border:1px solid var(--line);border-radius:8px;font-family:var(--mono);background:var(--raise);color:var(--ink)}
a.cite:hover{border-color:var(--brand)}
.cite.un{border-style:dashed;border-color:rgba(246,185,75,.5);color:var(--muted);background:transparent}
.cite.un em{font-family:"Geist";font-style:normal;color:var(--gap);font-weight:600}
/* graph */
.crumbs{display:flex;gap:8px;align-items:center;margin-top:18px;font-family:var(--mono);font-size:16px;color:var(--muted)}
.crumbs a{color:var(--brand)}.crumbs b{color:var(--ink);font-weight:600}
.stats{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:0;margin-top:14px;overflow:hidden}
.stats div{padding:14px 16px;border-left:1px solid var(--line)}
.stats div:first-child{border-left:0}
.stats b{display:block;font-size:22px;font-weight:650;color:var(--ink);font-variant-numeric:tabular-nums;line-height:1.2}
.stats span{color:var(--muted)}
.stats small{display:block;color:var(--gap);font-size:15px}
.gcols{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,6fr);gap:24px;margin-top:20px;align-items:start}
.zc{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.z{display:block;padding:12px 14px}
.z:hover{border-color:#3A414E}
.z .k{display:flex;align-items:center;gap:8px;color:var(--muted);font-weight:500}
.z .k b{font-family:var(--mono);color:var(--ink);font-weight:600;font-size:16px}
.z p{margin-top:6px;color:var(--muted)}
.z p b{color:var(--text);font-weight:600}
.z p .w{color:var(--gap)}
.h2{font-size:16px;font-weight:650;color:var(--ink);margin:22px 0 10px;display:flex;align-items:center;gap:10px}
.h2 span{font-weight:450;color:var(--muted)}
.fl li+li{border-top:1px solid var(--line2)}
.fl a{display:grid;grid-template-columns:44px minmax(0,1fr) auto;gap:10px;align-items:center;padding:10px 14px;font-family:var(--mono)}
.fl a b{color:var(--mid)}
.fl a[aria-current]{background:var(--mid-t);box-shadow:inset 3px 0 0 var(--mid)}
.fl a span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text)}
.canvas{overflow:hidden}
.cvh{display:flex;align-items:center;gap:8px;padding:12px 16px;border-bottom:1px solid var(--line)}
.cvh b{color:var(--ink);font-weight:650;font-size:16px}
.cv{padding:26px 24px;background:radial-gradient(circle at 1px 1px,#20242C 1px,transparent 0) 0 0/22px 22px,#0F1216;display:grid;gap:0;justify-items:center}
.nd{width:min(440px,100%);padding:12px 14px;border-radius:12px;border:1.5px solid;background:var(--card);box-shadow:0 10px 24px -14px #000}
.nd .t{display:flex;align-items:center;gap:8px;font-weight:650}
.nd .t span{margin-left:auto;font-family:var(--mono);font-weight:450;color:var(--muted)}
.nd code{display:block;margin-top:6px;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.nd.source{border-color:var(--src)}.nd.source .t{color:var(--src)}
.nd.step{border-color:#3A414E}.nd.step .t{color:var(--mid)}
.nd.sink{border-color:var(--sink);background:linear-gradient(180deg,rgba(255,107,94,.12),var(--card))}.nd.sink .t{color:var(--sink)}
.edge{width:2px;height:34px;background:#4A515E;position:relative}
.edge::after{content:"";position:absolute;left:-4px;bottom:-1px;border:5px solid transparent;border-top-color:#4A515E;border-bottom:0}
.cvf{display:flex;gap:16px;padding:10px 16px;border-top:1px solid var(--line);color:var(--muted);flex-wrap:wrap}
.cvf span{display:inline-flex;gap:7px;align-items:center}
/* review */
.rmeta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin-top:20px;overflow:hidden}
.rmeta div{padding:14px 16px;border-left:1px solid var(--line);min-width:0}
.rmeta div:first-child{border-left:0}
.rmeta dt{color:var(--muted)}
.rmeta dd{color:var(--ink);font-weight:550;overflow-wrap:anywhere}
.rmeta dd code{color:var(--brand)}
.chg{display:grid;grid-template-columns:78px minmax(0,1fr) auto;gap:4px 16px;padding:16px 18px;align-items:start}
.chg+.chg{border-top:1px solid var(--line2)}
.sv{justify-self:start;padding:2px 10px;border-radius:6px;font-weight:650}
.sv.h{background:var(--sink);color:#200704}.sv.m{background:var(--gap);color:#231703}.sv.l{background:var(--raise);color:var(--text)}
.chg h3{font-size:17px;font-weight:600;color:var(--ink);line-height:1.3}
.chg .kd{display:flex;gap:10px;align-items:center;margin-top:4px;color:var(--muted);flex-wrap:wrap}
.chg .kd code{color:var(--text)}
.chg p{grid-column:2;margin-top:6px;color:var(--text);max-width:84ch;line-height:1.55}
.chg p.none{color:var(--muted);font-style:italic}
.chg .go{grid-row:1/3;grid-column:3;align-self:center}
.emptyn{margin-top:16px;color:var(--muted)}
.emptyn code{color:var(--text);background:var(--raise);padding:2px 8px;border-radius:6px}
/* connect */
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:20px;margin-top:22px;align-items:start}
.pad{padding:20px}
.pad h2{font-size:17px;font-weight:650;color:var(--ink)}
.lbl{display:block;margin-top:14px;color:var(--muted);font-weight:500}
.inrow{display:flex;gap:8px;margin-top:6px}
.input{flex:1;min-width:0;height:38px;display:flex;align-items:center;padding:0 12px;border:1px solid #333A46;border-radius:9px;background:#0F1216;font-family:var(--mono);color:var(--ink);overflow:hidden;white-space:nowrap}
.det{margin-top:8px;color:var(--ok);display:flex;gap:8px;align-items:center}
.opts{display:grid;gap:8px;margin-top:8px}
.opt{display:grid;grid-template-columns:20px minmax(0,1fr);gap:2px 10px;padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:#0F1216}
.opt.on{border-color:var(--brand);background:var(--brand-t)}
.opt.dis{opacity:.62}
.rad{width:16px;height:16px;border-radius:50%;border:1.5px solid #4A515E;margin-top:3px}
.opt.on .rad{border:5px solid var(--brand)}
.opt b{color:var(--ink);font-weight:600}
.opt span{grid-column:2;color:var(--muted)}
.track{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin-top:16px}
.phs{position:relative;padding-top:30px;min-width:0;padding-right:10px}
.phs::before{content:"";position:absolute;left:0;right:0;top:10px;height:3px;background:var(--line)}
.phs i{position:absolute;left:0;top:2px;width:19px;height:19px;border-radius:50%;border:3px solid var(--line);background:var(--card)}
.phs.done::before{background:var(--brand)}.phs.done i{background:var(--brand);border-color:var(--brand)}
.phs.run i{border-color:var(--brand);box-shadow:0 0 0 4px var(--brand-t)}
.phs b{display:block;color:var(--ink);font-weight:600}
.phs.wait b{color:var(--muted)}
.phs span{display:block;color:var(--muted)}
.phs small{display:block;margin-top:2px;font-size:15px;color:var(--text);overflow-wrap:anywhere}
.banner{display:flex;gap:10px;margin-top:16px;padding:12px 14px;border-radius:10px;background:var(--gap-t);border:1px solid rgba(246,185,75,.4);color:var(--ink)}
.banner .ic{color:var(--gap);margin-top:3px}
.runs li+li{border-top:1px solid var(--line2)}
.runs a{display:grid;grid-template-columns:minmax(0,1fr) auto 16px;gap:12px;align-items:center;padding:12px 18px}
.runs a:hover{background:var(--raise)}
.runs b{color:var(--ink);font-weight:600;font-size:16px}
.runs small{display:block;color:var(--muted);font-size:15px}
.runs .r{color:var(--text);text-align:right}
/* settings */
.kvt{margin-top:12px}
.kvt div{display:grid;grid-template-columns:190px minmax(0,1fr);gap:14px;padding:11px 0;border-top:1px solid var(--line2)}
.kvt div:first-child{border-top:0}
.kvt dt{color:var(--muted)}
.kvt dd{color:var(--ink);overflow-wrap:anywhere}
.kvt dd small{display:block;color:var(--muted);font-size:15px}
.kvt dt code{color:var(--brand);font-size:15px}
.need li{display:grid;grid-template-columns:14px minmax(0,1fr) auto;gap:12px;align-items:center;padding:12px 0;border-top:1px solid var(--line2)}
.need li:first-child{border-top:0}
.need b{color:var(--ink);font-weight:600}
.need small{display:block;color:var(--muted);font-size:15px;overflow-wrap:anywhere}
.need small code{color:var(--text)}
.stack{display:grid;gap:20px;margin-top:22px;max-width:980px}
@media (max-width:1240px){
 .app{grid-template-columns:200px minmax(0,1fr)}.main{padding:24px}.dock{padding:0 24px 14px}
 .body{grid-template-columns:minmax(0,1fr)}.filters{display:none}
 .fc.open .fh{grid-template-columns:32px minmax(0,1fr)}.fc.open .fh .right{grid-row:auto;grid-column:2;margin-top:6px}
 .tile{padding:12px}.split{grid-template-columns:minmax(300px,5fr) minmax(0,7fr)}.left{padding:18px}.pt{flex-wrap:wrap}
 .dock .hint{display:none}.gcols{grid-template-columns:minmax(0,1fr)}.stats{grid-template-columns:repeat(3,minmax(0,1fr))}.stats div:nth-child(4){border-left:0}.stats div:nth-child(n+4){border-top:1px solid var(--line)}
 .sugg{flex-wrap:nowrap;overflow:hidden}.tile span{white-space:normal;line-height:1.3;display:block}
 .two{grid-template-columns:minmax(0,1fr)}.kvt div{grid-template-columns:150px minmax(0,1fr)}
}
""")


def shell(cur, main, dock=None, title="Orion"):
    nav = [("Findings", "list", "8", "findings.html"), ("Ask", "ask", "", "ask.html"), ("Graph", "graph", "", "graph.html"),
           ("Review", "review", "", "review.html"), ("Settings", "gear", "", "settings.html")]
    n = "".join(f'<a href="{h}"{" aria-current=\"page\"" if a == cur else ""}>{ic(i)}{a}<span class="n">{c}</span></a>'
                for a, i, c, h in nav)
    runs = f'<hr><a href="connect.html"{" aria-current=\"page\"" if cur == "Runs" else ""}>{ic("runs")}All runs</a>'
    d = ""
    if dock:
        ctx, ph, sugg = dock
        d = f"""<div class="dock" role="region" aria-label="Ask"><div class="dock-in">
      <div class="dock-row"><span class="ctx">{ic("ask")}{e(ctx)}</span><span class="field">{e(ph)}</span>
        <span class="hint"><span class="dot" style="display:inline-block;margin-right:8px"></span>Local model, nothing leaves this machine</span>
        <a class="btn pri" href="ask.html">{ic("send")}Ask</a></div>
      <div class="sugg">{"".join(f'<a href="ask.html">{e(s)}</a>' for s in sugg)}</div>
    </div></div>"""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} - Orion (mockup)</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<div class="app">
  <aside class="side">
    <a class="brand" href="findings.html"><span class="mark">O</span>Orion</a>
    <a class="repo" href="connect.html"><b>{REPO}{ic("down", 14)}</b><span>{COMMIT}, Go</span></a>
    <nav class="nav" aria-label="Sections">{n}{runs}</nav>
    <div class="bot">
      <a class="modelc" href="settings.html"><small><i class="dot"></i>Local model</small><b>{MODEL}</b></a>
      <a class="btn" href="connect.html">{ic("plus")}Scan a repo</a>
    </div>
  </aside>
  <div class="col">
    <main class="main">{main}
      <p class="mocknote">Mockup. Example content; nothing here is wired up. <a href="../index.html">All seven screens</a></p>
    </main>
    {d}
  </div>
</div>
</body>
</html>
"""


def small(i, f):
    v, title, loc, why, steps = f
    rej = v == "REJECT"
    return f"""<li class="fc {"rej" if rej else ""}"><a class="fh" href="finding.html">
    <span class="sev {"r" if rej else ""}">{ic("ruled" if rej else "alert", 18)}</span>
    <h3>{e(title)}</h3>
    <span class="loc">{loc_html(loc)}</span>
    <span class="why">{e(why)}</span>
    <span class="right"><span class="tag {"r" if rej else "c"}">{WORD[v]}</span>{ic("chev")}</span>
  </a></li>"""


def findings():
    def chk(label, n, on):
        return f'<label><i class="box {"on" if on else ""}"></i>{label}<span>{n}</span></label>'
    prev = ""
    for n, s in CODE:
        if 298 <= n <= 303:
            if n == 300:
                prev += line(300, "\treturn <mark>&amp;tls.Config{</mark>", "hit") .replace("</div>", '<span class="tag c lab">Built with no MinVersion</span></div>')
            else:
                prev += line(n, e(s))
    rest_c = "".join(small(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "CONFIRM" and i > 1)
    rej = "".join(small(i, f) for i, f in enumerate(FINDINGS, 1) if f[0] == "REJECT")
    main = f"""<div class="ph">
      <div><h1>Findings</h1><p>{REPO} at {COMMIT}, scanned {SCANNED}. A separate verifier checked every finding.</p></div>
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
      </aside>
      <div>
        <div class="lhead"><span><b>8 of 8</b> findings</span><span class="sp"></span><span>Sorted by</span><a class="btn sm" href="#">Most serious{ic("down", 14)}</a></div>
        <ol>
          <li class="fc open">
            <div class="fh">
              <span class="sev">{ic("alert", 18)}</span>
              <h3>{e(TITLE)}</h3>
              <span class="loc">{loc_html(LOC)}</span>
              <span class="right"><span class="tag p">{ic("flow", 14)}3 steps in 1 file</span><span class="tag c">Confirmed</span></span>
            </div>
            <div class="prev">{prev}</div>
            <p class="say">The settings passed into <span class="s">getTLSConfig</span> end up in <span class="k">tls.Config</span>, which is returned with <span class="m">no MinVersion field</span>, unlike secure_serving.go:46.</p>
            <div class="ff"><span class="meta">Confidence low</span><span class="sp"></span><a class="btn" href="ask.html">{ic("ask")}Ask about this</a><a class="btn pri" href="finding.html">Full details</a></div>
          </li>
          {rest_c}
        </ol>
        <div class="sect">{ic("ruled")}<b>Rejected by the verifier</b><span>kept so you can see what was ruled out</span></div>
        <ol>{rej}</ol>
      </div>
    </div>"""
    return shell("Findings", main, (REPO, "Ask about this repo in plain words",
                 ["Which sinks can request data reach?", "What guards the delete handlers?", "Why was finding 8 rejected?"]), "Findings")


def finding():
    df = ""
    for i, (role, cls, ln, expr, lab) in enumerate(PATH, 1):
        df += (f'<li class="{cls}"><span class="n {cls}">{i}</span><span class="at">{ln}</span><code>{e(expr)}</code>'
               f'<span class="lb"><b>{role}.</b> {e(lab)}</span></li>')
    df += ('<li class="gapr"><span class="n gapn">!</span><span class="at">300</span><code>MinVersion</code>'
           '<span class="lb"><b>Missing.</b> Lines 300 to 304 never set it</span></li>')

    def mk(i, cls):
        return f'<span class="n {cls} mk">{i}</span>'

    def note(i, cls, role, lab):
        return f'<div class="note {cls}">{role} <span>{e(lab)}</span></div>'
    code = (note(1, "source", "Source", PATH[0][4])
            + line(262, "func (u *udsGRPCConnector) getTLSConfig(<mark>t *apiserver.TLSConfig</mark>)", "source", mk(1, "source"))
            + '<div class="gapl">18 lines not shown</div>'
            + note(2, "step", "Step", PATH[1][4])
            + line(281, "\t<mark>clientCerts</mark>, err := tls.LoadX509KeyPair(clientCert, clientKey)", "step", mk(2, "step"))
            + '<div class="gapl">10 lines not shown</div>'
            + "".join(line(n, e(s)) for n, s in CODE if n < 300)
            + note(3, "sink", "Sink", PATH[2][4])
            + line(300, "\treturn <mark>&amp;tls.Config{</mark>", "sink", mk(3, "sink"))
            + "".join(line(n, e(s), "inb") for n, s in CODE if 300 < n <= 304)
            + f'<div class="note gapn">{mk("!", "gapn")}<div>Missing here <span>No MinVersion field among these three. secure_serving.go:46 sets MinVersion: tls.VersionTLS12.</span></div></div>'
            + "".join(line(n, e(s)) for n, s in CODE if n > 304))
    main = f"""<nav class="bc" aria-label="Breadcrumb"><a href="findings.html">Findings</a>{ic("chev", 14)}<span>Finding 1 of 8</span></nav>
    <section class="panel">
      <div class="pt">
        <span class="sev">{ic("alert", 22)}</span>
        <div><h1>{e(TITLE)}</h1><div class="under"><span class="tag c">Confirmed</span><span>Confidence low</span><span>CWE not recorded</span></div></div>
        <span class="sp"></span>
        <div class="swt"><a href="#" aria-current="true">Data flow</a><a href="#">Full reasoning</a></div>
      </div>
      <div class="split">
        <div class="left">
          <p class="sent">The TLS settings passed into <span class="s">getTLSConfig</span> end up in <span class="k">tls.Config</span>, which is returned with <span class="m">no minimum version</span> set.</p>
          <div class="wrong"><h2>{ic("warn")}What is wrong</h2><p>The struct on lines 300 to 304 sets Certificates, RootCAs and ServerName and stops there. Nothing sets MinVersion.</p></div>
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
          <div class="legend"><span><i class="sw" style="background:var(--src)"></i>Source</span><span><i class="sw" style="background:var(--mid)"></i>Step on the way</span><span><i class="sw" style="background:var(--sink)"></i>Sink</span><span><i class="sw" style="background:var(--gap)"></i>Where the check is missing</span></div>
          <div class="cb">{code}</div>
        </div>
      </div>
      <div class="pb"><a class="btn" href="#">Previous</a><a class="btn" href="#">Next</a><span class="sp"></span><a class="btn" href="graph.html">{ic("graph")}Open in Graph</a></div>
    </section>"""
    return shell("Findings", main, ("Finding 1", "Ask about this finding",
                 ["Why was this confirmed?", "Can a request reach line 300?", "How would I fix it?"]), "Finding")


def ask():
    steps = [("Listed entry points with no guard", "8 rows, 0.4 s", 'entry_points(guarded="false", kind="route")'),
             ("Read the handler of GET /healthz", "lines 91 to 118, 0.1 s", 'read_function(function="handleRootHealth")'),
             ("Looked for the callers of WithAuthentication", "3 rows, 0.3 s", 'callers(function="WithAuthentication")')]
    st = "".join(f'<li>{ic("check")}<b>{e(a)}</b><small>{e(b)}</small><code>{e(c)}</code></li>' for a, b, c in steps)
    main = f"""<div class="ph"><div><h1>Ask</h1><p>Ask about this repo in plain words. Answers come from the graph and the code, with the places they rely on.</p></div>
      <span class="sp"></span><a class="btn" href="#">{ic("plus")}New conversation</a></div>
    <div class="chat">
      <div class="q">Which routes can be reached without logging in?</div>
      <section class="card ans">
        <div class="stepsh">{ic("tool")}3 steps taken{ic("down", 14)}</div>
        <ol class="tsteps">{st}</ol>
        <div class="prose"><p>Eight routes have no guard in front of them. Most are health and metrics endpoints: /healthz, /livez and /readyz are registered in healthz.go and are installed before the authentication filter. The one worth a look is the deprecated insecure handler chain, which builds its own chain without WithAuthentication.</p>
          <p>Guards are unknown for one more route; that is not the same as unguarded.</p></div>
        <div class="based"><h3>Based on</h3><div class="cites">
          <a class="cite" href="#">{ic("file", 14)}pkg/server/healthz/healthz.go:91</a>
          <a class="cite" href="#">{ic("file", 14)}pkg/server/config.go:1024</a>
          <span class="cite un">pkg/server/handler.go:77 <em>not verified</em></span>
        </div></div>
      </section>
    </div>"""
    return shell("Ask", main, (REPO, "Your question",
                 ["Which sinks can request data reach?", "What guards the delete handlers?", "Why was finding 8 rejected?"]), "Ask")


def graph():
    cards = [("Folder", "folder", "egressselector", 2, 0, 9, 3), ("Folder", "folder", "filters", 11, 2, 4, 1),
             ("Folder", "folder", "healthz", 6, 6, 1, 0), ("Folder", "folder", "options", 0, 0, 14, 2),
             ("File", "file", "config.go", 4, 0, 6, 2), ("File", "file", "secure_serving.go", 1, 0, 5, 1)]
    zc = "".join(
        f'<a class="card z" href="#"><div class="k">{ic(i)}{k}<b>{n}</b></div>'
        f'<p><b>{ep}</b> entry points, <b class="{"w" if ng else ""}">{ng}</b> without a guard</p><p><b>{s}</b> sinks, <b>{fl}</b> flows</p></a>'
        for k, i, n, ep, ng, s, fl in cards)
    flows = [("F3", "egress_selector.go:262 to egress_selector.go:300", "crypto", True),
             ("F7", "config.go:611 to secure_serving.go:186", "file", False),
             ("F12", "options/serving.go:240 to options/serving.go:377", "file", False)]
    fl = "".join(f'<li><a href="#"{" aria-current=\"true\"" if c else ""}><b>{i}</b><span>{e(t)}</span><span class="tag r">{k}</span></a></li>' for i, t, k, c in flows)
    nodes = [("Source", "source", "egress_selector.go:262", "getTLSConfig(t *apiserver.TLSConfig)"),
             ("Step", "step", "egress_selector.go:281", "tls.LoadX509KeyPair(clientCert, clientKey)"),
             ("Sink", "sink", "egress_selector.go:300", "&tls.Config{Certificates: ..., RootCAs: certPool}")]
    nd = '<div class="edge"></div>'.join(
        f'<div class="nd {c}"><div class="t"><i class="n {c}">{i}</i>{r}<span>{e(l)}</span></div><code>{e(s)}</code></div>'
        for i, (r, c, l, s) in enumerate(nodes, 1))
    main = f"""<div class="ph"><div><h1>Graph</h1><p>Start at the repo and step into a folder or file. Pick a flow to see its path.</p></div></div>
    <nav class="crumbs" aria-label="Where you are"><a href="#">apiserver</a>/<a href="#">pkg</a>/<b>server</b></nav>
    <div class="card stats">
      <div><b>412</b><span>functions</span></div><div><b>31</b><span>entry points</span></div>
      <div><b>20</b><span>routes</span><small>8 without a guard</small></div><div><b>57</b><span>sinks</span></div>
      <div><b>12</b><span>flows</span></div><div><b>2</b><span>findings</span></div>
    </div>
    <div class="gcols">
      <div>
        <div class="zc">{zc}</div>
        <div class="h2">Flows in this folder <span>3</span></div>
        <ol class="card fl" style="overflow:hidden">{fl}</ol>
      </div>
      <section class="card canvas" aria-label="Flow F3">
        <div class="cvh">{ic("flow")}<b>Flow F3</b><span class="tag r">crypto</span><span class="sp"></span><a class="btn sm" href="#">Zoom in</a><a class="btn sm" href="#">Zoom out</a><a class="btn sm" href="#">Fit</a></div>
        <div class="cv">{nd}</div>
        <div class="cvf"><span><i class="sw" style="background:var(--src)"></i>Source</span><span><i class="sw" style="background:var(--mid)"></i>Step on the way</span><span><i class="sw" style="background:var(--sink)"></i>Sink</span><span><i class="sw" style="background:var(--ok)"></i>Sanitizer</span><span class="tag g">Guarded: unknown</span></div>
      </section>
    </div>"""
    return shell("Graph", main, ("pkg/server", "Ask about this folder",
                 ["Which of these sinks can a request reach?", "What does flow F3 pass through?"]), "Graph")


def review():
    ch = [("High", "h", "Request query reaches child_process.exec in the export route", "New data flow to a sink", "routes/export.js:42",
           "The new handler passes req.query.format into a shell command without cleaning it. Anyone who can call the route can run commands."),
          ("High", "h", "GET /export is registered with no middleware", "Entry point without a guard", "routes/index.js:88",
           "Every other route in this file goes through isLoggedIn. This one does not."),
          ("Medium", "m", "isAdmin no longer protects POST /users/:id/role", "Guard removed", "routes/admin.js:17", None),
          ("Low", "l", "fs.writeFile added in the report builder", "New sink", "lib/report.js:63",
           "The path comes from a constant, so nothing from a request reaches it yet.")]
    rows = "".join(
        f'<li class="chg"><span class="sv {c}">{s}</span><div><h3>{e(t)}</h3><div class="kd"><span class="tag p">{e(k)}</span><code>{e(l)}</code></div></div>'
        f'<a class="btn sm go" href="#">{ic("ask")}Ask</a>'
        + (f'<p>{e(x)}</p>' if x else '<p class="none">No explanation: no model was configured</p>') + '</li>'
        for s, c, t, k, l, x in ch)
    main = f"""<nav class="bc" aria-label="Breadcrumb"><a href="#">All reviews</a>{ic("chev", 14)}<span>feature/export</span></nav>
    <div class="ph" style="margin-top:10px"><div><h1>Review of feature/export</h1><p>What changed for security between two commits of shop-api.</p></div></div>
    <dl class="card rmeta">
      <div><dt>Base</dt><dd>main <code>1a2b3c4</code></dd></div>
      <div><dt>Head</dt><dd>feature/export <code>9f8e7d6</code></dd></div>
      <div><dt>Reviewed</dt><dd>30 Dec 2026, 10:15<br><span style="color:var(--muted);font-weight:450">3 files parsed, 120 from cache, 12.4 s</span></dd></div>
      <div><dt>Explanations</dt><dd>Local: {MODEL}</dd></div>
    </dl>
    <div class="sum">
      <div class="tile c"><span class="sq">{ic("flow", 20)}</span><div><b>1</b><span>New data flow to a sink</span></div></div>
      <div class="tile"><span class="sq">{ic("alert", 20)}</span><div><b>1</b><span>Entry point without a guard</span></div></div>
      <div class="tile"><span class="sq">{ic("ruled", 20)}</span><div><b>1</b><span>Guard removed</span></div></div>
      <div class="tile"><span class="sq">{ic("plus", 20)}</span><div><b>1</b><span>New sink</span></div></div>
    </div>
    <div class="h2">4 changes <span>most serious first</span></div>
    <ol class="card">{rows}</ol>
    <p class="emptyn">With no reviews yet, this screen shows the command to make one: <code>orion review --base &lt;ref&gt; --head &lt;ref&gt;</code></p>"""
    return shell("Review", main, ("This review", "Ask about these changes",
                 ["Can anyone call GET /export?", "What did isAdmin protect before?"]), "Review")


def connect():
    main = f"""<div class="ph"><div><h1>Scan a repo</h1><p>Point Orion at a folder on this machine or a git address.</p></div></div>
    <div class="two">
      <section class="card pad">
        <h2>New scan</h2>
        <span class="lbl">Folder path or git URL</span>
        <div class="inrow"><span class="input">~/code/NodeGoat</span><a class="btn" href="#">Check</a></div>
        <p class="det">{ic("check")}Detected: JavaScript (package.json), 114 source files</p>
        <span class="lbl">How to scan</span>
        <div class="opts">
          <div class="opt on"><i class="rad"></i><b>Claude agents</b><span>Finds and then verifies each lead. Uses your Claude subscription.</span></div>
          <div class="opt dis"><i class="rad"></i><b>Local model</b><span>Not available: model not found at models/orion-lm</span></div>
        </div>
        <div style="margin-top:16px"><a class="btn pri" href="#">Start scan</a></div>
      </section>
      <section class="card pad">
        <div style="display:flex;align-items:center;gap:10px"><h2>Scan in progress: NodeGoat</h2><span class="sp"></span><a class="btn sm danger" href="#">Stop scan</a></div>
        <div class="track">
          <div class="phs done"><i></i><b>Build graph</b><span>Done, 1 min 12 s</span><small>18,204 nodes, 41,377 edges</small></div>
          <div class="phs run"><i></i><b>Find leads</b><span>Running</span><small>shape B: sinks reachable from an entry point</small></div>
          <div class="phs wait"><i></i><b>Verify</b><span>Waiting</span></div>
          <div class="phs wait"><i></i><b>Report</b><span>Waiting</span></div>
        </div>
        <div class="banner">{ic("warn")}<span>The security overlay could not be built, so Graph and Ask will be limited for this run. The scan itself continues.</span></div>
      </section>
    </div>
    <div class="h2">Recent runs</div>
    <ol class="card runs" style="overflow:hidden">
      <li><a href="findings.html"><span><b>apiserver</b><small>Go, Claude agents, 20 Sep 2026, example</small></span><span class="r"><span class="tag c">5 confirmed</span> <span class="tag r">3 rejected</span></span>{ic("chev")}</a></li>
      <li><a href="#"><span><b>apex</b><small>Language not recorded, example</small></span><span class="r"><span class="tag c">2 confirmed</span> <span class="tag r">1 rejected</span> <span class="tag g">3 check failed</span></span>{ic("chev")}</a></li>
    </ol>"""
    return shell("Runs", main, (REPO, "Ask about this repo in plain words",
                 ["Which sinks can request data reach?", "What guards the delete handlers?", "Why was finding 8 rejected?"]), "Scan a repo")


def settings():
    main = f"""<div class="ph"><div><h1>Settings</h1><p>Which model answers questions, and what Orion needs to run.</p></div></div>
    <div class="stack">
      <section class="card pad"><h2>Model</h2>
        <dl class="kvt">
          <div><dt>Active model</dt><dd class="mono">{MODEL}</dd></div>
          <div><dt>Where it runs</dt><dd><span class="tag o">Local</span><small>On this machine. Code from the repo is not sent anywhere.</small></dd></div>
          <div><dt>Path</dt><dd class="mono">~/.cache/orion/models/{MODEL}</dd></div>
          <div><dt>State</dt><dd>Not loaded<small>It loads on the first question.</small></dd></div>
        </dl>
      </section>
      <section class="card pad"><h2>Change the model</h2>
        <p style="margin-top:6px;color:var(--muted)">Orion reads the model from the environment or from <code>~/.config/orion/orion.toml</code> when it starts. Set these and restart <code>orion ui</code>.</p>
        <dl class="kvt">
          <div><dt><code>ORION_LLM_PATH</code></dt><dd>Folder of a local model.</dd></div>
          <div><dt><code>ORION_LLM_BASE_URL</code></dt><dd>Address of an OpenAI-compatible server.<small>Code from the repo is then sent to it.</small></dd></div>
          <div><dt><code>ORION_LLM_MODEL</code></dt><dd>Model name on that server.</dd></div>
          <div><dt><code>ORION_LLM_API_KEY</code></dt><dd>Read from the environment only.<small>Orion never shows or stores it, and there is no field for it here.</small></dd></div>
        </dl>
      </section>
      <section class="card pad"><h2>What Orion needs</h2>
        <ul class="need" style="margin-top:8px">
          <li><i class="dot off"></i><span><b>Graph database (Neo4j)</b><small>bolt://localhost:7688: not reachable. Start it with <code>docker start orion-neo4j</code></small></span><span class="tag c">Not running</span></li>
          <li><i class="dot"></i><span><b>Joern</b><small>~/joern/joern-cli/joern-parse</small></span><span class="tag o">Found</span></li>
          <li><i class="dot"></i><span><b>Claude CLI</b><small>~/.local/bin/claude</small></span><span class="tag o">Found</span></li>
        </ul>
      </section>
    </div>"""
    return shell("Settings", main, (REPO, "Ask about this repo in plain words",
                 ["Which sinks can request data reach?", "What guards the delete handlers?", "Why was finding 8 rejected?"]), "Settings")


os.makedirs(os.path.join(OUT, "final"), exist_ok=True)
for name, fn in [("findings", findings), ("finding", finding), ("ask", ask), ("graph", graph), ("review", review),
                 ("connect", connect), ("settings", settings)]:
    with open(os.path.join(OUT, "final", name + ".html"), "w") as fh:
        fh.write(fn())
with open(os.path.join(OUT, "final", "style.css"), "w") as fh:
    fh.write(CSS)
print("written")
