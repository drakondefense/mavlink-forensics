# Renders mavforensics text output as a terminal-style SVG for the README:
#   mavforensics --passphrase-file testdata/test-passphrase.txt --expected 1,255 testdata/attacked.tlog > out.txt
#   python3 scripts/render_example.py out.txt docs/example-attacked.svg
import html, re, sys
cmd = "$ mavforensics -passphrase-file key.txt -expected 1,255 attacked.tlog"
lines = open(sys.argv[1]).read().rstrip("\n").split("\n")
lines = [l.replace("testdata/", "") for l in lines]
CW, LH, PADX, TOP = 7.83, 19, 22, 58
W = int(max(len(l) for l in lines + [cmd]) * CW + 2 * PADX)
H = TOP + LH * (len(lines) + 2) + 18
RED, AMB, GRN, DIM, FG, CYA = "#ff5f56", "#ffbd2e", "#3fd47a", "#7d8590", "#e6edf3", "#79c0ff"
rules = [(r"\[HIGH  \]", RED), (r"\[MEDIUM\]", AMB), (r"\[INFO  \]", CYA),
         (r"\bverified:\S+", GRN), (r"\b(unsigned|bad_signature|replayed)$", RED),
         (r"^(FINDINGS|SOURCES|CONTROL MESSAGES)\b", FG), (r"^(file|sha256|span|frames|signing)\b", DIM)]
def spans(l):
    marks = []
    for pat, col in rules:
        for m in re.finditer(pat, l): marks.append((m.start(), m.end(), col))
    marks.sort(); out, i = [], 0
    for s, e, c in marks:
        if s < i: continue
        out.append(html.escape(l[i:s]))
        w = ' font-weight="700"' if c in (RED, AMB, FG) and not l.startswith(" ") or "[" in l[s:e] else ""
        out.append(f'<tspan fill="{c}"{w}>{html.escape(l[s:e])}</tspan>'); i = e
    out.append(html.escape(l[i:])); return "".join(out)
o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="mavforensics output on a sample attacked flight log">',
     f'<rect width="{W}" height="{H}" rx="10" fill="#0d1117"/>',
     f'<rect width="{W}" height="34" rx="10" fill="#161b22"/><rect y="24" width="{W}" height="10" fill="#161b22"/>',
     *[f'<circle cx="{20+i*20}" cy="17" r="6" fill="{c}"/>' for i, c in enumerate([RED, AMB, "#27c93f"])],
     f'<text x="{W/2}" y="22" fill="{DIM}" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12" text-anchor="middle">mavlink-forensics · sample attacked flight</text>',
     f'<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="13" fill="#c9d1d9" xml:space="preserve">',
     f'<text x="{PADX}" y="{TOP}"><tspan fill="{GRN}">$</tspan>{html.escape(cmd[1:])}</text>']
for n, l in enumerate(lines):
    o.append(f'<text x="{PADX}" y="{TOP + LH*(n+1)}">{spans(l)}</text>')
o.append(f'<text x="{PADX}" y="{TOP + LH*(len(lines)+1)}"><tspan fill="{DIM}">exit 3 — high-severity findings</tspan></text>')
o += ["</g>", "</svg>"]
open(sys.argv[2], "w").write("\n".join(o))
print(W, H)
