#!/usr/bin/env python3
"""
pg_conn_report.py — analyze PostgreSQL connection logs to find WHO is bombarding the
auth (PAM/Kerberos/KDC) layer. Pure Python standard library — nothing to pip install
(important on locked-down DB servers). No pandas, no matplotlib; charts are hand-drawn
inline SVG.

Two simple stages:

  1. parse ROOT
       ROOT holds one folder per instance, named  <server>__<cluster>  (e.g.
       pghost01__main), each containing that instance's PostgreSQL log file(s).
       For every instance folder, parse the logs into a normalized event table written
       INTO that folder as events.csv, one row per event:

         datetime,user,db,action,result,auth_type,remote,server,cluster,instance

         action   = connected | disconnected
         result   = success   | failure
         auth_type= pam | scram-sha-256 | peer | password | gssapi | ... | ''

  2. report DIR [DIR ...]
       Each DIR is an instance folder (has events.csv) or a ROOT containing several.
       Aggregates the chosen set of instances into:
         report_buckets.csv   per time bucket / instance / db / user counts
         report_summary.txt    plain-text top offenders + per-user totals
         report.html           self-contained dashboard (inline SVG, no libraries)

The log format is the production multi-line structured log_line_prefix: one entry spans
several physical lines, split on the leading `time=` line; prefix fields (time=, user=,
db=, session=, remote=) are authoritative, so attribution is independent of auth method
— the same tool serves lab (scram) and production (PAM/Kerberos) logs.

Examples:
  pg_conn_report.py parse  logs/                       # parse every instance under logs/
  pg_conn_report.py parse  logs/pghost01__main         # parse just ONE instance
  pg_conn_report.py parse  logs/ --skip-existing       # only parse instances not yet done
  pg_conn_report.py report logs/ --out-dir report --freq 300
  pg_conn_report.py report logs/pghost01__main logs/pghost02__main --out-dir r
"""
import argparse
import csv
import glob
import html
import os
import re
import sys
from collections import defaultdict
from datetime import datetime

UNKNOWN = "[unknown]"
EVENTS = "events.csv"
DEFAULT_GLOB = "postgresql*.log*"
EVENT_COLS = ["datetime", "user", "db", "action", "result",
              "auth_type", "remote", "server", "cluster", "instance"]

RE_TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?")
RE_SQLSTATE = re.compile(r"^sqlstate=(\S*)\s+msg=(.*)$", re.S)
RE_METHOD = re.compile(r"method=([A-Za-z0-9-]+)")
RE_FAILTYPE = re.compile(r"(\w+) authentication failed for user")


# --- raw log record parsing -------------------------------------------------------
def parse_ts(s):
    m = RE_TS.match(s or "")
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def iter_records(fh):
    """Yield the physical lines of each record (delimited by leading `time=` lines)."""
    block = None
    for raw in fh:
        line = raw.rstrip("\n")
        if line.startswith("time="):
            if block is not None:
                yield block
            block = [line]
        elif block is not None:
            block.append(line)
    if block is not None:
        yield block


def parse_record(block):
    rec = {"time": block[0][len("time="):].strip()}
    msg_parts, in_msg = [], False
    for ln in block[1:]:
        if in_msg:
            msg_parts.append(ln)
            continue
        s = ln.strip()
        m = RE_SQLSTATE.match(s)
        if m:
            rec["sqlstate"] = m.group(1)
            msg_parts.append(m.group(2))
            in_msg = True
        elif "=" in s:
            k, v = s.split("=", 1)
            rec[k] = v
    rec["msg"] = "\n".join(msg_parts)
    return rec


def split_instance(name, sep):
    """'<server><sep><cluster>' -> (server, cluster). Default sep is '__' (two
    underscores), which is unambiguous: hostnames use hyphens and cluster_name uses single
    underscores, so neither collides with '__'. E.g. 'db-prod-01__main' ->
    ('db-prod-01', 'main'). Splits on the last sep to tolerate an unexpected extra
    separator in the hostname."""
    if sep in name:
        server, _, cluster = name.rpartition(sep)
        return server, cluster
    return name, ""


# --- stage 1: parse logs -> events.csv --------------------------------------------
def logs_to_events(paths, server, cluster, instance):
    """Yield normalized event dicts. Correlates session -> auth method so a successful
    connection carries the method logged on its 'connection authenticated' line."""
    session_method = {}          # session id -> auth method (from 'connection authenticated')
    for path in paths:
        with open(path, "r", errors="replace") as fh:
            for block in iter_records(fh):
                rec = parse_record(block)
                msg = rec.get("msg", "")
                ts = parse_ts(rec.get("time"))
                if ts is None:
                    continue
                sess = rec.get("session", "")
                user = rec.get("user", UNKNOWN)
                db = rec.get("db", UNKNOWN)
                remote = rec.get("remote", "")
                base = dict(datetime=ts.strftime("%Y-%m-%d %H:%M:%S"), user=user, db=db,
                            remote=remote, server=server, cluster=cluster, instance=instance)

                if "connection authenticated" in msg:
                    m = RE_METHOD.search(msg)
                    if sess and m:
                        session_method[sess] = m.group(1)
                    continue                                  # not an emitted row itself

                if "connection authorized" in msg:
                    yield dict(base, action="connected", result="success",
                               auth_type=session_method.get(sess, ""))
                elif "authentication failed for user" in msg:
                    m = RE_FAILTYPE.search(msg)
                    yield dict(base, action="connected", result="failure",
                               auth_type=(m.group(1).lower() if m else "unknown"))
                elif "disconnection:" in msg:
                    yield dict(base, action="disconnected", result="success",
                               auth_type=session_method.get(sess, ""))
                    session_method.pop(sess, None)


def find_log_files(instance_dir, pattern):
    files = sorted(glob.glob(os.path.join(instance_dir, pattern)))
    return [f for f in files if os.path.isfile(f) and os.path.basename(f) != EVENTS]


def instance_dirs_under(root, pattern):
    dirs = []
    if find_log_files(root, pattern):
        dirs.append(root)
    for name in sorted(os.listdir(root)):
        d = os.path.join(root, name)
        if os.path.isdir(d) and find_log_files(d, pattern):
            dirs.append(d)
    return dirs


def events_up_to_date(instance_dir, logs):
    """True if events.csv exists and is newer than every source log (nothing to redo)."""
    out = os.path.join(instance_dir, EVENTS)
    if not os.path.isfile(out):
        return False
    return os.path.getmtime(out) >= max(os.path.getmtime(f) for f in logs)


def cmd_parse(args):
    # each ROOT can be an instance folder itself or a directory containing several;
    # multiple ROOTs let you target a specific subset. Dedup while preserving order.
    seen, dirs = set(), []
    for root in args.roots:
        for d in instance_dirs_under(root, args.glob):
            rp = os.path.realpath(d)
            if rp not in seen:
                seen.add(rp)
                dirs.append(d)
    if not dirs:
        sys.exit(f"no instance folders with logs matching '{args.glob}' under {args.roots}")

    grand = parsed = skipped = 0
    for d in dirs:
        name = os.path.basename(os.path.normpath(d))
        logs = find_log_files(d, args.glob)
        if args.skip_existing and events_up_to_date(d, logs):
            print(f"skipped {name:28} (events.csv already up to date)")
            skipped += 1
            continue
        server, cluster = split_instance(name, args.sep)
        n = 0
        out = os.path.join(d, EVENTS)
        with open(out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=EVENT_COLS)
            w.writeheader()
            for ev in logs_to_events(logs, server, cluster, name):
                w.writerow(ev)
                n += 1
        grand += n
        parsed += 1
        print(f"parsed  {name:28} {n:>7} events -> {out}")
    print(f"done: {parsed} parsed, {skipped} skipped, {grand} events")


# --- stage 2: report --------------------------------------------------------------
def floor_bucket(ts, freq):
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - (epoch % freq))


C_OK, C_FAIL, D_OK = "connected_success", "connected_failure", "disconnected"
RCOLS = [C_OK, C_FAIL, D_OK]


def find_event_dirs(paths):
    out = []
    for p in paths:
        if os.path.isfile(os.path.join(p, EVENTS)):
            out.append(p)
        elif os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                d = os.path.join(p, name)
                if os.path.isfile(os.path.join(d, EVENTS)):
                    out.append(d)
    return out


def load_events(dirs, freq):
    """Read events.csv from each dir into bucketed counts and per-user/auth totals."""
    buckets = defaultdict(lambda: dict.fromkeys(RCOLS, 0))     # (bkt,srv,clu,inst,db,user)
    user_tot = defaultdict(lambda: dict.fromkeys(RCOLS, 0))    # user
    authtype_fail = defaultdict(int)                           # auth_type -> failures
    authtype_conn = defaultdict(int)                           # auth_type -> successful conns
    instances = []
    for d in dirs:
        instances.append(os.path.basename(os.path.normpath(d)))
        with open(os.path.join(d, EVENTS), newline="") as fh:
            for r in csv.DictReader(fh):
                ts = parse_ts(r["datetime"])
                if ts is None:
                    continue
                col = (C_OK if (r["action"] == "connected" and r["result"] == "success")
                       else C_FAIL if r["action"] == "connected"
                       else D_OK if r["action"] == "disconnected" else None)
                if col is None:
                    continue
                b = floor_bucket(ts, freq)
                key = (b, r["server"], r["cluster"], r["instance"], r["db"], r["user"])
                buckets[key][col] += 1
                user_tot[r["user"]][col] += 1
                if col == C_FAIL:
                    authtype_fail[r["auth_type"] or "unknown"] += 1
                elif col == C_OK:
                    # blank method = no 'connection authenticated' line = trust/no-auth
                    authtype_conn[r["auth_type"] or "(none/trust)"] += 1
    return buckets, user_tot, authtype_fail, authtype_conn, instances


def pam_vs_direct(authtype_conn):
    """(pam_count, direct_count): direct = every non-PAM method (scram/md5/peer/cert/trust…).
    PAM is what delegates to the OS PAM stack, i.e. what reaches the Kerberos/KDC."""
    pam = authtype_conn.get("pam", 0)
    direct = sum(n for a, n in authtype_conn.items() if a != "pam")
    return pam, direct


def write_buckets_csv(buckets, path):
    rows = sorted(buckets.items(), key=lambda kv: (kv[0][3], kv[0][0], kv[0][4], kv[0][5]))
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["bucket_start", "server", "cluster", "instance", "database", "user"] + RCOLS)
        for (b, srv, clu, inst, db, user), c in rows:
            w.writerow([b.strftime("%Y-%m-%d %H:%M:%S"), srv, clu, inst, db, user,
                        c[C_OK], c[C_FAIL], c[D_OK]])
    return len(rows)


def write_summary_txt(user_tot, authtype_fail, authtype_conn, instances, freq, path):
    lines = []
    lines.append("PostgreSQL connection / auth report")
    lines.append("=" * 60)
    lines.append(f"instances : {', '.join(sorted(instances))}")
    lines.append(f"bucket    : {freq}s")
    tot_ok = sum(c[C_OK] for c in user_tot.values())
    tot_f = sum(c[C_FAIL] for c in user_tot.values())
    tot_d = sum(c[D_OK] for c in user_tot.values())
    lines.append(f"totals    : {tot_ok} connections, {tot_d} disconnections, {tot_f} auth failures")
    lines.append("")
    pam, direct = pam_vs_direct(authtype_conn)
    lines.append(f"Connections by authentication method  (PAM {pam} | direct/non-PAM {direct}):")
    for a, n in sorted(authtype_conn.items(), key=lambda x: -x[1]):
        tag = "   <- PAM (delegates to Kerberos/KDC)" if a == "pam" else ""
        lines.append(f"  {n:>8}  {a}{tag}")
    lines.append("")
    lines.append("Top auth-failure users (bombing the KDC/PAM):")
    fails = sorted(((u, c[C_FAIL]) for u, c in user_tot.items() if c[C_FAIL]),
                   key=lambda x: -x[1])
    if fails:
        for u, n in fails[:15]:
            lines.append(f"  {n:>8}  {u}")
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Failures by auth_type:")
    for a, n in sorted(authtype_fail.items(), key=lambda x: -x[1]):
        lines.append(f"  {n:>8}  {a}")
    lines.append("")
    lines.append("Top users by connections:")
    for u, c in sorted(user_tot.items(), key=lambda x: -x[1][C_OK])[:15]:
        lines.append(f"  conns={c[C_OK]:>8}  disc={c[D_OK]:>8}  fail={c[C_FAIL]:>6}  {u}")
    text = "\n".join(lines) + "\n"
    with open(path, "w") as fh:
        fh.write(text)
    return text


# --- inline SVG (no external libraries, no JS; colors are CSS vars) ---------------
def svg_hbars(items, var, empty="(none)"):
    """items = [(label, value), ...] sorted desc. Horizontal bars; color = CSS var()."""
    if not items:
        return f'<p class="muted">{empty}</p>'
    W, LW, RH, PAD = 700, 225, 26, 6
    hmax = max(v for _, v in items) or 1
    BA = W - LW - 60
    H = PAD * 2 + RH * len(items)
    out = [f'<svg viewBox="0 0 {W} {H}" role="img">']
    y = PAD
    for label, v in items:
        bw = max(2, round(BA * v / hmax))
        lab = html.escape(str(label))
        out.append(f'<g><title>{lab}: {v}</title>'
                   f'<text class="lbl" x="4" y="{y+RH/2+4:.0f}">{lab}</text>'
                   f'<rect x="{LW}" y="{y+4}" width="{bw}" height="{RH-8}" rx="4" '
                   f'fill="var({var})"/>'
                   f'<text class="val" x="{LW+bw+6}" y="{y+RH/2+4:.0f}">{v}</text></g>')
        y += RH
    out.append("</svg>")
    return "".join(out)


def svg_lines(buckets, series, freq):
    """series = {name: (values, css_var)}. Multi-line chart with grid + legend + hover."""
    if not buckets:
        return '<p class="muted">(no data)</p>'
    W, H, ml, mr, mt, mb = 700, 230, 48, 16, 30, 46
    pw, ph = W - ml - mr, H - mt - mb
    ymax = max([max(v) for v, _ in series.values() if v] + [1])
    n = len(buckets)
    def X(i): return ml + (pw * i / (n - 1) if n > 1 else pw / 2)
    def Y(v): return mt + ph - (ph * v / ymax)
    out = [f'<svg viewBox="0 0 {W} {H}" role="img">']
    # gridlines + y ticks at 0, 1/2, 1
    for f in (0, 0.5, 1.0):
        yy = mt + ph - ph * f
        out.append(f'<line class="grid" x1="{ml}" y1="{yy:.0f}" x2="{ml+pw}" y2="{yy:.0f}"/>')
        out.append(f'<text class="tick" x="{ml-6}" y="{yy+3:.0f}" text-anchor="end">{round(ymax*f)}</text>')
    out.append(f'<line class="axis" x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}"/>')
    for i in (0, n // 2, n - 1):
        out.append(f'<text class="tick" x="{X(i):.0f}" y="{mt+ph+14:.0f}" text-anchor="middle">'
                   f'{buckets[i].strftime("%m-%d %H:%M")}</text>')
    for name, (vals, var) in series.items():
        pts = " ".join(f"{X(i):.1f},{Y(v):.1f}" for i, v in enumerate(vals))
        out.append(f'<polyline fill="none" stroke="var({var})" stroke-width="2" '
                   f'stroke-linejoin="round" points="{pts}"/>')
        for i, v in enumerate(vals):
            out.append(f'<circle cx="{X(i):.1f}" cy="{Y(v):.1f}" r="7" fill="transparent">'
                       f'<title>{html.escape(name)} · {buckets[i].strftime("%m-%d %H:%M")}: {v}</title>'
                       f'</circle>')
            if n <= 24:
                out.append(f'<circle cx="{X(i):.1f}" cy="{Y(v):.1f}" r="2.6" fill="var({var})"/>')
    # legend (swatch + ink label — identity never color-only)
    lx = ml
    for name, (_v, var) in series.items():
        out.append(f'<rect x="{lx}" y="{mt-14}" width="10" height="10" rx="2" fill="var({var})"/>')
        out.append(f'<text class="lgd" x="{lx+14}" y="{mt-5}">{html.escape(name)}</text>')
        lx += 30 + len(name) * 6.4
    out.append("</svg>")
    return "".join(out)


_LIGHT_TOKENS = (
 "--surface:#fcfcfb;--page:#f9f9f7;--text-primary:#0b0b0b;--text-secondary:#52514e;"
 "--muted:#898781;--grid:#e1e0d9;--axis:#c3c2b7;--border:rgba(11,11,11,.10);"
 "--s-conn:#2a78d6;--s-disc:#1baf7a;--s-fail:#e34948;--crit:#d03b3b;--fail-wash:#fdecea;")
_DARK_TOKENS = (
 "--surface:#1a1a19;--page:#0d0d0d;--text-primary:#fff;--text-secondary:#c3c2b7;"
 "--muted:#898781;--grid:#2c2c2a;--axis:#383835;--border:rgba(255,255,255,.10);"
 "--s-conn:#3987e5;--s-disc:#199e70;--s-fail:#e66767;--crit:#e66767;--fail-wash:#2b1a1a;")

# Theme tokens: OS preference via prefers-color-scheme, plus data-theme overrides so an
# explicit viewer toggle wins in both directions.
DASH_CSS = (
 f":root{{{_LIGHT_TOKENS}}}"
 f"@media (prefers-color-scheme:dark){{:root{{{_DARK_TOKENS}}}}}"
 f':root[data-theme="dark"]{{{_DARK_TOKENS}}}'
 f':root[data-theme="light"]{{{_LIGHT_TOKENS}}}'
) + """
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;
 background:var(--page);color:var(--text-primary)}
.wrap{max-width:900px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:20px;margin:0 0 2px} .sub{color:var(--text-secondary);margin:0 0 18px;font-size:14px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:8px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.kpi .num{font-size:1.9rem;font-weight:650;font-variant-numeric:tabular-nums;line-height:1.1}
.kpi .lbl{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.05em;margin-top:4px}
.kpi.bad .num{color:var(--crit)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;
 padding:14px 16px;margin-top:16px}
.card h2{font-size:15px;margin:0 0 8px}
.card .cap{color:var(--text-secondary);font-size:13px;margin:-4px 0 10px}
svg{width:100%;height:auto;display:block}
svg .lbl{fill:var(--text-primary);font-size:12px}
svg .val{fill:var(--text-secondary);font-size:12px;font-variant-numeric:tabular-nums}
svg .tick{fill:var(--muted);font-size:10px;font-variant-numeric:tabular-nums}
svg .lgd{fill:var(--text-secondary);font-size:11px}
svg .grid{stroke:var(--grid);stroke-width:1}
svg .axis{stroke:var(--axis);stroke-width:1}
table{border-collapse:collapse;width:100%;font-size:14px;margin-top:4px}
th,td{border-bottom:1px solid var(--border);padding:6px 10px;text-align:right}
th:first-child,td:first-child{text-align:left}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td{font-variant-numeric:tabular-nums}
tr.bad td{background:var(--fail-wash)}
"""


def build_html(buckets, user_tot, authtype_fail, authtype_conn, instances, freq, path):
    tot_conn = sum(c[C_OK] for c in user_tot.values())
    tot_disc = sum(c[D_OK] for c in user_tot.values())
    tot_fail = sum(c[C_FAIL] for c in user_tot.values())
    pam, direct = pam_vs_direct(authtype_conn)

    fail_items = sorted(((u, c[C_FAIL]) for u, c in user_tot.items() if c[C_FAIL]),
                        key=lambda x: -x[1])[:15]
    conn_items = sorted(((u, c[C_OK]) for u, c in user_tot.items() if c[C_OK]),
                        key=lambda x: -x[1])[:15]
    method_items = sorted(authtype_conn.items(), key=lambda x: -x[1])

    p = []
    p.append('<div class="wrap">')
    p.append("<h1>PostgreSQL connection &amp; auth report</h1>")
    p.append(f'<p class="sub">Instances: {html.escape(", ".join(sorted(instances)))} '
             f'&middot; bucket {freq}s</p>')
    # KPI cards — PAM vs direct are first-class so the KDC-relevant volume reads at a glance
    p.append('<div class="kpis">')
    for num, lbl, bad in [(tot_conn, "connections", False),
                          (pam, "PAM (→ Kerberos)", False),
                          (direct, "direct (non-PAM)", False),
                          (tot_disc, "disconnections", False),
                          (tot_fail, "auth failures", True), (len(instances), "instances", False)]:
        cls = " bad" if (bad and num) else ""
        p.append(f'<div class="kpi{cls}"><div class="num">{num:,}</div>'
                 f'<div class="lbl">{lbl}</div></div>')
    p.append("</div>")

    p.append('<div class="card"><h2>Top auth-failure users</h2>'
             '<div class="cap">who is bombing the KDC / PAM with bad credentials</div>'
             + svg_hbars(fail_items, "--s-fail", "no auth failures in this selection")
             + "</div>")
    p.append('<div class="card"><h2>Connections by authentication method</h2>'
             f'<div class="cap">PAM {pam:,} (delegates to Kerberos/KDC) &middot; '
             f'direct / non-PAM {direct:,}</div>'
             + svg_hbars(method_items, "--s-conn", "no successful connections")
             + "</div>")
    p.append('<div class="card"><h2>Top talkers — connections</h2>'
             + svg_hbars(conn_items, "--s-conn") + "</div>")

    # per-instance time series
    per_inst = defaultdict(lambda: defaultdict(lambda: dict.fromkeys(RCOLS, 0)))
    for (b, _srv, _clu, inst, _db, _u), c in buckets.items():
        agg = per_inst[inst][b]
        for col in RCOLS:
            agg[col] += c[col]
    for inst in sorted(per_inst):
        bks = sorted(per_inst[inst])
        series = {"connections": ([per_inst[inst][b][C_OK] for b in bks], "--s-conn"),
                  "disconnections": ([per_inst[inst][b][D_OK] for b in bks], "--s-disc"),
                  "auth failures": ([per_inst[inst][b][C_FAIL] for b in bks], "--s-fail")}
        p.append(f'<div class="card"><h2>{html.escape(inst)} — over time</h2>'
                 + svg_lines(bks, series, freq) + "</div>")

    # per-user table
    p.append('<div class="card"><h2>Per-user totals</h2>'
             '<div class="cap">sorted by auth failures, then connections</div>')
    p.append("<table><tr><th>user</th><th>connections</th><th>disconnections</th>"
             "<th>auth failures</th></tr>")
    for u, c in sorted(user_tot.items(), key=lambda x: (-x[1][C_FAIL], -x[1][C_OK])):
        cls = ' class="bad"' if c[C_FAIL] else ""
        p.append(f"<tr{cls}><td>{html.escape(u)}</td><td>{c[C_OK]:,}</td>"
                 f"<td>{c[D_OK]:,}</td><td>{c[C_FAIL]:,}</td></tr>")
    p.append("</table></div>")
    p.append("</div>")

    doc = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width, initial-scale=1">'
           "<title>PG connection report</title><style>" + DASH_CSS + "</style></head><body>"
           + "".join(p) + "</body></html>")
    with open(path, "w") as fh:
        fh.write(doc)


def cmd_report(args):
    dirs = find_event_dirs(args.dirs)
    if not dirs:
        sys.exit(f"no instance folders with {EVENTS} found (run `parse` first)")
    buckets, user_tot, authtype_fail, authtype_conn, instances = load_events(dirs, args.freq)
    os.makedirs(args.out_dir, exist_ok=True)

    bpath = os.path.join(args.out_dir, "report_buckets.csv")
    nrows = write_buckets_csv(buckets, bpath)
    spath = os.path.join(args.out_dir, "report_summary.txt")
    text = write_summary_txt(user_tot, authtype_fail, authtype_conn, instances, args.freq, spath)

    print(text)
    print(f"Wrote {bpath} ({nrows} rows)")
    print(f"Wrote {spath}")
    if not args.no_html:
        hpath = os.path.join(args.out_dir, "report.html")
        build_html(buckets, user_tot, authtype_fail, authtype_conn, instances, args.freq, hpath)
        print(f"Wrote {hpath}")


# --- CLI --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    # NOTE: add_subparsers(required=True) is Python 3.7+; RHEL/Rocky 8 ships 3.6, so we
    # leave it optional here and enforce it manually below (keeps the tool 3.6-compatible).
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("parse", help="logs -> normalized events.csv per instance folder")
    p.add_argument("roots", nargs="+",
                   help="one or more instance folders (<server>__<cluster>) or roots "
                        "containing them; pass a single folder to parse just that instance")
    p.add_argument("--skip-existing", action="store_true",
                   help="skip an instance whose events.csv is newer than all its logs "
                        "(incremental: don't re-parse instances already done)")
    p.add_argument("--sep", default="__", help="server/cluster separator in folder names (default '__')")
    p.add_argument("--glob", default=DEFAULT_GLOB, help=f"log filename glob (default '{DEFAULT_GLOB}')")
    p.set_defaults(func=cmd_parse)

    r = sub.add_parser("report", help="events.csv from a set of instances -> report")
    r.add_argument("dirs", nargs="+", help="instance folders (with events.csv) or roots")
    r.add_argument("--out-dir", default="report", help="output directory (default 'report')")
    r.add_argument("--freq", type=int, default=300, help="bucket size in seconds (default 300)")
    r.add_argument("--no-html", action="store_true", help="write only CSV + text")
    r.set_defaults(func=cmd_report)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):        # no subcommand given
        ap.print_help(sys.stderr)
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
